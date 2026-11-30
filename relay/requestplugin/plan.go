// Package requestplugin runs the request processing plugins of a relay
// request: the instances in scope at each stage, their checked effects, the
// failure policy of their plugins and the audit record.
package requestplugin

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/MoeForge/moego/regexp"
	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/pkg/jsplugin"
	"github.com/QuantumNous/new-api/pkg/requestpatch"
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	"github.com/QuantumNous/new-api/relaykit/relayconvert/reasoning"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
	"github.com/tidwall/gjson"
)

const (
	StageIngress  = "ingress"
	StageRequest  = "request"
	StageOutbound = "outbound"
	StageEgress   = "egress"
)

// stageEffects are the effect types each stage may return. egress is
// read-only.
var stageEffects = map[string][]string{
	StageIngress:  {requestpatch.EffectJSONPatch, requestpatch.EffectMediaText},
	StageRequest:  {requestpatch.EffectReasoningSet},
	StageOutbound: {requestpatch.EffectJSONPatch, requestpatch.EffectHeaderPatch, requestpatch.EffectMediaReencode, requestpatch.EffectMediaText},
	StageEgress:   nil,
}

// Audit error classes besides the jsplugin.TransformError classes.
const (
	errorInvalidEffect = "invalid_effect"
	errorGuard         = "guard"
	errorMedia         = "media"
	errorUnavailable   = "unavailable"
)

// unavailableLogged is when each unavailable instance was last logged.
var unavailableLogged sync.Map

// logUnavailable logs an instance whose plugin did not load, at most once a
// minute per instance.
func logUnavailable(instance *request_plugin_setting.Instance, loadErr string) {
	now := time.Now()
	if last, ok := unavailableLogged.Load(instance.ID); ok && now.Sub(last.(time.Time)) < time.Minute {
		return
	}
	unavailableLogged.Store(instance.ID, now)
	common.SysError(common.LogText("request plugin instance %s (%s) is unavailable, its requests fail: plugin not loaded: %s", instance.ID, instance.Plugin, loadErr))
}

var mediaPlaceholder = regexp.MustCompile(`\[media:\d+\]`)

// Plan is the execution plan of one request: the enabled instances in option
// order and the plugins they named when the request started. Every stage and
// every retry of the request uses it, so a settings change only reaches new
// requests. A request runs its stages one after another; a Plan is not safe
// for concurrent use.
type Plan struct {
	instances []request_plugin_setting.Instance
	// plugins maps a plugin key to its loaded plugin, nil when it is missing,
	// disabled or has no request processing part.
	plugins map[string]*jsplugin.LoadedPlugin
	// ingressRan holds the instances in scope at the request's ingress.
	ingressRan map[string]bool
	// reports is set when an instance's plugin exports the report hook;
	// response then captures what the gateway writes to the client, once
	// such an instance is in scope.
	reports     bool
	response    *responseCapture
	socketStage string
	// replies is set when an instance's plugin exports the reply hook.
	replies bool
	// unavailable maps the key of a plugin this node should run but has not
	// loaded to its load error.
	unavailable map[string]string
	// submission is set on a task submission.
	submission    *submission
	internalAudit bool
	dryRun        bool
	siteGuard     *request_plugin_setting.Instance
	reviewedGuard *request_plugin_setting.Instance
	guardGate     context.Context
	socketGuard   *promptGuardRejection
	// media is the attachment text the request's hooks read.
	media requestMedia
	// scopes holds, by instance id, the scopes that must all hold a request
	// for a plugin scope instance to run: the confirmed one and the one its
	// plugin declares now.
	scopes map[string][]*request_plugin_setting.Scope
}

// NewPlan takes the plan of a new request: nil when no enabled instance has
// an available plugin. The instances of a plugin that is missing, disabled
// or has no request processing part do not run. Those of a plugin that is
// enabled but did not load stay in the plan as unavailable.
func NewPlan() *Plan {
	plan := newPlanOf(request_plugin_setting.GetInstances())
	activation := model.ActiveSitePromptGuardActivation()
	if plan == nil && (activation.Degraded || (activation.Instance != nil && activation.Instance.Enabled)) {
		plan = &Plan{}
	}
	if plan != nil {
		plan.siteGuard = activation.Instance
	}
	return plan
}

func (p *Plan) siteGuardApplies(group string) bool {
	if p == nil || p.internalAudit {
		return false
	}
	activation := model.ActiveSitePromptGuardActivation()
	if activation.Degraded {
		return activation.DegradedFor(group)
	}
	return activation.GuardControl.Err() == nil && siteGuardIncludes(activation.Instance, group)
}

func siteGuardIncludes(instance *request_plugin_setting.Instance, group string) bool {
	return instance != nil && instance.Enabled && (instance.Global || (group != "" && slices.Contains(instance.Groups, group)))
}

func (p *Plan) reviewedSiteGuard(instance *request_plugin_setting.Instance, gate context.Context) bool {
	return p.reviewedGuard != nil && instance != nil && p.guardGate == gate &&
		(p.reviewedGuard == instance || p.reviewedGuard.ExecutionFingerprint() == instance.ExecutionFingerprint())
}

func (p *Plan) pendingSiteGuard(activation model.SitePromptGuardActivation, group string) bool {
	if p.internalAudit {
		return false
	}
	if activation.Degraded {
		return activation.DegradedFor(group)
	}
	return activation.GuardControl.Err() == nil && siteGuardIncludes(activation.Instance, group) && !p.reviewedSiteGuard(activation.Instance, activation.GuardControl)
}

// unloadedPlugins maps the key of each plugin the last plugin sync found
// enabled and active but could not load to its load error.
var unloadedPlugins atomic.Pointer[map[string]string]

// SetUnloadedPlugins publishes what the plugin sync found: the enabled,
// active plugins it could not load, with their load errors.
func SetUnloadedPlugins(plugins map[string]string) {
	plugins = maps.Clone(plugins)
	unloadedPlugins.Store(&plugins)
}

// unavailablePlugin returns the load error of a plugin the node should run
// but has not loaded; ok is false for a plugin that is loaded, disabled or
// deleted. The plugin master switch does not cover request processing.
func unavailablePlugin(key string) (string, bool) {
	unloaded := unloadedPlugins.Load()
	if unloaded == nil {
		return "", false
	}
	loadErr, ok := (*unloaded)[key]
	if !ok {
		return "", false
	}
	if loaded, _ := jsplugin.DefaultRegistry.GetIgnoringMasterSwitch(key); loaded != nil {
		return "", false
	}
	return loadErr, true
}

// newPlanOf is the plan of instances, in their order.
func newPlanOf(instances []request_plugin_setting.Instance) *Plan {
	var plan *Plan
	var plugins map[string]*jsplugin.LoadedPlugin
	for _, instance := range instances {
		if !instance.Enabled {
			continue
		}
		if plugins == nil {
			plugins = map[string]*jsplugin.LoadedPlugin{}
		}
		plugin, seen := plugins[instance.Plugin]
		if !seen {
			if plugin, _ = jsplugin.DefaultRegistry.GetIgnoringMasterSwitch(instance.Plugin); plugin != nil && !plugin.Meta.HasTransformPart() {
				plugin = nil
			}
			plugins[instance.Plugin] = plugin
		}
		loadErr, unavailable := "", false
		if plugin == nil {
			if loadErr, unavailable = unavailablePlugin(instance.Plugin); !unavailable {
				continue
			}
		}
		var scopes []*request_plugin_setting.Scope
		if instance.PluginScope != nil {
			// A plugin scope instance runs where both the confirmed scope and
			// the one its plugin declares now hold the request, each matched
			// on its own: a list intersection would drop gpt-4o@effort:high
			// that a confirmed gpt-4o and a declared gpt-4o@effort:high both
			// hold. An unloaded plugin's instance keeps its confirmed scope,
			// to fail where it would run.
			scopes = []*request_plugin_setting.Scope{instance.PluginScope}
			if plugin != nil {
				declared := plugin.Meta.Scope
				if declared == nil {
					continue
				}
				scopes = append(scopes, &request_plugin_setting.Scope{Models: declared.Models, ChannelTypes: declared.ChannelTypes})
			}
		}
		if plan == nil {
			plan = &Plan{plugins: plugins, ingressRan: map[string]bool{}, unavailable: map[string]string{}, scopes: map[string][]*request_plugin_setting.Scope{}}
		}
		plan.instances = append(plan.instances, instance)
		if scopes != nil {
			plan.scopes[instance.ID] = scopes
		}
		if unavailable {
			plan.unavailable[instance.Plugin] = loadErr
			continue
		}
		plan.reports = plan.reports || slices.Contains(plugin.TransformHooks(), jsplugin.ReportHook)
		plan.replies = plan.replies || slices.Contains(plugin.TransformHooks(), jsplugin.ReplyHook)
	}
	return plan
}

// scope returns the instances that run at stage for a request for model, in
// order: the global ones and those that follow their plugin's scope, then
// those of group, then the channel's bound ids; each once. channelType is the
// type of the attempt's channel, 0 before one is selected: a plugin scope
// that names channel types holds only once a channel of one of them is. One
// whose plugin lacks the stage hook does not run, nor one whose models leave
// out model. An unavailable plugin's instance is in scope at ingress only,
// where it fails the request.
func (p *Plan) scope(stage, group, modelName string, channelType int, bound []string) []*request_plugin_setting.Instance {
	return p.scopedInstances(stage, group, modelName, channelType, bound, p != nil && (p.dryRun || model.ActiveModerationRiskControl().Err() == nil))
}

func (p *Plan) scopedInstances(stage, group, model string, channelType int, bound []string, includeModeration bool) []*request_plugin_setting.Instance {
	if p == nil {
		return nil
	}
	base := reasoning.ParseModelModifiers(model).Base
	var scoped []*request_plugin_setting.Instance
	add := func(instance *request_plugin_setting.Instance) {
		if instance.Plugin == moderationPluginKey && (p.internalAudit || !includeModeration) {
			return
		}
		if slices.Contains(scoped, instance) {
			return
		}
		if plugin := p.plugins[instance.Plugin]; plugin == nil && stage != StageIngress || plugin != nil && !slices.Contains(plugin.TransformHooks(), stage) {
			return
		}
		// The models are matched without the @ modifiers of the client's
		// name, and as written for a model whose real name has an @. Those
		// of a plugin scope instance come from its scope alone.
		if instance.PluginScope == nil && len(instance.Models) > 0 && !slices.Contains(instance.Models, base) && !slices.Contains(instance.Models, model) {
			return
		}
		scoped = append(scoped, instance)
	}
	for i := range p.instances {
		instance := &p.instances[i]
		if instance.PluginScope != nil {
			held := true
			for _, scope := range p.scopes[instance.ID] {
				held = held && scope.Covers(model, base, channelType)
			}
			if held {
				add(instance)
			}
			continue
		}
		if instance.Global {
			add(instance)
		}
	}
	if group != "" {
		for i := range p.instances {
			if p.instances[i].PluginScope == nil && slices.Contains(p.instances[i].Groups, group) {
				add(&p.instances[i])
			}
		}
	}
	for _, id := range bound {
		for i := range p.instances {
			if p.instances[i].ID == id && p.instances[i].PluginScope == nil {
				add(&p.instances[i])
				break
			}
		}
	}
	return scoped
}

// channelType is the channel type of the call, 0 before a channel is
// selected.
func (call Call) channelType() int {
	if call.Channel == nil {
		return 0
	}
	return call.Channel.Type
}

// Call is one stage run.
type Call struct {
	Stage string
	// Late runs the ingress hooks of an attempt's instances that were not in
	// scope at the request's ingress, a channel's or a group settled at
	// channel selection, on the attempt's upstream body.
	Late          bool
	Format        string
	Path          string
	Route         string
	Model         string
	UpstreamModel string
	Group         string
	Channel       *jsplugin.TransformChannel
	// Bound are the channel's request_plugins ids; nil at the request's
	// ingress, which runs before channel selection.
	Bound []string
	// Unpriced marks the late ingress of a task attempt: it runs on the
	// client body before the attempt is priced, so billing fields may change.
	Unpriced bool
	Attempt  int
	User     jsplugin.TransformUser
	// Token is nil when the request has none.
	Token *jsplugin.TransformToken
	// Effort is the reasoning effort the client or an @ model modifier set,
	// which a reasoning.set without override leaves; request stage only.
	Effort string
	// Body is the JSON body of the stage; nil when the host cannot pass one
	// (not JSON, or sent unchanged): every instance in scope is then
	// recorded as unchecked and does not run.
	Body []byte
	// Headers are the header.patch effects earlier outbound steps of this
	// attempt queued.
	Headers []requestpatch.Effect
	// Summary is the request stage summary.
	Summary *jsplugin.TransformSummary
	// form is set when Body is the text fields of a multipart form body.
	form                *formBody
	userEmail           string
	auditProvider       string
	auditChannelID      int
	beforeDispatch      bool
	realtime            bool
	deferAudit          bool
	selectedAudit       bool
	convertedAudit      bool
	unreviewedTaskMedia bool
	guardBody           []byte
}

// Step is the audit record of one instance run, with the error text an
// administrator's dry run shows, which is never logged.
type Step struct {
	relaycommon.RequestPluginStep
	// Detail is the error class and text.
	Detail string `json:"error,omitempty"`
}

type Rejection struct {
	Instance string `json:"instance"`
	Code     string `json:"code"`
	Message  string `json:"message"`
	status   int
}

type promptGuardRejection struct {
	rejection *Rejection
	gate      context.Context
	site      *request_plugin_setting.Instance
	degraded  bool
}

func (candidate *promptGuardRejection) applies(activation model.SitePromptGuardActivation, group string) bool {
	if candidate.degraded {
		return activation.DegradedFor(group)
	}
	if candidate.gate.Err() != nil {
		return false
	}
	if candidate.site == nil {
		return !activation.Configured && activation.RiskControl == candidate.gate
	}
	return !activation.Degraded && activation.GuardControl == candidate.gate && siteGuardIncludes(activation.Instance, group) &&
		(activation.Instance == candidate.site || activation.Instance.ExecutionFingerprint() == candidate.site.ExecutionFingerprint())
}

type Failure struct {
	Instance string `json:"instance"`
	Class    string `json:"-"`
	Detail   string `json:"error"`
	// tooLarge marks effects that would grow the body past the request body
	// limit: the client gets the 413 of a body over it.
	tooLarge bool
}

// Outcome is the result of a stage run. Body and Headers hold the committed
// changes of every instance that ran; a failed instance of an optional
// plugin changes nothing.
type Outcome struct {
	Body    []byte
	Headers []requestpatch.Effect
	// Reasoning is the reasoning.set the request stage applies, the last one
	// the client's or a modifier's effort does not keep out.
	Reasoning *requestpatch.Effect
	Steps     []Step
	// Record is the public record of the instances that changed the request,
	// found something or stopped it.
	Record   []relaycommon.RequestPluginRecord
	Rejected *Rejection
	Failed   *Failure
	guard    *promptGuardRejection
}

// Run runs call.Stage on the instances in scope. It stops at the first
// rejection or failure of an instance whose plugin is not optional.
func (p *Plan) Run(ctx context.Context, call Call) (outcome Outcome) {
	if p != nil && call.Stage == StageIngress {
		defer func() { p.resolvePromptGuard(&outcome, call) }()
	}
	activation := model.ActiveSitePromptGuardActivation()
	site, configured := activation.Instance, activation.Configured
	if p != nil && p.dryRun {
		site, configured = p.siteGuard, p.siteGuard != nil
	}
	if p == nil || call.Stage != StageIngress || (call.Late && !call.Unpriced) || p.internalAudit || call.deferAudit {
		return p.runInstances(ctx, call, activation.RiskControl, configured)
	}
	var guard <-chan service.PromptGuardResult
	started := siteGuardIncludes(site, call.Group) && (p.dryRun || (!activation.Degraded && activation.GuardControl.Err() == nil && (call.realtime || !p.reviewedSiteGuard(site, activation.GuardControl))))
	if started {
		guardContext := ctx
		if !p.dryRun {
			var stop func()
			guardContext, stop = service.WithModerationRiskControl(ctx, activation.GuardControl)
			defer stop()
		}
		guard = service.StartSitePromptGuard(guardContext, site, p.promptGuardInput(call, call.Body))
	}
	outcome = p.runInstances(ctx, call, activation.RiskControl, configured)
	var decision service.PromptGuardResult
	if guard != nil {
		decision = <-guard
	}
	current := site
	gate := activation.GuardControl
	if !p.dryRun {
		latest := model.ActiveSitePromptGuardActivation()
		if latest.Degraded {
			if rejection := outcome.degradedSitePromptGuard(latest, call); rejection != nil {
				outcome.guard = &promptGuardRejection{rejection: rejection, degraded: true}
			}
			return outcome
		}
		if activation.GuardControl.Err() != nil || latest.GuardControl.Err() != nil {
			return outcome
		}
		current, gate = latest.Instance, latest.GuardControl
	}
	if started && !p.dryRun && !call.realtime && current == site {
		p.reviewedGuard, p.guardGate = site, activation.GuardControl
	}
	if guard == nil {
		return outcome
	}
	if !siteGuardIncludes(current, call.Group) {
		return outcome
	}
	if current != site && current.ExecutionFingerprint() != site.ExecutionFingerprint() {
		if gjson.GetBytes(current.Config, "promptGuardMode").Str != "blocking" {
			return outcome
		}
		decision = service.PromptGuardResult{Code: service.PromptGuardUnavailable}
	}
	if rejection := outcome.recordPromptGuard(current, "", call.Stage, decision); rejection != nil {
		outcome.guard = &promptGuardRejection{rejection: rejection, gate: gate, site: current}
	}
	return outcome
}

func (p *Plan) resolvePromptGuard(outcome *Outcome, call Call) {
	candidate := outcome.guard
	outcome.guard = nil
	if call.selectedAudit && p.socketGuard != nil {
		if p.socketGuard.applies(model.ActiveSitePromptGuardActivation(), call.Group) {
			candidate = p.socketGuard
		}
		p.socketGuard = nil
	}
	if outcome.Rejected != nil || outcome.Failed != nil || candidate == nil ||
		(!p.dryRun && candidate.gate != nil && candidate.gate.Err() != nil) {
		return
	}
	if p.socketStage != "" && !call.selectedAudit && !call.Late {
		baseModel := reasoning.ParseModelModifiers(call.Model).Base
		if slices.ContainsFunc(p.instances, func(instance request_plugin_setting.Instance) bool {
			return instance.Plugin == moderationPluginKey && !p.ingressRan[instance.ID] &&
				(len(instance.Models) == 0 || slices.Contains(instance.Models, call.Model) || slices.Contains(instance.Models, baseModel))
		}) {
			p.socketGuard = candidate
			return
		}
	}
	outcome.rejectPromptGuard(candidate.rejection, call.Stage)
}

func (outcome *Outcome) degradedSitePromptGuard(activation model.SitePromptGuardActivation, call Call) *Rejection {
	if outcome.Rejected != nil || outcome.Failed != nil || !activation.DegradedFor(call.Group) || call.User.ID <= 0 || call.Path == "/v1/moderations" {
		return nil
	}
	instance := request_plugin_setting.Instance{ID: model.SitePromptGuardInstanceID, Name: "Prompt Guard"}
	return outcome.recordPromptGuard(&instance, "", call.Stage, service.PromptGuardResult{Code: service.PromptGuardUnavailable})
}

func (p *Plan) runInstances(ctx context.Context, call Call, riskControl context.Context, siteGuardConfigured bool) Outcome {
	outcome := Outcome{Body: call.Body, Headers: call.Headers}
	for _, instance := range p.scopedInstances(call.Stage, call.Group, call.Model, call.channelType(), call.Bound, p != nil && (p.dryRun || riskControl.Err() == nil)) {
		if (call.deferAudit && instance.Plugin == moderationPluginKey) || (call.selectedAudit && instance.Plugin != moderationPluginKey) {
			continue
		}
		liveModeration := instance.Plugin == moderationPluginKey && !p.dryRun
		if liveModeration && riskControl.Err() != nil {
			continue
		}
		if call.Stage == StageIngress {
			if (call.Late || call.selectedAudit) && p.ingressRan[instance.ID] {
				continue
			}
			if !call.Late {
				p.ingressRan[instance.ID] = true
			}
		}
		plugin := p.plugins[instance.Plugin]
		if plugin == nil {
			loadErr := p.unavailable[instance.Plugin]
			step := Step{
				RequestPluginStep: relaycommon.RequestPluginStep{Instance: instance.ID, Name: instance.Name, Plugin: instance.Plugin, Stage: call.Stage, Action: "fail", Error: errorUnavailable},
				Detail:            errorUnavailable + ": " + loadErr,
			}
			if instance.Plugin == moderationPluginKey && p.handleUnavailableModeration(&outcome, call, instance, &step, riskControl, siteGuardConfigured) {
				continue
			}
			logUnavailable(instance, loadErr)
			outcome.Steps = append(outcome.Steps, step)
			outcome.Record = append(outcome.Record, relaycommon.RequestPluginRecord{Plugin: instance.Plugin, Name: map[string]string{"en": instance.Plugin}, Stage: call.Stage,
				Rejected: &relaycommon.RequestPluginRejected{Code: string(types.ErrorCodeRequestPluginFailed)}})
			outcome.Failed = &Failure{Instance: instance.ID, Class: errorUnavailable, Detail: step.Detail}
			return outcome
		}
		step := Step{RequestPluginStep: relaycommon.RequestPluginStep{Instance: instance.ID, Name: instance.Name, Plugin: instance.Plugin, Version: plugin.Meta.Version, Stage: call.Stage}}
		entry := relaycommon.RequestPluginRecord{Plugin: instance.Plugin, Name: pluginName(plugin.Meta), Stage: call.Stage}
		if outcome.Body == nil {
			step.Action, entry.Unchecked = "unchecked", true
			outcome.Steps = append(outcome.Steps, step)
			outcome.Record = append(outcome.Record, entry)
			continue
		}
		callContext := ctx
		var stopModeration func()
		if liveModeration {
			callContext, stopModeration = service.WithModerationRiskControl(ctx, riskControl)
		}
		var guard <-chan service.PromptGuardResult
		if instance.Plugin == moderationPluginKey && call.Stage == StageIngress && !siteGuardConfigured {
			guard = service.StartPromptGuard(callContext, plugin, instance, p.promptGuardInput(call, outcome.Body))
		}
		managedAudit := call.Stage == StageIngress && managedContentModeration(plugin)
		runHook := !managedAudit || moderationAuditInScope(instance.Config, call.Stage, call.Path, call.Model)
		var audit *service.ModerationAudit
		if runHook {
			audit = service.NewModerationAudit(callContext, plugin, instance, call.moderationAuditRequest(call.Stage))
			if audit != nil && call.unreviewedTaskMedia {
				audit.LimitInputCoverage()
			}
		}
		if audit != nil && !audit.Sampled() && guard == nil {
			if stopModeration != nil {
				stopModeration()
			}
			continue
		}
		var next change
		var class string
		var err error
		started := time.Now()
		switch {
		case !runHook || (audit != nil && !audit.Sampled()):
			next.body = outcome.Body
		case liveModeration && audit == nil && model.ModerationLogOnlyUser(call.User.ID):
			next.body = outcome.Body
		case audit != nil && audit.Observes() && !audit.PreparesObservation():
			queueModerationIngress(audit, call, plugin, outcome.Body)
			next.body = outcome.Body
		default:
			next, class, err = p.runInstance(callContext, call, instance, plugin, outcome.Body, outcome.Headers, audit)
		}
		step.DurationMS = time.Since(started).Milliseconds()
		step.AuditFailure = next.auditFailure
		var decision service.PromptGuardResult
		if guard != nil {
			decision = <-guard
		}
		if stopModeration != nil {
			stopModeration()
			if riskControl.Err() != nil {
				continue
			}
		}
		if guard != nil {
			if rejection := outcome.recordPromptGuard(instance, plugin.Meta.Version, call.Stage, decision); rejection != nil && outcome.guard == nil {
				outcome.guard = &promptGuardRejection{rejection: rejection, gate: riskControl}
			}
		}
		for _, finding := range next.findings {
			step.Findings = append(step.Findings, relaycommon.RequestPluginFinding{Rule: finding.Rule, Category: finding.Category, Count: finding.Count})
		}
		if err != nil {
			step.Action, step.Error, step.Detail = "fail", class, class+": "+err.Error()
			var transformErr *jsplugin.TransformError
			if errors.As(err, &transformErr) && transformErr.Thrown != "" {
				step.Detail += ": " + transformErr.Thrown
			}
			outcome.Steps = append(outcome.Steps, step)
			auditCanContinue := managedAudit && !errors.Is(err, common.ErrRequestBodyTooLarge) && !moderationRejectsHookFailure(instance.Config, call.User.ID)
			if !plugin.Meta.Optional && !auditCanContinue {
				entry.Rejected = &relaycommon.RequestPluginRejected{Code: string(types.ErrorCodeRequestPluginFailed)}
				outcome.Record = append(outcome.Record, entry)
				outcome.Failed = &Failure{Instance: instance.ID, Class: class, Detail: step.Detail, tooLarge: errors.Is(err, common.ErrRequestBodyTooLarge)}
				return outcome
			}
			continue
		}
		next.record.Plugin, next.record.Name, next.record.Stage = entry.Plugin, entry.Name, entry.Stage
		if next.reject != nil {
			step.Action, step.RuleID = "reject", next.reject.RuleID
			outcome.Steps = append(outcome.Steps, step)
			next.record.Rejected = &relaycommon.RequestPluginRejected{Code: next.reject.Code}
			outcome.Record = append(outcome.Record, next.record)
			outcome.Rejected = &Rejection{Instance: instance.ID, Code: next.reject.Code, Message: next.reject.Message, status: moderationBlockStatus(instance, next.reject.Code)}
			return outcome
		}
		step.Action, step.Effects = "continue", next.effects
		outcome.Steps = append(outcome.Steps, step)
		if recorded(next.record) {
			outcome.Record = append(outcome.Record, next.record)
		}
		outcome.Body = next.body
		outcome.Headers = append(outcome.Headers, next.headers...)
		if next.reasoning != nil {
			outcome.Reasoning = next.reasoning
		}
	}
	return outcome
}

func (p *Plan) promptGuardInput(call Call, body []byte) service.PromptGuardInput {
	if call.guardBody != nil {
		body = call.guardBody
	}
	return service.PromptGuardInput{
		ModerationAuditRequest: call.moderationAuditRequest(cmp.Or(p.socketStage, call.Stage)),
		Format:                 call.Format, Path: call.Path, Body: body, Form: call.form != nil, WebSocket: p.socketStage != "" || call.realtime, Realtime: call.realtime,
		PreDispatch: call.beforeDispatch, Provider: call.auditProvider, Username: call.User.Username, UserEmail: call.userEmail,
	}
}

func (outcome *Outcome) recordPromptGuard(instance *request_plugin_setting.Instance, version, stage string, decision service.PromptGuardResult) *Rejection {
	step := Step{RequestPluginStep: relaycommon.RequestPluginStep{Instance: instance.ID, Name: instance.Name, Plugin: service.PromptGuardEngine,
		Version: version, Stage: stage, Action: "continue", DurationMS: decision.DurationMS}}
	if decision.Category != "" {
		step.Findings = []relaycommon.RequestPluginFinding{{Rule: decision.Category, Category: decision.Category, Count: 1}}
	}
	var rejection *Rejection
	if decision.Code != "" {
		step.Action, step.RuleID = "reject", decision.Code
		rejection = &Rejection{Instance: instance.ID, Code: decision.Code, status: http.StatusServiceUnavailable, Message: "Prompt security audit is temporarily unavailable"}
		if decision.Code == service.PromptGuardBlocked {
			rejection.status, rejection.Message = http.StatusForbidden, "The prompt security audit rejected the request"
		}
	}
	outcome.Steps = append(outcome.Steps, step)
	return rejection
}

func (outcome *Outcome) rejectPromptGuard(rejection *Rejection, stage string) {
	outcome.Rejected = rejection
	outcome.Record = append(outcome.Record, relaycommon.RequestPluginRecord{Plugin: service.PromptGuardEngine,
		Name: map[string]string{"en": "Prompt Guard"}, Stage: stage, Rejected: &relaycommon.RequestPluginRejected{Code: rejection.Code}})
}

// change is what one instance asked for, checked and ready to commit, with
// its public record.
type change struct {
	body         []byte
	headers      []requestpatch.Effect
	reasoning    *requestpatch.Effect
	effects      int
	findings     []jsplugin.TransformFinding
	reject       *jsplugin.TransformResult
	record       relaycommon.RequestPluginRecord
	auditFailure string
}

// runInstance calls one instance on body and checks its effects. The error
// class names the failure for the audit.
func (p *Plan) runInstance(ctx context.Context, call Call, instance *request_plugin_setting.Instance, plugin *jsplugin.LoadedPlugin, body []byte, headers []requestpatch.Effect, audit *service.ModerationAudit) (change, string, error) {
	view, media := body, []inlineMedia(nil)
	moderationInput := call.Stage == StageIngress && instance.Plugin == moderationPluginKey && slices.Contains(plugin.Meta.RequiredCapabilities, jsplugin.CapabilityModerationInput)
	if moderationInput && call.convertedAudit {
		call.Format = string(types.RelayFormatOpenAIImage)
	}
	textEnvelope := moderationInput && jsplugin.IsModerationSystemOneInput(call.Format, call.Path)
	projectedInput := moderationInput && slices.Contains(plugin.Meta.RequiredCapabilities, jsplugin.CapabilityModerationIngressView)
	imageForm := projectedInput && call.form != nil && call.Format == "openai_image"
	if (call.form == nil && !textEnvelope) || imageForm {
		if projectedInput && call.form == nil {
			view = jsplugin.ModerationIngressView(body, call.Format, gjson.GetBytes(instance.Config, "scope").Str == "all_user")
		}
		view, media = scanHookMedia(view, mediaViewPolicy{moderation: moderationInput, format: call.Format, imageForm: imageForm,
			dialogue: moderationInput && len(jsplugin.ModerationDialogueFields(call.Format)) > 0})
	}
	attachments := newCallMedia(&p.media, view, media, call.form)
	attachments.moderationInput = moderationInput
	attachments.listed = textEnvelope && call.form == nil
	if moderationInput {
		attachments.moderationFormat = call.Format
		if call.unreviewedTaskMedia {
			attachments.attachments = append(attachments.attachments, jsplugin.Attachment{Kind: "other", Path: "/media"})
		}
	}
	if audit != nil && audit.PreparesObservation() && slices.ContainsFunc(attachments.Attachments(), func(attachment jsplugin.Attachment) bool {
		return attachment.Kind == "document" && attachment.Ref != ""
	}) && queueModerationDocumentInput(ctx, audit, call, instance, plugin, body, attachments) {
		return change{body: body}, "", nil
	}
	if moderationInput && p.submission != nil && call.Format == string(types.RelayFormatTask) && !textEnvelope {
		p.submission.rememberReviewedTaskPrompt(instance.ID, attachments)
	}
	request := jsplugin.TransformRequest{Body: view, Summary: call.Summary, Form: call.form != nil}
	if call.Stage == StageOutbound || call.Stage == StageEgress {
		request.Headers = queuedHeaders(headers)
	}
	if call.form == nil {
		for index, item := range media {
			entry := jsplugin.TransformMedia{Index: index, Path: item.path, MimeType: item.mime, Bytes: item.size()}
			if call.Stage == StageOutbound {
				entry.Width, entry.Height = item.dimensions()
			}
			request.Media = append(request.Media, entry)
		}
	}
	hookCtx := ctx
	var captureKeyword func(string, string)
	var checkImageHistory func(context.Context, [][32]byte) bool
	if call.Stage == StageIngress || call.Stage == StageEgress {
		// They may reach the instance's own service, such as a moderation API.
		fetcher := service.RequestPluginFetcher(plugin, instance.Config)
		if audit != nil {
			audit.ConfigureCapture(plugin, instance)
			fetcher = audit.Fetcher(fetcher)
			captureKeyword = audit.CaptureKeyword
			checkImageHistory = audit.CheckImageHistory
		}
		hookCtx = jsplugin.WithFetcher(ctx, fetcher)
	}
	result, err := plugin.CallTransform(hookCtx, jsplugin.TransformContext{
		Stage:         call.Stage,
		Format:        call.Format,
		Path:          call.Path,
		Model:         call.Model,
		UpstreamModel: call.UpstreamModel,
		Group:         call.Group,
		Channel:       call.Channel,
		Attempt:       call.Attempt,
		User:          call.User,
		Token:         call.Token,
		Instance:      jsplugin.TransformInstance{ID: instance.ID, Name: instance.Name},
		// Saving the instance validated its config and applied the defaults.
		Config:                 instance.Config,
		Media:                  attachments,
		ModerationKeyword:      captureKeyword,
		ModerationImageHistory: checkImageHistory,
	}, request)
	var auditFailure string
	if audit != nil {
		category, inputHash := audit.HistoryMatch()
		historyHit := inputHash != ""
		historyBlocks := historyHit && !audit.LogOnly()
		if audit.SamplingSkipped() || (historyHit && !historyBlocks) {
			result, err = jsplugin.TransformResult{Action: "continue"}, nil
		} else if historyBlocks {
			message := strings.TrimSpace(gjson.GetBytes(instance.Config, "blockMessage").Str)
			if message == "" {
				message = defaultModerationBlockMessage
			}
			message += "（hash: " + inputHash + "）"
			result = jsplugin.TransformResult{Action: "reject", Code: "moderation.flagged", Message: message, RuleID: category}
			if category != "" {
				result.Findings = []jsplugin.TransformFinding{{Rule: category, Category: category, Count: 1}}
			}
			err = nil
		}
		audit.Record(ctx, result.Action, result.Code, result.RuleID, err != nil, result.Notice, result.Findings)
		auditFailure = audit.FailureClass()
		if audit.LogOnly() || (audit.PreparesObservation() && !historyBlocks) {
			return change{body: body, auditFailure: auditFailure}, "", nil
		}
	}
	if err != nil {
		class := jsplugin.TransformErrorFailed
		var transformErr *jsplugin.TransformError
		if errors.As(err, &transformErr) {
			class = transformErr.Class
		}
		return change{auditFailure: auditFailure}, class, err
	}

	next := change{body: body, findings: result.Findings, auditFailure: auditFailure}
	for _, finding := range result.Findings {
		next.record.Findings = append(next.record.Findings, relaycommon.RequestPluginCount{Category: finding.Category, Count: finding.Count})
	}
	next.record.Attachments, next.record.MoreAttachments = attachments.record()
	if len(result.Notice) > 0 {
		next.record.Notice = maps.Clone(result.Notice)
	}
	if result.Action == "reject" {
		next.reject = &result
		return next, "", nil
	}
	if len(result.Effects) == 0 {
		return next, "", nil
	}
	if call.selectedAudit {
		return change{}, errorInvalidEffect, errors.New("selected group moderation cannot modify the request")
	}
	// Decoding refuses an effect the stage does not allow.
	effects, err := requestpatch.DecodeTransformEffects(result.Effects, stageEffects[call.Stage]...)
	if err == nil && call.form != nil {
		err = checkFormEffects(effects)
	}
	if err != nil {
		return change{}, errorInvalidEffect, err
	}
	next.effects = len(effects)
	// mediaOps are the json.patch operations of media.reencode and
	// media.text effects.
	var mediaOps []requestpatch.Operation
	var rewritten []int
	var patches []requestpatch.Effect
	refused := false
	for index := 0; index < len(effects); index++ {
		effect := effects[index]
		switch effect.Type {
		case requestpatch.EffectReasoningSet:
			if effort, err := reasoning.ParseEffort(effect.Effort); err != nil || effort == "" {
				return change{}, errorInvalidEffect, fmt.Errorf("effects[%d].effort is not a reasoning effort", index)
			}
			if call.Effort == "" || effect.Override {
				next.reasoning = &effects[index]
				next.record.ReasoningEffort = effect.Effort
			}
		case requestpatch.EffectMediaReencode:
			end := index
			for end < len(effects) {
				candidate := effects[end]
				if candidate.Type != requestpatch.EffectMediaReencode || candidate.Media < 0 || candidate.Media >= len(media) {
					break
				}
				end++
			}
			if end == index {
				return change{}, errorInvalidEffect, fmt.Errorf("effects[%d].media %d does not exist", index, effect.Media)
			}
			for offset, result := range processImageEncoders().reencode(ctx, media, effects[index:end]) {
				if result.err != nil {
					return change{}, errorMedia, fmt.Errorf("effects[%d]: %w", index+offset, result.err)
				}
				mediaOps = append(mediaOps, result.ops...)
				if result.change != nil {
					result.change.Index = effects[index+offset].Media
					next.record.Media = append(next.record.Media, *result.change)
				}
			}
			index = end - 1
		case requestpatch.EffectMediaText:
			if !attachments.exists(effect.Media) {
				return change{}, errorInvalidEffect, fmt.Errorf("effects[%d].media %d does not exist", index, effect.Media)
			}
			// Only a text file of the body can take new text; a PDF, a DOCX
			// file, an image or a form file would have to be written anew. Text
			// written from part of a file would drop the rest. Either way the
			// file goes on as it is, and the record says so.
			if effect.Media >= len(media) || !rewritable(media[effect.Media]) || attachments.readInPart(mediaRef(effect.Media)) {
				attachments.markNotRewritable(mediaRef(effect.Media))
				refused = true
				continue
			}
			ops, err := mediaTextOps(media[effect.Media], effect.Text)
			if err != nil {
				return change{}, errorInvalidEffect, fmt.Errorf("effects[%d]: %w", index, err)
			}
			mediaOps = append(mediaOps, ops...)
			rewritten = append(rewritten, effect.Media)
		case requestpatch.EffectJSONPatch:
			for _, op := range effect.Ops {
				if mediaPlaceholder.Match(op.Value) {
					return change{}, errorInvalidEffect, fmt.Errorf("effects[%d]: a json.patch value must not contain a media placeholder", index)
				}
			}
			patches = append(patches, effect)
		case requestpatch.EffectHeaderPatch:
			patches = append(patches, effect)
			next.headers = append(next.headers, effect)
		}
	}
	if refused {
		next.record.Attachments, next.record.MoreAttachments = attachments.record()
	}
	// Media effects apply first: they address media by the paths the plugin
	// saw.
	if len(mediaOps) > 0 {
		patches = append([]requestpatch.Effect{{Type: requestpatch.EffectJSONPatch, Ops: mediaOps}}, patches...)
	}
	if len(patches) == 0 {
		return next, "", nil
	}
	if next.body, _, err = requestpatch.Apply(body, nil, patches, relaycommon.IsRequestPluginProtectedHeader); err != nil {
		return change{}, errorInvalidEffect, err
	}
	if call.form != nil {
		if err = call.form.check(body, next.body); err != nil {
			return change{}, errorInvalidEffect, err
		}
	}
	if call.Stage == StageIngress {
		// Routing, rate limits and the billing estimate already read them.
		guarded := []string{"model", "stream"}
		if call.Format == string(types.RelayFormatMjProxy) {
			// A Midjourney submission's model derives from these.
			guarded = append(guarded, "action", "customId", "content")
		}
		for _, field := range guarded {
			if gjson.GetBytes(body, field).Raw != gjson.GetBytes(next.body, field).Raw {
				return change{}, errorGuard, fmt.Errorf("ingress effects must not change %s", field)
			}
		}
	}
	if call.Stage == StageOutbound || call.Late && !call.Unpriced {
		if err = relaycommon.SameBillingFields(body, next.body); err != nil {
			return change{}, errorGuard, err
		}
	}
	next.record.Changes, next.record.MoreChanges = describeChanges(effects, body, next.body)
	next.record.Headers = describeHeaders(next.headers)
	if len(rewritten) > 0 {
		for _, index := range rewritten {
			attachments.markRewritten(mediaRef(index))
		}
		next.record.Attachments, next.record.MoreAttachments = attachments.record()
	}
	return next, "", nil
}

// queuedHeaders are the business headers queued header.patch effects set, as
// a stage hook reads them. The adaptor builds its own headers after the body,
// so these are the only upstream headers known at outbound.
func queuedHeaders(effects []requestpatch.Effect) map[string]string {
	headers := map[string]string{}
	if len(effects) == 0 {
		return headers
	}
	_, header, err := requestpatch.Apply(nil, nil, effects, nil)
	if err != nil {
		return headers
	}
	for name := range header {
		headers[name] = header.Get(name)
	}
	return headers
}
