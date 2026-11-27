package requestplugin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/pkg/jsplugin"
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

func CheckCustomTaskModeration(console *gin.Context, info *relaycommon.RelayInfo, prepare func() ([]byte, string, error)) (*types.NewAPIError, error) {
	plan := planOf(console)
	if plan == nil || plan.submission == nil || plan.internalAudit {
		return nil, nil
	}
	call := attemptCall(console, info)
	if call.Path == "/v1/moderations" || jsplugin.IsModerationSystemOneInput(call.Format, call.Path) {
		return nil, nil
	}
	call.Stage, call.selectedAudit, call.beforeDispatch = StageIngress, true, info.Billing == nil
	plugin := plan.plugins[moderationPluginKey]
	var instances []*request_plugin_setting.Instance
	if jsplugin.DefaultRegistry.MatchesFactorySource(plugin) {
		instances = plan.taskModerationInstances(call)
	}
	siteGuard := plan.siteGuardApplies(call.Group)
	if len(instances) == 0 && !siteGuard {
		return nil, nil
	}
	raw, contentType, err := prepare()
	if err != nil || raw == nil {
		return nil, err
	}
	view, err := projectCustomTaskModeration(raw, contentType)
	if err != nil {
		return nil, err
	}
	if !siteGuard && view.simplePrompt != "" && call.Format == string(types.RelayFormatTask) {
		digest := sha256.Sum256([]byte(view.simplePrompt))
		if !slices.ContainsFunc(instances, func(instance *request_plugin_setting.Instance) bool {
			mode := gjson.GetBytes(instance.Config, "promptGuardMode").Str
			return plan.submission.reviewedTaskPrompts[instance.ID] != digest || mode == "blocking" || mode == "async_audit"
		}) {
			return nil, nil
		}
	}
	digest := sha256.Sum256(raw)
	ctx := service.WithModerationEventScope(console.Request.Context(), "custom-task-final:"+hex.EncodeToString(digest[:]))
	if view.body == nil {
		for _, instance := range instances {
			info.RequestPluginSteps = append(info.RequestPluginSteps, relaycommon.RequestPluginStep{Instance: instance.ID, Name: instance.Name,
				Plugin: instance.Plugin, Version: plugin.Meta.Version, Stage: StageIngress, Action: "unchecked"})
			if moderationAuditInScope(instance.Config, StageIngress, call.Path, call.Model) {
				if audit := service.NewModerationAudit(ctx, plugin, instance, call.moderationAuditRequest(StageIngress)); audit != nil {
					audit.LimitInputCoverage()
					audit.Skip("unsupported_task_payload")
				}
			}
		}
		if len(instances) != 0 {
			info.RequestPluginRecord = append(info.RequestPluginRecord, relaycommon.RequestPluginRecord{Plugin: moderationPluginKey, Name: pluginName(plugin.Meta), Stage: StageIngress, Unchecked: true})
		}
		if siteGuard {
			if apiErr := CheckSitePromptGuardActivation(console, info); apiErr != nil {
				return apiErr, nil
			}
			info.RequestPluginSteps = append(info.RequestPluginSteps, relaycommon.RequestPluginStep{Instance: model.SitePromptGuardInstanceID,
				Name: "Prompt Guard", Plugin: service.PromptGuardEngine, Stage: StageIngress, Action: "unchecked"})
			info.RequestPluginRecord = append(info.RequestPluginRecord, relaycommon.RequestPluginRecord{Plugin: service.PromptGuardEngine, Stage: StageIngress, Unchecked: true})
		}
		return nil, nil
	}
	finalPlan := &Plan{plugins: plan.plugins, ingressRan: make(map[string]bool)}
	for _, instance := range instances {
		finalPlan.instances = append(finalPlan.instances, *instance)
	}
	call.Body, call.form, call.Format, call.guardBody = view.body, view.form, view.format, view.guardBody
	call.unreviewedTaskMedia = true
	outcome := finalPlan.Run(ctx, call)
	info.RequestPluginSteps = append(info.RequestPluginSteps, auditSteps(outcome)...)
	info.RequestPluginRecord = append(info.RequestPluginRecord, outcome.Record...)
	return settle(console, outcome), nil
}

type customTaskModerationView struct {
	body, guardBody []byte
	form            *formBody
	format          string
	simplePrompt    string
}

func projectCustomTaskModeration(raw []byte, contentType string) (customTaskModerationView, error) {
	var view customTaskModerationView
	var root gjson.Result
	if boundary := formBoundary(contentType); boundary != "" {
		form, fields, err := readForm(boundary, raw)
		if err != nil {
			return view, nil
		}
		form.files = slices.DeleteFunc(form.files, func(file formFile) bool {
			return file.name != "input_reference" && moderationImageRole(file.name) == moderationUnknownImageRole
		})
		view.form, root = form, gjson.ParseBytes(fields)
	} else if gjson.ValidBytes(raw) {
		root = gjson.ParseBytes(raw)
	}
	if !root.IsObject() {
		return view, nil
	}
	object := newMediaObject(root, true)
	fields := make(map[string]json.RawMessage)
	var names []string
	var images []json.RawMessage
	if view.form == nil && object.Get("messages").IsArray() {
		view.format = string(types.RelayFormatOpenAI)
		names = []string{"messages", "system"}
		if object.Get("system").Exists() {
			view.format = string(types.RelayFormatClaude)
		}
	} else if view.form == nil && object.Get("contents").IsArray() {
		view.format, names = string(types.RelayFormatGemini), []string{"contents", "systemInstruction", "system_instruction"}
	} else if input := object.Get("input"); view.form == nil && (input.Type == gjson.String || input.IsArray() || input.IsObject()) {
		view.format, names = string(types.RelayFormatOpenAIResponses), []string{"input", "instructions"}
	} else {
		view.format, names = string(types.RelayFormatOpenAIImage), []string{"prompt", "negative_prompt", "mask", "markup"}
		for _, name := range []string{"image", "images", "input_reference"} {
			value := object.Get(name)
			if !value.Exists() || value.Type == gjson.Null {
				continue
			}
			items := []gjson.Result{value}
			if value.IsArray() {
				items = value.Array()
			}
			for _, item := range items {
				if item.IsObject() {
					if url := newMediaObject(item, true).Get("url"); url.Type == gjson.String {
						item = url
					}
				}
				images = append(images, json.RawMessage(item.Raw))
			}
		}
	}
	for _, name := range names {
		if value := object.Get(name); value.Exists() && value.Type != gjson.Null {
			fields[name] = json.RawMessage(value.Raw)
		}
	}
	if view.format == string(types.RelayFormatOpenAIImage) {
		prompt, negative := object.Get("prompt"), object.Get("negative_prompt")
		if len(fields) == 1 && len(images) == 0 && view.form == nil && prompt.Type == gjson.String {
			view.simplePrompt = prompt.Str
		}
		var err error
		view.guardBody, err = common.Marshal(ConvertedTaskModerationInput{Prompt: prompt.Str, NegativePrompt: negative.Str})
		if err != nil {
			return view, err
		}
		if len(images) > 0 {
			fields["images"], err = common.Marshal(images)
			if err != nil {
				return view, err
			}
		}
	}
	if len(fields) == 0 && (view.form == nil || len(view.form.files) == 0) {
		return view, nil
	}
	var err error
	view.body, err = common.Marshal(fields)
	return view, err
}

func (state *submission) rememberReviewedTaskPrompt(instanceID string, attachments *callMedia) {
	delete(state.reviewedTaskPrompts, instanceID)
	if attachments.form != nil {
		return
	}
	object := newMediaObject(gjson.ParseBytes(attachments.view), true)
	for _, field := range [...]string{"input", "content", "instances", "lyrics", "gpt_description_prompt"} {
		if object.Get(field).Exists() {
			return
		}
	}
	prompt := object.Get("prompt")
	if prompt.Type != gjson.String || strings.TrimSpace(prompt.Str) == "" || len(attachments.Attachments()) != 0 {
		return
	}
	if state.reviewedTaskPrompts == nil {
		state.reviewedTaskPrompts = make(map[string][sha256.Size]byte)
	}
	state.reviewedTaskPrompts[instanceID] = sha256.Sum256([]byte(prompt.Str))
}
