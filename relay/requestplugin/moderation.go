package requestplugin

import (
	"bytes"
	"context"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/i18n"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/pkg/jsplugin"
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	relaydto "github.com/QuantumNous/new-api/relaykit/dto"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

const moderationPluginKey = "content-moderation"
const defaultModerationBlockMessage = "内容审计命中风险规则，请调整输入后重试"
const upstreamCyberPolicyRecordedKey = "request_plugin_upstream_cyber_policy_recorded"
const siteCyberSessionInputKey = "request_plugin_site_cyber_session_input"
const httpCyberAdmissionKey = "request_plugin_http_cyber_admission"

func managedContentModeration(plugin *jsplugin.LoadedPlugin) bool {
	return plugin.Meta.Key == moderationPluginKey && slices.Contains(plugin.Meta.RequiredCapabilities, jsplugin.CapabilityModerationAudit)
}

func moderationAuditInScope(config []byte, stage, path, modelName string) bool {
	if path == "/v1/moderations" || gjson.GetBytes(config, "auditMode").Str == "off" ||
		(stage == StageReply && !gjson.GetBytes(config, "replies").Bool()) {
		return false
	}
	mode := gjson.GetBytes(config, "auditModelFilter").Str
	return (mode != "include" && mode != "exclude") || jsplugin.ModerationModelInScope(mode, gjson.GetBytes(config, "auditModelNames").Str, modelName)
}

func moderationLogOnly(config []byte, userID int) bool {
	return model.ModerationLogOnlyUser(userID) || (userID > 0 && slices.ContainsFunc(gjson.GetBytes(config, "auditOnlyRecordUsers").Array(), func(entry gjson.Result) bool {
		id := entry.Get("userId")
		return id.Type == gjson.Number && id.Int() == int64(userID)
	}))
}

func moderationRejectsHookFailure(config []byte, userID int) bool {
	return gjson.GetBytes(config, "auditErrorPolicy").Str == "reject" && gjson.GetBytes(config, "auditMode").Str != "observe" && !moderationLogOnly(config, userID)
}

func (plan *Plan) handleUnavailableModeration(outcome *Outcome, call Call, instance *request_plugin_setting.Instance, step *Step, gate context.Context, siteGuardConfigured bool) bool {
	if call.Path == "/v1/moderations" || (!plan.dryRun && gate.Err() != nil) {
		return true
	}
	config := instance.Config
	logOnly := moderationLogOnly(config, call.User.ID)
	if outcome.Body != nil && moderationAuditInScope(config, call.Stage, call.Path, call.Model) {
		step.AuditFailure = errorUnavailable
		blocking := gjson.GetBytes(config, "auditMode").Str != "observe" && !logOnly
		if !plan.dryRun && call.User.ID > 0 {
			service.RecordModerationPluginUnavailable(instance.ID, gjson.GetBytes(config, "engine").Str, blocking)
		}
		if blocking && gjson.GetBytes(config, "auditErrorPolicy").Str == "reject" {
			return false
		}
		outcome.Steps = append(outcome.Steps, *step)
	}
	if !siteGuardConfigured && !logOnly && gjson.GetBytes(config, "promptGuardMode").Str == "blocking" {
		rejection := outcome.recordPromptGuard(instance, "", call.Stage, service.PromptGuardResult{Code: service.PromptGuardUnavailable})
		if outcome.guard == nil {
			outcome.guard = &promptGuardRejection{rejection: rejection, gate: gate}
		}
	}
	return true
}

type siteCyberSessionInput struct {
	session service.ModerationCyberSession
	input   service.ModerationCyberInput
}

type httpCyberAdmission struct {
	format  types.RelayFormat
	checked bool
}

func CyberSessionRelayFormat(path string) types.RelayFormat {
	switch path {
	case "/v1/chat/completions":
		return types.RelayFormatOpenAI
	case "/v1/responses":
		return types.RelayFormatOpenAIResponses
	case "/v1/responses/compact":
		return types.RelayFormatOpenAIResponsesCompaction
	case "/v1/messages":
		return types.RelayFormatClaude
	default:
		return ""
	}
}

func readCyberSessionBody(c *gin.Context) []byte {
	if !jsonRequest(c) {
		return nil
	}
	storage, err := common.GetBodyStorage(c)
	if err != nil || storage.Size() > service.MaxCyberTranscriptBytes {
		return nil
	}
	body, err := storage.Bytes()
	if err != nil || !gjson.ValidBytes(body) {
		return nil
	}
	return body
}

func readModerationCyberInput(c *gin.Context) service.ModerationCyberInput {
	if !jsonRequest(c) {
		return service.ModerationCyberInput{}
	}
	storage, err := common.GetBodyStorage(c)
	if err != nil {
		return service.ModerationCyberInput{}
	}
	return service.ReadModerationCyberInput(c.Request.Context(), storage)
}

func captureSiteCyberSession(c *gin.Context) (siteCyberSessionInput, bool) {
	settings, _ := model.ActiveCyberSessionPolicy()
	if !settings.Enabled || common.ModerationRedisClient() == nil || len(common.CryptoSecret) < 16 || CyberSessionRelayFormat(c.Request.URL.Path) == "" {
		return siteCyberSessionInput{}, false
	}
	user, token := requester(c)
	if token == nil || user.ID <= 0 || model.ModerationLogOnlyUser(user.ID) {
		return siteCyberSessionInput{}, false
	}
	if value, _ := c.Get(siteCyberSessionInputKey); value != nil {
		if input, ok := value.(siteCyberSessionInput); ok {
			return input, true
		}
	}
	prepared := readModerationCyberInput(c)
	session := service.NewSiteModerationCyberSession(service.ModerationAuditRequest{UserID: user.ID, Token: token}, c.Request.Header, c.ClientIP(), prepared)
	input := siteCyberSessionInput{session: session, input: prepared}
	c.Set(siteCyberSessionInputKey, input)
	return input, true
}

func PrepareHTTPCyberAdmission(c *gin.Context) {
	if format := CyberSessionRelayFormat(c.Request.URL.Path); c.Request.Method == http.MethodPost && format != "" {
		c.Set(httpCyberAdmissionKey, &httpCyberAdmission{format: format})
		captureSiteCyberSession(c)
	}
}

func HTTPCyberAdmissionFormat(c *gin.Context) types.RelayFormat {
	if admission, ok := c.Value(httpCyberAdmissionKey).(*httpCyberAdmission); ok {
		return admission.format
	}
	return ""
}

func CheckHTTPCyberSession(c *gin.Context, selectedChannel bool) *types.NewAPIError {
	if selectedChannel {
		if plan := planOf(c); plan != nil && plan.submission != nil && plan.submission.convertedModeration {
			return nil
		}
	}
	return checkHTTPCyberSession(c, selectedChannel)
}

func checkHTTPCyberSession(c *gin.Context, selectedChannel bool) *types.NewAPIError {
	admission, ok := c.Value(httpCyberAdmissionKey).(*httpCyberAdmission)
	if !ok || admission.checked {
		return nil
	}
	admission.checked = true
	if _, configured := model.ActiveCyberSessionPolicy(); configured {
		return checkSiteCyberSession(c)
	}
	return checkPluginCyberSessionAdmission(c, admission.format, selectedChannel)
}

func CheckSocketCyberSession(c *gin.Context, openingConnection, selectedChannel bool) *types.NewAPIError {
	if _, configured := model.ActiveCyberSessionPolicy(); configured {
		if !openingConnection {
			return nil
		}
		return checkSiteCyberSession(c)
	}
	return checkPluginCyberSessionAdmission(c, types.RelayFormatOpenAIResponses, selectedChannel)
}

func checkPluginCyberSessionAdmission(c *gin.Context, format types.RelayFormat, selectedChannel bool) *types.NewAPIError {
	plan := planOf(c)
	if plan == nil {
		return nil
	}
	user, token := requester(c)
	group := common.GetContextKeyString(c, constant.ContextKeyUsingGroup)
	var bound []string
	if selectedChannel {
		group = requestGroup(c)
		settings, _ := common.GetContextKeyType[relaydto.ChannelSettings](c, constant.ContextKeyChannelSetting)
		bound = settings.RequestPlugins
	}
	return plan.checkCyberSession(c, format, service.ModerationAuditRequest{
		Group: group, Model: common.GetContextKeyString(c, constant.ContextKeyOriginalModel), UserID: user.ID, Token: token,
	}, nil, bound)
}

func checkSiteCyberSession(c *gin.Context) *types.NewAPIError {
	input, ok := captureSiteCyberSession(c)
	if ok && input.session.Blocked(c.Request.Context(), input.input) {
		if common.GetContextKeyString(c, constant.ContextKeyOriginalModel) == "" {
			modelName := input.input.Model()
			if modelName != "" && len(modelName) <= 512 {
				common.SetContextKey(c, constant.ContextKeyOriginalModel, modelName)
			}
		}
		return RejectCyberSession(c)
	}
	return nil
}

func RejectCyberSession(c *gin.Context) *types.NewAPIError {
	service.RequestPolicy(c).AddEvent(service.PolicyEvent{Status: http.StatusForbidden, ErrorCode: service.CyberSessionBlocked, ErrorSource: "local", Decision: service.PolicyDecision{Action: "stop", Reason: "local_rejection", Source: "system"}, Health: "unchanged"})
	return types.NewLocalContentAuditError(service.CyberSessionBlocked, i18n.T(c, i18n.MsgModerationCyberSessionBlocked), http.StatusForbidden)
}

func RecordUpstreamCyberPolicy(c *gin.Context, info *relaycommon.RelayInfo, upstreamStatus int, failure *types.NewAPIError) {
	if !service.IsUpstreamCyberPolicy(failure) || info == nil {
		return
	}
	info.PerformanceBusinessRejection = true
	if c.GetBool(upstreamCyberPolicyRecordedKey) {
		return
	}
	c.Set(upstreamCyberPolicyRecordedKey, true)
	plan := planOf(c)
	if plan != nil && plan.internalAudit {
		return
	}
	call := attemptCall(c, info)
	format := call.Format
	if info.RelayFormat != "" {
		format = string(info.RelayFormat)
	}
	request := call.moderationAuditRequest(service.ModerationUpstreamStage).CaptureSiteLogOnly()
	settings, siteConfigured := model.ActiveCyberSessionPolicy()
	sessionStoreConfigured := common.ModerationRedisClient() != nil
	if settings.Enabled && sessionStoreConfigured && request.Token != nil && !request.SiteLogOnly() && CyberSessionRelayFormat(c.Request.URL.Path) != "" {
		value, _ := c.Get(siteCyberSessionInputKey)
		input, captured := value.(siteCyberSessionInput)
		if !captured {
			input.input = readModerationCyberInput(c)
			input.session = service.NewSiteModerationCyberSession(request, c.Request.Header, c.ClientIP(), input.input)
		}
		input.session.RememberSite(c.Request.Context(), input.input, settings)
	}
	if !siteConfigured && !request.SiteLogOnly() && sessionStoreConfigured {
		var input service.ModerationCyberInput
		read := false
		for _, instance := range plan.scopedInstances(StageIngress, call.Group, call.Model, call.channelType(), call.Bound, true) {
			plugin := plan.plugins[instance.Plugin]
			if !plan.usesCyberSessionBlocking(instance) || !slices.Contains(plugin.Meta.RequiredCapabilities, jsplugin.CapabilityModerationAudit) {
				continue
			}
			if !read {
				input, read = readModerationCyberInput(c), true
			}
			policy := service.NewModerationCyberSession(c.Request.Context(), instance, request, types.RelayFormat(format), c.Request.Header, c.ClientIP(), input)
			policy.Remember(c.Request.Context(), input)
		}
	}
	service.RecordUpstreamCyberPolicyAudits(c.Request.Context(), request, call.Bound, upstreamStatus, failure)
}

func (plan *Plan) usesCyberSessionBlocking(instance *request_plugin_setting.Instance) bool {
	return instance.Plugin == moderationPluginKey && plan.plugins[moderationPluginKey] != nil && gjson.GetBytes(instance.Config, "auditCyberSessionBlock").Bool()
}

func (plan *Plan) checkCyberSession(c *gin.Context, format types.RelayFormat, request service.ModerationAuditRequest, body []byte, bound []string) *types.NewAPIError {
	if _, siteConfigured := model.ActiveCyberSessionPolicy(); siteConfigured || common.ModerationRedisClient() == nil || request.Token == nil || request.SiteLogOnly() {
		return nil
	}
	var input service.ModerationCyberInput
	read := false
	for _, instance := range plan.scopedInstances(StageIngress, request.Group, request.Model, 0, bound, true) {
		if !plan.usesCyberSessionBlocking(instance) {
			continue
		}
		if !read {
			if body != nil {
				input = service.PrepareModerationCyberInput(c.Request.Context(), body)
			} else {
				input = readModerationCyberInput(c)
			}
			read = true
		}
		policy := service.NewModerationCyberSession(c.Request.Context(), instance, request, format, c.Request.Header, c.ClientIP(), input)
		if !policy.Blocked(c.Request.Context(), input) {
			continue
		}
		return RejectCyberSession(c)
	}
	return nil
}

func moderationBlockStatus(instance *request_plugin_setting.Instance, code string) int {
	if instance.Plugin != moderationPluginKey || (code != "moderation.flagged" && code != "moderation.keyword") {
		return 0
	}
	var config struct {
		Status int `json:"blockStatus"`
	}
	if common.Unmarshal(instance.Config, &config) != nil || config.Status < http.StatusBadRequest || config.Status > 599 {
		return http.StatusForbidden
	}
	return config.Status
}

func newModerationBlockError(message string, status int) *types.NewAPIError {
	if strings.TrimSpace(message) == "" {
		message = defaultModerationBlockMessage
	}
	return types.NewLocalContentAuditError(types.ErrorCodeContentPolicyViolation, message, status)
}

func ContentAuditErrorBody(format types.RelayFormat, err *types.NewAPIError, requestID string) gin.H {
	if !err.IsLocalContentAudit() {
		return nil
	}
	legacy := err.GetErrorCode() == types.ErrorCodeContentPolicyViolation
	response := err.ToOpenAIError()
	errorObject := gin.H{"type": response.Type, "code": response.Code, "message": response.Message}
	switch format {
	case types.RelayFormatClaude:
		if legacy || err.GetErrorCode() == service.CyberSessionBlocked {
			delete(errorObject, "code")
		}
		return gin.H{"type": "error", "error": errorObject}
	case types.RelayFormatGemini:
		status := "UNKNOWN"
		switch err.StatusCode {
		case http.StatusBadRequest:
			status = "INVALID_ARGUMENT"
		case http.StatusUnauthorized:
			status = "UNAUTHENTICATED"
		case http.StatusForbidden:
			status = "PERMISSION_DENIED"
		case http.StatusNotFound:
			status = "NOT_FOUND"
		case http.StatusRequestTimeout:
			status = "DEADLINE_EXCEEDED"
		case http.StatusTooManyRequests:
			status = "RESOURCE_EXHAUSTED"
		case http.StatusServiceUnavailable:
			status = "INTERNAL"
			if !legacy {
				status = "UNAVAILABLE"
			}
		case 499:
			status = "CANCELLED"
		default:
			if err.StatusCode >= http.StatusInternalServerError {
				status = "INTERNAL"
			}
		}
		errorObject = gin.H{"code": err.StatusCode, "status": status, "message": response.Message}
		if !legacy {
			errorObject["details"] = []gin.H{{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": response.Code,
				"domain": "newapi.securityaudit", "metadata": gin.H{"request_id": requestID}}}
		}
		return gin.H{"error": errorObject}
	default:
		return gin.H{"error": errorObject}
	}
}

func queueModerationIngress(audit *service.ModerationAudit, call Call, plugin *jsplugin.LoadedPlugin, body []byte) {
	audit.UseObservationWorker()
	size := len(body)
	if call.form != nil {
		size += len(call.form.raw)
	}
	call.Body, call.Headers, call.Bound, call.Summary = nil, nil, nil, nil
	call.userEmail = ""
	audit.EnqueueRetainedInput(size, func() func(context.Context, *request_plugin_setting.Instance) {
		if call.form != nil {
			form := *call.form
			form.raw = bytes.Clone(form.raw)
			form.files, form.fields = slices.Clone(form.files), slices.Clone(form.fields)
			call.form = &form
		}
		stableBody := bytes.Clone(body)
		return func(ctx context.Context, instance *request_plugin_setting.Instance) {
			worker := &Plan{}
			_, _, _ = worker.runInstance(ctx, call, instance, plugin, stableBody, nil, audit)
		}
	})
}

func callModerationReply(ctx context.Context, target *replyTarget, tctx jsplugin.TransformContext, request service.ModerationAuditRequest, stream bool, outputs []jsplugin.ReplyOutput, dryRun bool) (jsplugin.ReplyResult, error) {
	audit := service.NewModerationAudit(ctx, target.plugin, target.instance, request)
	if audit == nil {
		if !dryRun && target.instance.Plugin == moderationPluginKey && model.ModerationLogOnlyUser(tctx.User.ID) {
			return jsplugin.ReplyResult{Action: "continue"}, nil
		}
		fetcher := service.RequestPluginFetcher(target.plugin, target.instance.Config)
		return target.plugin.CallReply(jsplugin.WithFetcher(ctx, fetcher), tctx, stream, outputs)
	}
	if !audit.Sampled() || !gjson.GetBytes(target.instance.Config, "replies").Bool() {
		return jsplugin.ReplyResult{Action: "pass"}, nil
	}
	if !audit.Observes() {
		result, err := executeModerationReply(ctx, target.plugin, target.instance, audit, tctx, stream, outputs)
		if failure := audit.FailureClass(); failure != "" {
			target.auditFailure = failure
		}
		return result, err
	}
	if target.observing == nil {
		target.observing = make(map[int]string)
	}
	var ready []jsplugin.ReplyOutput
	for _, output := range outputs {
		buffered := target.observing[output.Index]
		target.observationBytes += len(output.Text)
		if target.observationBytes > service.ModerationObservationMaxBytes {
			target.observing = nil
			audit.Skip("oversize")
			return jsplugin.ReplyResult{Action: "pass"}, nil
		}
		text := buffered + output.Text
		if output.Final || utf8.RuneCountInString(text) >= 1000 {
			target.observationBytes -= len(text)
			delete(target.observing, output.Index)
			if strings.TrimSpace(text) != "" {
				ready = append(ready, jsplugin.ReplyOutput{Index: output.Index, Text: strings.Clone(text), Final: true})
			}
		} else {
			target.observing[output.Index] = strings.Clone(text)
		}
	}
	if len(ready) > 0 {
		size := 0
		for _, output := range ready {
			size += len(output.Text)
		}
		plugin := target.plugin
		audit.Enqueue(size, func(workerCtx context.Context, instance *request_plugin_setting.Instance) {
			tctx.Instance = jsplugin.TransformInstance{ID: instance.ID, Name: instance.Name}
			tctx.Config = instance.Config
			_, _ = executeModerationReply(workerCtx, plugin, instance, audit, tctx, stream, ready)
		})
	}
	return jsplugin.ReplyResult{Action: "continue"}, nil
}

func executeModerationReply(ctx context.Context, plugin *jsplugin.LoadedPlugin, instance *request_plugin_setting.Instance, audit *service.ModerationAudit,
	tctx jsplugin.TransformContext, stream bool, outputs []jsplugin.ReplyOutput) (jsplugin.ReplyResult, error) {
	audit.ConfigureCapture(plugin, instance)
	fetcher := audit.Fetcher(service.RequestPluginFetcher(plugin, instance.Config))
	result, err := plugin.CallReply(jsplugin.WithFetcher(ctx, fetcher), tctx, stream, outputs)
	category := ""
	if len(result.Findings) > 0 {
		category = result.Findings[0].Category
	}
	audit.Record(ctx, result.Action, result.Code, category, err != nil, result.Notice, result.Findings)
	if audit.LogOnly() {
		return jsplugin.ReplyResult{Action: "continue"}, nil
	}
	return result, err
}
