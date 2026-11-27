package service

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/pkg/jsplugin"
	"github.com/QuantumNous/new-api/relaykit/dto"
	"github.com/QuantumNous/new-api/relaykit/relayconvert/reasoning"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
	"github.com/tidwall/gjson"
)

const ModerationUpstreamStage = "upstream"

type upstreamCyberPolicyRefusal struct {
	message  string
	usage    dto.Usage
	evidence upstreamCyberPolicyEvidence
}

type upstreamCyberPolicyEvidence struct {
	Code           string `json:"code"`
	Event          string `json:"event,omitempty"`
	ResponseStatus string `json:"response_status,omitempty"`
	ErrorType      string `json:"error_type,omitempty"`
	InputTokens    *int   `json:"input_tokens,omitempty"`
	OutputTokens   *int   `json:"output_tokens,omitempty"`
}

func (refusal *upstreamCyberPolicyRefusal) Error() string { return refusal.message }

func ParseUpstreamCyberPolicy(payload []byte, status int) *types.NewAPIError {
	outer, nested := gjson.GetBytes(payload, "error"), gjson.GetBytes(payload, "response.error")
	policy := outer
	if outer.Get("code").String() == "" {
		policy = nested
	}
	if policy.Get("code").String() == "" && gjson.GetBytes(payload, "type").Str == "error" {
		outer = gjson.ParseBytes(payload)
		policy = outer
	}
	if !strings.EqualFold(strings.TrimSpace(policy.Get("code").Str), model.ModerationAuditCyberPolicy) || !gjson.ValidBytes(payload) {
		return nil
	}
	message := strings.TrimSpace(outer.Get("message").Str)
	if message == "" {
		message = nested.Get("message").Str
	}
	message = redactAuditExcerpt(message)
	if message == "" {
		message = "The upstream model rejected the request under its cyber policy"
	}
	if status < 400 || status > 599 {
		status = http.StatusBadRequest
	}
	failure := types.WithOpenAIError(types.OpenAIError{Code: model.ModerationAuditCyberPolicy, Type: "invalid_request_error", Message: message}, status, types.ErrOptionWithSkipRetry())
	usage := gjson.GetBytes(payload, "response.usage")
	if !usage.IsObject() {
		usage = gjson.GetBytes(payload, "usage")
	}
	parseTokens := func(primary, alias string) (count int, reported, valid bool) {
		value := usage.Get(primary)
		if !value.Exists() {
			value = usage.Get(alias)
		}
		if !value.Exists() {
			return 0, false, true
		}
		if value.Type != gjson.Number {
			return 0, true, false
		}
		number, err := strconv.ParseUint(value.Raw, 10, 30)
		if err != nil {
			return 0, true, false
		}
		return int(number), true, true
	}
	refusal := &upstreamCyberPolicyRefusal{message: message, evidence: upstreamCyberPolicyEvidence{Code: model.ModerationAuditCyberPolicy}}
	switch eventType := gjson.GetBytes(payload, "type").Str; eventType {
	case "error", "response.failed", "response.incomplete":
		refusal.evidence.Event = strings.Clone(eventType)
	}
	responseStatus := gjson.GetBytes(payload, "response.status").Str
	if responseStatus == "" {
		responseStatus = gjson.GetBytes(payload, "status").Str
	}
	switch responseStatus {
	case "failed", "incomplete", "cancelled":
		refusal.evidence.ResponseStatus = strings.Clone(responseStatus)
	}
	switch errorType := policy.Get("type").Str; errorType {
	case "invalid_request_error", "content_policy_violation", "permission_error", "policy_violation":
		refusal.evidence.ErrorType = strings.Clone(errorType)
	}
	input, inputReported, validInput := parseTokens("input_tokens", "prompt_tokens")
	output, outputReported, validOutput := parseTokens("output_tokens", "completion_tokens")
	if validInput && validOutput {
		refusal.usage = dto.Usage{InputTokens: input, PromptTokens: input, OutputTokens: output, CompletionTokens: output, TotalTokens: input + output}
		if inputReported {
			refusal.evidence.InputTokens = new(input)
		}
		if outputReported {
			refusal.evidence.OutputTokens = new(output)
		}
	}
	failure.Err = refusal
	return failure
}

func IsUpstreamCyberPolicy(apiErr *types.NewAPIError) bool {
	return apiErr != nil && apiErr.GetErrorType() == types.ErrorTypeOpenAIError && apiErr.GetErrorCode() == model.ModerationAuditCyberPolicy
}

func UpstreamCyberPolicyUsage(apiErr *types.NewAPIError) *dto.Usage {
	var refusal *upstreamCyberPolicyRefusal
	if errors.As(apiErr, &refusal) {
		usage := refusal.usage
		return &usage
	}
	return &dto.Usage{}
}

func RecordUpstreamCyberPolicyAudits(ctx context.Context, request ModerationAuditRequest, bound []string, upstreamStatus int, failure *types.NewAPIError) {
	riskControl := moderationRiskControlFor(ctx)
	if riskControl.Err() != nil || !IsUpstreamCyberPolicy(failure) || model.DB == nil || request.UserID <= 0 {
		return
	}
	ctx = context.WithValue(ctx, moderationRiskControlKey{}, riskControl)
	request.Stage = ModerationUpstreamStage
	request = request.CaptureSiteLogOnly()
	baseModel := reasoning.ParseModelModifiers(request.Model).Base
	hasProfile := false
	for _, instance := range request_plugin_setting.GetInstances() {
		if instance.Plugin != "content-moderation" {
			continue
		}
		hasProfile = true
		if instance.ID == "" || (!instance.Global && !slices.Contains(bound, instance.ID) && (request.Group == "" || !slices.Contains(instance.Groups, request.Group))) {
			continue
		}
		if len(instance.Models) != 0 && !slices.Contains(instance.Models, request.Model) && !slices.Contains(instance.Models, baseModel) {
			continue
		}
		config := gjson.ParseBytes(instance.Config)
		if !jsplugin.ModerationModelInScope(config.Get("auditModelFilter").Str, config.Get("auditModelNames").Str, request.Model) {
			continue
		}
		if audit := newModerationAuditEvent(ctx, &instance, request, request.SiteLogOnly()); audit != nil {
			audit.recordUpstreamCyberPolicy(ctx, upstreamStatus, failure)
		}
	}
	if !hasProfile && model.ActiveRequestPluginConfigRevision().RiskControlEnabled {
		instance := request_plugin_setting.Instance{Plugin: "content-moderation", Name: "CyberPolicy"}
		if audit := newModerationAuditEvent(ctx, &instance, request, request.SiteLogOnly()); audit != nil {
			audit.options.KeepExcerpt = true
			audit.recordUpstreamCyberPolicy(ctx, upstreamStatus, failure)
		}
	}
}

func (audit *ModerationAudit) recordUpstreamCyberPolicy(ctx context.Context, upstreamStatus int, failure *types.NewAPIError) {
	if audit.options.CyberPolicy != nil && !*audit.options.CyberPolicy {
		return
	}
	if audit.event.Mode != "only_record" {
		audit.event.Mode = "post_upstream"
	}
	audit.event.Engine, audit.event.EngineModel = "openai", ""
	audit.event.Decision, audit.event.Category = model.ModerationAuditCyberPolicy, model.ModerationAuditCyberPolicy
	audit.event.Scores = `{"cyber_policy":1}`
	audit.event.UpstreamStatus = upstreamStatus
	audit.upstreamMessage = redactAuditExcerpt(failure.Error())
	if audit.options.KeepExcerpt {
		audit.event.InputExcerpt = audit.upstreamMessage
		var refusal *upstreamCyberPolicyRefusal
		if errors.As(failure, &refusal) {
			if encoded, err := common.Marshal(refusal.evidence); err == nil {
				audit.event.UpstreamEvidence = string(encoded)
			}
		}
	}
	audit.store(ctx)
}
