package service

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
)

type PromptGuardProbeDraft struct {
	Name       string `json:"name" binding:"required,max=64"`
	URL        string `json:"url" binding:"required,max=2048"`
	URLMode    string `json:"urlMode" binding:"omitempty,oneof=endpoint base"`
	Model      string `json:"model" binding:"max=128"`
	Key        string `json:"key" binding:"max=1024"`
	TimeoutMS  int    `json:"timeoutMs" binding:"omitempty,min=100,max=30000"`
	InputLimit int    `json:"inputLimit" binding:"omitempty,min=128,max=100000"`
	ClearKey   bool   `json:"clearKey"`
}

type PromptGuardProbeResult struct {
	PromptGuardEndpointStatus
	OK           bool `json:"ok"`
	TokenApplied bool `json:"token_applied"`
}

func findPromptGuardEndpoint(instance request_plugin_setting.Instance, name string) (promptGuardEndpoint, bool) {
	var config promptGuardConfig
	if instance.Plugin != "content-moderation" || common.Unmarshal(instance.Config, &config) != nil {
		return promptGuardEndpoint{}, false
	}
	for _, endpoint := range config.Endpoints {
		if strings.TrimSpace(endpoint.Name) == name {
			return endpoint, true
		}
	}
	return promptGuardEndpoint{}, false
}

func ProbePromptGuardEndpoint(ctx context.Context, instance request_plugin_setting.Instance, name string) (PromptGuardProbeResult, bool) {
	endpoint, found := findPromptGuardEndpoint(instance, strings.TrimSpace(name))
	if !found {
		return PromptGuardProbeResult{}, false
	}
	return probePromptGuardNode(ctx, instance, endpoint, true), true
}

func ProbePromptGuardDraft(ctx context.Context, instance request_plugin_setting.Instance, draft PromptGuardProbeDraft) PromptGuardProbeResult {
	endpoint := promptGuardEndpoint{Name: strings.TrimSpace(draft.Name), URL: strings.TrimSpace(draft.URL), URLMode: draft.URLMode,
		Model: strings.TrimSpace(draft.Model), Key: strings.TrimSpace(draft.Key), TimeoutMS: draft.TimeoutMS}
	target := endpoint.CompletionTarget()
	if endpoint.Name == "" || strings.ContainsFunc(endpoint.Name, unicode.IsControl) || strings.ContainsFunc(endpoint.Model, unicode.IsControl) || target == nil {
		return rejectedPromptGuardDraft("invalid_endpoint")
	}
	if instance.ID == model.SitePromptGuardInstanceID && !request_plugin_setting.SecureSitePromptGuardTarget(target) {
		return rejectedPromptGuardDraft("invalid_endpoint")
	}
	if (draft.TimeoutMS != 0 && (draft.TimeoutMS < 100 || draft.TimeoutMS > 30000)) ||
		(draft.InputLimit != 0 && (draft.InputLimit < 128 || draft.InputLimit > 100000)) {
		return rejectedPromptGuardDraft("invalid_endpoint")
	}
	if draft.ClearKey {
		endpoint.Key = ""
	}
	if endpoint.Key == promptGuardStoredKey {
		previous, found := findPromptGuardEndpoint(instance, endpoint.Name)
		if !found || previous.CredentialAddress() != endpoint.CredentialAddress() || previous.Key == "" {
			return rejectedPromptGuardDraft("stored_key_destination_changed")
		}
		endpoint.Key = previous.Key
	} else if strings.HasPrefix(endpoint.Key, promptGuardCipherPrefix) || !validPromptGuardBearer(endpoint.Key) {
		return rejectedPromptGuardDraft("invalid_key")
	}
	return probePromptGuardNode(ctx, instance, endpoint, false)
}

func rejectedPromptGuardDraft(code string) PromptGuardProbeResult {
	return PromptGuardProbeResult{PromptGuardEndpointStatus: PromptGuardEndpointStatus{Status: code, ErrorCode: code, CheckedAt: time.Now()}}
}

func probePromptGuardNode(ctx context.Context, instance request_plugin_setting.Instance, endpoint promptGuardEndpoint, saved bool) (result PromptGuardProbeResult) {
	started := time.Now()
	requestID, _ := ctx.Value(common.RequestIdKey).(string)
	trace := promptGuardTrace{RequestID: requestID, InstanceID: instance.ID, ConfigVersion: model.RequestPluginInstanceConfigVersion(instance)}.sanitized()
	name := "draft"
	if saved {
		name = redactAuditLabel(endpoint.Name, 64)
	}
	trace.log("prompt_audit.endpoint_probe_started", promptGuardLogEvent{Status: "started", GuardEndpoint: name})
	status := PromptGuardEndpointStatus{Status: "invalid_endpoint"}
	defer func() {
		status.LatencyMS, status.CheckedAt = time.Since(started).Milliseconds(), time.Now()
		if status.Status != "ok" {
			status.ErrorCode = status.Status
			if status.HTTPStatus == http.StatusUnauthorized || status.HTTPStatus == http.StatusForbidden {
				status.ErrorCode = "authentication_failed"
			}
		}
		if saved {
			status = recordPromptGuardEndpoint(promptGuardHealthIdentity(instance.ID, endpoint), endpoint, status)
		}
		result.PromptGuardEndpointStatus, result.OK = status, status.Status == "ok"
		event, eventName := promptGuardLogEvent{Status: status.Status, ErrorCode: status.ErrorCode, GuardEndpoint: name,
			HTTPStatus: status.HTTPStatus, LatencyMS: &status.LatencyMS, Retryable: &status.Retryable}, "prompt_audit.endpoint_probe_finished"
		if !result.OK {
			eventName = "prompt_audit.endpoint_probe_failed"
		}
		trace.log(eventName, event)
	}()
	target := endpoint.CompletionTarget()
	if target == nil || (instance.ID == model.SitePromptGuardInstanceID && !request_plugin_setting.SecureSitePromptGuardTarget(target)) {
		return result
	}
	select {
	case promptGuardGlobal <- struct{}{}:
		defer func() { <-promptGuardGlobal }()
	default:
		status.Status, status.Retryable = "bulkhead_full", true
		return result
	}
	key, err := openPromptGuardKey(instance.ID, endpoint)
	if err != nil || !validPromptGuardBearer(key) {
		status.Status = "invalid_key"
		return result
	}
	node := endpoint
	node.Key = key
	if strings.TrimSpace(node.Model) == "" {
		node.Model = "sileader/qwen3guard:0.6b"
	}
	if node.TimeoutMS <= 0 {
		node.TimeoutMS = 3000
	}
	node.TimeoutMS = min(node.TimeoutMS, 30000)
	modelsPath, conventional := strings.CutSuffix(strings.TrimRight(target.EscapedPath(), "/"), "/chat/completions")
	sampleNeeded := !conventional
	if conventional {
		models := *target
		models.RawPath = modelsPath + "/models"
		models.Path, err = url.PathUnescape(models.RawPath)
		if err != nil {
			return result
		}
		status, sampleNeeded = probePromptGuardModelList(ctx, &models, node)
		result.TokenApplied = key != "" && status.Status != "bulkhead_full" && status.Status != "invalid_endpoint"
	}
	if sampleNeeded {
		verdict, _ := scanPromptGuard(ctx, node, "Hello", nil, true)
		status = verdict.health
		status.ProbeMethod = "sample"
		if !conventional {
			result.TokenApplied = key != "" && status.Status != "bulkhead_full" && status.Status != "invalid_endpoint"
		}
	}
	return result
}

func probePromptGuardModelList(ctx context.Context, target *url.URL, node promptGuardEndpoint) (PromptGuardEndpointStatus, bool) {
	status := PromptGuardEndpointStatus{Status: "transport_error", ProbeMethod: "models", Retryable: true}
	release := acquirePromptGuardNode(target)
	if release == nil {
		status.Status = "bulkhead_full"
		return status, false
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, time.Duration(node.TimeoutMS)*time.Millisecond)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		status.Status, status.Retryable = "invalid_endpoint", false
		return status, false
	}
	request.Header.Set("Accept", "application/json")
	if node.Key != "" {
		request.Header.Set("Authorization", "Bearer "+node.Key)
	}
	response, err := promptGuardHTTPClient.Do(request)
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			status.Status = "timeout"
		}
		return status, false
	}
	defer response.Body.Close()
	status.HTTPStatus = response.StatusCode
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		status.Status = "http_error"
		status.Retryable = response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500
		return status, response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusMethodNotAllowed
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxPromptGuardResponseBytes+1))
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			status.Status = "timeout"
		}
		return status, false
	}
	status.Status, status.Retryable = "invalid_response", false
	if len(data) > maxPromptGuardResponseBytes {
		return status, false
	}
	var list struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if common.Unmarshal(data, &list) == nil {
		for _, candidate := range list.Data {
			if strings.TrimSpace(candidate.ID) == node.Model {
				status.Status = "ok"
				return status, false
			}
		}
	}
	return status, true
}
