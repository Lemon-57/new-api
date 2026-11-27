package service

import (
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/logger"
	"github.com/QuantumNous/new-api/model"
)

type promptGuardTrace struct {
	RequestID     string `json:"request_id,omitempty"`
	InstanceID    string `json:"instance_id,omitempty"`
	UserID        int    `json:"user_id,omitempty"`
	APIKeyID      int    `json:"api_key_id,omitempty"`
	Group         string `json:"group_name,omitempty"`
	Protocol      string `json:"protocol,omitempty"`
	Transport     string `json:"transport,omitempty"`
	Provider      string `json:"provider,omitempty"`
	Endpoint      string `json:"endpoint,omitempty"`
	Model         string `json:"model,omitempty"`
	Stage         string `json:"stage,omitempty"`
	Mode          string `json:"mode,omitempty"`
	ConfigVersion int64  `json:"config_version,omitempty"`
	JobID         int64  `json:"job_id,omitempty"`
	ClaimVersion  int64  `json:"claim_version,omitempty"`
	Attempts      int    `json:"attempts,omitempty"`
	InputChars    int    `json:"input_chars,omitempty"`
	preDispatch   bool
}

type promptGuardLogEvent struct {
	Status             string `json:"status,omitempty"`
	ErrorCode          string `json:"error_code,omitempty"`
	ErrorKind          string `json:"error_kind,omitempty"`
	Decision           string `json:"decision,omitempty"`
	RiskLevel          string `json:"risk_level,omitempty"`
	Action             string `json:"action,omitempty"`
	GuardEndpoint      string `json:"guard_endpoint_id,omitempty"`
	LatencyMS          *int64 `json:"latency_ms,omitempty"`
	QueueDelayMS       *int64 `json:"queue_delay_ms,omitempty"`
	ChunkIndex         int    `json:"chunk_index,omitempty"`
	ChunkTotal         int    `json:"chunk_total,omitempty"`
	ChunkChars         int    `json:"chunk_chars,omitempty"`
	CompletedChunks    *int   `json:"completed_chunks,omitempty"`
	InputLimit         int    `json:"input_limit,omitempty"`
	HTTPStatus         int    `json:"http_status,omitempty"`
	Retryable          *bool  `json:"retryable,omitempty"`
	QueueCapacity      int    `json:"queue_capacity,omitempty"`
	EventID            int    `json:"event_id,omitempty"`
	NextAttemptAt      int64  `json:"next_attempt_at,omitempty"`
	PreviousState      string `json:"previous_state,omitempty"`
	UpstreamDispatched *bool  `json:"upstream_dispatched,omitempty"`
	BillingPreconsumed *bool  `json:"billing_preconsumed,omitempty"`
}

func (trace promptGuardTrace) sanitized() promptGuardTrace {
	trace.RequestID = redactAuditLabel(trace.RequestID, 128)
	trace.InstanceID = redactAuditLabel(trace.InstanceID, 128)
	trace.Group = redactAuditLabel(trace.Group, 64)
	trace.Protocol = redactAuditLabel(trace.Protocol, 48)
	trace.Provider = redactAuditLabel(trace.Provider, 64)
	trace.Model = redactAuditLabel(trace.Model, 128)
	path, _, _ := strings.Cut(trace.Endpoint, "?")
	trace.Endpoint = redactAuditLabel(path, 192)
	return trace
}

func (audit *ModerationAudit) promptGuardTrace() promptGuardTrace {
	event := audit.event
	return (promptGuardTrace{RequestID: event.RequestID, InstanceID: event.InstanceID, UserID: event.UserID, APIKeyID: event.APIKeyID,
		Group: event.GroupName, Protocol: event.GuardProtocol, Transport: event.GuardTransport, Provider: event.GuardProvider,
		Endpoint: event.Endpoint, Model: event.Model, Stage: event.Stage, Mode: event.Mode, ConfigVersion: event.GuardConfigVersion,
		InputChars: event.GuardPromptLength}).sanitized()
}

func promptGuardJobTrace(job model.PromptGuardJob) promptGuardTrace {
	return (promptGuardTrace{RequestID: job.RequestID, InstanceID: job.InstanceID, UserID: job.UserID, APIKeyID: job.APIKeyID,
		Group: job.GroupName, Protocol: job.GuardProtocol, Transport: job.GuardTransport, Provider: job.GuardProvider,
		Endpoint: job.Endpoint, Model: job.Model, Stage: job.Stage, Mode: job.Mode, ConfigVersion: job.ConfigVersion,
		JobID: job.ID, ClaimVersion: job.ClaimVersion, Attempts: job.Attempts, InputChars: job.GuardPromptLength}).sanitized()
}

func (trace *promptGuardTrace) log(name string, event promptGuardLogEvent) {
	if trace == nil {
		return
	}
	data, err := common.Marshal(struct {
		promptGuardTrace
		promptGuardLogEvent
	}{*trace, event})
	if err != nil {
		return
	}
	line := common.LogText("%s %s", name, data)
	if event.ErrorCode != "" {
		logger.LogWarn(nil, line)
	} else {
		logger.LogInfo(nil, line)
	}
}

func (result PromptGuardResult) logVerdict() promptGuardLogEvent {
	event := promptGuardLogEvent{GuardEndpoint: result.endpoint, RiskLevel: result.risk, LatencyMS: &result.DurationMS, ChunkTotal: result.chunks,
		CompletedChunks: &result.completedChunks, HTTPStatus: result.health.HTTPStatus}
	switch result.Code {
	case PromptGuardBlocked:
		event.Status, event.Decision, event.Action, event.ErrorCode = "blocked", "block", "block", result.Code
	case PromptGuardUnavailable, PromptGuardInvalid:
		event.Status, event.Decision, event.ErrorCode = "failed", "unavailable", result.Code
		if result.Code == PromptGuardInvalid {
			event.Decision = "invalid"
		}
		event.ErrorKind, event.Retryable = result.health.Status, &result.retryable
	default:
		event.Status, event.Decision, event.Action = "allowed", "allow", "allow"
		if result.severity == promptGuardWarn {
			event.Decision, event.Action = "flag", "warn"
		}
	}
	return event
}
