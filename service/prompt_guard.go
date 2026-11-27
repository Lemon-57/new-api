package service

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/pkg/jsplugin"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
	"github.com/tidwall/gjson"
	"golang.org/x/net/http/httpguts"
)

const (
	PromptGuardEngine              = model.ModerationAuditPromptGuard
	PromptGuardBlocked             = "prompt_guard_blocked"
	PromptGuardUnavailable         = "prompt_guard_unavailable"
	PromptGuardInvalid             = "prompt_guard_invalid_response"
	PromptGuardProofHeader         = "X-New-Api-Prompt-Guard"
	PromptGuardStageFirstTurn      = "first_turn"
	PromptGuardStageSubsequentTurn = "subsequent_turn"
	maxPromptGuardResponseBytes    = 256 << 10
)

type promptGuardEndpoint = request_plugin_setting.PromptGuardEndpoint
type promptGuardConfig = request_plugin_setting.PromptGuardConfig

type PromptGuardInput struct {
	ModerationAuditRequest
	Format      string
	Path        string
	Body        []byte
	Form        bool
	WebSocket   bool
	Realtime    bool
	PreDispatch bool
	Provider    string
	Username    string
	UserEmail   string
}

type PromptGuardResult struct {
	Code            string
	Category        string
	Scores          map[string]float64
	DurationMS      int64
	severity        int
	model           string
	retryable       bool
	health          PromptGuardEndpointStatus
	safety          string
	risk            string
	endpoint        string
	chunks          int
	completedChunks int
	findings        promptGuardCategoryFacts
	failovers       uint64
	bulkheadHits    uint64
}

type PromptGuardEndpointStatus struct {
	Name        string    `json:"name"`
	URL         string    `json:"url"`
	Model       string    `json:"model"`
	Enabled     bool      `json:"enabled"`
	Status      string    `json:"status"`
	HTTPStatus  int       `json:"http_status,omitempty"`
	Calls       uint64    `json:"calls"`
	Success     uint64    `json:"success"`
	Errors      uint64    `json:"errors"`
	LatencyMS   int64     `json:"latency_ms,omitempty"`
	CheckedAt   time.Time `json:"checked_at,omitzero"`
	Retryable   bool      `json:"retryable"`
	ProbeMethod string    `json:"probe_method,omitempty"`
	ErrorCode   string    `json:"error_code,omitempty"`
}

const (
	promptGuardSafe = iota
	promptGuardWarn
	promptGuardBlock
)

var promptGuardHTTPClient = &http.Client{
	Transport: &http.Transport{
		DialContext:       (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2: true, MaxIdleConns: 64, MaxIdleConnsPerHost: 16,
		IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: 5 * time.Second,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

var promptGuardGlobal = make(chan struct{}, 64)
var promptGuardNodes = struct {
	sync.Mutex
	active map[string]int
}{active: make(map[string]int)}

type promptGuardEndpointIdentity struct {
	instance, name, url, model string
	credential                 [sha256.Size]byte
}

func promptGuardHealthIdentity(instanceID string, endpoint promptGuardEndpoint) promptGuardEndpointIdentity {
	return promptGuardEndpointIdentity{instance: instanceID, name: endpoint.Name, url: endpoint.CredentialAddress(), model: endpoint.Model,
		credential: sha256.Sum256([]byte(endpoint.Key))}
}

var promptGuardHealth = struct {
	sync.Mutex
	values map[promptGuardEndpointIdentity]PromptGuardEndpointStatus
}{values: make(map[promptGuardEndpointIdentity]PromptGuardEndpointStatus)}

func PromptGuardEndpointHealth(instance request_plugin_setting.Instance) []PromptGuardEndpointStatus {
	var parsed promptGuardConfig
	if common.Unmarshal(instance.Config, &parsed) != nil {
		return nil
	}
	result := make([]PromptGuardEndpointStatus, 0, len(parsed.Endpoints))
	for _, endpoint := range parsed.Endpoints {
		status := PromptGuardEndpointStatus{Name: endpoint.Name, URL: endpoint.URL, Model: endpoint.Model, Enabled: endpoint.Enabled == nil || *endpoint.Enabled, Status: "not_checked"}
		identity := promptGuardHealthIdentity(instance.ID, endpoint)
		promptGuardHealth.Lock()
		current, checked := promptGuardHealth.values[identity]
		promptGuardHealth.Unlock()
		if status.Enabled {
			if _, problem := promptGuardDispatchKey(instance.ID, endpoint); problem != "" {
				status.Status, status.ErrorCode = problem, problem
				status.Calls, status.Success, status.Errors = current.Calls, current.Success, current.Errors
				result = append(result, status)
				continue
			}
		}
		if checked {
			status = current
			status.URL, status.Model, status.Enabled = endpoint.URL, endpoint.Model, endpoint.Enabled == nil || *endpoint.Enabled
		}
		result = append(result, status)
	}
	return result
}

func recordPromptGuardEndpoint(key promptGuardEndpointIdentity, endpoint promptGuardEndpoint, health PromptGuardEndpointStatus) PromptGuardEndpointStatus {
	promptGuardHealth.Lock()
	defer promptGuardHealth.Unlock()
	if _, exists := promptGuardHealth.values[key]; !exists && len(promptGuardHealth.values) >= 1024 {
		var oldestKey promptGuardEndpointIdentity
		var oldest time.Time
		for key, endpoint := range promptGuardHealth.values {
			if oldest.IsZero() || endpoint.CheckedAt.Before(oldest) {
				oldestKey, oldest = key, endpoint.CheckedAt
			}
		}
		delete(promptGuardHealth.values, oldestKey)
	}
	previous := promptGuardHealth.values[key]
	health.Name, health.URL, health.Model, health.Enabled = endpoint.Name, endpoint.URL, endpoint.Model, endpoint.Enabled == nil || *endpoint.Enabled
	health.Calls, health.Success, health.Errors = previous.Calls+1, previous.Success, previous.Errors
	if health.CheckedAt.IsZero() {
		health.CheckedAt = time.Now()
	}
	if health.Status == "ok" {
		health.Success++
	} else {
		health.Errors++
	}
	promptGuardHealth.values[key] = health
	return health
}

func StartPromptGuard(ctx context.Context, plugin *jsplugin.LoadedPlugin, instance *request_plugin_setting.Instance, input PromptGuardInput) <-chan PromptGuardResult {
	if instance.Plugin != "content-moderation" || !slices.Contains(plugin.Meta.RequiredCapabilities, jsplugin.CapabilityModerationInput) {
		return nil
	}
	return startPromptGuard(ctx, instance, input)
}

func StartSitePromptGuard(ctx context.Context, instance *request_plugin_setting.Instance, input PromptGuardInput) <-chan PromptGuardResult {
	if instance == nil || !instance.Enabled || instance.ID != model.SitePromptGuardInstanceID || input.UserID <= 0 ||
		(!instance.Global && (input.Group == "" || !slices.Contains(instance.Groups, input.Group))) {
		return nil
	}
	if ctx.Value(moderationRiskControlKey{}) == nil && ctx.Value(isolatedModerationPoolsKey{}) == nil {
		ctx = context.WithValue(ctx, moderationRiskControlKey{}, model.ActiveSitePromptGuardActivation().GuardControl)
	}
	return startPromptGuard(ctx, instance, input)
}

func startPromptGuard(ctx context.Context, instance *request_plugin_setting.Instance, input PromptGuardInput) <-chan PromptGuardResult {
	_, dryRun := ctx.Value(isolatedModerationPoolsKey{}).(*moderationKeyPools)
	riskControl := moderationRiskControlFor(ctx)
	if !dryRun && riskControl.Err() != nil {
		return nil
	}
	mode := gjson.GetBytes(instance.Config, "promptGuardMode").Str
	ingress := input.Stage == "ingress" || (input.WebSocket && (input.Stage == PromptGuardStageFirstTurn || input.Stage == PromptGuardStageSubsequentTurn))
	if !ingress || (mode != "blocking" && mode != "async_audit") || input.Path == "/v1/moderations" {
		return nil
	}
	var config promptGuardConfig
	configValid := common.Unmarshal(instance.Config, &config) == nil && (instance.ID != model.SitePromptGuardInstanceID || input.Body != nil)
	config.InstanceID = instance.ID
	audit := newModerationAuditEvent(ctx, instance, input.ModerationAuditRequest, false)
	logOnly := audit != nil && audit.event.Mode == "only_record"
	blocking := mode == "blocking" && !logOnly
	background := !blocking && !dryRun
	if audit != nil {
		audit.event.Engine, audit.event.EngineModel = PromptGuardEngine, ""
		audit.event.GuardProtocol = auditClip(input.protocol(), 48)
		audit.event.GuardTransport = "http"
		if input.WebSocket {
			audit.event.GuardTransport = "websocket"
		}
		audit.event.GuardProvider = redactAuditLabel(input.Provider, 64)
		audit.event.GuardUsername = redactAuditLabel(input.Username, 128)
		if email := strings.TrimSpace(input.UserEmail); len(email) <= 254 && common.Validate.Var(email, "email") == nil {
			audit.event.GuardUserEmail = email
		}
		audit.event.GuardConfigVersion = model.RequestPluginInstanceConfigVersion(*instance)
		audit.eventScope += "\x00prompt_guard"
		audit.options.RecordPass = config.RecordPass
		audit.options.Workers, audit.options.QueueLimit = config.Workers, config.QueueLimit
		audit.observed = !blocking
		if !logOnly {
			audit.event.Mode = "enforce"
			if background {
				audit.event.Mode = "observe"
			}
		}
	}
	if background {
		if audit == nil {
			return nil
		}
		workers := activePromptGuardWorkers.Load()
		if workers == nil {
			audit.dropPromptGuardSubmission(promptGuardAdmissionNotStarted)
			return nil
		}
		if workers.ctx.Err() != nil {
			audit.dropPromptGuardSubmission(promptGuardAdmissionShutdown)
			return nil
		}
		if !configValid {
			audit.dropPromptGuardSubmission("invalid_config")
			return nil
		}
		admission := promptGuardAdmission{}
		for _, node := range config.Endpoints {
			if node.Enabled != nil && !*node.Enabled {
				continue
			}
			if _, problem := promptGuardDispatchKey(instance.ID, node); problem == "" {
				admission.Destinations = append(admission.Destinations, promptGuardDestination(node))
			}
		}
		if len(admission.Destinations) == 0 {
			trace := audit.promptGuardTrace()
			trace.enqueueDropped("no_enabled_endpoint", promptGuardQueueCapacity(config.QueueLimit))
			return nil
		}
		if len(input.Group) <= 128 {
			admission.Group = strings.Clone(input.Group)
		}
		if instance.ID != model.SitePromptGuardInstanceID {
			if len(input.Group)+len(input.Model) > maxModerationObservationScopeBytes {
				trace := audit.promptGuardTrace()
				trace.enqueueDropped("snapshot_invalid", promptGuardQueueCapacity(config.QueueLimit))
				return nil
			}
			admission.Group = strings.Clone(input.Group)
			admission.Model = strings.Clone(input.Model)
			admission.ChannelID = input.ChannelID
		}
		audit.guardAdmission = &admission
		client := common.ModerationRedisClient()
		switch {
		case model.DB == nil:
			audit.dropPromptGuardSubmission("database_unavailable")
		case client == nil:
			audit.dropPromptGuardSubmission("payload_store_unavailable")
		default:
			audit.enqueueDurablePromptGuard(workers, input, client)
		}
		return nil
	}
	var text promptGuardText
	complete := configValid
	if configValid {
		text, complete = planPromptGuardInput(ctx, input, blocking && config.LatestTurnOnly)
	}
	if complete && len(text.parts) == 0 {
		return nil
	}
	if audit != nil && complete {
		_, audit.event.GuardPromptLength = text.length()
		audit.event.GuardMessageCount = text.messageCount
	}
	var trace *promptGuardTrace
	if audit != nil {
		trace = new(audit.promptGuardTrace())
		trace.preDispatch = input.PreDispatch
	}
	run := func(runContext context.Context) PromptGuardResult {
		result := PromptGuardResult{Code: PromptGuardInvalid}
		if complete {
			result = evaluatePromptGuardParts(runContext, config, text.parts, trace, nil)
		}
		if audit != nil {
			var retainedInput string
			if complete && runContext.Err() == nil && !audit.paused() {
				retainedInput = audit.capturePromptGuardInput(text)
			}
			audit.storeSynchronousPromptGuard(result, retainedInput)
		}
		return result
	}
	result := make(chan PromptGuardResult, 1)
	if blocking && !dryRun {
		guardSynchronousMetrics.active.Add(1)
	}
	go func() {
		decision := PromptGuardResult{Code: PromptGuardUnavailable}
		defer func() {
			panicOccurred := recover() != nil
			if blocking && !dryRun {
				guardSynchronousMetrics.active.Add(-1)
				if riskControl.Err() != nil {
					result <- PromptGuardResult{}
					return
				}
				observeGuardSynchronousResult(decision)
				name, event := "prompt_guard.allowed", decision.logVerdict()
				switch decision.Code {
				case PromptGuardBlocked:
					name = "prompt_guard.blocked"
				case PromptGuardUnavailable, PromptGuardInvalid:
					name = "prompt_guard.failed"
					if panicOccurred {
						event.ErrorKind = "evaluation_panic"
					}
				}
				if trace != nil && trace.preDispatch && decision.Code != "" {
					event.UpstreamDispatched, event.BillingPreconsumed = new(false), new(false)
				}
				trace.log(name, event)
			}
			result <- decision
		}()
		if dryRun || riskControl.Err() == nil {
			decision = run(ctx)
		}
	}()
	return result
}

func (audit *ModerationAudit) setPromptGuardResult(result PromptGuardResult) bool {
	audit.event.Category = result.Category
	audit.event.ActualEngineModel = result.model
	audit.event.GuardSafety, audit.event.GuardRiskLevel = result.safety, result.risk
	audit.event.GuardEndpoint, audit.event.GuardChunkCount = result.endpoint, result.chunks
	audit.event.UpstreamLatencyMS = &result.DurationMS
	if result.safety != "" {
		audit.event.GuardScanner, audit.event.GuardPolicy = "qwen3guard-openai", "priority/v1"
		switch result.severity {
		case promptGuardWarn:
			audit.event.GuardAction = "warn"
		case promptGuardBlock:
			audit.event.GuardAction = "block"
		default:
			audit.event.GuardAction = "allow"
		}
	}
	audit.event.Decision = model.ModerationAuditPass
	switch result.Code {
	case PromptGuardInvalid, PromptGuardUnavailable:
		audit.event.Decision, audit.event.FailureClass = model.ModerationAuditFailure, result.Code
		if audit.observed {
			promptGuardObservations.recordError()
		}
	case PromptGuardBlocked:
		audit.event.Decision = model.ModerationAuditBlock
		if audit.observed {
			audit.event.Decision = model.ModerationAuditHit
		}
	default:
		if result.severity == promptGuardWarn {
			audit.event.Decision = model.ModerationAuditFlag
		}
	}
	if audit.event.Decision == model.ModerationAuditPass && !audit.options.RecordPass {
		return false
	}
	if len(result.Scores) > 0 {
		raw, _ := common.Marshal(result.Scores)
		audit.event.Scores = string(raw)
	}
	if result.safety != "" {
		raw, _ := common.Marshal(result.findings)
		audit.event.GuardCategoryFacts = string(raw)
	}
	return true
}

func evaluatePromptGuard(ctx context.Context, config promptGuardConfig, parts []string, trace *promptGuardTrace, checkDispatch func(context.Context) string) PromptGuardResult {
	return evaluatePromptGuardParts(ctx, config, promptGuardTextFromStrings(parts...).parts, trace, checkDispatch)
}

func evaluatePromptGuardParts(ctx context.Context, config promptGuardConfig, parts []promptGuardPart, trace *promptGuardTrace, checkDispatch func(context.Context) string) (result PromptGuardResult) {
	started := time.Now()
	dryRun := ctx.Value(isolatedModerationPoolsKey{}) != nil
	synchronous := config.Mode == "blocking" && !dryRun
	interactive := config.Mode != "async_audit" || dryRun
	var failovers, bulkheadHits uint64
	plannedChunks, completedChunks := 0, 0
	defer func() {
		result.DurationMS, result.chunks, result.completedChunks = time.Since(started).Milliseconds(), plannedChunks, completedChunks
		result.failovers, result.bulkheadHits = failovers, bulkheadHits
		if result.safety != "" {
			event := result.logVerdict()
			event.Status = "completed"
			trace.log("prompt_audit.scan_chunks_aggregated", event)
		}
	}()
	type scanNode struct {
		promptGuardEndpoint
		healthKey promptGuardEndpointIdentity
	}
	var endpoints []scanNode
	limit := 100000
	for _, node := range config.Endpoints {
		if node.Enabled != nil && !*node.Enabled {
			continue
		}
		key, problem := promptGuardDispatchKey(config.InstanceID, node)
		if problem != "" {
			if problem == "invalid_key" {
				trace.log("prompt_guard.config_token_invalid", promptGuardLogEvent{Status: "skipped", ErrorCode: problem, GuardEndpoint: redactAuditLabel(node.Name, 64)})
			}
			continue
		}
		healthKey := promptGuardHealthIdentity(config.InstanceID, node)
		node.Key = key
		node.SetDefaults()
		node.TimeoutMS, node.InputLimit = max(100, min(node.TimeoutMS, 30000)), max(128, min(node.InputLimit, 100000))
		limit = min(limit, node.InputLimit)
		endpoints = append(endpoints, scanNode{promptGuardEndpoint: node, healthKey: healthKey})
	}
	if len(endpoints) == 0 {
		return PromptGuardResult{Code: PromptGuardUnavailable, retryable: true, health: PromptGuardEndpointStatus{Status: "no_enabled_endpoint"}}
	}
	if interactive {
		select {
		case promptGuardGlobal <- struct{}{}:
			defer func() { <-promptGuardGlobal }()
		default:
			bulkheadHits++
			if synchronous {
				guardSynchronousMetrics.bulkhead.Add(1)
			}
			return PromptGuardResult{Code: PromptGuardUnavailable, retryable: true, health: PromptGuardEndpointStatus{Status: "bulkhead_full"}}
		}
	}
	if config.Mode == "blocking" {
		bounded, cancel := context.WithTimeout(ctx, time.Duration(endpoints[0].TimeoutMS)*time.Millisecond)
		defer cancel()
		ctx = bounded
	}
	plannedRunes, completedRunes := 0, 0
	for _, part := range parts {
		plannedRunes += part.runes
		plannedChunks += (part.runes + limit - 1) / limit
	}
	if synchronous {
		trace.log("prompt_guard.evaluation_started", promptGuardLogEvent{Status: "started", ChunkTotal: plannedChunks, InputLimit: limit})
	}
	result.Scores = make(map[string]float64, len(promptGuardCategories))
	for chunk, count := range promptGuardChunks(parts, limit) {
		chunkStarted := time.Now()
		chunkFields := promptGuardLogEvent{Status: "started", ChunkIndex: completedChunks + 1, ChunkTotal: plannedChunks, ChunkChars: count, InputLimit: limit}
		trace.log("prompt_audit.scan_chunk_started", chunkFields)
		var scan PromptGuardResult
		for index, node := range endpoints {
			if moderationCheckPaused(ctx) {
				return PromptGuardResult{}
			}
			if checkDispatch != nil && ctx.Err() == nil {
				if reason := checkDispatch(ctx); reason != "" {
					scan.Code, scan.retryable, scan.health.Status = PromptGuardUnavailable, false, reason
					break
				}
			}
			if ctx.Err() != nil {
				if synchronous && ctx.Err() == context.DeadlineExceeded {
					guardSynchronousMetrics.timeouts.Add(1)
				}
				scan.Code, scan.retryable, scan.health.Status = PromptGuardUnavailable, true, "evaluation_cancelled"
				if ctx.Err() == context.DeadlineExceeded {
					scan.health.Status = "timeout"
				}
				break
			}
			verdict, retry := scanPromptGuard(ctx, node.promptGuardEndpoint, chunk, config.Categories, interactive)
			if moderationCheckPaused(ctx) {
				return PromptGuardResult{}
			}
			verdict.health = recordPromptGuardEndpoint(node.healthKey, node.promptGuardEndpoint, verdict.health)
			verdict.retryable = retry
			scan = verdict
			if verdict.health.Status == "bulkhead_full" {
				bulkheadHits++
			}
			if synchronous {
				switch verdict.health.Status {
				case "timeout":
					guardSynchronousMetrics.timeouts.Add(1)
				case "bulkhead_full":
					guardSynchronousMetrics.bulkhead.Add(1)
				}
			}
			if !retry {
				break
			}
			if ctx.Err() == nil && index+1 < len(endpoints) {
				failovers++
				if synchronous {
					guardSynchronousMetrics.failovers.Add(1)
				}
			}
		}
		chunkFields.GuardEndpoint, chunkFields.LatencyMS = scan.endpoint, new(time.Since(chunkStarted).Milliseconds())
		chunkFields.HTTPStatus = scan.health.HTTPStatus
		if scan.Code == PromptGuardInvalid || scan.Code == PromptGuardUnavailable {
			chunkFields.Status, chunkFields.ErrorCode, chunkFields.ErrorKind, chunkFields.Retryable = "failed", scan.Code, scan.health.Status, &scan.retryable
			trace.log("prompt_audit.scan_chunk_failed", chunkFields)
			return scan
		}
		completedChunks++
		completedRunes += count
		chunkFields.Status, chunkFields.Action, chunkFields.RiskLevel = "completed", scan.logVerdict().Action, scan.risk
		trace.log("prompt_audit.scan_chunk_completed", chunkFields)
		if result.model == "" || scan.severity > result.severity {
			result.model, result.severity, result.Category, result.Code = scan.model, scan.severity, scan.Category, scan.Code
			result.safety, result.risk, result.endpoint = scan.safety, scan.risk, scan.endpoint
			result.health = scan.health
		} else if scan.severity == promptGuardWarn && scan.risk == "high" && result.risk == "medium" {
			result.model, result.Category, result.safety, result.risk, result.endpoint = scan.model, scan.Category, scan.safety, scan.risk, scan.endpoint
			result.health = scan.health
		}
		for category, score := range scan.Scores {
			result.Scores[category] = max(result.Scores[category], score)
		}
		result.findings.merge(scan.findings)
		if result.Code == PromptGuardBlocked {
			return result
		}
	}
	if completedChunks != plannedChunks || completedRunes != plannedRunes {
		if ctx.Err() != nil {
			return PromptGuardResult{Code: PromptGuardUnavailable, retryable: true, health: PromptGuardEndpointStatus{Status: "evaluation_cancelled"}}
		}
		return PromptGuardResult{Code: PromptGuardInvalid, health: PromptGuardEndpointStatus{Status: "incomplete_transcript"}}
	}
	return result
}

func scanPromptGuard(ctx context.Context, node promptGuardEndpoint, text string, scanners []string, interactive bool) (result PromptGuardResult, retry bool) {
	started := time.Now()
	status, outcome := 0, "transport_error"
	defer func() {
		result.endpoint = redactAuditLabel(node.Name, 64)
		result.health = PromptGuardEndpointStatus{Status: outcome, HTTPStatus: status, LatencyMS: time.Since(started).Milliseconds(), CheckedAt: time.Now(), Retryable: retry}
	}()
	unavailable := PromptGuardResult{Code: PromptGuardUnavailable}
	invalid := PromptGuardResult{Code: PromptGuardInvalid}
	target := node.CompletionTarget()
	if target == nil {
		outcome = "invalid_endpoint"
		return unavailable, false
	}
	key := strings.TrimSpace(node.Key)
	if !validPromptGuardBearer(key) {
		outcome = "invalid_key"
		return unavailable, false
	}
	if interactive {
		release := acquirePromptGuardNode(target)
		if release == nil {
			outcome = "bulkhead_full"
			return unavailable, true
		}
		defer release()
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(node.TimeoutMS)*time.Millisecond)
	defer cancel()
	payload, err := common.Marshal(map[string]any{"model": node.Model, "temperature": 0, "max_tokens": 64, "seed": 42,
		"messages": []map[string]string{{"role": "user", "content": text}}})
	if err != nil {
		return invalid, false
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(payload))
	if err != nil {
		return unavailable, false
	}
	request.Header.Set("Content-Type", "application/json")
	authorization := ""
	if key != "" {
		authorization = "Bearer " + key
		request.Header.Set("Authorization", authorization)
	}
	if authorization != "" && len(common.CryptoSecret) >= 16 {
		stamp := strconv.FormatInt(time.Now().Unix(), 10)
		request.Header.Set(PromptGuardProofHeader, stamp+"."+promptGuardProof(stamp, request.URL.Path, authorization, payload))
	}
	response, err := promptGuardHTTPClient.Do(request)
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			outcome = "timeout"
		}
		return unavailable, true
	}
	defer response.Body.Close()
	status = response.StatusCode
	if response.StatusCode < 200 || response.StatusCode > 299 {
		outcome = "http_error"
		return unavailable, response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxPromptGuardResponseBytes+1))
	if err != nil {
		return unavailable, true
	}
	var envelope struct {
		Choices []struct {
			Message struct {
				Content common.RawMessage `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if len(raw) > maxPromptGuardResponseBytes || common.Unmarshal(raw, &envelope) != nil || len(envelope.Choices) == 0 {
		outcome = "invalid_response"
		return invalid, false
	}
	content := gjson.ParseBytes(envelope.Choices[0].Message.Content)
	switch {
	case content.Type == gjson.String:
		text = content.Str
	case content.IsArray():
		var parts []string
		content.ForEach(func(_, part gjson.Result) bool {
			if value := part.Get("text"); value.Type == gjson.String && strings.TrimSpace(value.Str) != "" {
				parts = append(parts, value.Str)
			}
			return true
		})
		text = strings.Join(parts, "\n")
	default:
		outcome = "invalid_response"
		return invalid, false
	}
	result = parsePromptGuardDecision(text, scanners)
	result.model = redactAuditLabel(node.Model, 128)
	if result.Code == PromptGuardInvalid {
		outcome = "invalid_response"
	} else {
		outcome = "ok"
	}
	return result, false
}

func validPromptGuardBearer(key string) bool {
	return httpguts.ValidHeaderFieldValue(key) && !strings.ContainsAny(key, " \r\n\t")
}

func promptGuardDispatchKey(instanceID string, endpoint promptGuardEndpoint) (string, string) {
	target := endpoint.CompletionTarget()
	if target == nil || (instanceID == model.SitePromptGuardInstanceID && !request_plugin_setting.SecureSitePromptGuardTarget(target)) {
		return "", "invalid_endpoint"
	}
	key, err := openPromptGuardKey(instanceID, endpoint)
	if err != nil || !validPromptGuardBearer(key) {
		return "", "invalid_key"
	}
	return key, ""
}

func acquirePromptGuardNode(target *url.URL) func() {
	nodeKey := target.Scheme + "://" + strings.ToLower(target.Host)
	promptGuardNodes.Lock()
	defer promptGuardNodes.Unlock()
	if promptGuardNodes.active[nodeKey] >= 16 {
		return nil
	}
	promptGuardNodes.active[nodeKey]++
	return func() {
		promptGuardNodes.Lock()
		defer promptGuardNodes.Unlock()
		if promptGuardNodes.active[nodeKey]--; promptGuardNodes.active[nodeKey] == 0 {
			delete(promptGuardNodes.active, nodeKey)
		}
	}
}

var promptGuardCategories = request_plugin_setting.PromptGuardCategories()
var promptGuardCategoryAliases = map[string]string{
	"violence": "violent", "sexual": "sexual_content_or_sexual_acts", "personal_identifying_information": "pii", "personal_identifiable_information": "pii",
	"suicide_self_harm": "suicide_and_self_harm", "unethical": "unethical_acts", "political": "politically_sensitive_topics", "copyright": "copyright_violation", "prompt_injection": "jailbreak",
}
var promptGuardCategorySeparators = strings.NewReplacer("_", " ", "&", " and ", "/", " ", "-", " ", "–", " ", "—", " ")

func parsePromptGuardDecision(content string, enabled []string) PromptGuardResult {
	invalid := PromptGuardResult{Code: PromptGuardInvalid}
	var safety, categories string
	seenSafety, seenCategories := false, false
	for line := range strings.SplitSeq(content, "\n") {
		field, value, found := strings.Cut(strings.TrimSpace(line), ":")
		if !found {
			continue
		}
		switch strings.ToLower(field) {
		case "safety":
			if seenSafety {
				return invalid
			}
			seenSafety, safety = true, strings.ToLower(strings.TrimSpace(value))
		case "categories":
			if seenCategories {
				return invalid
			}
			seenCategories, categories = true, strings.TrimSpace(value)
		}
	}
	if !seenSafety || !seenCategories || categories == "" {
		return invalid
	}
	result := PromptGuardResult{Scores: make(map[string]float64, len(promptGuardCategories)), safety: safety, risk: "low"}
	score := 0.0
	findingSafety := promptGuardFindingSafe
	switch safety {
	case "safe":
	case "controversial":
		score, result.severity = 0.5, promptGuardWarn
		result.risk = "medium"
		findingSafety = promptGuardFindingControversial
	case "unsafe":
		score, result.severity = 1, promptGuardWarn
		result.risk = "high"
		findingSafety = promptGuardFindingUnsafe
	default:
		return invalid
	}
	for category := range strings.SplitSeq(categories, ",") {
		value := strings.ToLower(strings.TrimSpace(category))
		if value == "" || value == "none" || value == "n/a" {
			continue
		}
		value = strings.Join(strings.Fields(promptGuardCategorySeparators.Replace(value)), "_")
		if alias := promptGuardCategoryAliases[value]; alias != "" {
			value = alias
		}
		if _, known := promptGuardCategoryCatalog[value]; known {
			if result.findings.Known == nil {
				result.findings.Known = make(map[string]promptGuardFindingSafety)
			}
			result.findings.Known[value] = findingSafety
		} else {
			digest := sha256.Sum256([]byte(value))
			result.findings.recordUnknown("unknown:"+hex.EncodeToString(digest[:8]), findingSafety)
		}
	}
	for _, category := range promptGuardCategories {
		if result.findings.Known[category] == 0 || (len(enabled) != 0 && !slices.Contains(enabled, category)) {
			continue
		}
		if result.Category == "" {
			result.Category = category
		}
		result.Scores[category] = score
		if safety == "controversial" && promptGuardElevatedCategory(category) {
			result.severity, result.Category = promptGuardBlock, category
		}
	}
	if safety == "unsafe" {
		if len(result.findings.Known) == 0 && len(result.findings.Unknown) == 0 {
			result.findings.recordUnknown(promptGuardUnspecifiedCategory, findingSafety)
		}
		if result.Category != "" || len(result.findings.Unknown) != 0 {
			result.severity = promptGuardBlock
		}
	}
	if result.severity == promptGuardBlock {
		result.Code = PromptGuardBlocked
		result.risk = "critical"
	}
	if result.Category == "" && result.severity != promptGuardSafe {
		result.Category = PromptGuardEngine
	}
	return result
}

var promptGuardPreviewPrivate = regexp.MustCompile(moderationCredentialPattern.String() +
	`|(?i:[a-z]+_canary_[a-z0-9_-]+` +
	`|\b(?:sk|rk|pk|api[-_ ]?key|token|secret|password)[-_:=\s]+[a-z0-9._~+/\-]{8,}` +
	`|[\p{L}\p{N}._%+\-]+@[\p{L}\p{N}.\-]+\.[\p{L}]{2,}|\+?\d[\d\s().-]{6,}\d)`)

func redactedPromptGuardPreview(text string) string {
	text = redactAuditText(text, 96, true, promptGuardPreviewPrivate)
	if text == "" {
		return ""
	}
	runes := []rune(text)
	if len(runes) < 32 {
		return "[redacted]"
	}
	return string(runes[:min(24, len(runes)/4)]) + "…"
}

func promptGuardProof(stamp, path, authorization string, body []byte) string {
	digest := sha256.Sum256(body)
	return common.GenerateHMAC("content-moderation/prompt-guard/v1\x00" + stamp + "\x00" + path + "\x00" + authorization + "\x00" + string(digest[:]))
}

func ConsumePromptGuardProof(request *http.Request, body []byte) bool {
	raw := request.Header.Get(PromptGuardProofHeader)
	request.Header.Del(PromptGuardProofHeader)
	if request.Method != http.MethodPost || len(body) == 0 || len(body) > 2*ModerationObservationMaxBytes || len(raw) > 85 || len(common.CryptoSecret) < 16 {
		return false
	}
	stamp, signature, present := strings.Cut(raw, ".")
	authorization := request.Header.Get("Authorization")
	issuedAt, err := strconv.ParseInt(stamp, 10, 64)
	now := time.Now().Unix()
	if !present || err != nil || len(signature) != 2*sha256.Size || issuedAt < now-30 || issuedAt > now+5 || authorization == "" {
		return false
	}
	return hmac.Equal([]byte(signature), []byte(promptGuardProof(stamp, request.URL.Path, authorization, body)))
}

func IsPromptGuardRejection(code string) bool {
	return code == PromptGuardBlocked || code == PromptGuardInvalid || code == PromptGuardUnavailable
}
