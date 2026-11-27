package service

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/pkg/jsplugin"
	"github.com/tidwall/gjson"
	"golang.org/x/net/http/httpguts"
)

const maxModerationKeyPools = 1024
const maxModerationCallMs = 30000
const maxSystemOneAuditProofBody = 128 << 10
const ModerationSystemOneProofHeader = "X-New-Api-Moderation-System-One"
const moderationOpenAIPath = "/v1/moderations"
const moderationTypeSafePath = "/v1/systemone"

func systemOneAuditProof(issuedAt, authorization string, bodyDigest [sha256.Size]byte) string {
	return common.GenerateHMAC("content-moderation/system-one/v1\x00" + issuedAt + "\x00" + authorization + "\x00" + string(bodyDigest[:]))
}

func ConsumeSystemOneAuditProof(request *http.Request, body []byte) bool {
	proof := request.Header.Get(ModerationSystemOneProofHeader)
	request.Header.Del(ModerationSystemOneProofHeader)
	if request.Method != http.MethodPost || (request.URL.Path != "/v1/systemone" && request.URL.Path != "/typesafe/v1/systemone") ||
		len(body) == 0 || len(body) > maxSystemOneAuditProofBody || len(proof) > 85 || len(common.CryptoSecret) < 16 {
		return false
	}
	issuedAt, signature, ok := strings.Cut(proof, ".")
	if !ok || len(signature) != sha256.Size*2 {
		return false
	}
	seconds, err := strconv.ParseInt(issuedAt, 10, 64)
	now := time.Now().Unix()
	authorization := request.Header.Get("Authorization")
	if err != nil || seconds < now-maxModerationCallMs/1000 || seconds > now+5 || authorization == "" {
		return false
	}
	expected := systemOneAuditProof(issuedAt, authorization, sha256.Sum256(body))
	return hmac.Equal([]byte(expected), []byte(signature))
}

type moderationKeySet struct {
	address           string
	endpoint          string
	engine            string
	proxy             string
	proxyID           string
	proxyRevision     string
	keys              []string
	timeout           time.Duration
	budget            time.Duration
	attempts          int
	id                [sha256.Size]byte
	routeID           [sha256.Size]byte
	firstOpenAIResult bool
	legacyAnonymous   bool
}

type ModerationKeyStatus struct {
	Slot         int                   `json:"slot"`
	Anonymous    bool                  `json:"anonymous,omitempty"`
	StatusCode   int                   `json:"status_code,omitempty"`
	Result       string                `json:"result"`
	CheckedAt    time.Time             `json:"checked_at,omitzero"`
	RetryAt      time.Time             `json:"retry_at,omitzero"`
	FailureCount uint64                `json:"failure_count"`
	SuccessCount uint64                `json:"success_count"`
	Active       int                   `json:"active"`
	Calls        uint64                `json:"calls"`
	Success      uint64                `json:"success"`
	Errors       uint64                `json:"errors"`
	LatencyMS    *int64                `json:"latency_ms,omitempty"`
	AvgLatencyMS *uint64               `json:"avg_latency_ms,omitempty"`
	Traffic      *ModerationKeyTraffic `json:"traffic,omitempty"`
}

type ModerationKeyLoad struct {
	Active       int     `json:"active"`
	Total        uint64  `json:"total"`
	Success      uint64  `json:"success"`
	Errors       uint64  `json:"errors"`
	AvgLatencyMS *uint64 `json:"avg_latency_ms,omitempty"`
}

type ModerationKeyTraffic struct {
	SynchronousIngress ModerationKeyLoad `json:"synchronous_ingress"`
	Background         ModerationKeyLoad `json:"background"`
	Reply              ModerationKeyLoad `json:"reply"`
}

type moderationAttemptKind uint8

const (
	moderationAttemptProbe moderationAttemptKind = iota
	moderationAttemptOther
	moderationAttemptIngress
	moderationAttemptBackground
	moderationAttemptReply
)

type moderationAttemptKindKey struct{}

type moderationKeyLoadState struct {
	active                     int
	success, errors, latencyMS uint64
}

func (state moderationKeyLoadState) snapshot() ModerationKeyLoad {
	load := ModerationKeyLoad{Active: state.active, Total: state.success + state.errors, Success: state.success, Errors: state.errors}
	if load.Total > 0 {
		load.AvgLatencyMS = new(state.latencyMS / load.Total)
	}
	return load
}

type moderationKeyState struct {
	ModerationKeyStatus
	identity       moderationKeyIdentity
	registrations  int
	started        time.Time
	latencyTotalMS uint64
	loadByKind     [moderationAttemptReply - moderationAttemptIngress + 1]moderationKeyLoadState
}

func (state *moderationKeyState) trafficSnapshot() *ModerationKeyTraffic {
	return &ModerationKeyTraffic{
		SynchronousIngress: state.loadFor(moderationAttemptIngress).snapshot(),
		Background:         state.loadFor(moderationAttemptBackground).snapshot(),
		Reply:              state.loadFor(moderationAttemptReply).snapshot(),
	}
}

func (state *moderationKeyState) loadFor(kind moderationAttemptKind) *moderationKeyLoadState {
	if kind < moderationAttemptIngress || kind > moderationAttemptReply {
		return nil
	}
	return &state.loadByKind[kind-moderationAttemptIngress]
}

type moderationKeyIdentity struct {
	route, credential [sha256.Size]byte
}

type moderationKeyPool struct {
	next int
	used time.Time
	keys []*moderationKeyState
}

type moderationKeyPools struct {
	mu     sync.Mutex
	pools  map[[sha256.Size]byte]*moderationKeyPool
	states map[moderationKeyIdentity]*moderationKeyState
}

var liveModerationKeyPools = newModerationKeyPools()

func newModerationKeyPools() *moderationKeyPools {
	return &moderationKeyPools{pools: make(map[[sha256.Size]byte]*moderationKeyPool), states: make(map[moderationKeyIdentity]*moderationKeyState)}
}

type isolatedModerationPoolsKey struct{}

func WithIsolatedModerationKeyPool(ctx context.Context) context.Context {
	return context.WithValue(ctx, isolatedModerationPoolsKey{}, newModerationKeyPools())
}

func moderationDestination(override, base, path string) (string, string) {
	address := override
	if address == "" {
		address = base
	}
	target, err := url.Parse(address)
	if err != nil || target.Hostname() == "" || target.User != nil || target.Fragment != "" || (target.Scheme != "http" && target.Scheme != "https") {
		return "", ""
	}
	if override != "" {
		return address, address
	}
	if strings.ContainsAny(base, "?#") {
		return "", ""
	}
	return address, target.JoinPath(path).String()
}

func moderationUsesFirstOpenAIResult(plugin *jsplugin.LoadedPlugin, policy string) bool {
	return policy != "provider_flags" && (slices.Contains(plugin.Meta.RequiredCapabilities, jsplugin.CapabilityModerationInput) ||
		gjson.GetBytes(plugin.Meta.ConfigSchemaJSON(), "properties.openAIScorePolicy").Exists())
}

func moderationKeysForPlugin(plugin *jsplugin.LoadedPlugin, config json.RawMessage) *moderationKeySet {
	set := moderationKeys(config)
	if set != nil && set.engine == "openai" {
		set.firstOpenAIResult = moderationUsesFirstOpenAIResult(plugin, gjson.GetBytes(config, "openAIScorePolicy").Str)
	}
	return set
}

func moderationKeys(raw json.RawMessage) *moderationKeySet {
	var config struct {
		Engine          string `json:"engine"`
		URL             string `json:"url"`
		BaseURL         string `json:"baseUrl"`
		TypeSafeURL     string `json:"typeSafeUrl"`
		TypeSafeBaseURL string `json:"typeSafeBaseUrl"`
		OpenAIProxy     string `json:"openAIProxy"`
		TypeSafeProxy   string `json:"typeSafeProxy"`
		OpenAIProxyID   string `json:"openAIProxyId"`
		TypeSafeProxyID string `json:"typeSafeProxyId"`
		OpenAITimeout   int    `json:"openAITimeoutMs"`
		OpenAIRetries   *int   `json:"openAIRetryCount"`
		TypeSafeTimeout int    `json:"typeSafeTimeoutMs"`
		TypeSafeRetries *int   `json:"typeSafeRetryCount"`
		TimeoutMs       int    `json:"auditTimeoutMs"`
		BudgetMs        int    `json:"auditTotalTimeoutMs"`
		RetryCount      *int   `json:"auditRetryCount"`
	}
	if err := common.Unmarshal(raw, &config); err != nil {
		return nil
	}
	override, base, path, engine := config.URL, config.BaseURL, moderationOpenAIPath, "openai"
	proxy, timeout, retries := config.OpenAIProxy, config.OpenAITimeout, config.OpenAIRetries
	proxyID := config.OpenAIProxyID
	if config.Engine == "typesafe" {
		override, base, path, engine = config.TypeSafeURL, config.TypeSafeBaseURL, moderationTypeSafePath, "typesafe"
		proxy, timeout, retries = config.TypeSafeProxy, config.TypeSafeTimeout, config.TypeSafeRetries
		proxyID = config.TypeSafeProxyID
	}
	address, endpoint := moderationDestination(override, base, path)
	if endpoint == "" {
		return nil
	}
	keyConfig := gjson.ParseBytes(raw)
	configured, err := readModerationProviderKeys(keyConfig, engine)
	if err != nil {
		return nil
	}
	keys := make([]string, 0, len(configured))
	for _, key := range configured {
		if key != "" && httpguts.ValidHeaderFieldValue(key) && !strings.ContainsAny(key, " \t") && !slices.Contains(keys, key) {
			keys = append(keys, key)
		}
		if len(keys) >= maxModerationProviderKeys {
			break
		}
	}
	anonymous := keyConfig.Get(moderationFields(engine).anonymous)
	legacyAnonymous := false
	if len(keys) == 0 && override != "" && len(configured) == 0 && !keyConfig.Get(moderationProviderKeyBoxes+"."+engine).Exists() {
		legacyAnonymous = !anonymous.Exists()
		if legacyAnonymous || anonymous.Type == gjson.True {
			keys = []string{""}
		}
	}
	var proxyRevision string
	if proxyID != "" {
		proxy, proxyRevision = resolveSavedModerationProxy(proxyID)
	}
	route, err := common.Marshal([]string{engine, endpoint, proxy, proxyID})
	if err != nil {
		return nil
	}
	set := &moderationKeySet{address: address, endpoint: endpoint, engine: engine, proxy: proxy, proxyID: proxyID, proxyRevision: proxyRevision, keys: keys, routeID: sha256.Sum256(route),
		attempts: 3, timeout: 3 * time.Second, legacyAnonymous: legacyAnonymous}
	identity := sha256.New()
	_, _ = identity.Write(set.routeID[:])
	for _, key := range keys {
		_, _ = identity.Write([]byte{0})
		_, _ = io.WriteString(identity, key)
	}
	identity.Sum(set.id[:0])
	if timeout <= 0 {
		timeout = config.TimeoutMs
	}
	if timeout > 0 {
		set.timeout = time.Duration(min(timeout, maxModerationCallMs)) * time.Millisecond
	}
	if retries == nil {
		retries = config.RetryCount
	}
	if retries != nil {
		set.attempts = min(max(*retries, 0), 5) + 1
	}
	backoff := time.Duration(set.attempts*(set.attempts-1)/2) * 100 * time.Millisecond
	set.budget = time.Duration(set.attempts)*set.timeout + backoff
	if config.BudgetMs > 0 {
		set.budget = time.Duration(min(config.BudgetMs, maxModerationCallMs)) * time.Millisecond
	}
	return set
}

func (set *moderationKeySet) keyIdentity(key string) moderationKeyIdentity {
	return moderationKeyIdentity{route: set.routeID, credential: sha256.Sum256([]byte(key))}
}

func (pools *moderationKeyPools) beginAttempt(set *moderationKeySet, now time.Time, kind moderationAttemptKind) (int, *moderationKeyPool) {
	pools.mu.Lock()
	defer pools.mu.Unlock()
	pool := pools.poolLocked(set, now)
	for range len(pool.keys) {
		index := pool.next
		pool.next = (index + 1) % len(pool.keys)
		state := pool.keys[index]
		if !state.RetryAt.After(now) {
			if kind != moderationAttemptProbe {
				state.Active++
				state.Calls++
			}
			if load := state.loadFor(kind); load != nil {
				load.active++
			}
			return index, pool
		}
	}
	return 0, nil
}

func (pools *moderationKeyPools) poolLocked(set *moderationKeySet, now time.Time) *moderationKeyPool {
	if pool := pools.pools[set.id]; pool != nil {
		pool.used = now
		return pool
	}
	pool := &moderationKeyPool{keys: make([]*moderationKeyState, len(set.keys)), used: now}
	for index, key := range set.keys {
		identity := set.keyIdentity(key)
		state := pools.states[identity]
		if state == nil {
			state = &moderationKeyState{identity: identity}
			pools.states[identity] = state
		}
		state.registrations++
		pool.keys[index] = state
	}
	if len(pools.pools) >= maxModerationKeyPools {
		var oldest [sha256.Size]byte
		var used time.Time
		for id, existing := range pools.pools {
			if used.IsZero() || existing.used.Before(used) {
				oldest, used = id, existing.used
			}
		}
		for _, state := range pools.pools[oldest].keys {
			state.registrations--
			if state.registrations == 0 {
				delete(pools.states, state.identity)
			}
		}
		delete(pools.pools, oldest)
	}
	pools.pools[set.id] = pool
	return pool
}

func (pools *moderationKeyPools) finishPausedAttempt(pool *moderationKeyPool, index int, kind moderationAttemptKind) {
	pools.mu.Lock()
	defer pools.mu.Unlock()
	state := pool.keys[index]
	if kind != moderationAttemptProbe {
		state.Active--
	}
	if load := state.loadFor(kind); load != nil {
		load.active--
	}
}

func (pools *moderationKeyPools) record(set *moderationKeySet, pool *moderationKeyPool, index int, started time.Time, status int, result string, kind moderationAttemptKind) ModerationKeyStatus {
	pools.mu.Lock()
	defer pools.mu.Unlock()
	checkedAt := time.Now()
	if kind == moderationAttemptProbe {
		pool = pools.poolLocked(set, checkedAt)
	}
	state := pool.keys[index]
	latencyMS := max(0, checkedAt.Sub(started).Milliseconds())
	if result == "ok" {
		state.SuccessCount++
	}
	if kind != moderationAttemptProbe {
		state.Active--
		if result == "ok" {
			state.Success++
		} else {
			state.Errors++
		}
		state.latencyTotalMS += uint64(latencyMS)
		state.AvgLatencyMS = new(state.latencyTotalMS / (state.Success + state.Errors))
	}
	if load := state.loadFor(kind); load != nil {
		load.active--
		if result == "ok" {
			load.success++
		} else {
			load.errors++
		}
		load.latencyMS += uint64(latencyMS)
	}
	if !started.Before(state.started) {
		state.StatusCode, state.Result, state.CheckedAt, state.started = status, result, checkedAt, started
		state.LatencyMS = new(latencyMS)
		if result == "ok" {
			state.FailureCount = 0
			state.RetryAt = time.Time{}
		} else if status != 0 && status != http.StatusBadRequest && set.keys[index] != "" {
			state.FailureCount++
			switch status {
			case http.StatusUnauthorized, http.StatusForbidden:
				state.RetryAt = state.CheckedAt.Add(10 * time.Minute)
			case http.StatusTooManyRequests, 529:
				state.RetryAt = state.CheckedAt.Add(time.Minute)
			default:
				state.RetryAt = state.CheckedAt.Add(10 * time.Second)
			}
		}
	}
	report := state.ModerationKeyStatus
	report.Slot = index + 1
	if kind == moderationAttemptProbe {
		report.Traffic = state.trafficSnapshot()
	}
	return report
}

func (set *moderationKeySet) matchesRequest(request jsplugin.FetchRequest) bool {
	return request.Method == http.MethodPost && request.URL == set.address && (request.Hook == "ingress" || request.Hook == jsplugin.ReplyHook)
}

func (set *moderationKeySet) proxyCurrent() bool {
	if set.proxyID == "" {
		return true
	}
	active, found := model.ActiveModerationProxy(set.proxyID)
	return found && set.proxyRevision != "" && active.SealedURL == set.proxyRevision
}

func (set *moderationKeySet) attempt(ctx context.Context, send jsplugin.Fetcher, request jsplugin.FetchRequest, index int, started time.Time) (jsplugin.FetchResponse, string) {
	if !set.proxyCurrent() {
		return jsplugin.FetchResponse{}, "configuration_error"
	}
	request.URL = set.endpoint
	request.Headers = maps.Clone(request.Headers)
	if request.Headers == nil {
		request.Headers = make(map[string]string)
	}
	for header := range request.Headers {
		if strings.EqualFold(header, "Authorization") || strings.EqualFold(header, ModerationSystemOneProofHeader) {
			delete(request.Headers, header)
		}
	}
	if key := set.keys[index]; key != "" {
		authorization := "Bearer " + key
		request.Headers["Authorization"] = authorization
		if set.engine == "typesafe" && request.BodyStream == nil && len(request.Body) <= maxSystemOneAuditProofBody && len(common.CryptoSecret) >= 16 {
			issuedAt := strconv.FormatInt(started.Unix(), 10)
			request.Headers[ModerationSystemOneProofHeader] = issuedAt + "." + systemOneAuditProof(issuedAt, authorization, sha256.Sum256([]byte(request.Body)))
		}
	}
	attemptCtx, cancel := context.WithTimeout(ctx, set.timeout)
	defer cancel()
	response, err := send(attemptCtx, request)
	if attemptCtx.Err() != nil {
		err = attemptCtx.Err()
	}
	return response, set.responseOutcome(request.Body, response, err)
}

type moderationFetchFailure struct {
	class, message string
	status         int
}

func (failure *moderationFetchFailure) Error() string { return failure.message }

func (set *moderationKeySet) wrap(send jsplugin.Fetcher) jsplugin.Fetcher {
	return set.wrapWithAdmission(send, nil)
}

func (set *moderationKeySet) wrapWithAdmission(send jsplugin.Fetcher, admitted func(context.Context) bool) jsplugin.Fetcher {
	var deadline time.Time
	return func(ctx context.Context, request jsplugin.FetchRequest) (jsplugin.FetchResponse, error) {
		if err := ctx.Err(); err != nil {
			return jsplugin.FetchResponse{}, err
		}
		if !set.matchesRequest(request) {
			return jsplugin.FetchResponse{}, &moderationFetchFailure{class: "configuration_error", message: "moderation must use the configured audit endpoint"}
		}
		if !set.proxyCurrent() {
			return jsplugin.FetchResponse{}, &moderationFetchFailure{class: "configuration_error", message: ErrModerationProxyUnavailable.Error()}
		}
		pools, isolated := ctx.Value(isolatedModerationPoolsKey{}).(*moderationKeyPools)
		if len(set.keys) == 0 || isolated && set.legacyAnonymous {
			return jsplugin.FetchResponse{}, &moderationFetchFailure{class: "no_usable_key", message: "no moderation API key available"}
		}
		if !isolated {
			pools = liveModerationKeyPools
		}
		kind, hasKind := ctx.Value(moderationAttemptKindKey{}).(moderationAttemptKind)
		if !hasKind {
			kind = moderationAttemptOther
		}
		if deadline.IsZero() {
			deadline = time.Now().Add(set.budget)
		}
		budget, cancelBudget := context.WithDeadline(ctx, deadline)
		defer cancelBudget()
		var failure error
		for attempt := range set.attempts {
			if err := ctx.Err(); err != nil {
				return jsplugin.FetchResponse{}, err
			}
			if moderationCheckPaused(ctx) {
				return jsplugin.FetchResponse{}, context.Canceled
			}
			if budget.Err() != nil {
				return jsplugin.FetchResponse{}, &moderationFetchFailure{class: "timeout", message: "moderation API exhausted its time budget"}
			}
			if attempt > 0 && request.BodyStream != nil {
				if request.ReplayBody == nil {
					break
				}
				body, size, err := request.ReplayBody()
				if err != nil {
					return jsplugin.FetchResponse{}, &moderationFetchFailure{class: "audit_failed", message: "moderation input could not be replayed"}
				}
				request.BodyStream, request.BodySize = body, size
			}
			if admitted != nil && !admitted(budget) {
				if err := budget.Err(); err != nil {
					return jsplugin.FetchResponse{}, err
				}
				return jsplugin.FetchResponse{}, &moderationFetchFailure{class: moderationObservationSettingsChanged, message: "moderation observation settings changed"}
			}
			started := time.Now()
			index, pool := pools.beginAttempt(set, started, kind)
			if pool == nil {
				if failure == nil {
					failure = &moderationFetchFailure{class: "no_usable_key", message: "no moderation API key available"}
				}
				break
			}
			response, result := set.attempt(budget, send, request, index, started)
			if err := ctx.Err(); err != nil {
				pools.finishPausedAttempt(pool, index, kind)
				return jsplugin.FetchResponse{}, err
			}
			if moderationCheckPaused(ctx) {
				pools.finishPausedAttempt(pool, index, kind)
				return jsplugin.FetchResponse{}, context.Canceled
			}
			pools.record(set, pool, index, started, response.Status, result, kind)
			if result == "ok" {
				return response, nil
			}
			classified := &moderationFetchFailure{class: result, status: response.Status, message: "moderation API " + result}
			failure = classified
			if result == "configuration_error" {
				break
			}
			if result == "http_error" {
				classified.message = fmt.Sprintf("moderation API returned HTTP %d", response.Status)
				if response.Status == http.StatusBadRequest {
					break
				}
			}
			if attempt+1 < set.attempts {
				select {
				case <-budget.Done():
					if err := ctx.Err(); err != nil {
						return jsplugin.FetchResponse{}, err
					}
					return jsplugin.FetchResponse{}, &moderationFetchFailure{class: "timeout", message: "moderation API exhausted its time budget"}
				case <-time.After(time.Duration(attempt+1) * 100 * time.Millisecond):
				}
			}
		}
		return jsplugin.FetchResponse{}, failure
	}
}

func (set *moderationKeySet) responseOutcome(requestBody string, response jsplugin.FetchResponse, err error) string {
	var failure *moderationFetchFailure
	if errors.As(err, &failure) {
		return failure.class
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	if err != nil {
		return "transport_error"
	}
	if response.Status < 200 || response.Status >= 300 {
		return "http_error"
	}
	if len(response.Body) > jsplugin.MaxFetchBodyBytes {
		return "invalid_response"
	}
	if set.engine == "typesafe" {
		var input struct{ Questions map[string]json.RawMessage }
		var output struct {
			Model   string
			Answers map[string]struct {
				Type string
				Noul *float64
			}
		}
		if common.UnmarshalJsonStr(requestBody, &input) != nil || len(input.Questions) == 0 || common.Unmarshal(response.Body, &output) != nil || strings.TrimSpace(output.Model) == "" {
			return "invalid_response"
		}
		for category := range input.Questions {
			answer := output.Answers[category]
			if answer.Type != "noul" || answer.Noul == nil || *answer.Noul < 0 || *answer.Noul > 1 {
				return "invalid_response"
			}
		}
		return "ok"
	}
	var output struct {
		Model   string `json:"model"`
		Results []*struct {
			Flagged        bool
			CategoryScores map[string]float64 `json:"category_scores"`
		}
	}
	if common.Unmarshal(response.Body, &output) != nil || len(output.Results) == 0 {
		return "invalid_response"
	}
	results := output.Results
	if set.firstOpenAIResult {
		results = results[:1]
	}
	for _, result := range results {
		if result == nil {
			return "invalid_response"
		}
		for _, score := range result.CategoryScores {
			if score < 0 || score > 1 {
				return "invalid_response"
			}
		}
	}
	return "ok"
}

func ModerationKeyHealth(config json.RawMessage) (string, []ModerationKeyStatus) {
	return liveModerationKeyPools.status(config, true)
}

func ModerationDryRunKeys(ctx context.Context, config json.RawMessage) []ModerationKeyStatus {
	pools, ok := ctx.Value(isolatedModerationPoolsKey{}).(*moderationKeyPools)
	if !ok {
		return nil
	}
	_, keys := pools.status(config, false)
	return keys
}

func (pools *moderationKeyPools) status(config json.RawMessage, includeTraffic bool) (string, []ModerationKeyStatus) {
	set := moderationKeys(config)
	if set == nil {
		return "", nil
	}
	return set.engine, pools.keyStatuses(set, includeTraffic)
}

func (pools *moderationKeyPools) keyStatuses(set *moderationKeySet, includeTraffic bool) []ModerationKeyStatus {
	proxyReady := set.proxyCurrent()
	pools.mu.Lock()
	defer pools.mu.Unlock()
	states := make([]ModerationKeyStatus, len(set.keys))
	for index, key := range set.keys {
		if state := pools.states[set.keyIdentity(key)]; state != nil {
			states[index] = state.ModerationKeyStatus
			if includeTraffic {
				states[index].Traffic = state.trafficSnapshot()
			}
		} else if includeTraffic {
			states[index].Traffic = &ModerationKeyTraffic{}
		}
		states[index].Slot = index + 1
		states[index].Anonymous = key == ""
		if !proxyReady {
			states[index].Result = "configuration_error"
		} else if states[index].Result == "" {
			states[index].Result = "not_checked"
		}
	}
	return states
}
