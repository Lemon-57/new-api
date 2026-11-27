package service

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/pkg/jsplugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSystemOneAuditProofIsBoundToTheRequest(t *testing.T) {
	const body = `{"model":"jev-latest","state":"fixture","questions":{"review":{"type":"noul"}}}`
	const bearer = "Bearer audit-fixture"
	for _, fixture := range []struct {
		name, method, path, authorization, body string
		age                                     time.Duration
		want                                    bool
	}{
		{"exact audit request", http.MethodPost, "/v1/systemone", bearer, body, 0, true},
		{"changed body", http.MethodPost, "/v1/systemone", bearer, body + " ", 0, false},
		{"another credential", http.MethodPost, "/v1/systemone", "Bearer client-fixture", body, 0, false},
		{"no credential", http.MethodPost, "/v1/systemone", "", body, 0, false},
		{"another route", http.MethodPost, "/v1/chat/completions", bearer, body, 0, false},
		{"not a submission", http.MethodGet, "/v1/systemone", bearer, body, 0, false},
		{"expired proof", http.MethodPost, "/v1/systemone", bearer, body, time.Minute, false},
		{"future proof", http.MethodPost, "/v1/systemone", bearer, body, -time.Minute, false},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			issuedAt := strconv.FormatInt(time.Now().Add(-fixture.age).Unix(), 10)
			proof := issuedAt + "." + systemOneAuditProof(issuedAt, bearer, sha256.Sum256([]byte(body)))
			request := httptest.NewRequest(fixture.method, fixture.path, strings.NewReader(fixture.body))
			request.Header.Set("Authorization", fixture.authorization)
			request.Header.Set(ModerationSystemOneProofHeader, proof)
			assert.Equal(t, fixture.want, ConsumeSystemOneAuditProof(request, []byte(fixture.body)))
			assert.Empty(t, request.Header.Get(ModerationSystemOneProofHeader))
		})
	}
}

func TestModerationPoolRotatesAndReplaysMedia(t *testing.T) {
	const endpoint = "https://openai.example.invalid/v1/moderations"
	const media = `{"input":[{"type":"image_url","image_url":{"url":"data:image/png;base64,fixture"}}]}`
	config := json.RawMessage(`{"url":"` + endpoint + `","apiKey":"fixture-primary","apiKeys":[{"key":"fixture-backup"}],"auditRetryCount":1}`)
	set := moderationKeys(config)
	require.NotNil(t, set)
	ctx := WithIsolatedModerationKeyPool(t.Context())
	var attempts []string
	fetch := set.wrap(func(_ context.Context, request jsplugin.FetchRequest) (jsplugin.FetchResponse, error) {
		raw, err := io.ReadAll(request.BodyStream)
		require.NoError(t, err)
		assert.Equal(t, media, string(raw))
		assert.Equal(t, int64(len(media)), request.BodySize)
		assert.NotContains(t, request.Headers, "authorization")
		attempts = append(attempts, request.Headers["Authorization"])
		if len(attempts) == 1 {
			return jsplugin.FetchResponse{Status: http.StatusTooManyRequests, Body: []byte("secret provider detail")}, nil
		}
		return jsplugin.FetchResponse{Status: http.StatusOK, Body: []byte(`{"results":[{"flagged":false}]}`)}, nil
	})
	request := jsplugin.FetchRequest{Method: http.MethodPost, URL: endpoint, Hook: "ingress", Body: `{"input":"[media:0]"}`, Headers: map[string]string{"authorization": "obsolete"},
		BodyStream: strings.NewReader(media), BodySize: int64(len(media)), ReplayBody: func() (io.Reader, int64, error) {
			return strings.NewReader(media), int64(len(media)), nil
		}}
	_, err := fetch(ctx, request)
	require.NoError(t, err)
	assert.Equal(t, []string{"Bearer fixture-primary", "Bearer fixture-backup"}, attempts)
	diagnostics := ModerationDryRunKeys(ctx, config)
	require.Len(t, diagnostics, 2)
	assert.EqualValues(t, 1, diagnostics[0].Calls)
	assert.EqualValues(t, 1, diagnostics[0].Errors)
	assert.Equal(t, http.StatusTooManyRequests, diagnostics[0].StatusCode)
	assert.NotNil(t, diagnostics[0].LatencyMS)
	assert.EqualValues(t, 1, diagnostics[1].Success)
	assert.Zero(t, diagnostics[1].Active)
	assert.NotNil(t, diagnostics[1].AvgLatencyMS)
	pools := ctx.Value(isolatedModerationPoolsKey{}).(*moderationKeyPools)
	states := pools.pools[set.id].keys
	assert.Equal(t, http.StatusTooManyRequests, states[0].StatusCode)
	assert.Equal(t, "ok", states[1].Result)
	index, pool := pools.beginAttempt(set, states[0].CheckedAt, moderationAttemptOther)
	require.NotNil(t, pool)
	assert.Equal(t, 1, index)
	index, pool = pools.beginAttempt(set, states[0].RetryAt, moderationAttemptOther)
	require.NotNil(t, pool)
	assert.Equal(t, 0, index)
	encoded, err := common.Marshal(diagnostics)
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), "fixture-")
	assert.NotContains(t, string(encoded), "secret provider detail")
	_, other := ModerationKeyHealth(json.RawMessage(`{"url":"` + endpoint + `","apiKey":"fixture-primary","apiKeys":[{"key":"fixture-backup"}]}`))
	require.Len(t, other, 2)
	assert.Equal(t, "not_checked", other[0].Result)
}

func TestModerationPoolSeparatesSynchronousBackgroundAndReplyLoad(t *testing.T) {
	const endpoint = "https://audit.example.invalid/v1/moderations"
	config := json.RawMessage(`{"url":"` + endpoint + `","apiKey":"fixture-key","auditRetryCount":0}`)
	set := moderationKeys(config)
	require.NotNil(t, set)
	ctx := WithIsolatedModerationKeyPool(t.Context())
	pools := ctx.Value(isolatedModerationPoolsKey{}).(*moderationKeyPools)
	started := make(chan struct{})
	blocking, release := context.WithCancel(ctx)
	defer release()
	const success = `{"results":[{"category_scores":{"violence":0.1}}]}`
	fetch := set.wrap(func(ctx context.Context, req jsplugin.FetchRequest) (jsplugin.FetchResponse, error) {
		switch gjson.Get(req.Body, "input").Str {
		case "first":
			close(started)
			select {
			case <-blocking.Done():
			case <-ctx.Done():
				return jsplugin.FetchResponse{}, ctx.Err()
			}
		case "background":
			return jsplugin.FetchResponse{Status: http.StatusBadRequest}, nil
		}
		return jsplugin.FetchResponse{Status: http.StatusOK, Body: []byte(success)}, nil
	})
	makeRequest := func(hook, input string) jsplugin.FetchRequest {
		return jsplugin.FetchRequest{Method: http.MethodPost, Hook: hook, URL: endpoint, Body: `{"input":"` + input + `"}`}
	}
	synchronous := &ModerationAudit{stage: "ingress"}
	done := make(chan error, 1)
	go func() {
		_, err := synchronous.fetchAndCapture(ctx, makeRequest("ingress", "first"), fetch)
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the synchronous attempt did not start")
	}
	_, running := pools.status(config, true)
	require.Len(t, running, 1)
	require.NotNil(t, running[0].Traffic)
	assert.Equal(t, ModerationKeyLoad{Active: 1}, running[0].Traffic.SynchronousIngress)
	assert.Zero(t, running[0].Traffic.Background)
	release()
	require.NoError(t, <-done)

	background := &ModerationAudit{stage: "ingress", observed: true}
	_, err := background.fetchAndCapture(ctx, makeRequest("ingress", "background"), fetch)
	require.ErrorContains(t, err, "HTTP 400")
	reply := &ModerationAudit{stage: jsplugin.ReplyHook, observed: true}
	_, err = reply.fetchAndCapture(ctx, makeRequest(jsplugin.ReplyHook, "reply"), fetch)
	require.NoError(t, err)
	_, err = fetch(ctx, makeRequest("ingress", "isolated editor"))
	require.NoError(t, err)
	_, completed := pools.status(config, true)
	require.Len(t, completed, 1)
	assert.EqualValues(t, 4, completed[0].Calls)
	assert.Zero(t, completed[0].Active)
	traffic := completed[0].Traffic
	require.NotNil(t, traffic)
	assert.EqualValues(t, 1, traffic.SynchronousIngress.Total)
	assert.EqualValues(t, 1, traffic.SynchronousIngress.Success)
	assert.Zero(t, traffic.SynchronousIngress.Active)
	assert.NotNil(t, traffic.SynchronousIngress.AvgLatencyMS)
	assert.EqualValues(t, 1, traffic.Background.Total)
	assert.EqualValues(t, 1, traffic.Background.Errors)
	assert.EqualValues(t, 1, traffic.Reply.Success)
	riskControl, pause := context.WithCancel(t.Context())
	t.Cleanup(pause)
	pausedContext, stop := WithModerationRiskControl(ctx, riskControl)
	t.Cleanup(stop)
	pausedFetcher := set.wrap(func(context.Context, jsplugin.FetchRequest) (jsplugin.FetchResponse, error) {
		pause()
		return jsplugin.FetchResponse{}, context.Canceled
	})
	_, err = synchronous.fetchAndCapture(pausedContext, makeRequest("ingress", "paused by operator"), pausedFetcher)
	require.ErrorIs(t, err, context.Canceled)
	_, afterPause := pools.status(config, true)
	require.Len(t, afterPause, 1)
	assert.Zero(t, afterPause[0].Active)
	assert.Equal(t, completed[0].Errors, afterPause[0].Errors)
	assert.Equal(t, completed[0].Result, afterPause[0].Result)
	assert.Equal(t, traffic, afterPause[0].Traffic)
	probe := pools.record(set, nil, 0, time.Now(), http.StatusUnauthorized, "http_error", moderationAttemptProbe)
	assert.Equal(t, traffic, probe.Traffic, "a probe changes health, not live load")
	assert.Equal(t, afterPause[0].Calls, probe.Calls)
	assert.False(t, probe.RetryAt.IsZero())
	draft := ModerationDryRunKeys(ctx, config)
	require.Len(t, draft, 1)
	assert.Nil(t, draft[0].Traffic, "isolated editor results do not show live load")
}

func TestModerationPoolPreservesCooldownAcrossKeyListEditsOnTheSameRoute(t *testing.T) {
	const endpoint = "https://moderation.example.invalid/v1/moderations"
	const cooling = "fixture-cooling-key"
	const ready = "fixture-ready-key"
	const added = "fixture-new-key"
	config := json.RawMessage(`{"url":"` + endpoint + `","apiKey":"` + cooling + `","apiKeys":[{"key":"` + ready + `"}],"auditRetryCount":0}`)
	appended, err := writeModerationProviderKeys(config, "openai", []string{cooling, added, ready})
	require.NoError(t, err)
	remaining, err := writeModerationProviderKeys(config, "openai", []string{ready, cooling})
	require.NoError(t, err)
	ctx := WithIsolatedModerationKeyPool(t.Context())
	var attempts []string
	send := func(_ context.Context, request jsplugin.FetchRequest) (jsplugin.FetchResponse, error) {
		credential := strings.TrimPrefix(request.Headers["Authorization"], "Bearer ")
		attempts = append(attempts, credential)
		if credential == cooling {
			return jsplugin.FetchResponse{Status: http.StatusUnauthorized}, nil
		}
		return jsplugin.FetchResponse{Status: http.StatusOK, Body: []byte(`{"results":[{"flagged":false}]}`)}, nil
	}
	request := jsplugin.FetchRequest{Method: http.MethodPost, URL: endpoint, Hook: "ingress", Body: `{"input":"fixture"}`}
	original := moderationKeys(config).wrap(send)
	_, err = original(ctx, request)
	require.ErrorContains(t, err, "HTTP 401")
	_, err = original(ctx, request)
	require.NoError(t, err)
	before := ModerationDryRunKeys(ctx, config)
	require.Len(t, before, 2)
	require.False(t, before[0].RetryAt.IsZero())

	_, err = moderationKeys(appended).wrap(send)(ctx, request)
	require.NoError(t, err, "adding a key must not retry the cooling primary")
	assert.Equal(t, []string{cooling, ready, added}, attempts)
	reordered := ModerationDryRunKeys(ctx, remaining)
	require.Len(t, reordered, 2)
	assert.Equal(t, 1, reordered[0].Slot)
	assert.Equal(t, before[1].Success, reordered[0].Success)
	assert.Equal(t, 2, reordered[1].Slot)
	assert.Equal(t, before[0].RetryAt, reordered[1].RetryAt)
	assert.Equal(t, before[0].Errors, reordered[1].Errors)
	moved := json.RawMessage(strings.Replace(string(appended), endpoint, "https://different-audit.example.invalid/v1/moderations", 1))
	assert.Nil(t, moderationKeys(moved), "a managed pool cannot authenticate to a different endpoint or fall back to anonymous")
	for _, route := range []json.RawMessage{
		json.RawMessage(`{"url":"https://other-moderation.example.invalid/v1/moderations","apiKey":"` + cooling + `"}`),
		json.RawMessage(`{"url":"` + endpoint + `","openAIProxy":"http://proxy.example.invalid:8080","apiKey":"` + cooling + `"}`),
		json.RawMessage(`{"engine":"typesafe","typeSafeUrl":"` + endpoint + `","typeSafeApiKey":"` + cooling + `"}`),
	} {
		statuses := ModerationDryRunKeys(ctx, route)
		require.Len(t, statuses, 1)
		assert.Equal(t, "not_checked", statuses[0].Result, "cooldown must not cross endpoints, proxies or engines")
	}
}

func TestModerationPoolBoundsFailureAndCredentialDestination(t *testing.T) {
	const endpoint = "https://typesafe.example.invalid/v1/systemone"
	set := moderationKeys(json.RawMessage(`{"engine":"typesafe","typeSafeUrl":"` + endpoint + `","typeSafeApiKey":"jev-fixture","apiKey":"other-engine","auditTimeoutMs":1000,"auditRetryCount":3,"auditTotalTimeoutMs":500}`))
	require.NotNil(t, set)
	ctx := WithIsolatedModerationKeyPool(t.Context())
	var attempts int
	fetch := set.wrap(func(ctx context.Context, request jsplugin.FetchRequest) (jsplugin.FetchResponse, error) {
		attempts++
		deadline, ok := ctx.Deadline()
		require.True(t, ok)
		assert.Equal(t, "Bearer jev-fixture", request.Headers["Authorization"])
		assert.LessOrEqual(t, time.Until(deadline), 500*time.Millisecond)
		return jsplugin.FetchResponse{Status: http.StatusBadRequest, Body: []byte("private error detail")}, nil
	})
	request := jsplugin.FetchRequest{Method: http.MethodPost, URL: endpoint + "/other", Hook: "ingress"}
	_, err := fetch(ctx, request)
	require.ErrorContains(t, err, "configured audit endpoint")
	assert.Zero(t, attempts)
	request.URL = endpoint
	_, err = fetch(ctx, request)
	require.ErrorContains(t, err, "HTTP 400")
	assert.NotContains(t, err.Error(), "private error detail")
	assert.Equal(t, 1, attempts)
	statuses := ModerationDryRunKeys(ctx, json.RawMessage(`{"engine":"typesafe","typeSafeUrl":"`+endpoint+`","typeSafeApiKey":"jev-fixture"}`))
	require.Len(t, statuses, 1)
	encoded, err := common.Marshal(statuses[0])
	require.NoError(t, err)
	assert.Equal(t, "0", gjson.GetBytes(encoded, "failure_count").Raw)
	assert.True(t, statuses[0].RetryAt.IsZero())
}

func TestModerationPoolRetriesMalformedScoreResponse(t *testing.T) {
	const endpoint = "https://moderation.example.invalid/v1/moderations"
	config := json.RawMessage(`{"url":"` + endpoint + `","apiKey":"fixture-first","apiKeys":[{"key":"fixture-second"}],"auditRetryCount":1}`)
	for _, scenario := range []struct{ name, malformed string }{
		{"score is not a number", `{"results":[{"category_scores":{"violence":"provider-private-detail"}}]}`},
		{"actual model is not a string", `{"model":{"id":"provider-private-detail"},"results":[{"flagged":false,"category_scores":{"violence":0.1}}]}`},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			keys := moderationKeys(config)
			require.NotNil(t, keys)
			ctx := WithIsolatedModerationKeyPool(t.Context())
			var attempts []string
			fetch := keys.wrap(func(_ context.Context, request jsplugin.FetchRequest) (jsplugin.FetchResponse, error) {
				attempts = append(attempts, request.Headers["Authorization"])
				body := scenario.malformed
				if len(attempts) > 1 {
					body = `{"model":"local-audit-fixture","results":[{"flagged":false,"category_scores":{"violence":0.1}}]}`
				}
				return jsplugin.FetchResponse{Status: http.StatusOK, Body: []byte(body)}, nil
			})
			response, err := fetch(ctx, jsplugin.FetchRequest{Method: http.MethodPost, URL: endpoint, Hook: "ingress"})
			require.NoError(t, err)
			assert.Equal(t, "local-audit-fixture", gjson.GetBytes(response.Body, "model").Str)
			assert.Equal(t, []string{"Bearer fixture-first", "Bearer fixture-second"}, attempts)
			statuses := ModerationDryRunKeys(ctx, config)
			require.Len(t, statuses, 2)
			assert.Equal(t, "invalid_response", statuses[0].Result)
			assert.Equal(t, http.StatusOK, statuses[0].StatusCode)
			assert.True(t, statuses[0].RetryAt.After(statuses[0].CheckedAt))
			assert.Equal(t, "ok", statuses[1].Result)
			encoded, err := common.Marshal(statuses)
			require.NoError(t, err)
			assert.EqualValues(t, 1, gjson.GetBytes(encoded, "0.failure_count").Int())
			assert.EqualValues(t, 1, gjson.GetBytes(encoded, "1.success_count").Int())
			assert.NotContains(t, string(encoded), "provider-private-detail")
		})
	}
}

func TestSavedModerationKeyProbeControlsLiveCooldownWithoutCountingAsTraffic(t *testing.T) {
	plugin, found := jsplugin.DefaultRegistry.GetIgnoringMasterSwitch("content-moderation")
	require.True(t, found)
	const firstKey = "fixture-probe-first"
	const secondKey = "fixture-probe-second"
	var firstAvailable atomic.Bool
	var firstCalls, secondCalls atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		assert.Equal(t, "/gateway/v1/moderations", request.URL.Path)
		switch request.Header.Get("Authorization") {
		case "Bearer " + firstKey:
			firstCalls.Add(1)
			if !firstAvailable.Load() {
				writer.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(writer, `{"error":"`+firstKey+`"}`)
				return
			}
		case "Bearer " + secondKey:
			secondCalls.Add(1)
		default:
			t.Error("the test dispatched a credential from another profile")
		}
		_, _ = io.WriteString(writer, `{"results":[{"category_scores":{"violence":0.1}}]}`)
	}))
	t.Cleanup(provider.Close)
	base := provider.URL + "/gateway"
	raw, err := common.Marshal(map[string]any{"baseUrl": base, "apiKey": firstKey, "apiKeys": []map[string]string{{"key": secondKey}},
		"typeSafeApiKey": "fixture-other-engine", "auditMode": "off", "auditSampleRate": 0, "auditKeywordMode": "keyword_only"})
	require.NoError(t, err)
	config, err := plugin.ValidateConfig(raw)
	require.NoError(t, err)
	first, err := ProbeSavedModerationKeys(t.Context(), plugin, config, "openai", 0)
	require.NoError(t, err)
	require.Len(t, first.Keys, 2)
	assert.Equal(t, "http_error", first.Keys[0].Result)
	assert.Equal(t, http.StatusUnauthorized, first.Keys[0].StatusCode)
	assert.False(t, first.Keys[0].RetryAt.IsZero())
	assert.Equal(t, "ok", first.Keys[1].Result)
	assert.Zero(t, first.Keys[1].Calls)
	assert.EqualValues(t, 1, firstCalls.Load())
	assert.EqualValues(t, 1, secondCalls.Load())
	failedAgain, err := ProbeSavedModerationKeys(t.Context(), plugin, config, "openai", 0)
	require.NoError(t, err)
	encoded, err := common.Marshal(failedAgain)
	require.NoError(t, err)
	assert.EqualValues(t, 2, gjson.GetBytes(encoded, "keys.0.failure_count").Int())
	assert.EqualValues(t, 2, gjson.GetBytes(encoded, "keys.1.success_count").Int())
	assert.Zero(t, failedAgain.Keys[0].Calls, "saved probes do not add live attempts")
	request := jsplugin.FetchRequest{Method: http.MethodPost, URL: base, Hook: "ingress", Body: `{"input":"test the live key cursor"}`}
	_, err = RequestPluginFetcher(plugin, config)(t.Context(), request)
	require.NoError(t, err)
	assert.EqualValues(t, 2, firstCalls.Load(), "live traffic respects the cooldown imposed by a saved probe")
	assert.EqualValues(t, 3, secondCalls.Load())

	firstAvailable.Store(true)
	recovered, err := ProbeSavedModerationKeys(t.Context(), plugin, config, "", 0)
	require.NoError(t, err)
	require.Len(t, recovered.Keys, 2)
	assert.Equal(t, "ok", recovered.Keys[0].Result)
	assert.True(t, recovered.Keys[0].RetryAt.IsZero())
	assert.EqualValues(t, 1, recovered.Keys[1].Calls)
	encoded, err = common.Marshal(recovered)
	require.NoError(t, err)
	assert.Zero(t, gjson.GetBytes(encoded, "keys.0.failure_count").Int())
	assert.EqualValues(t, 1, gjson.GetBytes(encoded, "keys.0.success_count").Int())
	_, err = RequestPluginFetcher(plugin, config)(t.Context(), request)
	require.NoError(t, err)
	assert.EqualValues(t, 4, firstCalls.Load(), "the recovered key rejoins the existing live cursor immediately")
	assert.EqualValues(t, 4, secondCalls.Load())
	_, live := ModerationKeyHealth(config)
	require.Len(t, live, 2)
	assert.EqualValues(t, 1, live[0].Calls)
	assert.EqualValues(t, 1, live[1].Calls)

	t.Run("the other saved engine can be probed without switching live traffic", func(t *testing.T) {
		var alternateCalls atomic.Int32
		alternate := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			alternateCalls.Add(1)
			assert.Equal(t, "Bearer fixture-other-engine", request.Header.Get("Authorization"))
			assert.Equal(t, "/v1/systemone", request.URL.Path)
			var body struct {
				State     string
				Questions map[string]json.RawMessage
			}
			assert.NoError(t, common.DecodeJson(request.Body, &body))
			assert.Equal(t, "hello", body.State)
			assert.Len(t, body.Questions, 13)
			writer.WriteHeader(http.StatusUnauthorized)
		}))
		t.Cleanup(alternate.Close)
		profile := map[string]json.RawMessage{}
		require.NoError(t, common.Unmarshal(config, &profile))
		encodedURL, err := common.Marshal(alternate.URL)
		require.NoError(t, err)
		profile["typeSafeBaseUrl"] = encodedURL
		both, err := common.Marshal(profile)
		require.NoError(t, err)
		result, err := ProbeSavedModerationKeys(t.Context(), plugin, both, "typesafe", 0)
		require.NoError(t, err)
		require.Len(t, result.Keys, 1)
		assert.Equal(t, "typesafe", result.Engine)
		assert.Equal(t, http.StatusUnauthorized, result.Keys[0].StatusCode)
		assert.EqualValues(t, 1, alternateCalls.Load())
		engine, active := ModerationKeyHealth(both)
		assert.Equal(t, "openai", engine)
		assert.Equal(t, live, active)
	})
}

func TestSavedModerationSampleUsesOneReadyKeyAndReportsTheActualVerdict(t *testing.T) {
	plugin, found := jsplugin.DefaultRegistry.GetIgnoringMasterSwitch("content-moderation")
	require.True(t, found)
	const firstKey = "sample-review-fixture-first"
	const secondKey = "sample-review-fixture-second"
	const picture = "data:image/png;base64,iVBORw0KGgo="
	var firstCalls, secondCalls atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		assert.Equal(t, "/v1/moderations", request.URL.Path)
		body, err := io.ReadAll(request.Body)
		assert.NoError(t, err)
		assert.Equal(t, "fixture-model", gjson.GetBytes(body, "model").Str)
		switch request.Header.Get("Authorization") {
		case "Bearer " + firstKey:
			firstCalls.Add(1)
			assert.Equal(t, "check this sample", gjson.GetBytes(body, "input").Str)
			writer.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(writer, `{"error":"fixture-provider-private-details"}`)
		case "Bearer " + secondKey:
			if secondCalls.Add(1) == 1 {
				assert.Equal(t, strings.Repeat("林", 12000), gjson.GetBytes(body, "input.0.text").Str)
				assert.Equal(t, picture, gjson.GetBytes(body, "input.1.image_url.url").Str)
			} else {
				assert.Equal(t, picture, gjson.GetBytes(body, "input.0.image_url.url").Str)
				assert.False(t, gjson.GetBytes(body, "input.1").Exists(), "an image-only probe must not send the hello template")
			}
			_, _ = io.WriteString(writer, `{"model":"actual-sample-model","results":[{"category_scores":{"harassment":0.97,"violence":0.8,"private-unknown-category":0.99}},{"category_scores":{"violence":1.5}}]}`)
		default:
			t.Error("the sample used an unexpected key")
		}
	}))
	t.Cleanup(provider.Close)
	config, err := common.Marshal(map[string]any{"baseUrl": provider.URL, "model": "fixture-model", "apiKey": firstKey,
		"apiKeys": []map[string]string{{"key": secondKey}}, "auditMode": "off", "auditSampleRate": 0,
		"images":           false,
		"openAIThresholds": []map[string]any{{"category": "violence", "threshold": 0.8}}})
	require.NoError(t, err)
	for _, images := range [][]string{{picture, picture}, {provider.URL + "/image.png"}, {"data:image/png;base64,@@"}} {
		_, err := RunSavedModerationSample(t.Context(), plugin, config, "openai", ModerationSample{Prompt: "valid text", Images: images})
		require.ErrorIs(t, err, ErrModerationSampleInput)
	}
	assert.Zero(t, firstCalls.Load())
	assert.Zero(t, secondCalls.Load())

	failed, err := RunSavedModerationSample(t.Context(), plugin, config, "openai", ModerationSample{Prompt: "  check\nthis   sample  "})
	require.NoError(t, err)
	assert.Equal(t, "http_error", failed.Status)
	assert.Nil(t, failed.Audit)
	require.NotNil(t, failed.Key)
	assert.Equal(t, 1, failed.Key.Slot)
	assert.False(t, failed.Key.RetryAt.IsZero())
	assert.Zero(t, secondCalls.Load(), "sample probes do not retry a different key")

	review, err := RunSavedModerationSample(t.Context(), plugin, config, "openai", ModerationSample{Prompt: strings.Repeat("林", 12001), Images: []string{picture}})
	require.NoError(t, err)
	require.NotNil(t, review.Key)
	assert.Equal(t, 2, review.Key.Slot)
	assert.Equal(t, "ok", review.Status)
	assert.True(t, review.InputTruncated)
	assert.Equal(t, 1, review.ImageCount)
	assert.Zero(t, review.SkippedImages)
	require.NotNil(t, review.Audit)
	assert.True(t, review.Audit.Flagged)
	assert.Equal(t, "actual-sample-model", review.Audit.ActualEngineModel)
	assert.Equal(t, "harassment", review.Audit.HighestCategory)
	assert.Equal(t, 0.97, review.Audit.CompositeScore)
	assert.Equal(t, []string{"violence"}, review.Audit.MatchedCategories)
	assert.Equal(t, map[string]float64{"harassment": 0.97, "violence": 0.8}, review.Audit.CategoryScores)
	assert.Equal(t, 0.8, review.Audit.Thresholds["violence"])
	assert.Zero(t, review.Key.Calls)
	imageOnly, err := RunSavedModerationSample(t.Context(), plugin, config, "openai", ModerationSample{Images: []string{picture}})
	require.NoError(t, err)
	require.NotNil(t, imageOnly.Audit)
	assert.EqualValues(t, 1, firstCalls.Load(), "subsequent samples continue to skip a cooled-down key")
	assert.EqualValues(t, 2, secondCalls.Load())
	encoded, err := common.Marshal([]ModerationSampleResult{failed, review})
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), firstKey)
	assert.NotContains(t, string(encoded), "fixture-provider-private-details")
	assert.NotContains(t, string(encoded), picture)

	t.Run("TypeSafe sends text only and reports an unavailable sole key", func(t *testing.T) {
		var received atomic.Int32
		scanner := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			received.Add(1)
			assert.Equal(t, "/v1/systemone", request.URL.Path)
			assert.Equal(t, "Bearer typesafe-sample-key", request.Header.Get("Authorization"))
			body, err := io.ReadAll(request.Body)
			assert.NoError(t, err)
			assert.Equal(t, "review the text", gjson.GetBytes(body, "state").Str)
			assert.Len(t, gjson.GetBytes(body, "questions").Map(), 13)
			assert.NotContains(t, string(body), picture)
			writer.WriteHeader(http.StatusTooManyRequests)
		}))
		t.Cleanup(scanner.Close)
		cfg, err := common.Marshal(map[string]any{"engine": "openai", "typeSafeBaseUrl": scanner.URL, "typeSafeApiKey": "typesafe-sample-key"})
		require.NoError(t, err)
		unchecked, err := RunSavedModerationSample(t.Context(), plugin, cfg, "typesafe", ModerationSample{Images: []string{picture}})
		require.NoError(t, err)
		assert.Equal(t, "no_auditable_text", unchecked.Status)
		assert.Equal(t, 1, unchecked.ImageCount)
		assert.Equal(t, 1, unchecked.SkippedImages)
		assert.Nil(t, unchecked.Audit)
		assert.Nil(t, unchecked.Key)
		assert.Zero(t, received.Load())
		sample := ModerationSample{Prompt: "review the text", Images: []string{picture}}
		result, err := RunSavedModerationSample(t.Context(), plugin, cfg, "typesafe", sample)
		require.NoError(t, err)
		assert.Equal(t, "http_error", result.Status)
		assert.Equal(t, 1, result.SkippedImages)
		assert.Equal(t, "content-audit-13-zh-v1", result.RulesVersion)
		result, err = RunSavedModerationSample(t.Context(), plugin, cfg, "typesafe", sample)
		require.NoError(t, err)
		assert.Equal(t, "no_usable_key", result.Status)
		assert.Nil(t, result.Key)
		assert.Nil(t, result.Audit)
		encoded, err := common.Marshal(result)
		require.NoError(t, err)
		status := gjson.GetBytes(encoded, "keys.0")
		require.True(t, status.Exists(), "the sample lists the cooling key without probing it again")
		assert.EqualValues(t, http.StatusTooManyRequests, status.Get("status_code").Int())
		assert.EqualValues(t, 1, status.Get("failure_count").Int())
		assert.NotEmpty(t, status.Get("retry_at").Str)
		assert.NotContains(t, string(encoded), "typesafe-sample-key")
		assert.EqualValues(t, 1, received.Load())
		effective, keySet, err := savedModerationProbeProfile(plugin, cfg, "typesafe")
		require.NoError(t, err)
		prepared, err := prepareModerationProbe(t.Context(), plugin, effective, keySet, "fixture")
		require.NoError(t, err)
		changed := strings.Replace(prepared.Body, "仅判断待审文本", "另一个规则版本", 1)
		require.NotEqual(t, prepared.Body, changed)
		assert.Empty(t, typeSafeRulesVersionOf(gjson.Get(changed, "questions")), "different rules must not claim the comparator version")
	})
}

func TestModerationBaseURLsUseOnlyTheActiveEngineAndRequireAKey(t *testing.T) {
	plugin, found := jsplugin.DefaultRegistry.Generation().Get("content-moderation")
	require.True(t, found)
	for _, fixture := range []struct {
		engine, baseField, overrideField, keyField, suffix, anonymousField string
	}{
		{"openai", "baseUrl", "url", "apiKey", "/v1/moderations", "openAIAllowAnonymous"},
		{"typesafe", "typeSafeBaseUrl", "typeSafeUrl", "typeSafeApiKey", "/v1/systemone", "typeSafeAllowAnonymous"},
	} {
		t.Run(fixture.engine, func(t *testing.T) {
			var activeCalls, inactiveCalls atomic.Int32
			inactive := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				inactiveCalls.Add(1)
				writer.WriteHeader(http.StatusBadGateway)
			}))
			t.Cleanup(inactive.Close)
			active := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				activeCalls.Add(1)
				assert.Equal(t, http.MethodPost, request.Method)
				if request.URL.Path == "/custom-review" {
					assert.Empty(t, request.Header.Get("Authorization"), "a legacy local override can be anonymous")
				} else {
					assert.Equal(t, "/policy"+fixture.suffix, request.URL.Path)
					assert.Equal(t, "Bearer active-review-fixture", request.Header.Get("Authorization"))
				}
				if fixture.engine == "typesafe" {
					var payload struct {
						State     string
						Questions map[string]json.RawMessage
					}
					assert.NoError(t, common.DecodeJson(request.Body, &payload))
					assert.Equal(t, "test the configured policy", payload.State)
					assert.Len(t, payload.Questions, 13)
					answers := make(map[string]map[string]any, len(payload.Questions))
					for category := range payload.Questions {
						answers[category] = map[string]any{"type": "noul", "noul": 0.1}
					}
					response, err := common.Marshal(map[string]any{"model": "jev-fixture", "answers": answers})
					assert.NoError(t, err)
					_, _ = writer.Write(response)
					return
				}
				_, _ = io.WriteString(writer, `{"results":[{"category_scores":{"violence":0.1}}]}`)
			}))
			t.Cleanup(active.Close)
			config := map[string]any{"engine": fixture.engine, "baseUrl": inactive.URL, "typeSafeBaseUrl": inactive.URL,
				"apiKey": "inactive-key-fixture", "typeSafeApiKey": "inactive-key-fixture", "auditRetryCount": 0}
			config[fixture.baseField], config[fixture.keyField] = active.URL+"/unused//../policy/", "active-review-fixture"
			transform := func(isolated bool) jsplugin.TransformResult {
				raw, err := common.Marshal(config)
				require.NoError(t, err)
				normalized, err := plugin.ValidateConfig(raw)
				require.NoError(t, err)
				ctx := t.Context()
				if isolated {
					ctx = WithIsolatedModerationKeyPool(ctx)
				}
				ctx = jsplugin.WithFetcher(ctx, RequestPluginFetcher(plugin, normalized))
				result, err := plugin.CallTransform(ctx, jsplugin.TransformContext{Stage: "ingress", Format: "openai", Path: "/v1/chat/completions", Config: normalized},
					jsplugin.TransformRequest{Body: []byte(`{"messages":[{"role":"user","content":"test the configured policy"}]}`)})
				require.NoError(t, err)
				return result
			}
			assert.Equal(t, jsplugin.TransformResult{Action: "continue"}, transform(true))
			assert.EqualValues(t, 1, activeCalls.Load())
			delete(config, fixture.keyField)
			assert.Equal(t, "continue", transform(true).Action)
			assert.EqualValues(t, 1, activeCalls.Load(), "the unconfigured Base URL does not receive the request")
			config[fixture.overrideField] = active.URL + "/custom-review"
			assert.Equal(t, "continue", transform(true).Action)
			assert.EqualValues(t, 1, activeCalls.Load(), "a draft alone cannot use the legacy anonymous fallback")
			assert.Equal(t, jsplugin.TransformResult{Action: "continue"}, transform(false))
			assert.EqualValues(t, 2, activeCalls.Load())
			config[fixture.anonymousField] = true
			assert.Equal(t, jsplugin.TransformResult{Action: "continue"}, transform(true))
			assert.EqualValues(t, 3, activeCalls.Load(), "explicit opt-in sends no Authorization header")
			withOptIn, err := common.Marshal(config)
			require.NoError(t, err)
			cleared, err := writeModerationProviderKeys(withOptIn, fixture.engine, nil)
			require.NoError(t, err)
			_, err = RequestPluginFetcher(plugin, cleared)(t.Context(), jsplugin.FetchRequest{
				Hook: "ingress", Method: http.MethodPost, URL: active.URL + "/custom-review",
				Headers: map[string]string{"Authorization": "Bearer incoming-fixture"},
			})
			require.ErrorContains(t, err, "no moderation API key available")
			assert.EqualValues(t, 3, activeCalls.Load(), "a cleared managed pool must not become anonymous")
			delete(config, fixture.anonymousField)
			delete(config, fixture.overrideField)
			config[fixture.keyField] = "active-review-fixture"
			raw, err := common.Marshal(config)
			require.NoError(t, err)
			normalized, err := plugin.ValidateConfig(raw)
			require.NoError(t, err)
			wrongDestination := jsplugin.FetchRequest{Method: http.MethodPost, URL: inactive.URL, Hook: "ingress"}
			_, err = RequestPluginFetcher(plugin, normalized)(t.Context(), wrongDestination)
			require.ErrorContains(t, err, "configured audit endpoint")

			config[fixture.baseField] = active.URL + "?sample=1"
			raw, err = common.Marshal(config)
			require.NoError(t, err)
			_, err = plugin.ValidateConfig(raw)
			require.Error(t, err, "a Base URL with a query must not save")
			_, err = RequestPluginFetcher(plugin, raw)(t.Context(), wrongDestination)
			require.ErrorContains(t, err, "invalid moderation endpoint")
			assert.EqualValues(t, 3, activeCalls.Load())
			assert.Zero(t, inactiveCalls.Load())
		})
	}
}

func TestModerationEngineProfileUsesOnlyItsConfiguredProxy(t *testing.T) {
	var directCalls atomic.Int32
	var proxyCalls atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directCalls.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(origin.Close)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyCalls.Add(1)
		assert.Equal(t, origin.URL+"/v1/systemone", r.URL.String())
		assert.Equal(t, "Bearer typesafe-fixture", r.Header.Get("Authorization"))
		_, _ = io.WriteString(w, `{"model":"jev-fixture","answers":{"violence":{"type":"noul","noul":0.1}}}`)
	}))
	t.Cleanup(proxy.Close)
	plugin, found := jsplugin.DefaultRegistry.Generation().Get("content-moderation")
	require.True(t, found)
	config := map[string]any{"engine": "typesafe", "typeSafeBaseUrl": origin.URL + "/", "typeSafeApiKey": "typesafe-fixture", "typeSafeProxy": proxy.URL,
		"apiKey": "other-engine", "openAIProxy": "http://127.0.0.1:0", "typeSafeTimeoutMs": 750, "typeSafeRetryCount": 0, "auditRetryCount": 3}
	raw, err := common.Marshal(config)
	require.NoError(t, err)
	validated, err := plugin.ValidateConfig(raw)
	require.NoError(t, err)
	request := jsplugin.FetchRequest{Method: http.MethodPost, URL: origin.URL + "/", Hook: "ingress",
		Body: `{"state":"fixture","questions":{"violence":{}}}`}
	response, err := RequestPluginFetcher(plugin, validated)(WithIsolatedModerationKeyPool(t.Context()), request)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, response.Status)
	assert.EqualValues(t, 1, proxyCalls.Load())
	assert.Zero(t, directCalls.Load())

	config["typeSafeProxy"] = "http://127.0.0.1:0"
	raw, err = common.Marshal(config)
	require.NoError(t, err)
	_, err = RequestPluginFetcher(plugin, raw)(WithIsolatedModerationKeyPool(t.Context()), request)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "typesafe-fixture")
	assert.EqualValues(t, 1, proxyCalls.Load())
	assert.Zero(t, directCalls.Load(), "an invalid configured proxy must not fall back to direct")
}

func TestModerationAttemptUsesConfiguredDeadlineThroughHook(t *testing.T) {
	plugin, found := jsplugin.DefaultRegistry.Generation().Get("content-moderation")
	require.True(t, found)
	for _, fixture := range []struct {
		name, config string
		budget       time.Duration
	}{
		{"thirty-second attempt", `{"apiKey":"fixture-deadline-key","openAITimeoutMs":30000,"openAIRetryCount":0}`, 30 * time.Second},
		{"shorter total budget", `{"apiKey":"fixture-deadline-key","openAITimeoutMs":30000,"auditTotalTimeoutMs":9000}`, 9 * time.Second},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			validated, err := plugin.ValidateConfig([]byte(fixture.config))
			require.NoError(t, err)
			keys := moderationKeys(validated)
			require.NotNil(t, keys)
			var deadline time.Time
			fetch := keys.wrap(func(ctx context.Context, _ jsplugin.FetchRequest) (jsplugin.FetchResponse, error) {
				deadline, _ = ctx.Deadline()
				return jsplugin.FetchResponse{Status: http.StatusOK, Body: []byte(`{"results":[{"category_scores":{"violence":0.1}}]}`)}, nil
			})
			ctx := jsplugin.WithFetcher(WithIsolatedModerationKeyPool(t.Context()), fetch)
			started := time.Now()
			result, err := plugin.CallTransform(ctx, jsplugin.TransformContext{Stage: "ingress", Format: "openai", Path: "/v1/chat/completions", Config: validated},
				jsplugin.TransformRequest{Body: []byte(`{"messages":[{"role":"user","content":"Test audit budget"}]}`)})
			require.NoError(t, err)
			assert.Equal(t, "continue", result.Action)
			assert.Empty(t, result.Notice)
			assert.False(t, deadline.Before(started.Add(fixture.budget)))
			assert.False(t, deadline.After(time.Now().Add(fixture.budget)))
		})
	}
}

func TestModerationRetryBudgetAndParentCancellation(t *testing.T) {
	for _, fixture := range []struct {
		name, config string
		attempts     int
		timeBudget   time.Duration
		parentBudget time.Duration
		status       int
		cancel       bool
	}{
		{"three independent attempts", `{"baseUrl":"https://audit.example.test","apiKey":"fixture"}`, 3, 9300 * time.Millisecond, 0, 0, false},
		{"six independent attempts", `{"baseUrl":"https://audit.example.test","apiKey":"fixture","auditTimeoutMs":30000,"auditRetryCount":5}`, 6, 181500 * time.Millisecond, 0, 0, false},
		{"explicit cap remains in effect", `{"baseUrl":"https://audit.example.test","apiKey":"fixture","auditTotalTimeoutMs":9000}`, 3, 9 * time.Second, 0, 0, false},
		{"worker parent deadline wins", `{"baseUrl":"https://audit.example.test","apiKey":"fixture","auditTimeoutMs":30000,"auditRetryCount":5}`, 2, 40 * time.Second, 40 * time.Second, 0, false},
		{"bad request is terminal", `{"baseUrl":"https://audit.example.test","apiKey":"fixture","auditRetryCount":5}`, 1, 0, 0, http.StatusBadRequest, false},
		{"client cancellation releases its slot", `{"baseUrl":"https://audit.example.test","apiKey":"fixture","auditRetryCount":5}`, 1, 0, 0, 0, true},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				set := moderationKeys([]byte(fixture.config))
				require.NotNil(t, set)
				ctx, cancel := context.WithCancel(WithIsolatedModerationKeyPool(t.Context()))
				defer cancel()
				if fixture.parentBudget > 0 {
					var stop context.CancelFunc
					ctx, stop = context.WithTimeout(ctx, fixture.parentBudget)
					defer stop()
				}
				calls := 0
				started := time.Now()
				_, err := set.wrap(func(attempt context.Context, _ jsplugin.FetchRequest) (jsplugin.FetchResponse, error) {
					calls++
					if fixture.status != 0 {
						return jsplugin.FetchResponse{Status: fixture.status}, nil
					}
					if fixture.cancel {
						cancel()
					}
					<-attempt.Done()
					return jsplugin.FetchResponse{}, attempt.Err()
				})(ctx, jsplugin.FetchRequest{Hook: "ingress", Method: http.MethodPost, URL: set.address})
				require.Error(t, err)
				assert.Equal(t, fixture.attempts, calls)
				assert.Equal(t, fixture.timeBudget, time.Since(started))
				if fixture.cancel {
					assert.ErrorIs(t, err, context.Canceled)
				}
				pools := ctx.Value(isolatedModerationPoolsKey{}).(*moderationKeyPools)
				status := pools.keyStatuses(set, true)
				require.Len(t, status, 1)
				assert.Zero(t, status[0].Active)
			})
		})
	}
}
