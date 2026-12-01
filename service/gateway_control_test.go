package service

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/model"
	"github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRelayErrorHandlerTrustedGatewayControlAndSpoofProtection(t *testing.T) {
	makeResp := func() *http.Response {
		h := make(http.Header)
		h.Set(HeaderShouldRetry, "false")
		h.Set(HeaderRefusalOrigin, RefusalOriginUpstreamBare429)
		return &http.Response{
			StatusCode: http.StatusTooManyRequests,
			Header:     h,
			Body:       io.NopCloser(strings.NewReader(`{"error":{"code":429,"message":"Resource has been exhausted","status":"RESOURCE_EXHAUSTED"}}`)),
		}
	}

	prevAutoDisable := common.AutomaticDisableChannelEnabled
	common.AutomaticDisableChannelEnabled = true
	t.Cleanup(func() { common.AutomaticDisableChannelEnabled = prevAutoDisable })

	untrustedErr := RelayErrorHandlerForChannel(context.Background(), makeResp(), false, false)
	require.NotNil(t, untrustedErr)
	assert.Empty(t, untrustedErr.RefusalOrigin(), "untrusted channel must ignore spoofed refusal origin header")
	assert.False(t, untrustedErr.SuppressesHealthPenalty())

	trustedErr := RelayErrorHandlerForChannel(context.Background(), makeResp(), false, true)
	require.NotNil(t, trustedErr)
	assert.Equal(t, RefusalOriginUpstreamBare429, trustedErr.RefusalOrigin())
	assert.True(t, trustedErr.SuppressesHealthPenalty())
	assert.False(t, ShouldDisableChannel(trustedErr), "trusted bare 429 must never trigger channel disable")
	assert.Equal(t, "stop", DecideRelayRetry(nil, trustedErr, 2).Action)
}

func TestUserPoolBare429CircuitBreakerThresholdIsolationAndNoSelfExcitation(t *testing.T) {
	mr, err := miniredis.Run()
	require.NoError(t, err)
	defer mr.Close()
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer client.Close()

	prevRDB, prevRedis := common.RDB, common.RedisEnabled
	common.RDB, common.RedisEnabled = client, true
	SetBare429CircuitBreakerGlobalDisabled(false)
	t.Cleanup(func() {
		common.RDB, common.RedisEnabled = prevRDB, prevRedis
	})

	setting := `{"pool_id":"agy-rs","trusted_gateway_control":true,"bare_429_circuit_breaker_enabled":true}`
	ch := &model.Channel{Id: 44, Type: constant.ChannelTypeGemini, Setting: &setting}

	ctx := context.Background()
	for i := 0; i < 19; i++ {
		assert.False(t, RecordUserPoolBare429Outcome(ctx, 241, ch, true))
	}
	blocked, _ := CheckUserPoolBare429Breaker(ctx, 241, ch)
	assert.False(t, blocked, "must not trip before 20 bare 429s")

	// 20th bare 429 out of 20 logical outbound requests (100% >= 50%) trips the breaker.
	assert.True(t, RecordUserPoolBare429Outcome(ctx, 241, ch, true))
	blocked, retryAfter := CheckUserPoolBare429Breaker(ctx, 241, ch)
	assert.True(t, blocked)
	assert.Greater(t, retryAfter, 0)

	// Cross-user isolation: another user in the same pool is completely unaffected.
	otherBlocked, _ := CheckUserPoolBare429Breaker(ctx, 999, ch)
	assert.False(t, otherBlocked)

	// Ratio threshold check: 20 bare 429 + 25 successes = 44.4% < 50% must not trip.
	for i := 0; i < 25; i++ {
		assert.False(t, RecordUserPoolBare429Outcome(ctx, 300, ch, false))
	}
	for i := 0; i < 20; i++ {
		assert.False(t, RecordUserPoolBare429Outcome(ctx, 300, ch, true))
	}
	ratioBlocked, _ := CheckUserPoolBare429Breaker(ctx, 300, ch)
	assert.False(t, ratioBlocked, "must not trip when bare-429 ratio is below 50%")

	// Kill switch disables breaker immediately.
	SetBare429CircuitBreakerGlobalDisabled(true)
	defer SetBare429CircuitBreakerGlobalDisabled(false)
	killBlocked, _ := CheckUserPoolBare429Breaker(ctx, 241, ch)
	assert.False(t, killBlocked)
}

func TestStripInboundGatewayControlHeaders(t *testing.T) {
	req, err := http.NewRequest(http.MethodPost, "http://example.com/v1beta/models/gemini:generateContent", nil)
	require.NoError(t, err)
	req.Header.Set(HeaderShouldRetry, "false")
	req.Header.Set(HeaderRefusalOrigin, RefusalOriginUpstreamBare429)
	req.Header.Set(HeaderTenantID, "spoofed-tenant")
	req.Header.Set("X-Custom", "keep")

	StripInboundGatewayControlHeaders(req)
	assert.Empty(t, req.Header.Get(HeaderShouldRetry))
	assert.Empty(t, req.Header.Get(HeaderRefusalOrigin))
	assert.Empty(t, req.Header.Get(HeaderTenantID))
	assert.Equal(t, "keep", req.Header.Get("X-Custom"))
}
