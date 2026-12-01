package service

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/logger"
	"github.com/QuantumNous/new-api/model"
	kitdto "github.com/QuantumNous/new-api/relaykit/dto"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
)

const (
	HeaderShouldRetry   = "X-Should-Retry"
	HeaderRefusalOrigin = "X-Cpr-Refusal-Origin"
	HeaderTenantID      = "X-Cpr-Tenant-Id"

	RefusalOriginUpstreamBare429 = "upstream_bare_429"
	RefusalOriginLocalGuard      = "local_guard"
)

const (
	bare429WindowSeconds   = 600
	bare429BlockSeconds    = 600
	bare429MinCount        = 20
	bare429MinRatioPercent = 50
)

var (
	bare429GlobalDisabledMu sync.RWMutex
	bare429GlobalDisabled   bool
)

func SetBare429CircuitBreakerGlobalDisabled(disabled bool) {
	bare429GlobalDisabledMu.Lock()
	defer bare429GlobalDisabledMu.Unlock()
	bare429GlobalDisabled = disabled
}

func IsBare429CircuitBreakerGloballyDisabled() bool {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("NEWAPI_BARE_429_BREAKER_DISABLED")), "true") ||
		strings.TrimSpace(os.Getenv("NEWAPI_BARE_429_BREAKER_DISABLED")) == "1" {
		return true
	}
	bare429GlobalDisabledMu.RLock()
	defer bare429GlobalDisabledMu.RUnlock()
	return bare429GlobalDisabled
}

func StripInboundGatewayControlHeaders(req *http.Request) {
	if req == nil || req.Header == nil {
		return
	}
	req.Header.Del(HeaderShouldRetry)
	req.Header.Del(HeaderRefusalOrigin)
	req.Header.Del(HeaderTenantID)
}

func DeriveGatewayTenantID(userID int) string {
	if userID <= 0 {
		return ""
	}
	digest := common.GenerateHMAC(fmt.Sprintf("cpr-tenant-id/v1\x00%d", userID))
	if len(digest) > 32 {
		digest = digest[:32]
	}
	return "t_" + digest
}

func ApplyTrustedGatewayControlHeaders(ctx context.Context, resp *http.Response, apiErr *types.NewAPIError, trusted bool) {
	if !trusted || resp == nil || apiErr == nil {
		return
	}
	shouldRetryVal := strings.TrimSpace(resp.Header.Get(HeaderShouldRetry))
	origin := strings.ToLower(strings.TrimSpace(resp.Header.Get(HeaderRefusalOrigin)))

	if strings.EqualFold(shouldRetryVal, "false") {
		apiErr.SetSkipRetry(true)
		apiErr.SetSuppressHealthPenalty(true)
	}
	switch origin {
	case RefusalOriginUpstreamBare429, RefusalOriginLocalGuard:
		apiErr.SetRefusalOrigin(origin)
		apiErr.SetSkipRetry(true)
		apiErr.SetSuppressHealthPenalty(true)
		logger.LogDebug(ctx, "trusted gateway control header applied: origin=%s should_retry=%q status=%d", origin, shouldRetryVal, resp.StatusCode)
	}
}

func ChannelTrustedGatewayControl(c *gin.Context) bool {
	if c == nil {
		return false
	}
	setting, ok := common.GetContextKeyType[kitdto.ChannelSettings](c, constant.ContextKeyChannelSetting)
	return ok && setting.TrustedGatewayControl
}

var bare429BreakerRecordScript = redis.NewScript(`
local totalKey = KEYS[1]
local bareKey = KEYS[2]
local blockKey = KEYS[3]
local windowSec = tonumber(ARGV[1])
local blockSec = tonumber(ARGV[2])
local isBare = tonumber(ARGV[3])
local minCount = tonumber(ARGV[4])
local minRatioPct = tonumber(ARGV[5])

local total = redis.call("INCR", totalKey)
if total == 1 then
  redis.call("EXPIRE", totalKey, windowSec)
end

local bare = tonumber(redis.call("GET", bareKey) or "0")
if isBare == 1 then
  bare = redis.call("INCR", bareKey)
  if bare == 1 then
    redis.call("EXPIRE", bareKey, windowSec)
  end
end

local tripped = 0
if isBare == 1 and bare >= minCount and total > 0 and (bare * 100) >= (total * minRatioPct) then
  redis.call("SET", blockKey, "1", "EX", blockSec)
  tripped = 1
end
return {total, bare, tripped}
`)

func bare429RedisKeys(userID int, poolKey string) (totalKey, bareKey, blockKey string) {
	poolHash := common.GenerateHMAC("bare429-pool/v1\x00" + poolKey)
	if len(poolHash) > 24 {
		poolHash = poolHash[:24]
	}
	prefix := fmt.Sprintf("newapi:bare429:v1:u%d:p%s", userID, poolHash)
	return prefix + ":total", prefix + ":bare", prefix + ":block"
}

func EffectivePoolKeyForChannel(ch *model.Channel) string {
	if ch == nil {
		return ""
	}
	identity := model.ResolveChannelPoolIdentity(ch)
	if key := identity.PrimaryKey(); key != "" {
		return key
	}
	return fmt.Sprintf("ch:%d", ch.Id)
}

func CheckUserPoolBare429Breaker(ctx context.Context, userID int, ch *model.Channel) (blocked bool, retryAfterSec int) {
	if userID <= 0 || ch == nil || IsBare429CircuitBreakerGloballyDisabled() {
		return false, 0
	}
	if !ch.GetSetting().Bare429CircuitBreakerEnabled {
		return false, 0
	}
	if !common.RedisEnabled || common.RDB == nil {
		return false, 0
	}
	poolKey := EffectivePoolKeyForChannel(ch)
	_, _, blockKey := bare429RedisKeys(userID, poolKey)
	ttl, err := common.RDB.TTL(ctx, blockKey).Result()
	if err != nil {
		logger.LogWarn(ctx, "bare429 breaker redis check failed (fail-open): %v", err)
		return false, 0
	}
	if ttl > 0 {
		sec := int(ttl.Seconds())
		if sec < 1 {
			sec = 1
		}
		return true, sec
	}
	return false, 0
}

// RecordUserPoolBare429Outcome records one deduplicated logical outbound request
// for (user_id, pool_id). Local refusals (RS local_guard or New API local breaker)
// must NOT call this function so they never pollute numerator or denominator.
func RecordUserPoolBare429Outcome(ctx context.Context, userID int, ch *model.Channel, isUpstreamBare429 bool) (tripped bool) {
	if userID <= 0 || ch == nil || IsBare429CircuitBreakerGloballyDisabled() {
		return false
	}
	if !ch.GetSetting().Bare429CircuitBreakerEnabled {
		return false
	}
	if !common.RedisEnabled || common.RDB == nil {
		return false
	}
	poolKey := EffectivePoolKeyForChannel(ch)
	totalKey, bareKey, blockKey := bare429RedisKeys(userID, poolKey)
	bareFlag := 0
	if isUpstreamBare429 {
		bareFlag = 1
	}
	res, err := bare429BreakerRecordScript.Run(
		ctx,
		common.RDB,
		[]string{totalKey, bareKey, blockKey},
		bare429WindowSeconds,
		bare429BlockSeconds,
		bareFlag,
		bare429MinCount,
		bare429MinRatioPercent,
	).Result()
	if err != nil {
		logger.LogWarn(ctx, "bare429 breaker redis update failed (fail-open): %v", err)
		return false
	}
	values, ok := res.([]any)
	if !ok || len(values) < 3 {
		return false
	}
	trippedInt, _ := strconv.ParseInt(fmt.Sprint(values[2]), 10, 64)
	if trippedInt == 1 {
		logger.LogWarn(ctx, "bare429 circuit breaker tripped for user=%d pool=%s total=%v bare=%v", userID, poolKey, values[0], values[1])
		return true
	}
	return false
}

func NewBare429BreakerError(retryAfterSec int) *types.NewAPIError {
	if retryAfterSec <= 0 {
		retryAfterSec = bare429BlockSeconds
	}
	apiErr := types.NewErrorWithStatusCode(
		fmt.Errorf("too many repeated upstream refusals for this request pool; retry after %ds", retryAfterSec),
		types.ErrorCodeBadResponseStatusCode,
		http.StatusTooManyRequests,
		types.ErrOptionWithSkipRetry(),
	)
	apiErr.SetRefusalOrigin(RefusalOriginLocalGuard)
	apiErr.SetSuppressHealthPenalty(true)
	return apiErr
}
