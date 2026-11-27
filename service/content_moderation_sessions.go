package service

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/pkg/jsplugin"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
	"github.com/go-redis/redis/v8"
	"github.com/tidwall/gjson"
)

const CyberSessionBlocked = "session_blocked_by_cyber_policy"
const maxCyberTranscriptItems = 1024
const MaxCyberTranscriptBytes = 512 << 10

var cyberSessionHeaders = []string{"Session-Id", "Session_Id", "Conversation_Id", "X-Session-Affinity", "X-Session-Id", "X-OpenCode-Session", "X-Conversation-Id"}
var cyberUserAgentProduct = regexp.MustCompile(`([A-Za-z0-9_.-]+)/[A-Za-z0-9_.-]+`)
var legacyCyberUserAgentProduct = regexp.MustCompile(`(?i)([a-z][a-z0-9_.-]*)/[a-z0-9_.-]+`)
var cyberUserAgentVersion = regexp.MustCompile(`\bv?\d+(?:\.\d+){1,3}\b`)
var cyberTranscriptExpiry = redis.NewScript(`
    redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[1])
    local expiry = tonumber(ARGV[2])
    for arg = 3, #ARGV do
        local previous = redis.call('ZSCORE', KEYS[1], ARGV[arg])
        if not previous or tonumber(previous) < expiry then
            redis.call('ZADD', KEYS[1], expiry, ARGV[arg])
        end
    end
    local latest = redis.call('ZREVRANGE', KEYS[1], 0, 0, 'WITHSCORES')
    if latest[2] then
        redis.call('PEXPIREAT', KEYS[1], string.format('%.0f', tonumber(latest[2])))
    end
    return 1
`)

type ModerationCyberSession struct {
	prefix, scope, legacyScope, explicit string
	connection                           string
	ttl                                  time.Duration
}

type cyberConnectionScopeKey struct{}

func WithCyberConnectionScope(ctx context.Context, connectionID string) context.Context {
	return context.WithValue(ctx, cyberConnectionScopeKey{}, connectionID)
}

func NewModerationCyberSession(ctx context.Context, instance *request_plugin_setting.Instance, request ModerationAuditRequest, format types.RelayFormat, headers http.Header, ip string, input ModerationCyberInput) ModerationCyberSession {
	if instance.Plugin != "content-moderation" || !moderationCyberSessionAvailable(request) {
		return ModerationCyberSession{}
	}
	switch format {
	case types.RelayFormatOpenAI, types.RelayFormatOpenAIResponses, types.RelayFormatOpenAIResponsesCompaction, types.RelayFormatClaude:
	default:
		return ModerationCyberSession{}
	}
	config := gjson.ParseBytes(instance.Config)
	if !config.Get("auditCyberSessionBlock").Bool() || config.Get("auditCyberPolicy").Type == gjson.False ||
		!jsplugin.ModerationModelInScope(config.Get("auditModelFilter").Str, config.Get("auditModelNames").Str, request.Model) {
		return ModerationCyberSession{}
	}
	for _, user := range config.Get("auditOnlyRecordUsers").Array() {
		if user.Get("userId").Int() == int64(request.UserID) {
			return ModerationCyberSession{}
		}
	}
	seconds := config.Get("auditCyberSessionTTL").Int()
	if seconds <= 0 {
		seconds = model.DefaultCyberSessionTTLSeconds
	}
	namespace := common.GenerateHMAC("moderation/cyber-session/v1\x00" + instance.ID + "\x00" + strconv.Itoa(request.Token.ID))
	policy := newModerationCyberSession(namespace, headers, ip, input)
	if connection, _ := ctx.Value(cyberConnectionScopeKey{}).(string); connection != "" {
		policy.connection = policy.prefix + "connection:" + common.GenerateHMAC(namespace+"\x00"+connection)
	}
	policy.ttl = time.Duration(min(seconds, 86400*7)) * time.Second
	return policy
}

func NewSiteModerationCyberSession(request ModerationAuditRequest, headers http.Header, ip string, input ModerationCyberInput) ModerationCyberSession {
	if !moderationCyberSessionAvailable(request) {
		return ModerationCyberSession{}
	}
	namespace := common.GenerateHMAC("moderation/cyber-session/site/v1\x00" + strconv.Itoa(request.Token.ID))
	return newModerationCyberSession(namespace, headers, ip, input)
}

func moderationCyberSessionAvailable(request ModerationAuditRequest) bool {
	return common.ModerationRedisClient() != nil && len(common.CryptoSecret) >= 16 && request.Token != nil && request.Token.ID > 0 && !request.SiteLogOnly()
}

func newModerationCyberSession(namespace string, headers http.Header, ip string, input ModerationCyberInput) ModerationCyberSession {
	policy := ModerationCyberSession{prefix: "new-api:cyber-session:{" + namespace + "}:"}
	for _, header := range cyberSessionHeaders {
		if value := strings.TrimSpace(headers.Get(header)); value != "" && len(value) <= 1024 {
			policy.explicit = policy.prefix + "explicit:" + common.GenerateHMAC(namespace+"\x00"+value)
			break
		}
	}
	if policy.explicit == "" {
		if value := strings.TrimSpace(input.promptCacheKey()); value != "" && len(value) <= 1024 {
			policy.explicit = policy.prefix + "explicit:" + common.GenerateHMAC(namespace+"\x00"+value)
		}
	}
	rawAgent := strings.TrimSpace(headers.Get("User-Agent"))
	lowerAgent := strings.ToLower(rawAgent)
	normalizedAgent := cyberUserAgentProducts(rawAgent, cyberUserAgentProduct)
	if normalizedAgent == "" {
		normalizedAgent = strings.Join(strings.Fields(cyberUserAgentVersion.ReplaceAllString(lowerAgent, "")), " ")
	}
	normalizedIP := strings.TrimSpace(ip)
	policy.scope = policy.prefix + "scope:" + common.GenerateHMAC(namespace+"\x00"+normalizedIP+"\x00"+normalizedAgent)
	legacyAgent := cyberUserAgentProducts(lowerAgent, legacyCyberUserAgentProduct)
	if legacyAgent == "" {
		legacyAgent = lowerAgent
	}
	if legacyAgent != normalizedAgent || normalizedIP != ip {
		policy.legacyScope = policy.prefix + "scope:" + common.GenerateHMAC(namespace+"\x00"+ip+"\x00"+legacyAgent)
	}
	return policy
}

func cyberUserAgentProducts(agent string, pattern *regexp.Regexp) string {
	var products []string
	for _, match := range pattern.FindAllStringSubmatch(agent, 32) {
		products = append(products, strings.ToLower(match[1]))
	}
	slices.Sort(products)
	return strings.Join(slices.Compact(products), " ")
}

func (policy ModerationCyberSession) Blocked(ctx context.Context, input ModerationCyberInput) bool {
	client := common.ModerationRedisClient()
	if policy.prefix == "" || client == nil {
		return false
	}
	read, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	var ids []string
	if policy.explicit != "" {
		ids = append(ids, policy.explicit)
	}
	if policy.connection != "" {
		ids = append(ids, policy.connection)
	}
	if len(ids) > 0 {
		found, err := client.Exists(read, ids...).Result()
		if err != nil {
			return false
		}
		if found > 0 {
			return true
		}
	}
	if len(input.body) == 0 && len(input.history.prefixes) == 0 {
		return false
	}
	var wanted, wideWanted [maxCyberTranscriptItems + 1]bool
	count, lastLength, wideCount, lastWideLength := 0, 0, 0, 0
	rangeBy := &redis.ZRangeBy{Min: strconv.FormatInt(time.Now().UnixMilli(), 10), Max: "+inf", Count: maxCyberTranscriptItems}
	var current, previous, wide *redis.StringSliceCmd
	_, _ = client.Pipelined(read, func(batch redis.Pipeliner) error {
		if len(input.body) > 0 {
			current = batch.ZRangeByScore(read, policy.scope, rangeBy)
			if policy.legacyScope != "" {
				previous = batch.ZRangeByScore(read, policy.legacyScope, rangeBy)
			}
		}
		if !input.incomplete || len(input.history.prefixes) > 0 {
			wide = batch.ZRangeByScore(read, policy.wideHistoryIndex(), rangeBy)
		}
		return nil
	})
	for _, query := range []*redis.StringSliceCmd{current, previous, wide} {
		if query == nil {
			continue
		}
		lengths, err := query.Result()
		if err != nil {
			continue
		}
		for _, field := range lengths {
			length, err := strconv.Atoi(field)
			if err != nil || length <= 0 || length > maxCyberTranscriptItems {
				continue
			}
			if query == wide {
				if !wideWanted[length] {
					wideWanted[length] = true
					wideCount++
					lastWideLength = max(lastWideLength, length)
				}
			} else if !wanted[length] {
				wanted[length] = true
				count++
				lastLength = max(lastLength, length)
			}
		}
	}
	if count > 0 && len(input.body) > 0 {
		keys := make([]string, 0, count)
		policy.walkTranscript(input.body, func(_ gjson.Result, length int, digest hash.Hash) bool {
			if wanted[length] {
				keys = append(keys, policy.prefix+"prefix:"+hex.EncodeToString(digest.Sum(nil)))
			}
			return length < lastLength && read.Err() == nil
		})
		if len(keys) > 0 {
			found, err := client.Exists(read, keys...).Result()
			if err != nil || found > 0 {
				return err == nil
			}
		}
	}
	if wideCount == 0 || read.Err() != nil {
		return false
	}
	history := input.history
	if !input.incomplete && len(input.body) > 0 {
		source := bytes.NewReader(input.body)
		instructions, transcript := cyberHistoryFields(readCyberJSONFields(read, source, int64(len(input.body))))
		if len(transcript.items) > lastWideLength {
			transcript.items = transcript.items[:lastWideLength]
			transcript.incomplete = true
		}
		history = summarizeCyberTranscript(read, source, instructions, transcript)
	}
	keys := make([]string, 0, wideCount)
	for index, digest := range history.prefixes {
		if wideWanted[index+1] {
			keys = append(keys, policy.widePrefixKey(digest[:]))
		}
	}
	if len(keys) == 0 {
		return false
	}
	found, err := client.Exists(read, keys...).Result()
	return err == nil && found > 0
}

func (policy ModerationCyberSession) widePrefixKey(digest []byte) string {
	return policy.prefix + "prefix-v2:" + common.GenerateHMAC("moderation/cyber-prefix/v2\x00"+policy.prefix+string(digest))
}

func (policy ModerationCyberSession) wideHistoryIndex() string {
	return policy.scope + ":v2"
}

func (policy ModerationCyberSession) Remember(ctx context.Context, input ModerationCyberInput) {
	policy.remember(ctx, input, policy.ttl)
}

func (policy ModerationCyberSession) RememberSite(ctx context.Context, input ModerationCyberInput, settings model.CyberSessionPolicy) {
	if !settings.Enabled || !settings.Valid() {
		return
	}
	policy.remember(ctx, input, time.Duration(settings.TTLSeconds)*time.Second)
}

func (policy ModerationCyberSession) remember(ctx context.Context, input ModerationCyberInput, ttl time.Duration) {
	client := common.ModerationRedisClient()
	if policy.prefix == "" || ttl <= 0 || client == nil {
		return
	}
	type prefix struct {
		key, indexedLength string
	}
	type prefixSet struct {
		index          string
		full, previous prefix
	}
	legacy := prefixSet{index: policy.scope}
	wide := prefixSet{index: policy.wideHistoryIndex()}
	history := input.history
	if !input.incomplete {
		modelOutput := false
		complete := policy.walkTranscript(input.body, func(item gjson.Result, length int, digest hash.Hash) bool {
			role := strings.ToLower(strings.TrimSpace(item.Get("role").Str))
			kind := strings.ToLower(strings.TrimSpace(item.Get("type").Str))
			userContent := false
			if role == "user" {
				content := item.Get("content")
				if content.IsArray() {
					content.ForEach(func(_, part gjson.Result) bool {
						userContent = !cyberToolResult(strings.ToLower(strings.TrimSpace(part.Get("type").Str)))
						return !userContent
					})
				} else {
					userContent = content.Exists()
				}
			}
			if cyberStartsUserTurn(role, kind, userContent) && modelOutput && legacy.full.key != "" {
				legacy.previous = legacy.full
			}
			modelOutput = modelOutput || cyberModelGenerated(role, kind)
			legacy.full = prefix{key: policy.prefix + "prefix:" + hex.EncodeToString(digest.Sum(nil)), indexedLength: strconv.Itoa(length)}
			return true
		})
		if !complete {
			legacy.full, legacy.previous = prefix{}, prefix{}
		}
		if legacy.full.key != "" {
			read, cancel := context.WithTimeout(context.WithoutCancel(ctx), 100*time.Millisecond)
			source := bytes.NewReader(input.body)
			instructions, transcript := cyberHistoryFields(readCyberJSONFields(read, source, int64(len(input.body))))
			history = summarizeCyberTranscript(read, source, instructions, transcript)
			cancel()
		}
	}
	if history.complete && len(history.prefixes) > 0 {
		length := len(history.prefixes)
		wide.full = prefix{key: policy.widePrefixKey(history.prefixes[length-1][:]), indexedLength: strconv.Itoa(length)}
		if earlier := history.priorUserTurn; earlier > 0 {
			wide.previous = prefix{key: policy.widePrefixKey(history.prefixes[earlier-1][:]), indexedLength: strconv.Itoa(earlier)}
		}
	}
	if policy.explicit == "" && policy.connection == "" && legacy.full.key == "" && wide.full.key == "" {
		return
	}
	write, cancel := context.WithTimeout(context.WithoutCancel(ctx), 120*time.Millisecond)
	defer cancel()
	now := time.Now()
	_, _ = client.TxPipelined(write, func(batch redis.Pipeliner) error {
		if policy.explicit != "" {
			batch.Set(write, policy.explicit, "1", ttl)
		}
		if policy.connection != "" {
			batch.Set(write, policy.connection, "1", ttl)
		}
		for _, entries := range []prefixSet{legacy, wide} {
			if entries.full.key == "" {
				continue
			}
			expiry := []any{now.UnixMilli(), now.Add(ttl).UnixMilli()}
			for _, item := range []prefix{entries.full, entries.previous} {
				if item.key == "" {
					continue
				}
				batch.Set(write, item.key, "1", ttl)
				expiry = append(expiry, item.indexedLength)
			}
			cyberTranscriptExpiry.Eval(write, batch, []string{entries.index}, expiry...)
		}
		return nil
	})
}

func cyberStartsUserTurn(role, kind string, hasUserContent bool) bool {
	if role == "user" {
		return hasUserContent
	}
	return kind == "input_text"
}

func cyberModelGenerated(role, kind string) bool {
	if role == "assistant" || role == "model" {
		return true
	}
	switch kind {
	case "output_text", "function_call", "tool_call", "custom_tool_call", "computer_call":
		return true
	}
	return false
}

func cyberToolResult(kind string) bool {
	switch kind {
	case "tool_result", "function_call_output", "custom_tool_call_output", "computer_call_output":
		return true
	}
	return false
}

func (policy ModerationCyberSession) walkTranscript(body []byte, visit func(gjson.Result, int, hash.Hash) bool) bool {
	if len(body) == 0 || len(body) > MaxCyberTranscriptBytes {
		return false
	}
	root := gjson.ParseBytes(body)
	digest := hmac.New(sha256.New, []byte(common.CryptoSecret))
	_, _ = io.WriteString(digest, policy.prefix)
	instructions := root.Get("instructions")
	if !instructions.Exists() {
		instructions = root.Get("system")
	}
	if instructions.Exists() && !writeCyberTranscriptItem(digest, instructions, 0) {
		return false
	}
	_, _ = io.WriteString(digest, "\x00transcript\x00")
	items := root.Get("messages")
	if !items.Exists() {
		items = root.Get("input")
	}
	length := 0
	complete := true
	feed := func(value gjson.Result) bool {
		if length >= maxCyberTranscriptItems || !writeCyberTranscriptItem(digest, value, 0) {
			complete = false
			return false
		}
		length++
		return visit(value, length, digest)
	}
	if items.IsArray() {
		items.ForEach(func(_, item gjson.Result) bool { return feed(item) })
	} else if items.Type == gjson.String && strings.TrimSpace(items.Str) != "" {
		feed(items)
	}
	return complete
}

func writeCyberTranscriptItem(digest hash.Hash, value gjson.Result, depth int) bool {
	if depth > 32 {
		return false
	}
	write := func(value string) {
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(len(value)))
		_, _ = digest.Write(size[:])
		_, _ = io.WriteString(digest, value)
	}
	switch {
	case value.IsObject():
		fields := make(map[string]gjson.Result)
		var keys []string
		duplicate := false
		value.ForEach(func(key, child gjson.Result) bool {
			if _, exists := fields[key.Str]; exists {
				duplicate = true
				return false
			}
			keys = append(keys, key.Str)
			fields[key.Str] = child
			return true
		})
		if duplicate {
			return false
		}
		slices.Sort(keys)
		_, _ = io.WriteString(digest, "{")
		for _, key := range keys {
			write(key)
			if !writeCyberTranscriptItem(digest, fields[key], depth+1) {
				return false
			}
		}
		_, _ = io.WriteString(digest, "}")
	case value.IsArray():
		_, _ = io.WriteString(digest, "[")
		complete := true
		value.ForEach(func(_, child gjson.Result) bool {
			complete = writeCyberTranscriptItem(digest, child, depth+1)
			return complete
		})
		if !complete {
			return false
		}
		_, _ = io.WriteString(digest, "]")
	case value.Type == gjson.String:
		_, _ = io.WriteString(digest, `"`)
		write(value.Str)
	default:
		_, _ = io.WriteString(digest, "=")
		write(value.Raw)
	}
	return true
}
