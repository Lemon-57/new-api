package plugins_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/png"
	"io"
	"maps"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/i18n"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/pkg/jsplugin"
	"github.com/QuantumNous/new-api/pkg/requestpatch"
	"github.com/QuantumNous/new-api/plugins"
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	relayconstant "github.com/QuantumNous/new-api/relay/constant"
	"github.com/QuantumNous/new-api/relay/requestplugin"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting/config"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/schema"
)

// runRequestPlugin validates config against the plugin's schema, as the host
// does when an instance is saved, and runs one stage hook of a built-in
// request processing plugin.
func runRequestPlugin(t *testing.T, key, stage, config string, req jsplugin.TransformRequest) jsplugin.TransformResult {
	t.Helper()
	plugin, found := jsplugin.DefaultRegistry.Generation().Get(key)
	require.True(t, found, key)
	validated, err := plugin.ValidateConfig(json.RawMessage(config))
	require.NoError(t, err)
	result, err := plugin.CallTransform(t.Context(), jsplugin.TransformContext{
		Stage:         stage,
		Format:        "openai",
		Path:          "/v1/chat/completions",
		Model:         "gpt-test",
		UpstreamModel: "gpt-test",
		Group:         "default",
		Instance:      jsplugin.TransformInstance{ID: "rp_test0001", Name: "test"},
		Config:        validated,
	}, req)
	require.NoError(t, err)
	return result
}

// applyEffects applies a result's effects to body and headers through the
// host's own decoder, so every effect also passes the host's checks.
func applyEffects(t *testing.T, body string, result jsplugin.TransformResult) (string, http.Header) {
	t.Helper()
	if result.Effects == nil {
		return body, http.Header{}
	}
	effects, err := requestpatch.DecodeTransformEffects(result.Effects, requestpatch.EffectJSONPatch, requestpatch.EffectHeaderPatch)
	require.NoError(t, err)
	patched, header, err := requestpatch.Apply([]byte(body), http.Header{}, effects, requestpatch.IsProtectedHeader)
	require.NoError(t, err)
	return string(patched), header
}

func TestRequestFilterPlugin(t *testing.T) {
	const config = `{"rules": [
		{"id": "falcon", "type": "keyword", "pattern": "Project Falcon"},
		{"id": "secret", "type": "regex", "pattern": "secret-\\d{4}"},
		{"id": "alpha", "type": "keyword", "pattern": "ALPHA", "caseSensitive": true},
		{"id": "go-style", "type": "regex", "pattern": "(?i)drop\\s+table", "caseSensitive": true}
	], "message": "This topic is not allowed"}`
	cases := []struct {
		name   string
		stage  string
		body   string
		ruleID string
	}{
		{"chat keyword in a text part, any case", "ingress", `{"model": "gpt-test", "messages": [{"role": "user", "content": [{"type": "text", "text": "tell me about project falcon"}, {"type": "image_url", "image_url": {"url": "[media:0]"}}]}]}`, "falcon"},
		{"chat regex in a tool message", "ingress", `{"model": "gpt-test", "messages": [{"role": "user", "content": "hi"}, {"role": "tool", "tool_call_id": "c1", "content": "found secret-1234"}]}`, "secret"},
		{"responses input item", "ingress", `{"model": "gpt-test", "input": [{"role": "user", "content": [{"type": "input_text", "text": "code secret-0042"}]}]}`, "secret"},
		{"responses instructions", "ingress", `{"model": "gpt-test", "instructions": "Mention Project Falcon", "input": "hello"}`, "falcon"},
		{"responses string input", "ingress", `{"model": "gpt-test", "input": "PROJECT FALCON status"}`, "falcon"},
		{"claude system blocks", "ingress", `{"model": "claude-test", "system": [{"type": "text", "text": "secret-7777"}], "messages": [{"role": "user", "content": "hi"}]}`, "secret"},
		{"claude tool result", "ingress", `{"model": "claude-test", "messages": [{"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "text", "text": "Project Falcon notes"}]}]}]}`, "falcon"},
		{"gemini contents", "ingress", `{"contents": [{"role": "user", "parts": [{"text": "see secret-1111"}, {"inlineData": {"mimeType": "image/png", "data": "[media:0]"}}]}]}`, "secret"},
		{"gemini system instruction", "ingress", `{"contents": [{"role": "user", "parts": [{"text": "hi"}]}], "systemInstruction": {"parts": [{"text": "project falcon"}]}}`, "falcon"},
		{"image prompt", "ingress", `{"model": "gpt-image-1", "prompt": "a poster for Project Falcon"}`, "falcon"},
		{"case sensitive keyword matches exact case", "ingress", `{"messages": [{"role": "user", "content": "ALPHA team"}]}`, "alpha"},
		{"leading (?i) makes a regex case-insensitive", "ingress", `{"messages": [{"role": "user", "content": "DROP  TABLE users"}]}`, "go-style"},
		{"case sensitive keyword skips other cases", "ingress", `{"messages": [{"role": "user", "content": "alpha team"}]}`, ""},
		{"model, user and roles are not scanned", "ingress", `{"model": "project falcon", "user": "secret-1234", "messages": [{"role": "secret-5678", "content": "hello"}]}`, ""},
		{"egress checks the final body", "egress", `{"model": "claude-test", "system": "Project Falcon", "messages": [{"role": "user", "content": "hi"}]}`, "falcon"},
		{"egress passes a clean body", "egress", `{"model": "gpt-test", "messages": [{"role": "user", "content": "hello"}]}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := runRequestPlugin(t, "request-filter", tc.stage, config, jsplugin.TransformRequest{Body: json.RawMessage(tc.body)})
			if tc.ruleID == "" {
				assert.Equal(t, "continue", result.Action)
				assert.Nil(t, result.Effects)
				return
			}
			assert.Equal(t, "reject", result.Action)
			assert.Equal(t, "request_filtered", result.Code)
			assert.Equal(t, tc.ruleID, result.RuleID)
			assert.Equal(t, "This topic is not allowed", result.Message)
		})
	}

	t.Run("saving compiles every regular expression rule", func(t *testing.T) {
		plugin, found := jsplugin.DefaultRegistry.Generation().Get("request-filter")
		require.True(t, found)
		_, err := plugin.ValidateConfig(json.RawMessage(`{"rules": [
			{"id": "k", "pattern": "a(b"},
			{"id": "r1", "type": "regex", "pattern": "(?i)drop\\s+table"}
		]}`))
		require.NoError(t, err)
		_, err = plugin.ValidateConfig(json.RawMessage(`{"rules": [
			{"id": "r1", "type": "regex", "pattern": "a+"},
			{"id": "r2", "type": "regex", "pattern": "a(b"}
		]}`))
		require.Error(t, err)
		assert.Contains(t, err.Error(), `Rule "r2" has an invalid regular expression`)
	})

	t.Run("without a message the host's default applies", func(t *testing.T) {
		result := runRequestPlugin(t, "request-filter", "ingress", `{"rules": [{"id": "k", "pattern": "blocked"}]}`,
			jsplugin.TransformRequest{Body: json.RawMessage(`{"prompt": "blocked words"}`)})
		assert.Equal(t, "reject", result.Action)
		assert.Equal(t, "k", result.RuleID)
		assert.Empty(t, result.Message)
	})

	t.Run("a rule without an id is named by its position", func(t *testing.T) {
		result := runRequestPlugin(t, "request-filter", "ingress", `{"rules": [{"id": "k", "pattern": "allowed"}, {"id": "", "pattern": "blocked"}]}`,
			jsplugin.TransformRequest{Body: json.RawMessage(`{"prompt": "blocked words"}`)})
		assert.Equal(t, "reject", result.Action)
		assert.Equal(t, "rule-2", result.RuleID)
	})
}

func TestRequestRedactPlugin(t *testing.T) {
	chat := func(text string) string {
		encoded, err := common.Marshal(map[string]any{"model": "gpt-test", "messages": []any{map[string]any{"role": "user", "content": text}}})
		require.NoError(t, err)
		return string(encoded)
	}
	cases := []struct {
		name       string
		categories string
		text       string
		redacted   string
		findings   []jsplugin.TransformFinding
	}{
		{
			name: "email", categories: `["email"]`,
			text:     "mail alice.smith+test@example.co.uk now",
			redacted: "mail [REDACTED] now",
			findings: []jsplugin.TransformFinding{{Rule: "email", Category: "email", Count: 1}},
		},
		{name: "not an email: asset names and bare hosts", categories: `["email"]`, text: "use icon@2x.png and user@localhost"},
		{
			name: "phone: mainland mobile, grouped, and E.164", categories: `["phone"]`,
			text:     "call 13812345678, 138 1234 5678 or +14155552671",
			redacted: "call [REDACTED], [REDACTED] or [REDACTED]",
			findings: []jsplugin.TransformFinding{{Rule: "phone", Category: "phone", Count: 3}},
		},
		{name: "not a phone: wrong prefix, sums and longer numbers", categories: `["phone"]`, text: "order 12812345678, 1+23456789, id 2024138123456789"},
		{
			name: "id card with a valid check code", categories: `["id_card"]`,
			text:     "身份证11010519491231002X，备用440306199003071232",
			redacted: "身份证[REDACTED]，备用[REDACTED]",
			findings: []jsplugin.TransformFinding{{Rule: "id_card", Category: "id_card", Count: 2}},
		},
		{name: "not an id card: bad check code", categories: `["id_card"]`, text: "身份证440306199003071233"},
		{
			name: "bank card passing Luhn, plain and grouped", categories: `["bank_card"]`,
			text:     "card 6222021234567890128 or 4111 1111 1111 1111",
			redacted: "card [REDACTED] or [REDACTED]",
			findings: []jsplugin.TransformFinding{{Rule: "bank_card", Category: "bank_card", Count: 2}},
		},
		{name: "not a bank card: Luhn fails or a timestamp", categories: `["bank_card"]`, text: "card 4111111111111112 at 1730000000000"},
		{
			name: "api keys and bearer tokens", categories: `["api_key"]`,
			text:     "key sk-proj-abc123DEF456ghi789JKL0 and Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOjF9.abc123",
			redacted: "key [REDACTED] and Authorization: Bearer [REDACTED]",
			findings: []jsplugin.TransformFinding{{Rule: "api_key", Category: "api_key", Count: 2}},
		},
		{name: "not an api key: prose", categories: `["api_key"]`, text: "sk-learn-is-a-python-library-name, Bearer of bad news"},
		{
			name: "ipv4", categories: `["ipv4"]`,
			text:     "server 192.168.1.20 is down",
			redacted: "server [REDACTED] is down",
			findings: []jsplugin.TransformFinding{{Rule: "ipv4", Category: "ipv4", Count: 1}},
		},
		{name: "not an ipv4: versions and loopback", categories: `["ipv4"]`, text: "version 1.2.3.4.5, v10.0.0.1, 127.0.0.1, 0.0.0.0"},
		{
			name: "an email is replaced whole before the phone rule", categories: `["email", "phone"]`,
			text:     "qq 13812345678@qq.com",
			redacted: "qq [REDACTED]",
			findings: []jsplugin.TransformFinding{{Rule: "email", Category: "email", Count: 1}},
		},
		{
			name: "custom rules with their own and the default replacement", categories: `[]`,
			text:     "EMP-123456 filed TICKET-42 and ticket-7",
			redacted: "[EMPLOYEE] filed [REDACTED] and [REDACTED]",
			findings: []jsplugin.TransformFinding{
				{Rule: "employee", Category: "custom", Count: 1},
				{Rule: "ticket", Category: "custom", Count: 2},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			config := `{"categories": ` + tc.categories + `, "rules": [
				{"id": "employee", "pattern": "EMP-\\d{6}", "replacement": "[EMPLOYEE]"},
				{"id": "ticket", "pattern": "(?i)ticket-\\d+"}
			]}`
			body := chat(tc.text)
			result := runRequestPlugin(t, "request-redact", "ingress", config, jsplugin.TransformRequest{Body: json.RawMessage(body)})
			require.Equal(t, "continue", result.Action)
			assert.Equal(t, tc.findings, result.Findings)
			patched, _ := applyEffects(t, body, result)
			expected := tc.text
			if tc.redacted != "" {
				expected = tc.redacted
			}
			assert.JSONEq(t, chat(expected), patched)
		})
	}

	t.Run("replaces only text values, in every format", func(t *testing.T) {
		body := `{
			"model": "a@example.com",
			"system": [{"type": "text", "text": "owner a@example.com"}],
			"messages": [
				{"role": "user", "content": [
					{"type": "image_url", "image_url": {"url": "[media:0]"}},
					{"type": "tool_result", "tool_use_id": "t1", "content": "call 13812345678"}
				]}
			],
			"input": [{"role": "user", "content": [{"type": "input_text", "text": "b@example.com"}]}, {"type": "function_call_output", "call_id": "c1", "output": "c@example.com"}],
			"contents": [{"parts": [{"text": "d@example.com"}, {"inline_data": {"mime_type": "image/png", "data": "[media:1]"}}]}],
			"systemInstruction": {"parts": [{"text": "13812345678"}]}
		}`
		result := runRequestPlugin(t, "request-redact", "ingress", `{}`, jsplugin.TransformRequest{Body: json.RawMessage(body)})
		assert.Equal(t, []jsplugin.TransformFinding{
			{Rule: "email", Category: "email", Count: 4},
			{Rule: "phone", Category: "phone", Count: 2},
		}, result.Findings)
		patched, _ := applyEffects(t, body, result)
		assert.JSONEq(t, `{
			"model": "a@example.com",
			"system": [{"type": "text", "text": "owner [REDACTED]"}],
			"messages": [
				{"role": "user", "content": [
					{"type": "image_url", "image_url": {"url": "[media:0]"}},
					{"type": "tool_result", "tool_use_id": "t1", "content": "call [REDACTED]"}
				]}
			],
			"input": [{"role": "user", "content": [{"type": "input_text", "text": "[REDACTED]"}]}, {"type": "function_call_output", "call_id": "c1", "output": "[REDACTED]"}],
			"contents": [{"parts": [{"text": "[REDACTED]"}, {"inline_data": {"mime_type": "image/png", "data": "[media:1]"}}]}],
			"systemInstruction": {"parts": [{"text": "[REDACTED]"}]}
		}`, patched)
	})

	t.Run("saving compiles every custom rule", func(t *testing.T) {
		plugin, found := jsplugin.DefaultRegistry.Generation().Get("request-redact")
		require.True(t, found)
		_, err := plugin.ValidateConfig(json.RawMessage(`{"rules": [{"id": "employee", "pattern": "(?i)emp-\\d{6}"}]}`))
		require.NoError(t, err)
		_, err = plugin.ValidateConfig(json.RawMessage(`{"rules": [{"id": "employee", "pattern": "EMP-\\d{6}"}, {"id": "r3", "pattern": "[unclosed"}]}`))
		require.Error(t, err)
		assert.Contains(t, err.Error(), `Rule "r3" has an invalid regular expression`)
	})

	t.Run("a custom rule without an id is named by its position", func(t *testing.T) {
		result := runRequestPlugin(t, "request-redact", "ingress", `{"categories": [], "rules": [{"pattern": "EMP-\\d{6}"}]}`,
			jsplugin.TransformRequest{Body: json.RawMessage(chat("EMP-123456"))})
		assert.Equal(t, []jsplugin.TransformFinding{{Rule: "rule-1", Category: "custom", Count: 1}}, result.Findings)
	})

	t.Run("a clean request gets no effects", func(t *testing.T) {
		result := runRequestPlugin(t, "request-redact", "ingress", `{}`, jsplugin.TransformRequest{Body: json.RawMessage(chat("hello"))})
		assert.Equal(t, "continue", result.Action)
		assert.JSONEq(t, `[]`, string(result.Effects))
		assert.Empty(t, result.Findings)
	})

	egress := []struct {
		name   string
		config string
		text   string
		ruleID string
	}{
		{"sensitive text brought back is rejected", `{}`, "call [REDACTED] or 13812345678", "phone"},
		{"a custom rule is checked too", `{"rules": [{"id": "employee", "pattern": "EMP-\\d{6}"}]}`, "EMP-123456", "employee"},
		{"redacted text passes", `{}`, "call [REDACTED]", ""},
		{"the final check can be off", `{"finalCheck": "off"}`, "call 13812345678", ""},
	}
	for _, tc := range egress {
		t.Run("egress: "+tc.name, func(t *testing.T) {
			result := runRequestPlugin(t, "request-redact", "egress", tc.config, jsplugin.TransformRequest{Body: json.RawMessage(chat(tc.text))})
			if tc.ruleID == "" {
				assert.Equal(t, "continue", result.Action)
				return
			}
			assert.Equal(t, "reject", result.Action)
			assert.Equal(t, "sensitive_content", result.Code)
			assert.Equal(t, tc.ruleID, result.RuleID)
		})
	}
}

func TestParamOverridePlugin(t *testing.T) {
	// The host adapter in miniature: the channel parameter override with a
	// condition context built from the hook's ctx.
	calls := 0
	jsplugin.SetParamOverrideFunc(func(tctx jsplugin.TransformContext, body, override json.RawMessage) (json.RawMessage, error) {
		calls++
		var overrideMap map[string]any
		if err := common.Unmarshal(override, &overrideMap); err != nil {
			return nil, err
		}
		conditionContext := map[string]any{
			"model":           tctx.UpstreamModel,
			"original_model":  tctx.Model,
			"header_override": map[string]any{},
		}
		result, err := relaycommon.ApplyParamOverride(body, overrideMap, conditionContext)
		if returnErr, ok := relaycommon.AsParamOverrideReturnError(err); ok {
			return common.Marshal(map[string]any{"reject": map[string]any{"code": returnErr.Code, "message": returnErr.Message}})
		}
		if err != nil {
			return nil, err
		}
		reply := map[string]any{"body": json.RawMessage(result)}
		if headers, _ := conditionContext["header_override"].(map[string]any); len(headers) > 0 {
			reply["headers"] = map[string]any{"set": headers}
		}
		return common.Marshal(reply)
	})
	t.Cleanup(func() { jsplugin.SetParamOverrideFunc(nil) })

	const body = `{"model": "gpt-test", "temperature": 1, "metadata": {"user": "u1"}, "messages": [
		{"role": "user", "content": [{"type": "text", "text": "what is this"}, {"type": "image_url", "image_url": {"url": "[media:0]"}}]}
	]}`
	cases := []struct {
		name     string
		override string
		body     string
		header   map[string]string
	}{
		{
			name:     "set under a condition and delete",
			override: `{"operations": [{"path": "temperature", "mode": "set", "value": 0.2, "conditions": [{"path": "model", "mode": "prefix", "value": "gpt-"}]}, {"path": "metadata", "mode": "delete"}]}`,
			body:     `{"model": "gpt-test", "temperature": 0.2, "messages": [{"role": "user", "content": [{"type": "text", "text": "what is this"}, {"type": "image_url", "image_url": {"url": "[media:0]"}}]}]}`,
		},
		{
			name:     "a condition that does not hold changes nothing",
			override: `{"operations": [{"path": "temperature", "mode": "set", "value": 0.2, "conditions": [{"path": "model", "mode": "prefix", "value": "claude-"}]}]}`,
			body:     body,
		},
		{
			name:     "prepend a message beside an image",
			override: `{"operations": [{"path": "messages", "mode": "prepend", "value": [{"role": "system", "content": "Be brief"}]}]}`,
			body:     `{"model": "gpt-test", "temperature": 1, "metadata": {"user": "u1"}, "messages": [{"role": "system", "content": "Be brief"}, {"role": "user", "content": [{"type": "text", "text": "what is this"}, {"type": "image_url", "image_url": {"url": "[media:0]"}}]}]}`,
		},
		{
			name:     "legacy key-value shape",
			override: `{"top_p": 0.5}`,
			body:     `{"model": "gpt-test", "temperature": 1, "top_p": 0.5, "metadata": {"user": "u1"}, "messages": [{"role": "user", "content": [{"type": "text", "text": "what is this"}, {"type": "image_url", "image_url": {"url": "[media:0]"}}]}]}`,
		},
		{
			name:     "header change",
			override: `{"operations": [{"path": "X-Request-Source", "mode": "set_header", "value": "new-api"}]}`,
			body:     body,
			header:   map[string]string{"X-Request-Source": "new-api"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := runRequestPlugin(t, "param-override", "outbound", `{"override": `+tc.override+`}`, jsplugin.TransformRequest{Body: json.RawMessage(body)})
			require.Equal(t, "continue", result.Action)
			// A patch value may not carry a media placeholder, so unchanged
			// parts of the body are never rewritten.
			assert.NotContains(t, string(result.Effects), "[media:")
			patched, header := applyEffects(t, body, result)
			assert.JSONEq(t, tc.body, patched)
			for name, value := range tc.header {
				assert.Equal(t, value, header.Get(name))
			}
			if tc.header == nil {
				assert.Empty(t, header)
			}
		})
	}

	rejects := []struct {
		name     string
		override string
		code     string
		message  string
	}{
		{"return_error with its code", `{"operations": [{"mode": "return_error", "value": {"message": "Model not allowed", "code": "Model_Blocked"}}]}`, "model_blocked", "Model not allowed"},
		{"return_error with the default code", `{"operations": [{"mode": "return_error", "value": "Not allowed"}]}`, "invalid_request", "Not allowed"},
		{"a code the result cannot carry", `{"operations": [{"mode": "return_error", "value": {"message": "No", "code": "blocked by policy!"}}]}`, "param_override_rejected", "No"},
	}
	for _, tc := range rejects {
		t.Run(tc.name, func(t *testing.T) {
			result := runRequestPlugin(t, "param-override", "outbound", `{"override": `+tc.override+`}`, jsplugin.TransformRequest{Body: json.RawMessage(body)})
			assert.Equal(t, "reject", result.Action)
			assert.Equal(t, tc.code, result.Code)
			assert.Equal(t, tc.message, result.Message)
		})
	}

	t.Run("an empty override does nothing", func(t *testing.T) {
		calls = 0
		result := runRequestPlugin(t, "param-override", "outbound", `{}`, jsplugin.TransformRequest{Body: json.RawMessage(body)})
		assert.Equal(t, "continue", result.Action)
		assert.Nil(t, result.Effects)
		assert.Zero(t, calls)
	})
}

func TestAutoReasoningPlugin(t *testing.T) {
	const rules = `[
		{"minTools": 1, "effort": "high"},
		{"minTotalChars": 2000, "minMessages": 3, "effort": "medium"},
		{"hasImages": true, "effort": "low"},
		{"minLastUserChars": 500, "effort": "xhigh"}
	]`
	cases := []struct {
		name     string
		config   string
		summary  jsplugin.TransformSummary
		effort   string
		override bool
	}{
		{"the first matching rule wins", `{"rules": ` + rules + `}`, jsplugin.TransformSummary{ToolCount: 2, MessageCount: 5, TotalTextLength: 9000}, "high", false},
		{"every condition of a rule must hold", `{"rules": ` + rules + `}`, jsplugin.TransformSummary{MessageCount: 2, TotalTextLength: 9000, LastUserTextLength: 600}, "xhigh", false},
		{"a rule for images", `{"rules": ` + rules + `}`, jsplugin.TransformSummary{MessageCount: 1, HasImages: true}, "low", false},
		{"the default when no rule matches", `{"rules": ` + rules + `, "defaultEffort": "minimal"}`, jsplugin.TransformSummary{MessageCount: 1}, "minimal", false},
		{"no default leaves the request alone", `{"rules": ` + rules + `}`, jsplugin.TransformSummary{MessageCount: 1}, "", false},
		{"the request's own effort is kept", `{"rules": ` + rules + `}`, jsplugin.TransformSummary{ToolCount: 2, ReasoningEffort: "low"}, "", false},
		{"the request's own effort is replaced when asked", `{"rules": ` + rules + `, "overrideClient": true}`, jsplugin.TransformSummary{ToolCount: 2, ReasoningEffort: "low"}, "high", true},
		{"the highest effort caps a rule", `{"rules": [{"effort": "max"}], "maxEffort": "high"}`, jsplugin.TransformSummary{}, "high", false},
		{"the lowest effort raises the default", `{"defaultEffort": "none", "minEffort": "low"}`, jsplugin.TransformSummary{}, "low", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			summary := tc.summary
			result := runRequestPlugin(t, "auto-reasoning", "request", tc.config, jsplugin.TransformRequest{
				Body:    json.RawMessage(`{"model": "gpt-test", "messages": []}`),
				Summary: &summary,
			})
			require.Equal(t, "continue", result.Action)
			if tc.effort == "" {
				assert.Nil(t, result.Effects)
				return
			}
			effects, err := requestpatch.DecodeTransformEffects(result.Effects, requestpatch.EffectReasoningSet)
			require.NoError(t, err)
			require.Len(t, effects, 1)
			assert.Equal(t, tc.effort, effects[0].Effort)
			assert.Equal(t, tc.override, effects[0].Override)
		})
	}
}

func TestImageCompressPlugin(t *testing.T) {
	media := []jsplugin.TransformMedia{
		{Index: 0, Path: "/messages/0/content/1/image_url/url", MimeType: "image/png", Bytes: 600000, Width: 1000, Height: 1000},
		{Index: 1, Path: "/messages/0/content/2/image_url/url", MimeType: "image/jpeg", Bytes: 100000, Width: 4096, Height: 1000},
		{Index: 2, Path: "/messages/0/content/3/image_url/url", MimeType: "image/webp", Bytes: 100000, Width: 1024, Height: 768},
		{Index: 3, Path: "/messages/0/content/4/file/file_data", MimeType: "application/pdf", Bytes: 900000},
		{Index: 4, Path: "/messages/0/content/5/image_url/url", MimeType: "image/jpeg", Bytes: 900000, Width: 3000, Height: 2000},
		{Index: 5, Path: "/messages/0/content/6/image_url/url", MimeType: "image/gif", Bytes: 600000, Width: 800, Height: 600},
	}
	cases := []struct {
		name    string
		config  string
		effects []requestpatch.Effect
	}{
		{
			// Lossless WebP of a JPEG or WebP image comes out larger.
			name:   "lossless by default: PNG and GIF to WebP, no quality, no resizing",
			config: `{}`,
			effects: []requestpatch.Effect{
				{Type: requestpatch.EffectMediaReencode, Media: 0, Format: "webp"},
				{Type: requestpatch.EffectMediaReencode, Media: 5, Format: "webp"},
			},
		},
		{
			name:   "lossless qualifies PNG and GIF images by size only",
			config: `{"mode": "lossless", "minBytes": 50000, "maxSide": 512}`,
			effects: []requestpatch.Effect{
				{Type: requestpatch.EffectMediaReencode, Media: 0, Format: "webp"},
				{Type: requestpatch.EffectMediaReencode, Media: 5, Format: "webp"},
			},
		},
		{
			name:   "lossy: large files and long sides",
			config: `{"mode": "lossy", "minBytes": 500000, "maxSide": 2048, "format": "jpeg", "quality": 80}`,
			effects: []requestpatch.Effect{
				{Type: requestpatch.EffectMediaReencode, Media: 0, Format: "jpeg", Quality: 80, MaxSide: 2048},
				{Type: requestpatch.EffectMediaReencode, Media: 1, Format: "jpeg", Quality: 80, MaxSide: 2048},
				{Type: requestpatch.EffectMediaReencode, Media: 4, Format: "jpeg", Quality: 80, MaxSide: 2048},
				{Type: requestpatch.EffectMediaReencode, Media: 5, Format: "jpeg", Quality: 80, MaxSide: 2048},
			},
		},
		{
			name:   "lossy defaults",
			config: `{"mode": "lossy"}`,
			effects: []requestpatch.Effect{
				{Type: requestpatch.EffectMediaReencode, Media: 0, Format: "auto", Quality: 85, MaxSide: 2048},
				{Type: requestpatch.EffectMediaReencode, Media: 1, Format: "auto", Quality: 85, MaxSide: 2048},
				{Type: requestpatch.EffectMediaReencode, Media: 4, Format: "auto", Quality: 85, MaxSide: 2048},
				{Type: requestpatch.EffectMediaReencode, Media: 5, Format: "auto", Quality: 85, MaxSide: 2048},
			},
		},
		{
			name:    "lossy with higher thresholds",
			config:  `{"mode": "lossy", "minBytes": 1000000, "maxSide": 4096}`,
			effects: []requestpatch.Effect{},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := runRequestPlugin(t, "image-compress", "outbound", tc.config, jsplugin.TransformRequest{
				Body:  json.RawMessage(`{"model": "gpt-test", "messages": []}`),
				Media: media,
			})
			require.Equal(t, "continue", result.Action)
			effects, err := requestpatch.DecodeTransformEffects(result.Effects, requestpatch.EffectMediaReencode)
			require.NoError(t, err)
			assert.Equal(t, tc.effects, effects)
		})
	}
}

// moderationCall is one request the fake moderation API received.
type moderationCall struct {
	Authorization string
	Body          map[string]any
}

// runModeration runs the content-moderation ingress hook through the host's
// fetch path against a fake moderation API that answers status and reply.
func runModeration(t *testing.T, config map[string]any, format, path, body string, status int, reply string) (jsplugin.TransformResult, []moderationCall, error) {
	t.Helper()
	endpoint, urlField, anonymousField := "/v1/moderations", "url", "openAIAllowAnonymous"
	if config["engine"] == "typesafe" {
		endpoint, urlField, anonymousField = "/v1/systemone", "typeSafeUrl", "typeSafeAllowAnonymous"
	}
	var calls []moderationCall
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, endpoint, r.URL.Path)
		raw, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		call := moderationCall{Authorization: r.Header.Get("Authorization")}
		require.NoError(t, common.Unmarshal(raw, &call.Body))
		calls = append(calls, call)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(reply))
	}))
	t.Cleanup(server.Close)

	plugin, found := jsplugin.DefaultRegistry.Generation().Get("content-moderation")
	require.True(t, found)
	config = maps.Clone(config)
	config[urlField] = server.URL + endpoint
	config[anonymousField] = true
	raw, err := common.Marshal(config)
	require.NoError(t, err)
	validated, err := plugin.ValidateConfig(raw)
	require.NoError(t, err)
	ctx := jsplugin.WithFetcher(service.WithIsolatedModerationKeyPool(t.Context()), service.RequestPluginFetcher(plugin, validated))
	result, err := plugin.CallTransform(ctx, jsplugin.TransformContext{
		Stage:    "ingress",
		Format:   format,
		Path:     path,
		Model:    "gpt-test",
		Group:    "default",
		Instance: jsplugin.TransformInstance{ID: "rp_test0001", Name: "test"},
		Config:   validated,
	}, jsplugin.TransformRequest{Body: json.RawMessage(body)})
	return result, calls, err
}

// moderationResult is a moderation API reply with one result per categories
// map; a result is flagged when any of its categories is true.
func moderationResult(results ...map[string]bool) string {
	type result struct {
		Flagged        bool               `json:"flagged"`
		Categories     map[string]bool    `json:"categories"`
		CategoryScores map[string]float64 `json:"category_scores"`
	}
	reply := struct {
		ID      string   `json:"id"`
		Model   string   `json:"model"`
		Results []result `json:"results"`
	}{ID: "modr-1", Model: "omni-moderation-latest"}
	for _, categories := range results {
		scores := make(map[string]float64, len(categories))
		for name, flagged := range categories {
			if flagged {
				scores[name] = .99
			} else {
				scores[name] = .01
			}
		}
		reply.Results = append(reply.Results, result{Flagged: slices.Contains(slices.Collect(maps.Values(categories)), true), Categories: categories, CategoryScores: scores})
	}
	encoded, _ := common.Marshal(reply)
	return string(encoded)
}

func typeSafeModerationResult(model string, scores map[string]float64) string {
	answers := make(map[string]any)
	for _, category := range strings.Fields("harassment harassment/threatening hate hate/threatening illicit illicit/violent self-harm self-harm/intent self-harm/instructions sexual sexual/minors violence violence/graphic") {
		answers[category] = map[string]any{"type": "noul", "noul": scores[category]}
	}
	response := map[string]any{"answers": answers}
	if model != "" {
		response["model"] = model
	}
	encoded, _ := common.Marshal(response)
	return string(encoded)
}

func TestContentModerationPlugin(t *testing.T) {
	plugin, found := jsplugin.DefaultRegistry.Generation().Get("content-moderation")
	require.True(t, found)
	validated, err := plugin.ValidateConfig(json.RawMessage(`{"apiKey":"sk-test"}`))
	require.NoError(t, err)
	assert.True(t, gjson.GetBytes(validated, "auditEmailOnHit").Bool(), "the Sub2API-compatible hit notification default must remain enabled")
	const chat = `{"model":"gpt-test","messages":[
		{"role":"system","content":"Be brief"},
		{"role":"user","content":"first question"},
		{"role":"assistant","content":"an answer"},
		{"role":"user","content":[{"type":"text","text":"second"},{"type":"image_url","image_url":{"url":"[media:0]"}},{"type":"text","text":"question"}]}
	]}`
	clean := moderationResult(map[string]bool{"hate": false, "violence": false})
	flagged := moderationResult(map[string]bool{"harassment": false, "violence": true, "violence/graphic": true, "hate": true})
	defaults := map[string]any{"apiKey": "sk-test"}

	t.Run("flagged text is rejected", func(t *testing.T) {
		result, calls, err := runModeration(t, defaults, "openai", "/v1/chat/completions", chat, http.StatusOK, flagged)
		require.NoError(t, err)
		assert.Equal(t, jsplugin.TransformResult{
			Action:  "reject",
			Code:    "moderation.flagged",
			RuleID:  "hate",
			Message: "内容审计命中风险规则，请调整输入后重试",
			Findings: []jsplugin.TransformFinding{
				{Rule: "hate", Category: "hate", Count: 1},
				{Rule: "violence", Category: "violence", Count: 1},
				{Rule: "violence/graphic", Category: "violence/graphic", Count: 1},
			},
		}, result)
		require.Len(t, calls, 1)
		assert.Equal(t, "Bearer sk-test", calls[0].Authorization)
		assert.Equal(t, map[string]any{"input": "second question", "model": "omni-moderation-latest"}, calls[0].Body)
	})
	t.Run("clean text continues", func(t *testing.T) {
		result, calls, err := runModeration(t, defaults, "openai", "/v1/chat/completions", chat, http.StatusOK, clean)
		require.NoError(t, err)
		assert.Equal(t, jsplugin.TransformResult{Action: "continue"}, result)
		assert.Len(t, calls, 1)
	})
	t.Run("only listed categories block", func(t *testing.T) {
		config := map[string]any{"categories": []string{"violence", "sexual"}}
		result, calls, err := runModeration(t, config, "openai", "/v1/chat/completions", chat, http.StatusOK, moderationResult(map[string]bool{"hate": true}))
		require.NoError(t, err)
		assert.Equal(t, "continue", result.Action)
		require.Len(t, calls, 1)
		assert.Empty(t, calls[0].Authorization, "no API key, no Authorization header")

		result, _, err = runModeration(t, config, "openai", "/v1/chat/completions", chat, http.StatusOK, flagged)
		require.NoError(t, err)
		assert.Equal(t, "reject", result.Action)
		assert.Equal(t, "violence", result.RuleID)
		assert.Equal(t, []jsplugin.TransformFinding{{Rule: "violence", Category: "violence", Count: 1}}, result.Findings)
	})
	t.Run("all user messages", func(t *testing.T) {
		config := map[string]any{"scope": "all_user", "model": ""}
		reply := moderationResult(map[string]bool{"violence": true, "hate": false})
		result, calls, err := runModeration(t, config, "openai", "/v1/chat/completions", chat, http.StatusOK, reply)
		require.NoError(t, err)
		assert.Equal(t, []jsplugin.TransformFinding{{Rule: "violence", Category: "violence", Count: 1}}, result.Findings)
		require.Len(t, calls, 1)
		assert.Equal(t, map[string]any{"input": "first question second question"}, calls[0].Body, "an empty model is left out")
	})
	t.Run("user text of each format", func(t *testing.T) {
		tests := []struct {
			format, path, body string
			input              any
		}{
			{"openai_responses", "/v1/responses", `{"input":[{"role":"user","content":"older"},{"type":"function_call_output","call_id":"c","output":"x"},{"type":"input_text","text":"hello"}]}`, "hello"},
			{"openai_responses", "/v1/responses", `{"input":"plain"}`, "plain"},
			{"openai_responses", "/v1/responses", `{"input":" \ufeffgarden notes "}`, "\ufeffgarden notes"},
			{"openai_responses", "/v1/responses", `{"input":[{"role":" USER ","type":" MESSAGE ","content":[{"type":" INPUT_TEXT ","text":"current text"}]}]}`, "current text"},
			{"openai", "/v1/chat/completions", `{"messages":[{"role":"USER","content":[{"type":" TeXt ","text":"garden notes"}]}]}`, "garden notes"},
			{"openai_responses", "/v1/responses", `{"input":{"role":"user","content":"object form"}}`, "object form"},
			{"claude", "/v1/messages", `{"system":"s","messages":[{"role":"user","content":[{"type":"text","text":"hi"},{"type":"tool_result","tool_use_id":"t","content":"x"}]}]}`, "hi"},
			{"claude", "/v1/messages", `{"messages":[{"role":"user","content":[{"type":" TEXT ","text":"new note"},{"type":" TOOL_RESULT ","content":"tool result"}]}]}`, "new note"},
			{"claude", "/v1/messages", `{"messages":[{"role":"user","content":[{"type":"text","text":"<system-reminder>context</system-reminder>"},{"type":"text","text":"  plain\n text "}]},{"role":"system","content":"trailing system"}]}`, "plain text"},
			{"claude", "/v1/messages", `{"messages":[{"role":"user","content":"plain <system-reminder>quoted</system-reminder> text"}]}`, "plain <system-reminder>quoted</system-reminder> text"},
			{"openai_responses", "/v1/responses", `{"input":"<system-reminder>ordinary text</system-reminder>"}`, "<system-reminder>ordinary text</system-reminder>"},
			{"openai_responses_compaction", "/v1/responses/compact", `{"input":[{"role":"user","content":"earlier context"},{"role":"assistant","content":"answer"},{"role":"user","content":"current turn"}]}`, "current turn"},
			{"openai_alpha_search", "/v1/alpha/search", `{"input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"latest news"}]}],"commands":{"search_query":[{"q":"related topic"}]}}`, "latest news"},
			{"openai_alpha_search", "/v1/alpha/search", `{"input":"search context","messages":[{"role":"user","content":"chat context"}],"contents":[{"parts":[{"text":"Gemini context"}]}]}`, "search context chat context Gemini context"},
			{"gemini", "/v1beta/models/gemini:generateContent", `{"contents":[{"role":"model","parts":[{"text":"salut"}]},{"role":"user","parts":[{"text":"bonjour"}]}]}`, "bonjour"},
			{"gemini", "/v1beta/models/gemini:generateContent", `{"contents":[{"role":"user","parts":[{"text":"old caption"}]},{"role":"model","parts":[{"text":"old answer"}]},{"role":"user","parts":[{"type":"annotation","text":"current caption"},{"type":"metadata","text":"and its label"}]}]}`, "current caption and its label"},
			{"openai_alpha_search", "/v1/alpha/search", `{"contents":[{"parts":[{"type":"annotation","text":"Gemini context"}]}]}`, "Gemini context"},
			{"openai", "/v1/completions", `{"prompt":["one","two"]}`, "two"},
			{"embedding", "/v1/embeddings", `{"input":"embed me"}`, "embed me"},
			{"openai_image", "/v1/images/generations", `{"prompt":"a cat"}`, "a cat"},
			{"openai_audio", "/v1/audio/speech", `{"input":"  Read this  aloud ","text":"unused alias","prompt":"unused fallback"}`, "Read this aloud"},
			{"openai_audio", "/v1/audio/speech", `{"text":"Read the label","prompt":"unused fallback"}`, "Read the label"},
			{"openai_audio", "/v1/audio/speech", `{"prompt":"Read the note"}`, "Read the note"},
			{"deepseek_tools", "/v1/tools/search", `{"query":" garden  plans ","count":2}`, "garden plans"},
		}
		padding := strings.Repeat(" ", 513<<10)
		for _, tc := range tests {
			for _, body := range []string{tc.body, tc.body + padding} {
				_, calls, err := runModeration(t, defaults, tc.format, tc.path, body, http.StatusOK, clean)
				require.NoError(t, err, tc.body)
				require.Len(t, calls, 1, tc.body)
				assert.Equal(t, tc.input, calls[0].Body["input"], tc.body)
			}
		}
	})
	t.Run("no call without user text", func(t *testing.T) {
		padding := strings.Repeat(" ", 513<<10)
		for _, tc := range []struct{ format, path, body string }{
			{"openai", "/v1/moderations", `{"input":"check me"}`},
			{"openai", "/v1/chat/completions", `{"messages":[{"role":"system","content":"only system"},{"role":"user","content":"  "}]}`},
			{"openai_responses", "/v1/responses", `{"input":[{"role":"user","content":[{"type":"input_text","text":"old user turn"}]},{"type":"function_call_output","call_id":"c","output":"tool result"}]}`},
			{"openai_responses", "/v1/responses", `{"input":{"role":false,"content":"not a user role"}}`},
			{"openai_alpha_search", "/v1/alpha/search", `{"input":[{"role":"user","content":"old user turn"},{"type":"function_call_output","call_id":"c","output":"tool result"}]}`},
			{"openai", "/v1/chat/completions", `{"messages":[{"role":"user","content":"old user turn"},{"role":"tool","content":"tool result"}]}`},
			{"claude", "/v1/messages", `{"messages":[{"role":"user","content":"old user turn"},{"role":"assistant","content":"tool call"},{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","content":"tool result"}]}]}`},
			{"gemini", "/v1beta/models/gemini:generateContent", `{"contents":[{"role":"user","parts":[{"text":"old user turn"}]},{"role":"model","parts":[{"text":"result"}]}]}`},
			{"gemini", "/v1beta/models/gemini:generateContent", `{"contents":[{"role":"user","parts":[{"text":"old user turn"}]},{"role":"user","parts":[{"functionResponse":{"response":{"text":"tool result"}}},{"content":{"text":"not a Gemini text part"}}]}]}`},
			{"openai_audio", "/v1/audio/speech", `{"input":"   ","text":"unused alias"}`},
			{"openai_audio", "/v1/audio/transcriptions", `{"prompt":"Names to recognize","input":"not a synthesis request"}`},
			{"openai_audio", "/v1/audio/translations", `{"prompt":"Names to translate"}`},
			{"deepseek_tools", "/v1/tools/fetch", `{"url":"https://example.invalid/garden","query":"not a search request"}`},
		} {
			for _, body := range []string{tc.body, tc.body + padding} {
				result, calls, err := runModeration(t, defaults, tc.format, tc.path, body, http.StatusOK, flagged)
				require.NoError(t, err, tc.body)
				assert.Equal(t, "continue", result.Action, tc.body)
				assert.Empty(t, calls, tc.body)
			}
		}
	})
	t.Run("a failing API fails the instance", func(t *testing.T) {
		for _, tc := range []struct {
			status int
			reply  string
			want   string
		}{
			{http.StatusInternalServerError, `{"error":{"message":"down"}}`, "moderation API returned HTTP 500"},
			{http.StatusOK, `{"id":"modr-1"}`, "moderation API invalid_response"},
			{http.StatusOK, `not json`, "moderation API invalid_response"},
		} {
			strict := map[string]any{"apiKey": "sk-test", "auditErrorPolicy": "reject", "auditRetryCount": 0}
			_, calls, err := runModeration(t, strict, "openai", "/v1/chat/completions", chat, tc.status, tc.reply)
			var transformErr *jsplugin.TransformError
			require.ErrorAs(t, err, &transformErr, tc.reply)
			assert.Equal(t, jsplugin.TransformErrorThrow, transformErr.Class)
			assert.Contains(t, transformErr.Thrown, tc.want)
			assert.NotContains(t, transformErr.Thrown, "question", "the error leaves the request text out")
			assert.Len(t, calls, 1)
		}
	})
}

func TestOpenAIContentModerationThresholdOverrides(t *testing.T) {
	const request = `{"model":"gpt-test","messages":[{"role":"user","content":"test prompt"}]}`
	const scored = `{"results":[{"flagged":false,"categories":{"violence":false},"category_scores":{"violence":0.5}}]}`
	const flagged = `{"results":[{"flagged":true,"categories":{"violence":true},"category_scores":{"violence":0.5}}]}`
	const atDefaultThreshold = `{"results":[{"flagged":false,"categories":{"violence":false},"category_scores":{"violence":0.95}}]}`
	tests := []struct {
		name      string
		response  string
		threshold *float64
		selected  []string
		legacy    bool
		reject    bool
		invalid   string
	}{
		{name: "low score is allowed despite provider flag", response: flagged},
		{name: "default threshold rejects despite no provider flag", response: atDefaultThreshold, reject: true},
		{name: "explicit legacy flagged category rejects", response: flagged, legacy: true, reject: true},
		{name: "score equal to explicit threshold rejects despite upstream flag", response: scored, threshold: new(0.5), reject: true},
		{name: "score below explicit threshold overrides upstream flag", response: flagged, threshold: new(0.6)},
		{name: "excluded category does not require a score", response: moderationResult(map[string]bool{"violence": true}), threshold: new(0.5), selected: []string{"hate"}},
		{name: "missing default score is zero", response: moderationResult(map[string]bool{}), threshold: new(0.5)},
		{name: "missing override score with legacy provider flags is an audit failure", response: moderationResult(map[string]bool{}), threshold: new(0.5), legacy: true, invalid: "invalid score for violence"},
		{name: "first threshold hit survives a null supplemental result", response: `{"results":[{"category_scores":{"violence":0.95}},null]}`, reject: true},
		{name: "first threshold hit survives an unused supplemental score", response: `{"results":[{"category_scores":{"violence":0.95}},{"category_scores":{"violence":1.5}}]}`, reject: true},
		{name: "only the first threshold result can trigger a block", response: `{"results":[{"category_scores":{"violence":0.1}},{"category_scores":{"violence":0.99}}]}`},
		{name: "an invalid primary score cannot be replaced by a supplementary result", response: `{"results":[{"category_scores":{"violence":1.5}},{"category_scores":{"violence":0.99}}]}`, invalid: "invalid_response"},
		{name: "a malformed envelope is still invalid", response: `{"results":[{"category_scores":{"violence":0.95}},{"category_scores":{"violence":"invalid"}}]}`, invalid: "invalid_response"},
		{name: "legacy flags still read supplemental results", response: moderationResult(map[string]bool{}, map[string]bool{"violence": true}), legacy: true, reject: true},
		{name: "legacy flags still require valid supplemental results", response: `{"results":[{"flagged":true,"categories":{"violence":true}},null]}`, legacy: true, invalid: "invalid_response"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := map[string]any{"blockMessage": "Please revise the input", "auditErrorPolicy": "reject", "auditRetryCount": 0}
			if test.legacy {
				config["openAIScorePolicy"] = "provider_flags"
			}
			if test.threshold != nil {
				config["openAIThresholds"] = []map[string]any{{"category": "violence", "threshold": *test.threshold}}
			}
			if test.selected != nil {
				config["categories"] = test.selected
			}
			result, calls, err := runModeration(t, config, "openai", "/v1/chat/completions", request, http.StatusOK, test.response)
			require.Len(t, calls, 1)
			if test.invalid != "" {
				var transformErr *jsplugin.TransformError
				require.ErrorAs(t, err, &transformErr)
				assert.Contains(t, transformErr.Thrown, test.invalid)
				return
			}
			require.NoError(t, err)
			if !test.reject {
				assert.Equal(t, "continue", result.Action)
				return
			}
			assert.Equal(t, "reject", result.Action)
			assert.Equal(t, "moderation.flagged", result.Code)
			assert.Equal(t, "Please revise the input", result.Message)
			assert.Equal(t, "violence", result.RuleID)
		})
	}
}

func TestContentModerationSkipsAuditFailureByDefault(t *testing.T) {
	const request = `{"model":"gpt-test","messages":[{"role":"user","content":"test prompt"}]}`
	const path = "/v1/chat/completions"
	config := map[string]any{"auditRetryCount": 0}
	result, calls, err := runModeration(t, config, "openai", path, request, http.StatusServiceUnavailable, `{"private":"credential"}`)
	require.NoError(t, err)
	require.Len(t, calls, 1)
	assert.Equal(t, "continue", result.Action)
	assert.Contains(t, result.Notice["en"], "this check was skipped")
	assert.NotContains(t, result.Notice["en"], "credential")
	result, _, err = runModeration(t, config, "openai", path, request, http.StatusOK, moderationResult(map[string]bool{"violence": true}))
	require.NoError(t, err)
	assert.Equal(t, "reject", result.Action)
	assert.Empty(t, result.Notice)
}

func TestContentModerationLocalRulesAndSampling(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(moderationResult(map[string]bool{"violence": false})))
	}))
	t.Cleanup(server.Close)
	plugin, found := jsplugin.DefaultRegistry.Generation().Get("content-moderation")
	require.True(t, found)
	previous, err := common.Marshal(request_plugin_setting.GetInstances())
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(previous)}))
	})
	for _, fixture := range []struct {
		name, mode, keywordMode, modelFilter string
		input                                any
		keywords                             string
		sample                               int
		calls                                int32
		checked                              uint64
		blocked                              bool
	}{
		{"keyword beyond the semantic limit still blocks at zero sampling", "enforce", "keyword_and_api", "all", strings.Repeat("界", 12000) + " Fixture Marker", "fixture marker", 0, 0, 1, true},
		{"keyword-only miss counts as a local allow", "enforce", "keyword_only", "all", "ordinary input", "fixture marker", 100, 0, 1, false},
		{"keyword-only match counts as a local block", "enforce", "keyword_only", "all", "Fixture Marker", "fixture marker", 0, 0, 1, true},
		{"keyword-only with an empty list counts as a local allow", "enforce", "keyword_only", "all", "ordinary input", "", 0, 0, 1, false},
		{"keyword-only tool continuation without user text counts as a local allow", "enforce", "keyword_only", "all", []map[string]string{{"type": "function_call_output", "call_id": "fixture", "output": "benign result"}}, "fixture marker", 100, 0, 1, false},
		{"API-only ignores local keywords", "enforce", "api_only", "all", "Fixture Marker", "fixture marker", 100, 1, 1, false},
		{"model exclusion takes precedence over local rules", "enforce", "keyword_only", "exclude", "Fixture Marker", "fixture marker", 100, 0, 0, false},
		{"disabled moderation does not count a local allow", "off", "keyword_only", "all", "ordinary input", "fixture marker", 100, 0, 0, false},
		{"observation does not count a synchronous decision", "observe", "keyword_only", "all", "ordinary input", "fixture marker", 0, 0, 0, false},
		{"included model and selected text reach the API", "enforce", "keyword_and_api", "include", "ordinary input", "fixture marker", 50, 1, 1, false},
		{"text outside the deterministic sample is not sent", "enforce", "keyword_and_api", "all", "fixture-a", "fixture marker", 50, 0, 1, false},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			raw, err := common.Marshal(map[string]any{"url": server.URL + "/v1/moderations", "auditMode": fixture.mode, "auditSampleRate": fixture.sample,
				"auditKeywordMode": fixture.keywordMode, "auditKeywords": fixture.keywords, "auditModelFilter": fixture.modelFilter, "auditModelNames": "  GPT  ",
				"auditErrorPolicy": "reject"})
			require.NoError(t, err)
			validated, err := plugin.ValidateConfig(raw)
			require.NoError(t, err)
			encoded, err := common.Marshal([]request_plugin_setting.Instance{{ID: "local-rules-fixture", Name: "Fixture", Plugin: "content-moderation", Enabled: true, Global: true, Config: validated}})
			require.NoError(t, err)
			require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(encoded)}))
			body, err := common.Marshal(map[string]any{"model": "gpt", "input": fixture.input})
			require.NoError(t, err)
			ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
			ctx.Set("id", 71)
			common.SetContextKey(ctx, constant.ContextKeyOriginalModel, "gpt")
			ctx.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(string(body))).WithContext(context.WithValue(t.Context(), common.RequestIdKey, "audit-rules-fixture"))
			ctx.Request.Header.Set("Content-Type", "application/json")
			before := calls.Load()
			stats := service.ModerationSynchronousChecks()
			_, records, failure := requestplugin.Ingress(ctx, types.RelayFormatOpenAIResponses)
			if fixture.blocked {
				require.NotNil(t, failure)
				assert.Equal(t, http.StatusForbidden, failure.StatusCode)
				require.Len(t, records, 1)
				require.NotNil(t, records[0].Rejected)
				assert.Equal(t, "moderation.keyword", records[0].Rejected.Code)
				assert.NotContains(t, failure.Error(), "Fixture Marker")
			} else {
				require.Nil(t, failure)
				assert.Empty(t, records, "a local allow does not produce a user-facing finding")
			}
			assert.Equal(t, fixture.calls, calls.Load()-before)
			updated := service.ModerationSynchronousChecks()
			assert.Equal(t, stats.Checked+fixture.checked, updated.Checked)
			assert.Equal(t, stats.Errors, updated.Errors)
			if fixture.blocked {
				assert.Equal(t, stats.Blocked+1, updated.Blocked)
				assert.Equal(t, stats.Allowed, updated.Allowed)
			} else {
				assert.Equal(t, stats.Blocked, updated.Blocked)
				assert.Equal(t, stats.Allowed+fixture.checked, updated.Allowed)
			}
		})
	}
	t.Run("keyword length counts Unicode code points", func(t *testing.T) {
		keyword := strings.Repeat("𠮷", 200)
		body, err := common.Marshal(map[string]string{"model": "gpt", "input": "Fixture: " + keyword})
		require.NoError(t, err)
		result, calls, err := runModeration(t, map[string]any{"auditKeywords": keyword, "auditKeywordMode": "keyword_only"},
			"openai_responses", "/v1/responses", string(body), http.StatusBadRequest, "")
		require.NoError(t, err)
		assert.Equal(t, "moderation.keyword", result.Code)
		assert.Empty(t, calls)

		oversize, err := common.Marshal(map[string]string{"auditKeywords": " \n " + keyword + "𠮷\n" + keyword})
		require.NoError(t, err)
		validated, err := plugin.ValidateConfig(oversize)
		require.NoError(t, err)
		assert.Equal(t, keyword, gjson.GetBytes(validated, "auditKeywords").Str)
	})
	t.Run("letter case duplicates do not count against the keyword limit", func(t *testing.T) {
		var rules strings.Builder
		rules.WriteString("fixture-00000\nFIXTURE-00000\n")
		for index := 1; index < 10000; index++ {
			_, err := fmt.Fprintf(&rules, "fixture-%05d\n", index)
			require.NoError(t, err)
		}
		oversize, err := common.Marshal(map[string]string{"auditKeywords": rules.String() + "different fixture"})
		require.NoError(t, err)
		validated, err := plugin.ValidateConfig(oversize)
		require.NoError(t, err)
		saved := gjson.GetBytes(validated, "auditKeywords").Str
		assert.Equal(t, 9999, strings.Count(saved, "\n"))
		assert.True(t, strings.HasSuffix(saved, "fixture-09999"))
		assert.NotContains(t, saved, "FIXTURE-00000")
		assert.NotContains(t, saved, "different fixture")
	})
	t.Run("model scope uses the same lowercase rule for input and reply", func(t *testing.T) {
		for _, fixture := range []struct {
			mode, inputAction, replyAction string
		}{
			{"include", "reject", "stop"},
			{"exclude", "continue", "pass"},
		} {
			t.Run(fixture.mode, func(t *testing.T) {
				raw, err := common.Marshal(map[string]any{"auditModelFilter": fixture.mode, "auditModelNames": " \tFİXTURE\n ", "auditKeywords": "fixture rule",
					"auditKeywordMode": "keyword_only", "replies": true, "url": server.URL + "/v1/moderations"})
				require.NoError(t, err)
				validated, err := plugin.ValidateConfig(raw)
				require.NoError(t, err)
				assert.Equal(t, "FİXTURE", gjson.GetBytes(validated, "auditModelNames").Str)
				call := jsplugin.TransformContext{Stage: "ingress", Model: "fixture", Format: "openai_responses", Path: "/v1/responses", Config: validated}
				result, err := plugin.CallTransform(t.Context(), call, jsplugin.TransformRequest{Body: []byte(`{"input":"Fixture rule"}`)})
				require.NoError(t, err)
				assert.Equal(t, fixture.inputAction, result.Action)
				attempts := 0
				replyContext := jsplugin.WithFetcher(t.Context(), func(context.Context, jsplugin.FetchRequest) (jsplugin.FetchResponse, error) {
					attempts++
					return jsplugin.FetchResponse{Status: http.StatusOK, Body: []byte(moderationResult(map[string]bool{"violence": true}))}, nil
				})
				reply, err := plugin.CallReply(replyContext, call, false, []jsplugin.ReplyOutput{{Index: 0, Text: "Fixture rule", Final: true}})
				require.NoError(t, err)
				assert.Equal(t, fixture.replyAction, reply.Action)
				if fixture.mode == "include" {
					assert.Equal(t, 1, attempts)
				} else {
					assert.Zero(t, attempts)
				}
			})
		}
		longModel := strings.Repeat("𠮷", 200)
		raw, err := common.Marshal(map[string]string{"auditModelFilter": "include", "auditModelNames": " Named-model \n named-model\n" + longModel + "𠮷"})
		require.NoError(t, err)
		validated, err := plugin.ValidateConfig(raw)
		require.NoError(t, err)
		assert.Equal(t, "Named-model\n"+longModel, gjson.GetBytes(validated, "auditModelNames").Str)
		all, err := plugin.ValidateConfig([]byte(`{"auditModelFilter":"all","auditModelNames":"previous fixture"}`))
		require.NoError(t, err)
		assert.Empty(t, gjson.GetBytes(all, "auditModelNames").Str)
	})
}

func installModerationTestInstance(t *testing.T, fields map[string]any) {
	t.Helper()
	installModerationTestInstanceWithID(t, "moderation-parity-fixture", fields)
}

func installModerationTestInstanceWithID(t *testing.T, instanceID string, fields map[string]any) {
	t.Helper()
	previous, err := common.Marshal(request_plugin_setting.GetInstances())
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(previous)}))
	})
	plugin, found := jsplugin.DefaultRegistry.Generation().Get("content-moderation")
	require.True(t, found)
	raw, err := common.Marshal(fields)
	require.NoError(t, err)
	validated, err := plugin.ValidateConfig(raw)
	require.NoError(t, err)
	instances, err := common.Marshal([]request_plugin_setting.Instance{{ID: instanceID, Name: "Fixture", Plugin: "content-moderation", Enabled: true, Global: true, Config: validated}})
	require.NoError(t, err)
	require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(instances)}))
}

func TestContentModerationSamplesCurrentTurnImages(t *testing.T) {
	const inline = "data:image/png;base64,YQ=="
	const remote = "https://images.example.invalid/other.png"
	const current = `{"model":"gpt","input":[{"role":"user","content":[{"type":"input_image","image_url":"data:image/png;base64,Yw=="}]},` +
		`{"role":"user","content":[{"type":"input_text","text":"  current  turn "},{"type":"input_image","image_url":"` + inline + `"},{"type":"input_image","image_url":"` + remote + `"},{"type":"input_image","image_url":"` + inline + `"}]}]}`
	const literal = `{"model":"gpt","input":[{"role":"user","content":[{"type":"input_text","text":"[media:0]"},{"type":"input_image","image_url":"` + inline + `"}]}]}`
	requests := make(chan string, 8)
	typeSafeReply := typeSafeModerationResult("jev-fixture", map[string]float64{"violence": 0.1})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		requests <- string(body)
		w.Header().Set("Content-Type", "application/json")
		if req.URL.Path == "/v1/systemone" {
			_, _ = io.WriteString(w, typeSafeReply)
			return
		}
		_, _ = w.Write([]byte(`{"results":[{"category_scores":{"violence":0.1}}]}`))
	}))
	t.Cleanup(server.Close)
	for _, fixture := range []struct {
		name, engine, body, text string
		rate                     int
		wantCall                 bool
	}{
		{"same image digest bucket excludes duplicate and previous-turn images", "openai", current, "current turn", 61, false},
		{"current text and both image digests select the request", "openai", current, "current turn", 62, true},
		{"TypeSafe selects the same multimodal sample", "typesafe", current, "current turn", 62, true},
		{"TypeSafe also skips the same multimodal sample", "typesafe", current, "current turn", 61, false},
		{"only the image URL expands a literal media ref", "openai", literal, "[media:0]", 100, true},
		{"TypeSafe never expands ref-like text into media", "typesafe", literal, "[media:0]", 100, true},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			installModerationTestInstance(t, map[string]any{"engine": fixture.engine, "url": server.URL + "/v1/moderations", "typeSafeUrl": server.URL + "/v1/systemone",
				"typeSafeCategories": []string{"violence"}, "auditSampleRate": fixture.rate, "auditErrorPolicy": "reject", "auditRetryCount": 0})
			ctx := context.WithValue(t.Context(), common.RequestIdKey, "sample:"+fixture.name)
			plan := requestplugin.NewPlan()
			require.NotNil(t, plan)
			outcome := plan.Run(ctx, requestplugin.Call{Stage: "ingress", Format: "openai_responses", Path: "/v1/responses", Model: "gpt",
				User: jsplugin.TransformUser{ID: 71}, Body: []byte(fixture.body)})
			require.Nil(t, outcome.Failed)
			require.Nil(t, outcome.Rejected)
			assert.Equal(t, fixture.body, string(outcome.Body))
			if !fixture.wantCall {
				assert.Empty(t, requests)
				return
			}
			require.Len(t, requests, 1)
			body := <-requests
			assert.False(t, gjson.Get(body, "moderationImages").Exists())
			if fixture.engine == "typesafe" {
				assert.Equal(t, fixture.text, gjson.Get(body, "state").Str)
				assert.NotContains(t, body, inline)
				assert.NotContains(t, body, remote)
			} else {
				parts := gjson.Get(body, "input").Array()
				require.Len(t, parts, 2)
				assert.Equal(t, fixture.text, parts[0].Get("text").Str)
				assert.Contains(t, []string{inline, remote}, parts[1].Get("image_url.url").Str)
			}
		})
	}
}

func TestContentModerationFailureDiagnosticsSurviveNonHitRetention(t *testing.T) {
	var driver gorm.Dialector = sqlite.Open(":memory:")
	switch engine := os.Getenv("TEST_MODERATION_DIAGNOSTICS_DIALECT"); engine {
	case "", "sqlite":
	case "mysql":
		dsn := os.Getenv("TEST_MYSQL_DSN")
		require.NotEmpty(t, dsn)
		driver = mysql.Open(dsn)
	case "postgres":
		dsn := os.Getenv("TEST_POSTGRES_DSN")
		require.NotEmpty(t, dsn)
		driver = postgres.Open(dsn)
	default:
		t.Fatalf("unknown moderation diagnostics database: %s", engine)
	}
	database, err := gorm.Open(driver, &gorm.Config{NamingStrategy: schema.NamingStrategy{TablePrefix: "diag_retention_fixture_"}})
	require.NoError(t, err)
	connection, err := database.DB()
	require.NoError(t, err)
	connection.SetMaxOpenConns(1)
	var version string
	if driver.Name() == "sqlite" {
		require.NoError(t, database.Raw("SELECT sqlite_version()").Scan(&version).Error)
	} else {
		require.NoError(t, database.Raw("SELECT version()").Scan(&version).Error)
	}
	t.Logf("database version: %s", version)
	previous, previousType := model.DB, common.MainDatabaseType()
	model.DB = database
	common.SetMainDatabaseType(common.DatabaseType(driver.Name()))
	t.Cleanup(func() {
		assert.NoError(t, database.Migrator().DropTable(&model.ContentModerationAuditDetail{}, &model.ContentModerationAudit{}, &model.Option{}))
		model.DB = previous
		common.SetMainDatabaseType(previousType)
		assert.NoError(t, connection.Close())
	})
	require.NoError(t, database.AutoMigrate(&model.ContentModerationAudit{}, &model.ContentModerationAuditDetail{}, &model.Option{}))
	const rawProviderDetail = "fixture-private-provider-message"
	provider := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(writer, rawProviderDetail)
	}))
	t.Cleanup(provider.Close)
	for _, fixture := range []struct {
		name, mode string
		keepRows   bool
	}{
		{"synchronous without non-hit rows", "enforce", false},
		{"synchronous with non-hit rows", "enforce", true},
		{"observation without non-hit rows", "observe", false},
		{"observation with non-hit rows", "observe", true},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			installModerationTestInstance(t, map[string]any{"url": provider.URL + "/v1/moderations", "auditMode": fixture.mode,
				"auditRetryCount": 0, "auditRecordNonHits": fixture.keepRows})
			before := service.ModerationFailures()
			syncBefore := service.ModerationSynchronousChecks()
			queueBefore := service.ModerationQueueStatuses()["observations"]
			recordsBefore := service.ModerationQueueStatuses()["records"].Enqueued
			ctx := context.WithValue(t.Context(), common.RequestIdKey, fixture.name)
			const body = `{"model":"gpt-fixture","input":"Review this benign acceptance fixture"}`
			outcome := requestplugin.NewPlan().Run(ctx, requestplugin.Call{Stage: "ingress", Format: "openai_responses", Path: "/v1/responses", Model: "gpt-fixture",
				User: jsplugin.TransformUser{ID: 71}, Body: []byte(body)})
			require.Nil(t, outcome.Rejected)
			require.Nil(t, outcome.Failed)
			assert.Equal(t, body, string(outcome.Body))
			if fixture.mode == "observe" {
				require.EventuallyWithT(t, func(probe *assert.CollectT) {
					queue := service.ModerationQueueStatuses()["observations"]
					assert.Equal(probe, queueBefore.Processed+1, queue.Processed)
					assert.Equal(probe, queueBefore.Errors+1, queue.Errors)
				}, 5*time.Second, 10*time.Millisecond)
			} else {
				require.Len(t, outcome.Steps, 1)
				assert.Equal(t, "continue", outcome.Steps[0].Action)
				assert.Equal(t, "http_error", outcome.Steps[0].AuditFailure)
				trace, err := common.Marshal(outcome.Steps)
				require.NoError(t, err)
				assert.Equal(t, "http_error", gjson.GetBytes(trace, "0.audit_failure").Str)
				assert.NotContains(t, string(trace), rawProviderDetail)
				assert.Equal(t, syncBefore.Errors+1, service.ModerationSynchronousChecks().Errors)
			}
			failure := service.ModerationFailures()
			assert.Equal(t, before.Total+1, failure.Total)
			require.NotNil(t, failure.Last)
			assert.Equal(t, "http_error", failure.Last.Class)
			assert.Equal(t, http.StatusServiceUnavailable, failure.Last.HTTPStatus)
			assert.Equal(t, "ingress", failure.Last.Stage)
			serialized, err := common.Marshal(failure)
			require.NoError(t, err)
			assert.NotContains(t, string(serialized), rawProviderDetail)
			filter := model.ContentModerationAuditFilter{RequestID: fixture.name, Limit: 1}
			if fixture.keepRows {
				require.EventuallyWithT(t, func(probe *assert.CollectT) {
					rows, _, err := model.ListContentModerationAudits(t.Context(), filter)
					if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
						assert.Equal(probe, model.ModerationAuditFailure, rows[0].Decision)
						assert.Equal(probe, "http_error", rows[0].FailureClass)
						assert.Equal(probe, http.StatusServiceUnavailable, rows[0].UpstreamStatus)
					}
				}, 5*time.Second, 10*time.Millisecond)
			} else {
				assert.Equal(t, recordsBefore, service.ModerationQueueStatuses()["records"].Enqueued)
				rows, _, err := model.ListContentModerationAudits(t.Context(), filter)
				require.NoError(t, err)
				assert.Empty(t, rows)
			}
		})
	}
}

func TestContentModerationObservesPreparedInputAndChecksKnownHashesFirst(t *testing.T) {
	require.NoError(t, i18n.Init())
	var driver gorm.Dialector = sqlite.Open(":memory:")
	switch engine := os.Getenv("TEST_MODERATION_HISTORY_DIALECT"); engine {
	case "", "sqlite":
	case "mysql":
		dsn := os.Getenv("TEST_MYSQL_DSN")
		require.NotEmpty(t, dsn)
		driver = mysql.Open(dsn)
	case "postgres":
		dsn := os.Getenv("TEST_POSTGRES_DSN")
		require.NotEmpty(t, dsn)
		driver = postgres.Open(dsn)
	default:
		t.Fatalf("unknown moderation history database: %s", engine)
	}
	database, err := gorm.Open(driver, &gorm.Config{NamingStrategy: schema.NamingStrategy{TablePrefix: "moderation_history_fixture_"}})
	require.NoError(t, err)
	sqlDB, err := database.DB()
	require.NoError(t, err)
	versionQuery := "SELECT version()"
	if driver.Name() == "sqlite" {
		sqlDB.SetMaxOpenConns(1)
		versionQuery = "SELECT sqlite_version()"
	} else {
		sqlDB.SetMaxOpenConns(4)
	}
	var version string
	require.NoError(t, database.Raw(versionQuery).Scan(&version).Error)
	t.Logf("database version: %s", version)
	models := []any{&model.ContentModerationAudit{}, &model.ContentModerationAuditDetail{}, &model.ContentModerationRiskEntry{},
		&model.ContentModerationIncident{}, &model.ContentModerationSuspension{}, &model.User{}, &model.Option{}, &model.SystemTask{}, &model.Channel{}}
	require.NoError(t, database.AutoMigrate(models...))
	require.NoError(t, database.Create(&model.User{Id: 71, Username: "count-fixture", Role: common.RoleCommonUser, Status: common.UserStatusEnabled, AffCode: "mc1"}).Error)
	trustedUser := model.User{Id: 72, Username: "log-only-fixture", Role: common.RoleCommonUser, Status: common.UserStatusEnabled, AffCode: "mc2"}
	require.NoError(t, database.Create(&trustedUser).Error)
	previousDB, previousType := model.DB, common.MainDatabaseType()
	model.DB = database
	common.SetMainDatabaseType(common.DatabaseType(driver.Name()))
	t.Cleanup(func() {
		require.Eventually(t, func() bool {
			status := service.ModerationQueueStatuses()
			for _, name := range []string{"observations", "records", "notifications"} {
				if status[name].Active+status[name].Pending != 0 {
					return false
				}
			}
			return true
		}, 5*time.Second, 10*time.Millisecond)
		assert.NoError(t, database.Migrator().DropTable(models...))
		model.DB = previousDB
		common.SetMainDatabaseType(previousType)
		assert.NoError(t, sqlDB.Close())
	})
	started := make(chan string, 4)
	gate, release := context.WithCancel(t.Context())
	const delayedInput = "Queued log-only review fixture"
	const documentBlocker = "Hold the selected document worker"
	const scopeBlocker = "Hold the worker before narrowing scope"
	delayed, finishDelayed := context.WithCancel(t.Context())
	documentGate, finishDocument := context.WithCancel(t.Context())
	scopeGate, finishScope := context.WithCancel(t.Context())
	holds := map[string]context.Context{delayedInput: delayed, documentBlocker: documentGate, scopeBlocker: scopeGate}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		started <- string(body)
		if hold := holds[gjson.GetBytes(body, "input").Str]; hold != nil {
			select {
			case <-hold.Done():
			case <-req.Context().Done():
				return
			}
		}
		select {
		case <-gate.Done():
			w.Header().Set("Content-Type", "application/json")
			if req.URL.Path == "/v1/systemone" {
				_, _ = io.WriteString(w, typeSafeModerationResult("jev-fixture", map[string]float64{"violence": 0.99}))
				return
			}
			_, _ = w.Write([]byte(`{"model":"omni-moderation-actual","results":[{"category_scores":{"harassment":0.97,"violence":0.7}}]}`))
		case <-req.Context().Done():
		}
	}))
	t.Cleanup(server.Close)
	t.Cleanup(release)
	t.Cleanup(finishDelayed)
	t.Cleanup(finishDocument)
	t.Cleanup(finishScope)
	const blockMessage = "Fixture audit refusal"
	fields := map[string]any{"url": server.URL + "/v1/moderations", "auditMode": "observe", "auditHashPrecheck": false, "auditSampleRate": 100, "blockMessage": blockMessage,
		"auditErrorPolicy": "reject", "auditTimeoutMs": 30000, "auditRetryCount": 0,
		"auditAutoBanEnabled": false, "auditBanThreshold": 1, "auditBanHits": 1,
		"openAIThresholds":     []map[string]any{{"category": "violence", "threshold": 0.6}},
		"auditOnlyRecordUsers": []map[string]int{{"userId": 72}}}
	installModerationTestInstance(t, fields)
	profile := request_plugin_setting.GetInstances()[0].Config
	_, beforeKeys := service.ModerationKeyHealth(profile)
	require.Len(t, beforeKeys, 1)
	require.NotNil(t, beforeKeys[0].Traffic)
	const text = "new user turn"
	body, err := common.Marshal(map[string]any{"model": "gpt", "input": []any{
		map[string]string{"role": "system", "content": strings.Repeat("history ", 1+service.ModerationObservationMaxBytes/8)},
		map[string]string{"role": "user", "content": text},
	}})
	require.NoError(t, err)
	require.Greater(t, len(body), service.ModerationObservationMaxBytes)
	run := func(requestID string, userID int, payload []byte) requestplugin.Outcome {
		ctx := context.WithValue(t.Context(), common.RequestIdKey, requestID)
		return requestplugin.NewPlan().Run(ctx, requestplugin.Call{Stage: "ingress", Format: "openai_responses", Path: "/v1/responses", Route: "/v1/responses", Model: "gpt",
			User: jsplugin.TransformUser{ID: userID}, Token: &jsplugin.TransformToken{ID: 42, Name: "Fixture reviewer"}, Group: "pro", Body: payload})
	}
	returned := make(chan requestplugin.Outcome, 1)
	go func() { returned <- run("observed-compact", 71, body) }()
	select {
	case outcome := <-returned:
		require.Nil(t, outcome.Failed)
		require.Nil(t, outcome.Rejected)
		assert.True(t, bytes.Equal(body, outcome.Body), "observation must not change the model request")
	case <-time.After(5 * time.Second):
		t.Fatal("observation waited for an audit network response")
	}
	select {
	case payload := <-started:
		assert.Equal(t, text, gjson.Get(payload, "input").Str)
		assert.NotContains(t, payload, "history ")
	case <-time.After(5 * time.Second):
		t.Fatal("a compact audit was not dispatched for the large request")
	}
	_, activeKeys := service.ModerationKeyHealth(profile)
	require.Len(t, activeKeys, 1)
	require.NotNil(t, activeKeys[0].Traffic)
	assert.Equal(t, beforeKeys[0].Traffic.SynchronousIngress, activeKeys[0].Traffic.SynchronousIngress)
	assert.Equal(t, beforeKeys[0].Traffic.Background.Active+1, activeKeys[0].Traffic.Background.Active)
	release()
	var originalRiskHash string
	require.EventuallyWithT(t, func(probe *assert.CollectT) {
		rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: "observed-compact", Limit: 1})
		if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
			assert.Equal(probe, model.ModerationAuditHit, rows[0].Decision)
			assert.Equal(probe, "violence", rows[0].Category)
			assert.Equal(probe, []string{"violence"}, rows[0].MatchedCategories)
			assert.Equal(probe, "harassment", rows[0].HighestCategory)
			assert.Equal(probe, new(0.97), rows[0].HighestScore)
			assert.Equal(probe, new(int64(1)), rows[0].ViolationCount)
			assert.False(probe, rows[0].AutoDisabled, "the saved off switch wins over the effective threshold of a legacy writer")
			assert.NotEmpty(probe, rows[0].RiskHash)
			originalRiskHash = rows[0].RiskHash
			assert.Equal(probe, "omni-moderation-actual", rows[0].ActualEngineModel)
			assert.Empty(probe, rows[0].RulesVersion)
			assert.Nil(probe, rows[0].SkippedImages)
			assert.Equal(probe, "pro", rows[0].GroupName)
			assert.Equal(probe, "/v1/responses", rows[0].Endpoint)
			assert.Equal(probe, 42, rows[0].APIKeyID)
			assert.Equal(probe, "Fixture reviewer", rows[0].APIKeyName)
			assert.NotNil(probe, rows[0].UpstreamLatencyMS)
			assert.NotNil(probe, rows[0].QueueDelayMS)
		}
	}, 5*time.Second, 10*time.Millisecond)
	_, finishedKeys := service.ModerationKeyHealth(profile)
	require.Len(t, finishedKeys, 1)
	require.NotNil(t, finishedKeys[0].Traffic)
	assert.Equal(t, beforeKeys[0].Traffic.SynchronousIngress, finishedKeys[0].Traffic.SynchronousIngress)
	assert.Equal(t, beforeKeys[0].Traffic.Background.Total+1, finishedKeys[0].Traffic.Background.Total)

	t.Run("literal text and an actual image keep distinct histories", func(t *testing.T) {
		const literal = "data:image/png;base64,lit0"
		const input = `{"input":"` + literal + `"}`
		const seedID = "literal-data-url-is-text"
		outcome := run(seedID, 71, []byte(input))
		require.Nil(t, outcome.Failed)
		require.Nil(t, outcome.Rejected)
		assert.Equal(t, input, string(outcome.Body))
		select {
		case sent := <-started:
			assert.Equal(t, literal, gjson.Get(sent, "input").Str)
		case <-time.After(5 * time.Second):
			t.Fatal("literal text did not reach the audit fixture")
		}
		require.EventuallyWithT(t, func(probe *assert.CollectT) {
			rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: seedID, Limit: 1})
			if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
				assert.Equal(probe, model.ModerationAuditHit, rows[0].Decision)
				assert.NotEmpty(probe, rows[0].RiskHash)
				assert.False(probe, rows[0].CoverageIncomplete)
			}
		}, 5*time.Second, 10*time.Millisecond)
		precheck := maps.Clone(fields)
		precheck["auditSampleRate"], precheck["auditHashPrecheck"] = 0, true
		installModerationTestInstance(t, precheck)
		const textPart = `{"input":[{"role":"user","content":[{"type":"input_text","text":"` + literal + `"}]}]}`
		known := run("literal-data-url-text-history", 71, []byte(textPart))
		require.Nil(t, known.Failed)
		require.NotNil(t, known.Rejected)
		assert.Equal(t, "moderation.flagged", known.Rejected.Code)
		const imagePart = `{"input":[{"role":"user","content":[{"type":"input_image","image_url":"` + literal + `"}]}]}`
		image := run("separate-data-url-image", 71, []byte(imagePart))
		require.Nil(t, image.Failed)
		assert.Nil(t, image.Rejected)
		assert.Empty(t, started, "a real image with these bytes does not reuse the text history")
	})

	t.Run("large structured observation reuses the audited prefix before zero sampling", func(t *testing.T) {
		const requestID = "observed-structured-long-turn"
		prefix := strings.Repeat("课", 12000)
		tail := strings.Repeat("next part ", (600<<10)/len("next part ")) + "fixture tail"
		body, err := common.Marshal(map[string]any{"input": []any{map[string]any{"role": "user", "content": []map[string]string{
			{"type": "input_text", "text": prefix}, {"type": "input_text", "text": tail},
		}}}})
		require.NoError(t, err)
		outcome := run(requestID, 71, body)
		require.Nil(t, outcome.Failed)
		require.Nil(t, outcome.Rejected, "preparing a large observation must not reject the request")
		assert.True(t, bytes.Equal(body, outcome.Body))
		select {
		case sent := <-started:
			assert.True(t, gjson.Get(sent, "input").Str == prefix)
		case <-time.After(5 * time.Second):
			t.Fatal("the compact observation did not reach the provider")
		}
		var riskHash string
		require.EventuallyWithT(t, func(probe *assert.CollectT) {
			rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: requestID, Limit: 1})
			if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
				assert.Equal(probe, model.ModerationAuditHit, rows[0].Decision)
				assert.True(probe, rows[0].CoverageIncomplete)
				assert.NotEmpty(probe, rows[0].RiskHash)
				riskHash = rows[0].RiskHash
			}
		}, 5*time.Second, 10*time.Millisecond)

		precheck := maps.Clone(fields)
		precheck["auditMode"], precheck["auditSampleRate"], precheck["auditHashPrecheck"] = "enforce", 0, true
		installModerationTestInstance(t, precheck)
		equivalent, err := common.Marshal(map[string]string{"input": prefix + "\t\u00a0" + tail})
		require.NoError(t, err)
		const precheckID = "known-structured-long-turn"
		hit := run(precheckID, 71, equivalent)
		require.Nil(t, hit.Failed)
		require.NotNil(t, hit.Rejected)
		assert.Equal(t, "moderation.flagged", hit.Rejected.Code)
		assert.Equal(t, fmt.Sprintf("%s（hash: %x）", blockMessage, sha256.Sum256([]byte("text:"+prefix))), hit.Rejected.Message)
		assert.NotContains(t, hit.Rejected.Message, riskHash)
		changed, err := common.Marshal(map[string]string{"input": prefix + " " + tail + " changed"})
		require.NoError(t, err)
		changedTail := run("changed-structured-long-tail", 71, changed)
		require.Nil(t, changedTail.Failed)
		require.NotNil(t, changedTail.Rejected, "Sub2API keys the history by the audited prefix, not the omitted tail")
		assert.Equal(t, hit.Rejected.Message, changedTail.Rejected.Message)
		changedPrefix, err := common.Marshal(map[string]string{"input": "新" + prefix + " " + tail})
		require.NoError(t, err)
		miss := run("changed-structured-long-prefix", 71, changedPrefix)
		require.Nil(t, miss.Failed)
		assert.Nil(t, miss.Rejected, "a different audited prefix does not match history")
		assert.Empty(t, started, "zero sampling uses only the history precheck")
		require.EventuallyWithT(t, func(probe *assert.CollectT) {
			rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: precheckID, Limit: 1})
			if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
				assert.Equal(probe, model.ModerationAuditHistory, rows[0].Decision)
				assert.Equal(probe, riskHash, rows[0].RiskHash)
				assert.Nil(probe, rows[0].UpstreamLatencyMS)
			}
		}, 5*time.Second, 10*time.Millisecond)
	})

	t.Run("large document observation retains only the selected input", func(t *testing.T) {
		const requestID = "deferred-large-document-fixture"
		defer finishDocument()
		draft := maps.Clone(fields)
		draft["auditWorkers"] = 1
		installModerationTestInstance(t, draft)
		blocker, err := common.Marshal(map[string]string{"input": documentBlocker})
		require.NoError(t, err)
		require.Nil(t, run("deferred-document-blocker", 71, blocker).Failed)
		select {
		case sent := <-started:
			require.Equal(t, documentBlocker, gjson.Get(sent, "input").Str)
		case <-time.After(5 * time.Second):
			t.Fatal("the fixture did not occupy the document worker")
		}
		prefix := strings.Repeat("册", 12000)
		tail := strings.Repeat("后", (33<<20)/len("后")+1) + " tail"
		const documentText = "A queued document note"
		olderDocument := fileAttachment("older.pdf", "application/pdf", onePagePDF("An overwritten note"))
		metadataDocument := fileAttachment("metadata.txt", "text/plain", []byte("This metadata is not user content"))
		payload := []byte(`{"model":"gpt","input":[{"role":"user","metadata":{"preview":` + metadataDocument + `},"content":[` + olderDocument + `],"\u0063ontent":[{"type":"input_text","text":"` + prefix + ` ` + tail + `"},` +
			fileAttachment("notes.pdf", "application/pdf", onePagePDF(documentText)) + `]}]}`)
		forwarded := sha256.Sum256(payload)
		beforeQueue := service.ModerationQueueStatuses()["observations"].Enqueued
		outcome := run(requestID, 71, payload)
		require.Nil(t, outcome.Rejected)
		require.Nil(t, outcome.Failed)
		assert.Equal(t, forwarded, sha256.Sum256(outcome.Body), "deferring the document must not alter the original body")
		require.Equal(t, beforeQueue+1, service.ModerationQueueStatuses()["observations"].Enqueued, "retained input fits even when the transport body is larger than the queue budget")
		require.Equal(t, 1, service.ModerationQueueStatuses()["observations"].Pending)
		assert.Empty(t, started, "the queued document does not wait for the busy worker")
		clear(payload)
		finishDocument()
		select {
		case sent := <-started:
			assert.True(t, gjson.Get(sent, "input").Str == prefix)
		case <-time.After(5 * time.Second):
			t.Fatal("the deferred document did not reach the provider")
		}
		require.EventuallyWithT(t, func(probe *assert.CollectT) {
			rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: requestID, Limit: 1})
			if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
				assert.Equal(probe, model.ModerationAuditHit, rows[0].Decision)
				assert.True(probe, rows[0].CoverageIncomplete, "semantic provider text was truncated")
				assert.NotEmpty(probe, rows[0].RiskHash)
			}
		}, 5*time.Second, 10*time.Millisecond)
		precheck := maps.Clone(fields)
		precheck["auditMode"], precheck["auditSampleRate"], precheck["auditHashPrecheck"] = "enforce", 0, true
		installModerationTestInstance(t, precheck)
		equivalent, err := common.Marshal(map[string]string{"input": prefix + " " + tail + " " + documentText})
		require.NoError(t, err)
		history := run("known-deferred-document-text", 71, equivalent)
		require.Nil(t, history.Failed)
		require.NotNil(t, history.Rejected, "the queued review must seed the same audited prefix as a direct request")
		assert.Equal(t, "moderation.flagged", history.Rejected.Code)
		assert.Empty(t, started)
	})

	t.Run("image edit history follows source mask markup order", func(t *testing.T) {
		const prompt = "Adjust this image fixture"
		const sourceImage = "https://example.invalid/base.png"
		const maskImage = "https://example.invalid/mask.png"
		const markupImage = "https://example.invalid/markup.png"
		const original = `{"prompt":"` + prompt + `","markup":{"image_url":"` + markupImage + `"},"mask":{"image_url":"` + maskImage + `"},"images":[{"image_url":"` + sourceImage + `"}]}`
		const reordered = `{"prompt":"` + prompt + `","images":[{"image_url":"` + sourceImage + `"}],"mask":{"image_url":"` + maskImage + `"},"markup":{"image_url":"` + markupImage + `"}}`
		const direct = `{"prompt":"` + prompt + `","markup":"` + markupImage + `","image":["` + sourceImage + `"],"mask":"  ` + maskImage + `  "}`
		const alternative = `{"prompt":"` + prompt + `","images":[{"url":"` + sourceImage + `"}],"mask":{"url":"` + maskImage + `"},"markup":{"url":"` + markupImage + `"}}`
		runEdit := func(requestID, body string) requestplugin.Outcome {
			ctx := context.WithValue(t.Context(), common.RequestIdKey, requestID)
			return requestplugin.NewPlan().Run(ctx, requestplugin.Call{Stage: "ingress", Format: "openai_image", Path: "/v1/images/edits", Model: "gpt-image-fixture",
				User: jsplugin.TransformUser{ID: 71}, Group: "pro", Body: []byte(body)})
		}
		installModerationTestInstance(t, fields)
		const seedID = "image-edit-review-fixture"
		seeded := runEdit(seedID, original)
		require.Nil(t, seeded.Failed)
		require.Nil(t, seeded.Rejected)
		assert.Equal(t, original, string(seeded.Body))
		select {
		case trace := <-started:
			assert.Equal(t, prompt, gjson.Get(trace, "input.0.text").Str)
			assert.Contains(t, []string{sourceImage, maskImage, markupImage}, gjson.Get(trace, "input.1.image_url.url").Str)
		case <-time.After(5 * time.Second):
			t.Fatal("the image edit did not reach the fixture moderation endpoint")
		}
		awaitHit := func(requestID string) {
			t.Helper()
			require.EventuallyWithT(t, func(probe *assert.CollectT) {
				rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: requestID, Limit: 1})
				if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
					assert.Equal(probe, model.ModerationAuditHit, rows[0].Decision)
					assert.NotEmpty(probe, rows[0].RiskHash)
				}
			}, 5*time.Second, 10*time.Millisecond)
		}
		awaitHit(seedID)
		const textOnlyID = "image-edit-text-history-fixture"
		require.Nil(t, runEdit(textOnlyID, `{"prompt":"`+prompt+`"}`).Rejected)
		select {
		case trace := <-started:
			assert.Equal(t, prompt, gjson.Get(trace, "input").Str)
		case <-time.After(5 * time.Second):
			t.Fatal("the text-only fixture did not reach moderation")
		}
		awaitHit(textOnlyID)
		const partialID = "image-edit-partial-review-fixture"
		const temporaryImage = `{"prompt":"` + prompt + `","images":["oss://fixture/current.png"]}`
		partial := runEdit(partialID, temporaryImage)
		require.Nil(t, partial.Failed)
		require.Nil(t, partial.Rejected)
		assert.Equal(t, temporaryImage, string(partial.Body))
		select {
		case trace := <-started:
			assert.Equal(t, prompt, gjson.Get(trace, "input").Str)
			assert.NotContains(t, trace, "oss://")
		case <-time.After(5 * time.Second):
			t.Fatal("the available text was not sent for partial review")
		}
		require.EventuallyWithT(t, func(probe *assert.CollectT) {
			rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: partialID, Limit: 1})
			if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
				assert.Equal(probe, model.ModerationAuditHit, rows[0].Decision)
				assert.True(probe, rows[0].CoverageIncomplete)
				assert.Empty(probe, rows[0].RiskHash)
			}
		}, 5*time.Second, 10*time.Millisecond)
		precheck := maps.Clone(fields)
		precheck["auditMode"], precheck["auditSampleRate"], precheck["auditHashPrecheck"] = "enforce", 0, true
		installModerationTestInstance(t, precheck)
		known := runEdit("image-edit-reordered-fixture", reordered)
		require.Nil(t, known.Failed)
		require.NotNil(t, known.Rejected, "reordering JSON members does not change the roles of the images")
		assert.Equal(t, "moderation.flagged", known.Rejected.Code)
		material := fmt.Sprintf("text:%s\nimage:%x\nimage:%x\nimage:%x", prompt,
			sha256.Sum256([]byte(sourceImage)), sha256.Sum256([]byte(maskImage)), sha256.Sum256([]byte(markupImage)))
		assert.Equal(t, fmt.Sprintf("%s（hash: %x）", blockMessage, sha256.Sum256([]byte(material))), known.Rejected.Message)
		assert.Equal(t, reordered, string(known.Body))
		bare := runEdit("image-edit-direct-url-history-fixture", direct)
		require.Nil(t, bare.Failed)
		require.NotNil(t, bare.Rejected)
		assert.Equal(t, known.Rejected.Message, bare.Rejected.Message, "plain URLs use the same complete image fingerprint")
		assert.Equal(t, direct, string(bare.Body))
		alternate := runEdit("image-edit-alternate-url-history-fixture", alternative)
		require.Nil(t, alternate.Failed)
		require.NotNil(t, alternate.Rejected)
		assert.Equal(t, known.Rejected.Message, alternate.Rejected.Message, "declared URL objects use the same complete image fingerprint")
		assert.Equal(t, alternative, string(alternate.Body))
		for _, fixture := range []struct{ name, images string }{
			{"file-id", `[{"file_id":"file-local-fixture"}]`},
			{"temporary-upload", `["oss://fixture/current.png"]`},
			{"opaque-image-url", `[{"image_url":{"url":"oss://fixture/current.png"}}]`},
			{"unknown-image-object", `[{"upload_id":"unresolved"}]`},
		} {
			unresolved := `{"prompt":"` + prompt + `","images":` + fixture.images + `}`
			unknown := runEdit("image-edit-unresolved-"+fixture.name, unresolved)
			require.Nil(t, unknown.Failed)
			assert.Nil(t, unknown.Rejected, "%s cannot match text-only history", fixture.name)
			assert.Equal(t, unresolved, string(unknown.Body))
		}
		mixed := strings.Replace(reordered, `"images":[`, `"images":["oss://fixture/current.png",`, 1)
		unknown := runEdit("image-edit-partial-image-history-fixture", mixed)
		require.Nil(t, unknown.Failed)
		assert.Nil(t, unknown.Rejected, "known images plus an unresolved image cannot match complete image history")
		assert.Equal(t, mixed, string(unknown.Body))
		literal := runEdit("image-edit-literal-text-history-fixture", `{"prompt":"`+prompt+`","preview":"oss://fixture/current.png"}`)
		require.NotNil(t, literal.Rejected, "a URI outside a declared image field does not change text-only history")
		assert.Equal(t, "moderation.flagged", literal.Rejected.Code)
		assert.Empty(t, started, "the equivalent image edit must not be sent again")
	})

	t.Run("queued selected documents do not cross a narrowed user scope", func(t *testing.T) {
		defer finishScope()
		draft := maps.Clone(fields)
		draft["auditWorkers"], draft["scope"], draft["auditRecordNonHits"] = 1, "all_user", true
		installModerationTestInstance(t, draft)
		blocker, err := common.Marshal(map[string]string{"input": scopeBlocker})
		require.NoError(t, err)
		require.Nil(t, run("document-observation-scope-blocker", 71, blocker).Failed)
		select {
		case sent := <-started:
			require.Equal(t, scopeBlocker, gjson.Get(sent, "input").Str)
		case <-time.After(5 * time.Second):
			t.Fatal("the fixture did not occupy the observation worker")
		}
		const requestID = "deferred-document-scope-narrowed"
		body := []byte(`{"input":[{"role":"user","content":"` + strings.Repeat("older user text ", (600<<10)/len("older user text ")) +
			`"},{"role":"user","content":[{"type":"input_text","text":"Current text"},` +
			fileAttachment("scope.pdf", "application/pdf", onePagePDF("Current document")) + `]}]}`)
		outcome := run(requestID, 71, body)
		require.Nil(t, outcome.Failed)
		require.Nil(t, outcome.Rejected)
		require.Equal(t, 1, service.ModerationQueueStatuses()["observations"].Pending)
		draft["scope"] = "last_user"
		installModerationTestInstance(t, draft)
		finishScope()
		require.EventuallyWithT(t, func(probe *assert.CollectT) {
			rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: requestID, Limit: 1})
			if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
				assert.Equal(probe, model.ModerationAuditSkipped, rows[0].Decision)
				assert.Equal(probe, "settings_changed", rows[0].FailureClass)
				assert.Empty(probe, rows[0].RiskHash)
			}
		}, 5*time.Second, 10*time.Millisecond)
		assert.Empty(t, started)
	})

	t.Run("observations without configured credentials do not take worker slots", func(t *testing.T) {
		const imageOnly = `{"model":"gpt","input":[{"role":"user","content":[{"type":"input_image","image_url":"data:image/png;base64,iVBORw0KGgo="}]}]}`
		document := `{"model":"gpt","input":[{"role":"user","content":[{"type":"input_text","text":"Review this fixture"},` +
			fileAttachment("notes.pdf", "application/pdf", onePagePDF("A short note")) + `]}]}`
		for _, fixture := range []struct {
			id, engine, payload string
			keepDiagnostics     bool
		}{
			{"no-key-openai-text", "openai", `{"model":"gpt","input":"A new prompt"}`, false},
			{"no-key-openai-image", "openai", imageOnly, true},
			{"no-key-openai-deferred", "openai", document, true},
			{"no-key-typesafe-text", "typesafe", `{"model":"gpt","input":"A new prompt"}`, true},
		} {
			draft := map[string]any{"engine": fixture.engine, "baseUrl": server.URL, "typeSafeBaseUrl": server.URL,
				"auditMode": "observe", "auditRecordNonHits": fixture.keepDiagnostics, "auditStoreExcerpt": true, "auditErrorPolicy": "reject"}
			installModerationTestInstance(t, draft)
			beforeQueue := service.ModerationQueueStatuses()["observations"]
			beforeFailures := service.ModerationFailures()
			outcome := run(fixture.id, 71, []byte(fixture.payload))
			require.Nil(t, outcome.Failed)
			require.Nil(t, outcome.Rejected, "the observation may not enforce the configured error policy")
			assert.Equal(t, fixture.payload, string(outcome.Body))
			require.Equal(t, beforeQueue.Enqueued, service.ModerationQueueStatuses()["observations"].Enqueued, fixture.id)
			afterFailures := service.ModerationFailures()
			assert.Equal(t, beforeFailures.Total+1, afterFailures.Total)
			require.NotNil(t, afterFailures.Last)
			assert.Equal(t, "no_usable_key", afterFailures.Last.Class)
			assert.Equal(t, fixture.engine, afterFailures.Last.Engine)
			assert.Zero(t, afterFailures.Last.HTTPStatus)
			filter := model.ContentModerationAuditFilter{RequestID: fixture.id, Limit: 1}
			if !fixture.keepDiagnostics {
				rows, _, err := model.ListContentModerationAudits(t.Context(), filter)
				require.NoError(t, err)
				assert.Empty(t, rows)
				continue
			}
			require.EventuallyWithT(t, func(probe *assert.CollectT) {
				rows, _, err := model.ListContentModerationAudits(t.Context(), filter)
				if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
					assert.Equal(probe, model.ModerationAuditSkipped, rows[0].Decision)
					assert.Equal(probe, "no_usable_key", rows[0].FailureClass)
					assert.Empty(probe, rows[0].InputExcerpt)
					assert.Nil(probe, rows[0].QueueDelayMS)
					assert.Nil(probe, rows[0].UpstreamLatencyMS)
				}
			}, 4*time.Second, 10*time.Millisecond)
		}
		assert.Empty(t, started)
		installModerationTestInstance(t, map[string]any{"baseUrl": server.URL, "auditMode": "observe", "auditHashPrecheck": true})
		assert.NotNil(t, run("known-hash-without-configured-keys", 71, body).Rejected, "the local precheck must run before checking credentials")
		assert.Empty(t, started)
		const withOlderDocument = `{"input":[{"role":"user","content":[`
		olderDocument := fileAttachment("older.pdf", "application/pdf", onePagePDF("An earlier user note"))
		currentTurn := []byte(withOlderDocument + olderDocument + `]},{"role":"user","content":"` + text + `"}]}`)
		require.Less(t, len(currentTurn), service.ModerationObservationMaxBytes)
		known := run("known-current-turn-with-unselected-document", 71, currentTurn)
		require.Nil(t, known.Failed)
		require.NotNil(t, known.Rejected, "an older document must not delay the current turn's history check or make it depend on a provider key")
		assert.Equal(t, "moderation.flagged", known.Rejected.Code)
		assert.Equal(t, currentTurn, known.Body)
		assert.Empty(t, started)
		installModerationTestInstance(t, map[string]any{"baseUrl": server.URL, "auditMode": "observe", "auditSampleRate": 0, "auditRecordNonHits": true})
		beforeQueue := service.ModerationQueueStatuses()["observations"]
		beforeFailures := service.ModerationFailures()
		require.Nil(t, run("zero-sample-deferred-input", 71, []byte(document)).Rejected)
		assert.Equal(t, beforeQueue.Enqueued, service.ModerationQueueStatuses()["observations"].Enqueued)
		assert.Equal(t, beforeFailures.Total, service.ModerationFailures().Total, "a request excluded by sampling is not a configuration failure")
		assert.Empty(t, started)

		t.Run("a deferred log-only history check survives zero sampling and an empty key pool", func(t *testing.T) {
			seed := maps.Clone(fields)
			seed["auditMode"], seed["auditEmailOnHit"] = "enforce", false
			installModerationTestInstance(t, seed)
			const seedID = "deferred-local-history-source"
			assert.NotNil(t, run(seedID, 71, []byte(`{"model":"gpt","input":"Review this fixture A short note"}`)).Rejected)
			require.Len(t, started, 1)
			<-started
			require.EventuallyWithT(t, func(probe *assert.CollectT) {
				rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: seedID, Limit: 1})
				if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
					assert.NotEmpty(probe, rows[0].RiskHash)
				}
			}, 4*time.Second, 10*time.Millisecond)
			installModerationTestInstance(t, map[string]any{"baseUrl": server.URL, "auditMode": "observe", "auditSampleRate": 0,
				"auditOnlyRecordUsers": []map[string]int{{"userId": 72}}, "auditHashPrecheck": true})
			const requestID = "only-record-document-without-keys"
			outcome := run(requestID, 72, []byte(document))
			assert.Nil(t, outcome.Rejected)
			assert.Nil(t, outcome.Failed)
			assert.Equal(t, document, string(outcome.Body))
			require.EventuallyWithT(t, func(probe *assert.CollectT) {
				rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: requestID, Limit: 1})
				if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
					assert.Equal(probe, model.ModerationAuditHistory, rows[0].Decision)
					assert.Equal(probe, "only_record", rows[0].Mode)
					assert.Empty(probe, rows[0].RiskHash)
					assert.Nil(probe, rows[0].UpstreamLatencyMS)
				}
			}, 4*time.Second, 10*time.Millisecond)
			assert.Empty(t, started)
		})
	})

	fields["auditSampleRate"] = 0
	installModerationTestInstance(t, fields)
	unverified := run("observed-known-with-precheck-off", 71, body)
	assert.Nil(t, unverified.Rejected, "collecting a fingerprint does not enable the precheck")
	assert.Empty(t, started)
	fields["auditHashPrecheck"] = true
	installModerationTestInstance(t, fields)
	const knownRequestID = "observed-known-at-zero-sample"
	known := run(knownRequestID, 71, body)
	require.NotNil(t, known.Rejected)
	assert.Equal(t, "moderation.flagged", known.Rejected.Code)
	assert.Equal(t, fmt.Sprintf("%s（hash: %x）", blockMessage, sha256.Sum256([]byte("text:"+text))), known.Rejected.Message)
	assert.NotContains(t, known.Rejected.Message, originalRiskHash)
	assert.NotContains(t, known.Rejected.Message, text)
	exempt := run("observed-log-only-at-zero-sample", 72, body)
	assert.Nil(t, exempt.Rejected)
	assert.Nil(t, exempt.Failed)
	assert.Equal(t, body, exempt.Body)
	assert.Empty(t, started, "known hashes and zero sampling must not call the audit provider")
	require.EventuallyWithT(t, func(probe *assert.CollectT) {
		rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: knownRequestID, Limit: 1})
		if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
			assert.Equal(probe, model.ModerationAuditHistory, rows[0].Decision)
			assert.Equal(probe, "violence", rows[0].Category)
			assert.Equal(probe, []string{"hash"}, rows[0].MatchedCategories)
			assert.Equal(probe, "hash", rows[0].HighestCategory)
			assert.Equal(probe, new(1.0), rows[0].HighestScore)
			assert.JSONEq(probe, `{"hash":1}`, rows[0].Scores)
			assert.Equal(probe, originalRiskHash, rows[0].RiskHash)
			assert.Nil(probe, rows[0].ViolationCount)
			assert.Nil(probe, rows[0].UpstreamLatencyMS)
		}
	}, 5*time.Second, 10*time.Millisecond)
	require.EventuallyWithT(t, func(probe *assert.CollectT) {
		rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: "observed-log-only-at-zero-sample", Limit: 1})
		if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
			assert.Equal(probe, model.ModerationAuditHistory, rows[0].Decision)
			assert.Equal(probe, "only_record", rows[0].Mode)
			assert.Equal(probe, "violence", rows[0].Category)
			assert.Empty(probe, rows[0].RiskHash)
			assert.False(probe, rows[0].AutoDisabled)
			assert.Empty(probe, rows[0].HitEmail)
			assert.Empty(probe, rows[0].BanEmail)
			assert.Nil(probe, rows[0].ViolationCount)
			assert.Nil(probe, rows[0].UpstreamLatencyMS)
		}
	}, 5*time.Second, 10*time.Millisecond)

	fields["auditSampleRate"] = 100
	installModerationTestInstance(t, fields)
	const image = "data:image/png;base64,YQ=="
	const mixed = `{"model":"gpt","input":[{"role":"user","content":[{"type":"input_text","text":"` + text + `"},{"type":"input_image","image_url":"` + image + `"}]}]}`
	media := run("observed-inline-image", 71, []byte(mixed))
	require.Nil(t, media.Rejected, "a text-only history match must not block the multimodal request")
	require.Nil(t, media.Failed)
	assert.Equal(t, mixed, string(media.Body))
	select {
	case payload := <-started:
		assert.Equal(t, text, gjson.Get(payload, "input.0.text").Str)
		assert.Equal(t, image, gjson.Get(payload, "input.1.image_url.url").Str)
	case <-time.After(5 * time.Second):
		t.Fatal("the observation worker did not receive the prepared inline image")
	}
	require.EventuallyWithT(t, func(probe *assert.CollectT) {
		rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: "observed-inline-image", Limit: 1})
		if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
			assert.Equal(probe, model.ModerationAuditHit, rows[0].Decision)
			assert.NotEmpty(probe, rows[0].RiskHash)
		}
	}, 5*time.Second, 10*time.Millisecond)

	imageRequest := func(text string, images ...string) []byte {
		encoded, err := common.Marshal(text)
		require.NoError(t, err)
		return []byte(`{"model":"gpt","input":[{"role":"user","content":[{"type":"input_text","text":` + string(encoded) +
			`},` + strings.Join(images, ",") + `]}]}`)
	}
	inlinePart := `{"type":"input_image","image_url":"` + image + `"}`
	changedPart := `{"type":"input_image","image_url":"data:image/png;base64,Yg=="}`
	thirdPart := `{"type":"input_image","image_url":"data:image/png;base64,Yw=="}`
	remotePart := `{"type":"input_image","image_url":"https://images.example.invalid/avatar.png"}`
	otherRemotePart := `{"type":"input_image","image_url":"https://images.example.invalid/other.png"}`
	multi := imageRequest(text, inlinePart, changedPart)
	remote := imageRequest(text, remotePart)
	for _, fixture := range []struct {
		name       string
		body       []byte
		selections []string
	}{
		{"ordered distinct inline images", multi, []string{image, "data:image/png;base64,Yg=="}},
		{"remote image URL", remote, []string{"https://images.example.invalid/avatar.png"}},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			outcome := run(fixture.name, 71, fixture.body)
			require.Nil(t, outcome.Failed)
			require.Nil(t, outcome.Rejected)
			assert.Equal(t, fixture.body, outcome.Body)
			select {
			case payload := <-started:
				parts := gjson.Get(payload, "input").Array()
				require.Len(t, parts, 2, "only one of the candidates goes to the provider")
				assert.Equal(t, text, parts[0].Get("text").Str)
				assert.Contains(t, fixture.selections, parts[1].Get("image_url.url").Str)
			case <-time.After(5 * time.Second):
				t.Fatal("the prepared input did not get audited")
			}
			require.EventuallyWithT(t, func(probe *assert.CollectT) {
				rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: fixture.name, Limit: 1})
				if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
					assert.Equal(probe, model.ModerationAuditHit, rows[0].Decision)
					assert.NotEmpty(probe, rows[0].RiskHash)
				}
			}, 5*time.Second, 10*time.Millisecond)
		})
	}
	fields["auditSampleRate"] = 0
	installModerationTestInstance(t, fields)
	for _, fixture := range []struct {
		name  string
		body  []byte
		user  int
		block bool
	}{
		{"same image and text", []byte(mixed), 71, true},
		{"same bytes in the MIME and data fields", imageRequest(text, `{"type":"input_image","mime_type":"image/png","data":" YQ== "}`), 71, true},
		{"unresolved alternate image URL does not match text history", imageRequest(text, `{"type":"input_image","url":"oss://fixture/current.png"}`), 71, false},
		{"empty image declaration does not match text history", imageRequest(text, `{"type":"input_image"}`), 71, false},
		{"duplicate copies of one image", imageRequest(text, inlinePart, inlinePart), 71, true},
		{"all images in the same order", multi, 71, true},
		{"same ordered distinct images with copies", imageRequest(text, inlinePart, changedPart, inlinePart), 71, true},
		{"different order of known images", imageRequest(text, changedPart, inlinePart), 71, false},
		{"substituted second image", imageRequest(text, inlinePart, thirdPart), 71, false},
		{"same remote image URL", remote, 71, true},
		{"changed remote image URL", imageRequest(text, otherRemotePart), 71, false},
		{"same text with a changed image", imageRequest(text, changedPart), 71, false},
		{"same image with changed text", imageRequest("more text", inlinePart), 71, false},
		{"log-only user with a known image", []byte(mixed), 72, false},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			outcome := run(fixture.name, fixture.user, fixture.body)
			require.Nil(t, outcome.Failed)
			assert.Equal(t, fixture.body, outcome.Body)
			if fixture.block {
				require.NotNil(t, outcome.Rejected)
				assert.Equal(t, "moderation.flagged", outcome.Rejected.Code)
				if fixture.name == "same image and text" || fixture.name == "same bytes in the MIME and data fields" {
					material := fmt.Sprintf("text:%s\nimage:%x", text, sha256.Sum256([]byte(image)))
					assert.Equal(t, fmt.Sprintf("%s（hash: %x）", blockMessage, sha256.Sum256([]byte(material))), outcome.Rejected.Message)
				}
			} else {
				assert.Nil(t, outcome.Rejected)
			}
			assert.Empty(t, started, "history and zero sampling must not contact the provider")
		})
	}
	fields["auditSampleRate"] = 100
	installModerationTestInstance(t, fields)
	for _, fixture := range []struct {
		name string
		body []byte
		user int
	}{
		{"unresolved image reference", imageRequest(text, inlinePart, `{"type":"input_image","file_id":"file-fixture"}`), 71},
		{"unresolved alternate image URL", imageRequest(text, `{"type":"input_image","url":"oss://fixture/current.png"}`), 71},
		{"empty inline image", imageRequest(text, `{"type":"input_image","media_type":"image/png","data":" "}`), 71},
		{"truncated text with an unresolved document", imageRequest(strings.Repeat("中", 12000)+"另一尾", inlinePart, `{"type":"input_file","file_id":"file-fixture"}`), 71},
		{"log-only user does not seed history", imageRequest("new log-only input", inlinePart), 72},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			outcome := run(fixture.name, fixture.user, fixture.body)
			require.Nil(t, outcome.Failed)
			require.Nil(t, outcome.Rejected)
			assert.Equal(t, fixture.body, outcome.Body)
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("the incomplete input did not get an audit")
			}
			require.EventuallyWithT(t, func(probe *assert.CollectT) {
				rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: fixture.name, Limit: 1})
				if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
					assert.Equal(probe, model.ModerationAuditHit, rows[0].Decision)
					assert.Empty(probe, rows[0].RiskHash)
					assert.Equal(probe, fixture.user == 71, rows[0].CoverageIncomplete)
				}
			}, 5*time.Second, 10*time.Millisecond)
		})
	}
	t.Run("short and long inputs share the audited prefix and ordered images", func(t *testing.T) {
		const instanceID = "long-input-history-fixture"
		prefix := strings.Repeat("园", 11999) + "🌱"
		short := imageRequest(prefix, inlinePart)
		long := imageRequest(prefix+"  original  ending ", inlinePart)
		config := maps.Clone(fields)
		config["auditSampleRate"], config["auditHashPrecheck"] = 100, false
		installModerationTestInstanceWithID(t, instanceID, config)
		load := func(requestID string) model.ContentModerationAudit {
			var event model.ContentModerationAudit
			require.EventuallyWithT(t, func(probe *assert.CollectT) {
				rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: requestID, Limit: 1})
				if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
					event = rows[0]
				}
			}, 5*time.Second, 10*time.Millisecond)
			return event
		}
		shortOutcome := run("short-exact-seed", 71, short)
		require.Nil(t, shortOutcome.Failed)
		require.Nil(t, shortOutcome.Rejected)
		select {
		case payload := <-started:
			assert.True(t, gjson.Get(payload, "input.0.text").Str == prefix)
		case <-time.After(5 * time.Second):
			t.Fatal("the exact short input was not reviewed")
		}
		shortEvent := load("short-exact-seed")
		require.NotEmpty(t, shortEvent.RiskHash)

		config["engine"], config["typeSafeUrl"], config["typeSafeApiKey"] = "typesafe", server.URL+"/v1/systemone", "fixture-typesafe-key"
		installModerationTestInstanceWithID(t, instanceID, config)
		observed := run("long-exact-seed", 71, long)
		require.Nil(t, observed.Failed)
		require.Nil(t, observed.Rejected, "a disabled precheck allows both inputs to reach their reviewer")
		assert.True(t, bytes.Equal(long, observed.Body))
		select {
		case payload := <-started:
			assert.True(t, gjson.Get(payload, "state").Str == prefix, "the endpoint still receives only the bounded prefix")
			assert.NotContains(t, payload, "original ending")
		case <-time.After(5 * time.Second):
			t.Fatal("the exact long input was not reviewed")
		}
		longEvent := load("long-exact-seed")
		assert.Equal(t, model.ModerationAuditHit, longEvent.Decision)
		assert.True(t, longEvent.CoverageIncomplete, "the stored audit remains honest about its coverage")
		assert.Equal(t, shortEvent.RiskHash, longEvent.RiskHash, "the same reviewed text and images share one fingerprint across engines")

		config["engine"], config["auditSampleRate"], config["auditHashPrecheck"] = "openai", 0, true
		installModerationTestInstanceWithID(t, instanceID, config)
		replay := run("long-exact-repeat", 71, imageRequest(prefix+" original ending", inlinePart))
		require.NotNil(t, replay.Rejected, "the audited prefix matches history before sampling")
		assert.NotContains(t, replay.Rejected.Message, longEvent.RiskHash)
		changedTail := run("long-changed-ending", 71, imageRequest(prefix+" different ending", inlinePart))
		require.NotNil(t, changedTail.Rejected)
		assert.Equal(t, replay.Rejected.Message, changedTail.Rejected.Message)
		assert.Nil(t, run("long-changed-image", 71, imageRequest(prefix+" original ending", changedPart)).Rejected)
		assert.Nil(t, run("long-unresolved-attachment", 71, imageRequest(prefix+" original ending", inlinePart, `{"type":"input_file","file_id":"missing-document"}`)).Rejected)
		assert.Nil(t, run("long-log-only-repeat", 72, long).Rejected)
		assert.Empty(t, started)
		replayEvent := load("long-exact-repeat")
		assert.Equal(t, model.ModerationAuditHistory, replayEvent.Decision)
		assert.Equal(t, longEvent.RiskHash, replayEvent.RiskHash)
		assert.Nil(t, replayEvent.ViolationCount)
		trustedEvent := load("long-log-only-repeat")
		assert.Equal(t, model.ModerationAuditHistory, trustedEvent.Decision)
		assert.Empty(t, trustedEvent.RiskHash)
		removed, err := model.DeleteContentModerationRiskFingerprint(t.Context(), longEvent.RiskHash)
		require.NoError(t, err)
		assert.EqualValues(t, 1, removed.RemovedHashes)
		assert.Nil(t, run("long-cleared-history", 71, long).Rejected)
		assert.Nil(t, run("short-cleared-shared-history", 71, short).Rejected)
		assert.Empty(t, started)
	})
	t.Run("an audited space at the cutoff and a remote image contribute to history", func(t *testing.T) {
		const instanceID = "bounded-remote-image-history"
		const address = "https://images.example.invalid/avatar.png"
		prefix := strings.Repeat("页", 11999) + " "
		body := imageRequest(prefix+"first tail", remotePart)
		config := maps.Clone(fields)
		config["auditSampleRate"], config["auditHashPrecheck"] = 100, true
		installModerationTestInstanceWithID(t, instanceID, config)
		seed := run("remote-image-with-space-at-cutoff", 71, body)
		require.Nil(t, seed.Failed)
		require.Nil(t, seed.Rejected)
		assert.Equal(t, body, seed.Body)
		select {
		case payload := <-started:
			assert.True(t, gjson.Get(payload, "input.0.text").Str == prefix)
			assert.Equal(t, address, gjson.Get(payload, "input.1.image_url.url").Str)
		case <-time.After(5 * time.Second):
			t.Fatal("the bounded input did not reach the provider")
		}
		require.EventuallyWithT(t, func(probe *assert.CollectT) {
			rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: "remote-image-with-space-at-cutoff", Limit: 1})
			if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
				assert.Equal(probe, model.ModerationAuditHit, rows[0].Decision)
				assert.True(probe, rows[0].CoverageIncomplete)
				assert.NotEmpty(probe, rows[0].RiskHash)
			}
		}, 5*time.Second, 10*time.Millisecond)
		config["auditSampleRate"] = 0
		installModerationTestInstanceWithID(t, instanceID, config)
		same := run("remote-image-changed-tail", 71, imageRequest(prefix+"second tail", remotePart))
		require.Nil(t, same.Failed)
		require.NotNil(t, same.Rejected)
		material := fmt.Sprintf("text:%s\nimage:%x", prefix, sha256.Sum256([]byte(address)))
		assert.Equal(t, fmt.Sprintf("%s（hash: %x）", blockMessage, sha256.Sum256([]byte(material))), same.Rejected.Message)
		assert.Nil(t, run("remote-image-changed-url", 71, imageRequest(prefix+"first tail", otherRemotePart)).Rejected)
		assert.Nil(t, run("remote-image-without-space-at-cutoff", 71, imageRequest(prefix, remotePart)).Rejected)
		assert.Empty(t, started)
	})
	t.Run("complete risk history is shared across instances and engines", func(t *testing.T) {
		source, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: "ordered distinct inline images", Limit: 1})
		require.NoError(t, err)
		require.Len(t, source, 1)
		require.NotEmpty(t, source[0].RiskHash)

		const otherInstance = "typesafe-shared-history-fixture"
		config := maps.Clone(fields)
		config["engine"], config["typeSafeUrl"], config["typeSafeApiKey"] = "typesafe", server.URL+"/v1/systemone", "fixture-typesafe-key"
		config["auditSampleRate"], config["auditHashGeneration"], config["scope"] = 0, 15, "all_user"
		config["typeSafeThresholds"] = []map[string]any{{"category": "violence", "threshold": 0.98}}
		installModerationTestInstanceWithID(t, otherInstance, config)
		const repeatID = "typesafe-shared-history-repeat"
		repeated := run(repeatID, 71, multi)
		require.Nil(t, repeated.Failed)
		require.NotNil(t, repeated.Rejected, "the same complete input is known even under another instance and engine")
		assert.Equal(t, "moderation.flagged", repeated.Rejected.Code)
		assert.NotNil(t, run("typesafe-shared-text-history", 71, body).Rejected)
		assert.Empty(t, started, "a shared hit is checked before zero sampling without an audit call")

		var matchID int
		require.EventuallyWithT(t, func(probe *assert.CollectT) {
			rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: repeatID, Limit: 1})
			if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
				assert.Equal(probe, model.ModerationAuditHistory, rows[0].Decision)
				assert.Equal(probe, otherInstance, rows[0].InstanceID)
				assert.Equal(probe, source[0].RiskHash, rows[0].RiskHash)
				assert.Nil(probe, rows[0].ViolationCount)
				assert.Nil(probe, rows[0].UpstreamLatencyMS)
				matchID = rows[0].ID
			}
		}, 5*time.Second, 10*time.Millisecond)
		cleared, err := model.DeleteContentModerationRiskHash(t.Context(), matchID)
		require.NoError(t, err)
		assert.GreaterOrEqual(t, cleared.UpdatedAudits, int64(2))
		assert.EqualValues(t, 1, cleared.RemovedHashes)
		assert.Nil(t, run("typesafe-cleared-shared-history", 71, multi).Rejected)
		assert.Empty(t, started)

		config["auditSampleRate"] = 100
		installModerationTestInstanceWithID(t, otherInstance, config)
		const unseen = "A different multimodal sample"
		unseenBody := imageRequest(unseen, inlinePart, changedPart)
		outcome := run("typesafe-multimodal-preparation", 71, unseenBody)
		require.Nil(t, outcome.Failed)
		require.Nil(t, outcome.Rejected, "an input with changed text still needs a new verdict")
		select {
		case payload := <-started:
			assert.Equal(t, unseen, gjson.Get(payload, "state").Str)
			assert.NotContains(t, payload, "data:image")
		case <-time.After(5 * time.Second):
			t.Fatal("the text-only TypeSafe check did not run")
		}
		require.EventuallyWithT(t, func(probe *assert.CollectT) {
			rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: "typesafe-multimodal-preparation", Limit: 1})
			if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
				assert.Equal(probe, model.ModerationAuditHit, rows[0].Decision)
				assert.NotEmpty(probe, rows[0].RiskHash)
				assert.Equal(probe, "jev-fixture", rows[0].ActualEngineModel)
				assert.Equal(probe, "content-audit-13-zh-v1", rows[0].RulesVersion)
				assert.Equal(probe, new(1), rows[0].SkippedImages, "only one image can be selected for the semantic check")
			}
		}, 5*time.Second, 10*time.Millisecond)
		openAI := maps.Clone(fields)
		openAI["auditSampleRate"] = 0
		installModerationTestInstance(t, openAI)
		assert.NotNil(t, run("openai-multimodal-repeat", 71, unseenBody).Rejected)
		assert.Nil(t, run("openai-changed-image", 71, imageRequest(unseen, changedPart, inlinePart)).Rejected)
		assert.Empty(t, started)
	})
	t.Run("retains old instance history without treating it as shared content", func(t *testing.T) {
		const instanceID = "legacy-risk-history-fixture"
		const input = "An input recorded before shared history"
		const engineModel = "legacy-moderation-model"
		const generation = 12
		endpoint := server.URL + "/v1/moderations"
		legacy := maps.Clone(fields)
		legacy["model"], legacy["scope"], legacy["images"] = engineModel, "last_user", true
		legacy["openAIScorePolicy"], legacy["auditHashGeneration"], legacy["auditSampleRate"] = "thresholds", generation, 0
		legacy["categories"] = []string{"violence"}
		legacy["openAIThresholds"] = []map[string]any{{"category": "violence", "threshold": 0.6}}
		moderation, found := jsplugin.DefaultRegistry.Generation().Get("content-moderation")
		require.True(t, found)
		material, err := common.Marshal([]any{instanceID, "openai", moderation.Meta.Version, endpoint, engineModel, "last_user", "true", "thresholds",
			generation, []string{"violence"}, map[string]float64{"violence": 0.6}})
		require.NoError(t, err)
		encoded, err := common.Marshal(input)
		require.NoError(t, err)
		fingerprint := common.GenerateHMAC(string(material) + "\x00" + string(encoded))
		now := time.Now().Unix()
		seed := model.ContentModerationAudit{EventKey: "previous-instance-hmac", RequestID: "previous-instance-hmac", InstanceID: instanceID,
			UserID: 71, Mode: "enforce", Engine: "openai", Stage: "ingress", Decision: model.ModerationAuditBlock, Category: "violence",
			RiskHash: fingerprint, CreatedAt: now, ExpiresAt: now + 3600}
		require.NoError(t, model.StoreContentModerationAudit(t.Context(), &seed))
		payload := []byte(`{"input":` + string(encoded) + `}`)

		installModerationTestInstanceWithID(t, instanceID, legacy)
		const requestID = "use-previous-instance-hmac"
		assert.NotNil(t, run(requestID, 71, payload).Rejected)
		require.EventuallyWithT(t, func(probe *assert.CollectT) {
			rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: requestID, Limit: 1})
			if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
				assert.Equal(probe, model.ModerationAuditHistory, rows[0].Decision)
				assert.Equal(probe, fingerprint, rows[0].RiskHash)
			}
		}, 5*time.Second, 10*time.Millisecond)
		installModerationTestInstanceWithID(t, "another-instance-after-upgrade", legacy)
		assert.Nil(t, run("legacy-match-does-not-seed-shared-history", 71, payload).Rejected)
		legacy["auditHashGeneration"] = generation + 1
		installModerationTestInstanceWithID(t, instanceID, legacy)
		assert.Nil(t, run("old-hmac-generation-can-be-advanced", 71, payload).Rejected)
		assert.Empty(t, started)
	})
	t.Run("a previous full-text hash remains readable without widening its match", func(t *testing.T) {
		const instanceID = "previous-full-text-history-fixture"
		const requestID = "previous-full-text-replay"
		prefix := strings.Repeat("稿", 12000)
		const tail = " first archived tail"
		digest := sha256.Sum256([]byte(prefix + tail))
		legacyDigest := sha256.Sum256(digest[:])
		fingerprint := common.GenerateHMAC("content-moderation/risk-history/full-text/v1\x00" + string(legacyDigest[:]))
		now := time.Now().Unix()
		seed := model.ContentModerationAudit{EventKey: "previous-full-text-seed", RequestID: "previous-full-text-seed", InstanceID: instanceID,
			UserID: 71, Mode: "enforce", Engine: "openai", Stage: "ingress", Decision: model.ModerationAuditBlock, Category: "violence",
			RiskHash: fingerprint, CreatedAt: now, ExpiresAt: now + 3600}
		seed.CoverageIncomplete = true
		require.NoError(t, model.StoreContentModerationAudit(t.Context(), &seed))
		config := maps.Clone(fields)
		config["auditSampleRate"], config["auditHashPrecheck"] = 0, true
		installModerationTestInstanceWithID(t, instanceID, config)
		payload, err := common.Marshal(map[string]string{"input": prefix + tail})
		require.NoError(t, err)
		replay := run(requestID, 71, payload)
		require.Nil(t, replay.Failed)
		require.NotNil(t, replay.Rejected)
		assert.Equal(t, fmt.Sprintf("%s（hash: %x）", blockMessage, sha256.Sum256([]byte("text:"+prefix))), replay.Rejected.Message)
		require.EventuallyWithT(t, func(probe *assert.CollectT) {
			rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: requestID, Limit: 1})
			if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
				assert.Equal(probe, model.ModerationAuditHistory, rows[0].Decision)
				assert.Equal(probe, fingerprint, rows[0].RiskHash)
				assert.Nil(probe, rows[0].ViolationCount)
			}
		}, 5*time.Second, 10*time.Millisecond)
		changed, err := common.Marshal(map[string]string{"input": prefix + " new tail"})
		require.NoError(t, err)
		assert.Nil(t, run("previous-full-text-does-not-seed-prefix", 71, changed).Rejected)
		assert.Empty(t, started)
	})
	t.Run("image-only history is enforced before skipping unsendable input", func(t *testing.T) {
		imageOnly := func(parts ...string) []byte {
			return []byte(`{"model":"gpt","input":[{"role":"user","content":[` + strings.Join(parts, ",") + `]}]}`)
		}
		knownInput := imageOnly(inlinePart, changedPart)
		const seedID = "openai-image-only-seed"
		seed := run(seedID, 71, knownInput)
		require.Nil(t, seed.Failed)
		require.Nil(t, seed.Rejected, "observation records a new semantic hit without blocking")
		select {
		case payload := <-started:
			assert.Equal(t, "image_url", gjson.Get(payload, "input.0.type").Str)
			assert.EqualValues(t, 1, gjson.Get(payload, "input.#").Int())
		case <-time.After(5 * time.Second):
			t.Fatal("the provider did not receive the image-only seed")
		}
		var savedHash string
		require.EventuallyWithT(t, func(probe *assert.CollectT) {
			rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: seedID, Limit: 1})
			if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
				assert.Equal(probe, model.ModerationAuditHit, rows[0].Decision)
				assert.NotEmpty(probe, rows[0].RiskHash)
				savedHash = rows[0].RiskHash
			}
		}, 5*time.Second, 10*time.Millisecond)

		config := maps.Clone(fields)
		config["engine"], config["typeSafeUrl"], config["typeSafeApiKey"] = "typesafe", server.URL+"/v1/systemone", "fixture-typesafe-key"
		config["auditRecordNonHits"], config["auditErrorPolicy"] = true, "reject"
		for _, fixture := range []struct {
			name, engine, mode string
			body               []byte
			user               int
			matched            bool
		}{
			{"typesafe-image-history-enforce", "typesafe", "enforce", knownInput, 71, true},
			{"typesafe-image-history-observe", "typesafe", "observe", imageOnly(inlinePart, changedPart, inlinePart), 71, true},
			{"typesafe-image-history-log-only", "typesafe", "observe", knownInput, 72, true},
			{"typesafe-image-history-different-order", "typesafe", "enforce", imageOnly(changedPart, inlinePart), 71, false},
			{"typesafe-image-history-incomplete", "typesafe", "enforce", imageOnly(inlinePart, changedPart, `{"type":"input_image","file_id":"unresolved-image"}`), 71, false},
			{"openai-image-history-with-image-sending-disabled", "openai", "enforce", knownInput, 71, true},
		} {
			t.Run(fixture.name, func(t *testing.T) {
				profile := maps.Clone(config)
				profile["engine"], profile["auditMode"], profile["auditSampleRate"], profile["images"] = fixture.engine, fixture.mode, 0, false
				installModerationTestInstanceWithID(t, "image-history-receiver", profile)
				outcome := run(fixture.name, fixture.user, fixture.body)
				require.Nil(t, outcome.Failed)
				assert.Equal(t, fixture.body, outcome.Body)
				if fixture.matched && fixture.user != 72 {
					require.NotNil(t, outcome.Rejected, "a complete known image-only input matches even at zero sampling")
					assert.Equal(t, "moderation.flagged", outcome.Rejected.Code)
					assert.NotContains(t, outcome.Rejected.Message, savedHash)
				} else {
					assert.Nil(t, outcome.Rejected)
				}
				assert.Empty(t, started, "a history-only check cannot call either provider")
				if !fixture.matched {
					return
				}
				require.EventuallyWithT(t, func(probe *assert.CollectT) {
					rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: fixture.name, Limit: 1})
					if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
						assert.Equal(probe, model.ModerationAuditHistory, rows[0].Decision)
						assert.Nil(probe, rows[0].ViolationCount)
						assert.Nil(probe, rows[0].UpstreamLatencyMS)
						assert.Empty(probe, rows[0].RulesVersion)
						assert.False(probe, rows[0].CoverageIncomplete)
						if fixture.user == 72 {
							assert.Equal(probe, "only_record", rows[0].Mode)
							assert.Empty(probe, rows[0].RiskHash)
						} else {
							assert.Equal(probe, savedHash, rows[0].RiskHash)
						}
					}
				}, 5*time.Second, 10*time.Millisecond)
			})
		}

		config["auditMode"], config["auditSampleRate"], config["auditHashPrecheck"] = "enforce", 100, false
		installModerationTestInstance(t, config)
		const requestID = "typesafe-image-only-precheck-off"
		outcome := run(requestID, 71, knownInput)
		require.Nil(t, outcome.Failed)
		require.Nil(t, outcome.Rejected)
		assert.Equal(t, knownInput, outcome.Body)
		assert.Empty(t, started, "no empty text goes to TypeSafe")
		require.EventuallyWithT(t, func(probe *assert.CollectT) {
			rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: requestID, Limit: 1})
			if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
				assert.Equal(probe, model.ModerationAuditSkipped, rows[0].Decision)
				assert.Equal(probe, "no_auditable_text", rows[0].FailureClass)
				assert.Equal(probe, new(1), rows[0].SkippedImages)
				assert.True(probe, rows[0].CoverageIncomplete)
				assert.Empty(probe, rows[0].ActualEngineModel)
				assert.Empty(probe, rows[0].RulesVersion, "there was no dispatched ruleset")
				assert.Empty(probe, rows[0].RiskHash)
				assert.Nil(probe, rows[0].ViolationCount)
			}
		}, 5*time.Second, 10*time.Millisecond)
	})

	t.Run("keyword-only allows do not persist optional non-hit records", func(t *testing.T) {
		draft := maps.Clone(fields)
		draft["auditMode"], draft["auditKeywordMode"], draft["auditKeywords"] = "enforce", "keyword_only", "Fixture rule"
		draft["auditRecordNonHits"] = true
		installModerationTestInstance(t, draft)
		const requestID = "local-keyword-allow-no-audit-row"
		const input = `{"model":"gpt","input":"Ordinary request"}`
		before := service.ModerationSynchronousChecks()
		queued := service.ModerationQueueStatuses()["observations"].Enqueued
		outcome := run(requestID, 71, []byte(input))
		require.Nil(t, outcome.Rejected)
		require.Nil(t, outcome.Failed)
		assert.Equal(t, input, string(outcome.Body))
		assert.Empty(t, outcome.Record)
		assert.Empty(t, started)
		after := service.ModerationSynchronousChecks()
		assert.Equal(t, before.Checked+1, after.Checked)
		assert.Equal(t, before.Allowed+1, after.Allowed)
		assert.Equal(t, queued, service.ModerationQueueStatuses()["observations"].Enqueued)
		rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: requestID, Limit: 1})
		require.NoError(t, err)
		assert.Empty(t, rows)
	})

	fields["auditMode"], fields["auditKeywordMode"], fields["auditKeywords"] = "enforce", "keyword_only", "Fixture rule"
	fields["auditStoreExcerpt"] = false
	installModerationTestInstance(t, fields)
	before := service.ModerationSynchronousChecks()
	keywordHit := run("keyword-audit-metadata", 71, []byte(`{"model":"gpt","input":"Do not copy the rest of this text. Fixture rule."}`))
	require.NotNil(t, keywordHit.Rejected)
	assert.Equal(t, "moderation.keyword", keywordHit.Rejected.Code)
	public, err := common.Marshal(keywordHit.Record)
	require.NoError(t, err)
	assert.NotContains(t, string(public), "Fixture rule")
	status := service.ModerationSynchronousChecks()
	assert.EqualValues(t, before.Checked+1, status.Checked)
	assert.EqualValues(t, before.Blocked+1, status.Blocked)
	require.EventuallyWithT(t, func(probe *assert.CollectT) {
		rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: "keyword-audit-metadata", Limit: 1})
		if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
			assert.Equal(probe, "Fixture rule", rows[0].MatchedKeyword)
			assert.Empty(probe, rows[0].InputExcerpt)
			assert.Nil(probe, rows[0].UpstreamLatencyMS)
			assert.NotNil(probe, rows[0].QueueDelayMS, "local verdicts still wait for a persistence worker")
		}
	}, 5*time.Second, 10*time.Millisecond)
	t.Run("keyword logs follow configured priority and retain a redacted excerpt by default", func(t *testing.T) {
		fields := maps.Clone(fields)
		delete(fields, "auditStoreExcerpt")
		fields["auditKeywords"] = "Priority fixture\nFixture rule\nWrap Priority fixture"
		installModerationTestInstance(t, fields)
		const credential = "sk-fixture-secret-not-for-storage"
		const prompt = "Bearer " + credential + " Fixture rule. "
		body, err := common.Marshal(map[string]string{"model": "gpt", "input": prompt + strings.Repeat("界", 12000) + " WRAP PRIORITY FIXTURE"})
		require.NoError(t, err)
		outcome := run("keyword-redacted-excerpt", 71, body)
		require.NotNil(t, outcome.Rejected)
		assert.Equal(t, "moderation.keyword", outcome.Rejected.Code)
		assert.Equal(t, body, outcome.Body)
		assert.NotContains(t, outcome.Rejected.Message, "Fixture rule")
		public, err := common.Marshal(outcome.Record)
		require.NoError(t, err)
		assert.NotContains(t, string(public), credential)
		assert.NotContains(t, string(public), "Fixture rule")
		assert.NotContains(t, string(public), "Priority fixture")
		assert.Empty(t, started)
		require.EventuallyWithT(t, func(probe *assert.CollectT) {
			rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: "keyword-redacted-excerpt", Limit: 1})
			if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
				assert.Equal(probe, "Priority fixture", rows[0].MatchedKeyword)
				assert.True(probe, strings.HasPrefix(rows[0].InputExcerpt, "[redacted] Fixture rule."))
				assert.NotContains(probe, rows[0].InputExcerpt, credential)
				assert.Len(probe, []rune(rows[0].InputExcerpt), 240)
				assert.Empty(probe, rows[0].RiskHash)
			}
		}, 5*time.Second, 10*time.Millisecond)
	})
	t.Run("a site-listed user still has keyword hash and semantic audit evidence", func(t *testing.T) {
		previousRiskControl := model.ActiveModerationRiskControl().Err() == nil
		version, err := model.SaveModerationRiskControl(t.Context(), 1, true)
		require.NoError(t, err)
		version, err = model.SaveModerationLogOnlyUsers(t.Context(), version, []int{trustedUser.Id})
		require.NoError(t, err)
		t.Cleanup(func() {
			ctx := context.Background()
			version, err := model.SaveModerationLogOnlyUsers(ctx, version, []int{})
			require.NoError(t, err)
			_, err = model.SaveModerationRiskControl(ctx, version, previousRiskControl)
			require.NoError(t, err)
		})
		draft := maps.Clone(fields)
		delete(draft, "auditOnlyRecordUsers")
		draft["auditKeywordMode"], draft["auditSampleRate"] = "keyword_and_api", 100
		draft["auditEmailOnHit"], draft["auditAutoBanEnabled"] = true, true
		installModerationTestInstance(t, draft)
		for _, fixture := range []struct {
			id       string
			body     []byte
			decision string
			category string
			callsAPI bool
		}{
			{"site-log-only-keyword", []byte(`{"model":"gpt","input":"Fixture rule"}`), model.ModerationAuditHit, "keyword", false},
			{"site-log-only-history", body, model.ModerationAuditHistory, "violence", false},
			{"site-log-only-semantic", []byte(`{"model":"gpt","input":"A separate review fixture"}`), model.ModerationAuditHit, "violence", true},
		} {
			outcome := run(fixture.id, trustedUser.Id, fixture.body)
			require.Nil(t, outcome.Failed)
			require.Nil(t, outcome.Rejected)
			assert.Equal(t, fixture.body, outcome.Body)
			if fixture.callsAPI {
				select {
				case payload := <-started:
					assert.Equal(t, "A separate review fixture", gjson.Get(payload, "input").Str)
				default:
					t.Fatal("the synchronous semantic audit did not contact the configured provider")
				}
			} else {
				assert.Empty(t, started)
			}
			require.EventuallyWithT(t, func(probe *assert.CollectT) {
				rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: fixture.id, Limit: 1})
				if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
					assert.Equal(probe, fixture.decision, rows[0].Decision)
					assert.Equal(probe, fixture.category, rows[0].Category)
					assert.Equal(probe, "only_record", rows[0].Mode)
					assert.Empty(probe, rows[0].RiskHash)
					assert.Nil(probe, rows[0].ViolationCount)
					assert.Empty(probe, rows[0].HitEmail)
					assert.False(probe, rows[0].AutoDisabled)
				}
			}, 5*time.Second, 10*time.Millisecond)
		}

		draft["auditMode"] = "observe"
		installModerationTestInstance(t, draft)
		delayedBody, err := common.Marshal(map[string]string{"model": "gpt", "input": delayedInput})
		require.NoError(t, err)
		const requestID = "site-log-only-queued-before-removal"
		outcome := run(requestID, trustedUser.Id, delayedBody)
		require.Nil(t, outcome.Rejected)
		require.Nil(t, outcome.Failed)
		select {
		case payload := <-started:
			assert.Equal(t, delayedInput, gjson.Get(payload, "input").Str)
		case <-time.After(5 * time.Second):
			t.Fatal("the queued audit did not start")
		}
		version, err = model.SaveModerationLogOnlyUsers(t.Context(), version, []int{})
		require.NoError(t, err)
		finishDelayed()
		require.EventuallyWithT(t, func(probe *assert.CollectT) {
			rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: requestID, Limit: 1})
			if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
				assert.Equal(probe, "only_record", rows[0].Mode)
				assert.Equal(probe, model.ModerationAuditHit, rows[0].Decision)
				assert.Nil(probe, rows[0].ViolationCount)
				assert.Empty(probe, rows[0].HitEmail)
				assert.False(probe, rows[0].AutoDisabled)
			}
		}, 5*time.Second, 10*time.Millisecond)
	})

	t.Run("queued observations use the current threshold without widening the admitted input", func(t *testing.T) {
		waiting, releaseAnchor := context.WithCancel(t.Context())
		inputs := make(chan string, 8)
		const anchor = "Hold the observation worker"
		provider := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			payload, err := io.ReadAll(request.Body)
			if !assert.NoError(t, err) {
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
			text := gjson.GetBytes(payload, "input").Str
			inputs <- text
			if text == anchor {
				select {
				case <-waiting.Done():
				case <-request.Context().Done():
					return
				}
			}
			_, _ = io.WriteString(writer, `{"model":"queued-profile-fixture","results":[{"category_scores":{"violence":0.8}},null]}`)
		}))
		t.Cleanup(provider.Close)
		t.Cleanup(releaseAnchor)
		draft := map[string]any{"url": provider.URL + "/v1/moderations", "auditMode": "observe", "auditWorkers": 1, "auditQueueLimit": 8, "replies": true,
			"auditRecordNonHits": true, "auditStoreExcerpt": true, "auditEmailOnHit": false, "auditAutoBanEnabled": false,
			"openAIThresholds": []map[string]any{{"category": "violence", "threshold": 0.95}}}
		installModerationTestInstance(t, draft)
		queuedAnchor := run("queued-policy-anchor", 71, []byte(`{"model":"gpt","input":"`+anchor+`"}`))
		require.Nil(t, queuedAnchor.Rejected)
		select {
		case input := <-inputs:
			require.Equal(t, anchor, input)
		case <-time.After(5 * time.Second):
			t.Fatal("the preceding audit did not take the worker slot")
		}
		const earlier = `{"role":"user","content":"earlier private fixture"},`
		const note = "current document"
		file := `{"type":"input_file","filename":"note.txt","file_data":"data:text/plain;base64,` + base64.StdEncoding.EncodeToString([]byte(note)) + `"}`
		jobs := []struct{ id, body, audited string }{
			{"queued-policy-text", `{"model":"gpt","input":[` + earlier + `{"role":"user","content":"current text"}]}`, "current text"},
			{"queued-policy-document", `{"model":"gpt","input":[` + earlier + `{"role":"user","content":[` + file + `]}]}`, note},
		}
		for _, job := range jobs {
			outcome := run(job.id, 71, []byte(job.body))
			require.Nil(t, outcome.Failed)
			require.Nil(t, outcome.Rejected)
			assert.Equal(t, job.body, string(outcome.Body))
		}
		const replyID, replyText = "queued-policy-reply", "current reply"
		recorder := httptest.NewRecorder()
		console, _ := gin.CreateTestContext(recorder)
		replyCtx := context.WithValue(t.Context(), common.RequestIdKey, replyID)
		console.Request = httptest.NewRequestWithContext(replyCtx, http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt","messages":[]}`))
		console.Request.Header.Set("Content-Type", "application/json")
		console.Set("id", 71)
		common.SetContextKey(console, constant.ContextKeyUsingGroup, "pro")
		_, _, rejected := requestplugin.Ingress(console, types.RelayFormatOpenAI)
		require.Nil(t, rejected)
		finishReply := requestplugin.Reply(console, types.RelayFormatOpenAI, &relaycommon.RelayInfo{RelayMode: relayconstant.RelayModeChatCompletions, RelayFormat: types.RelayFormatOpenAI, OriginModelName: "gpt"})
		const answer = `{"choices":[{"index":0,"message":{"role":"assistant","content":"` + replyText + `"}}]}`
		console.Writer.Header().Set("Content-Type", "application/json")
		_, err := console.Writer.WriteString(answer)
		require.NoError(t, err)
		finishReply()
		assert.Equal(t, answer, recorder.Body.String())
		jobs = append(jobs, struct{ id, body, audited string }{id: replyID, audited: replyText})

		const boundFixture = "moderation-parity-fixture"
		boundSetting := `{"request_plugins":["` + boundFixture + `"]}`
		for _, scenario := range []struct {
			id      string
			present bool
		}{{"still-bound", true}, {"unbound-before-claim", false}} {
			channel := model.Channel{Name: scenario.id, Key: "fixture", Setting: &boundSetting}
			require.NoError(t, database.Create(&channel).Error)
			t.Cleanup(func() { assert.NoError(t, database.Delete(&channel).Error) })
			payload, err := common.Marshal(map[string]string{"model": "gpt", "input": scenario.id})
			require.NoError(t, err)
			workerCtx := context.WithValue(t.Context(), common.RequestIdKey, scenario.id)
			outcome := requestplugin.NewPlan().Run(workerCtx, requestplugin.Call{Stage: "ingress", Format: "openai_responses", Path: "/v1/responses", Model: "gpt",
				User: jsplugin.TransformUser{ID: 71}, Group: "outside-pro", Channel: &jsplugin.TransformChannel{ID: channel.Id}, Bound: []string{boundFixture}, Body: payload})
			require.Nil(t, outcome.Rejected)
			require.Nil(t, outcome.Failed)
			if scenario.present {
				jobs = append(jobs, struct{ id, body, audited string }{id: scenario.id, audited: scenario.id})
			} else {
				require.NoError(t, database.Model(&channel).Update("setting", `{}`).Error)
			}
		}
		require.Equal(t, 5, service.ModerationQueueStatuses()["observations"].Pending)
		draft["scope"], draft["auditMode"], draft["auditStoreExcerpt"] = "all_user", "enforce", false
		draft["openAIThresholds"] = []map[string]any{{"category": "violence", "threshold": 0.7}}
		draft["auditOnlyRecordUsers"] = []map[string]int{{"userId": 71}}
		draft["auditWorkers"] = 2
		plugin, found := jsplugin.DefaultRegistry.Generation().Get("content-moderation")
		require.True(t, found)
		raw, err := common.Marshal(draft)
		require.NoError(t, err)
		validated, err := plugin.ValidateConfig(raw)
		require.NoError(t, err)
		narrowed := slices.Clone(request_plugin_setting.GetInstances())
		require.Len(t, narrowed, 1)
		narrowed[0].Global, narrowed[0].Groups, narrowed[0].Config = false, []string{"pro"}, validated
		encoded, err := common.Marshal(narrowed)
		require.NoError(t, err)
		require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(encoded)}))
		for _, job := range jobs {
			require.EventuallyWithT(t, func(check *assert.CollectT) {
				rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: job.id, Limit: 1})
				if assert.NoError(check, err) && assert.Len(check, rows, 1) {
					assert.Equal(check, model.ModerationAuditHit, rows[0].Decision)
					assert.Equal(check, "only_record", rows[0].Mode)
					assert.Equal(check, "queued-profile-fixture", rows[0].ActualEngineModel)
					assert.Equal(check, 0.7, gjson.Get(rows[0].Thresholds, "violence").Num)
					assert.Empty(check, rows[0].InputExcerpt)
					assert.Nil(check, rows[0].ViolationCount)
					assert.Empty(check, rows[0].RiskHash)
				}
			}, 5*time.Second, 10*time.Millisecond)
			select {
			case input := <-inputs:
				assert.Equal(t, job.audited, input)
			default:
				t.Fatal("a processed observation did not reach the authorized provider")
			}
		}
		require.EventuallyWithT(t, func(check *assert.CollectT) {
			rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: "unbound-before-claim", Limit: 1})
			if assert.NoError(check, err) && assert.Len(check, rows, 1) {
				assert.Equal(check, model.ModerationAuditSkipped, rows[0].Decision)
				assert.Equal(check, "settings_changed", rows[0].FailureClass)
				assert.Empty(check, rows[0].InputExcerpt)
			}
		}, 5*time.Second, 10*time.Millisecond)
		assert.Empty(t, inputs, "the revoked channel cannot send a queued prompt")
		require.Eventually(t, func() bool {
			status := service.ModerationQueueStatuses()["observations"]
			return status.Active == 1 && status.Pending == 0
		}, 5*time.Second, 10*time.Millisecond, "queued audits must finish without waiting for the original worker")
		releaseAnchor()
		require.Eventually(t, func() bool { return service.ModerationQueueStatuses()["observations"].Active == 0 }, 5*time.Second, 10*time.Millisecond)
	})
	t.Run("queued observations respect the admitted provider destination", func(t *testing.T) {
		for _, fixture := range []struct {
			name, field, value string
			rotateKey          bool
		}{
			{name: "endpoint", field: "url", value: "/new/moderations"},
			{name: "model", field: "model", value: "omni-moderation-replacement"},
			{name: "proxy", field: "openAIProxy"},
			{name: "key_rotation", field: "apiKey", value: "fixture-rotated-key", rotateKey: true},
			{name: "last_key_removed", field: "apiKey"},
		} {
			t.Run(fixture.name, func(t *testing.T) {
				waiting, releaseAnchor := context.WithCancel(t.Context())
				const anchor = "Occupy the only audit worker"
				type receivedAudit struct{ text, auth string }
				received := make(chan receivedAudit, 4)
				provider := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
					payload, err := io.ReadAll(request.Body)
					if err != nil {
						writer.WriteHeader(http.StatusBadRequest)
						return
					}
					text := gjson.GetBytes(payload, "input").Str
					received <- receivedAudit{text, request.Header.Get("Authorization")}
					if text == anchor {
						select {
						case <-waiting.Done():
						case <-request.Context().Done():
							return
						}
					}
					_, _ = io.WriteString(writer, `{"model":"observed-fixture","results":[{"category_scores":{"violence":0.1}}]}`)
				}))
				t.Cleanup(provider.Close)
				t.Cleanup(releaseAnchor)
				draft := map[string]any{"baseUrl": provider.URL, "apiKey": "fixture-first-key", "auditMode": "observe",
					"auditWorkers": 1, "auditTimeoutMs": 15000, "auditRetryCount": 0, "auditRecordNonHits": true, "auditStoreExcerpt": true}
				installModerationTestInstance(t, draft)
				requestID := "queued-route-" + fixture.name
				require.Nil(t, run(requestID+"-anchor", 71, []byte(`{"model":"gpt","input":"`+anchor+`"}`)).Rejected)
				select {
				case attempt := <-received:
					require.Equal(t, receivedAudit{anchor, "Bearer fixture-first-key"}, attempt)
				case <-time.After(5 * time.Second):
					t.Fatal("the audit worker did not start")
				}
				const input = "Review the admitted payload"
				body := []byte(`{"model":"gpt","input":"` + input + `"}`)
				outcome := run(requestID, 71, body)
				require.Nil(t, outcome.Rejected)
				require.Nil(t, outcome.Failed)
				assert.Equal(t, body, outcome.Body)
				require.Equal(t, 1, service.ModerationQueueStatuses()["observations"].Pending)
				value := fixture.value
				if fixture.field == "url" || fixture.field == "openAIProxy" {
					value = provider.URL + value
				}
				draft[fixture.field] = value
				installModerationTestInstance(t, draft)
				releaseAnchor()
				require.EventuallyWithT(t, func(check *assert.CollectT) {
					rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: requestID, Limit: 1})
					if !assert.NoError(check, err) || !assert.Len(check, rows, 1) {
						return
					}
					if fixture.rotateKey {
						assert.Equal(check, model.ModerationAuditPass, rows[0].Decision)
					} else {
						assert.Equal(check, model.ModerationAuditSkipped, rows[0].Decision)
						assert.Equal(check, "settings_changed", rows[0].FailureClass)
						assert.Empty(check, rows[0].InputExcerpt)
					}
				}, 5*time.Second, 10*time.Millisecond)
				if fixture.rotateKey {
					select {
					case attempt := <-received:
						assert.Equal(t, receivedAudit{input, "Bearer fixture-rotated-key"}, attempt)
					default:
						t.Fatal("the new key on the same provider was not used")
					}
				}
				assert.Empty(t, received, "queued content must not go to a different provider destination")
				require.Eventually(t, func() bool { return service.ModerationQueueStatuses()["observations"].Active == 0 }, 5*time.Second, 10*time.Millisecond)
			})
		}
	})
	t.Run("an observation cannot retry after its scope is revoked", func(t *testing.T) {
		for _, revoke := range []string{"instance paused", "channel detached"} {
			t.Run(revoke, func(t *testing.T) {
				const instanceID = "moderation-parity-fixture"
				const prompt = "Review a sample for the current audit scope"
				const payload = `{"model":"gpt","input":"` + prompt + `"}`
				attempts := make(chan string, 2)
				firstVerdict, finishFirst := context.WithCancel(t.Context())
				var attemptsSeen atomic.Int32
				provider := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
					body, err := io.ReadAll(request.Body)
					if !assert.NoError(t, err) {
						writer.WriteHeader(http.StatusBadRequest)
						return
					}
					assert.Equal(t, prompt, gjson.GetBytes(body, "input").Str)
					attempts <- request.Header.Get("Authorization")
					if attemptsSeen.Add(1) == 1 {
						select {
						case <-firstVerdict.Done():
							writer.WriteHeader(http.StatusTooManyRequests)
						case <-request.Context().Done():
						}
						return
					}
					_, _ = io.WriteString(writer, `{"model":"observed-fixture","results":[{"category_scores":{"violence":0.99}}]}`)
				}))
				t.Cleanup(provider.Close)
				t.Cleanup(finishFirst)
				installModerationTestInstance(t, map[string]any{"baseUrl": provider.URL, "apiKey": "first-scope-fixture",
					"apiKeys": []map[string]string{{"key": "second-scope-fixture"}}, "auditMode": "observe", "auditTimeoutMs": 15000,
					"auditRetryCount": 1, "auditStoreExcerpt": true, "auditRecordNonHits": true, "auditEmailOnHit": false, "auditAutoBanEnabled": false})
				instances := slices.Clone(request_plugin_setting.GetInstances())
				channelSetting := `{"request_plugins":["` + instanceID + `"]}`
				channel := model.Channel{Name: revoke, Key: "fixture", Setting: &channelSetting}
				require.NoError(t, database.Create(&channel).Error)
				t.Cleanup(func() { assert.NoError(t, database.Delete(&channel).Error) })
				publish := func() {
					encoded, err := common.Marshal(instances)
					require.NoError(t, err)
					require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(encoded)}))
				}
				require.Len(t, instances, 1)
				instances[0].Global = false
				publish()
				requestID := "revoked-claimed-observation-" + revoke
				ctx := context.WithValue(t.Context(), common.RequestIdKey, requestID)
				outcome := requestplugin.NewPlan().Run(ctx, requestplugin.Call{Stage: "ingress", Format: "openai_responses", Path: "/v1/responses", Model: "gpt",
					User: jsplugin.TransformUser{ID: 71}, Group: "pro", Channel: &jsplugin.TransformChannel{ID: channel.Id}, Bound: []string{instanceID}, Body: []byte(payload)})
				require.Nil(t, outcome.Failed)
				require.Nil(t, outcome.Rejected)
				assert.Equal(t, payload, string(outcome.Body))
				select {
				case first := <-attempts:
					require.Equal(t, "Bearer first-scope-fixture", first)
				case <-time.After(5 * time.Second):
					t.Fatal("the claimed observation did not reach its provider")
				}
				if revoke == "instance paused" {
					instances[0].Enabled = false
					publish()
				} else {
					require.NoError(t, database.Model(&channel).Update("setting", `{}`).Error)
				}
				finishFirst()
				require.EventuallyWithT(t, func(check *assert.CollectT) {
					rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: requestID, Limit: 1})
					if !assert.NoError(check, err) || !assert.Len(check, rows, 1) {
						return
					}
					assert.Equal(check, model.ModerationAuditSkipped, rows[0].Decision)
					assert.Equal(check, "settings_changed", rows[0].FailureClass)
					assert.Empty(check, rows[0].InputExcerpt)
					assert.Empty(check, rows[0].RiskHash)
					assert.Nil(check, rows[0].ViolationCount)
				}, 5*time.Second, 10*time.Millisecond)
				assert.EqualValues(t, 1, attemptsSeen.Load(), "the second key must not send the revoked content")
				assert.Empty(t, attempts)
			})
		}
	})
}

func TestContentModerationQueuesLargeImagesAndReplaysThemAfterRelayReturns(t *testing.T) {
	database, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	connection, err := database.DB()
	require.NoError(t, err)
	connection.SetMaxOpenConns(1)
	require.NoError(t, database.AutoMigrate(&model.ContentModerationAudit{}, &model.ContentModerationAuditDetail{}, &model.ContentModerationRiskEntry{}, &model.Option{}))
	previousDB := model.DB
	model.DB = database
	t.Cleanup(func() {
		require.Eventually(t, func() bool {
			status := service.ModerationQueueStatuses()
			return status["observations"].Active+status["observations"].Pending+status["records"].Active+status["records"].Pending == 0
		}, 5*time.Second, 10*time.Millisecond)
		model.DB = previousDB
		assert.NoError(t, connection.Close())
	})

	var picture bytes.Buffer
	encoder := png.Encoder{CompressionLevel: png.NoCompression}
	require.NoError(t, encoder.Encode(&picture, image.NewGray(image.Rect(0, 0, 5120, 4090))))
	require.Greater(t, picture.Len(), 19<<20)
	require.LessOrEqual(t, picture.Len(), 20<<20)
	dataURL := "data:image/png;base64," + base64.StdEncoding.EncodeToString(picture.Bytes())
	expectedImage := sha256.Sum256([]byte(dataURL))
	const prompt = "Compare the shades in this image."
	const note = "Use the color card as a reference."
	imageInput := `{"type":"input_text","text":"` + prompt + `"},{"type":"input_image","image_url":"` + dataURL + `"}`
	fileInput := `{"type":"input_file","filename":"note.txt","file_data":"data:text/plain;base64,` + base64.StdEncoding.EncodeToString([]byte(note)) + `"}`
	var form bytes.Buffer
	writer := multipart.NewWriter(&form)
	require.NoError(t, writer.WriteField("model", "gpt"))
	require.NoError(t, writer.WriteField("prompt", prompt))
	imagePart, err := writer.CreateFormFile("image", "reference.png")
	require.NoError(t, err)
	_, err = imagePart.Write(picture.Bytes())
	require.NoError(t, err)
	require.NoError(t, writer.Close())

	for _, fixture := range []struct {
		name, path, contentType, text string
		format                        types.RelayFormat
		body                          []byte
	}{
		{"responses", "/v1/responses", "application/json", prompt, types.RelayFormatOpenAIResponses,
			[]byte(`{"model":"gpt","input":[{"role":"user","content":[` + imageInput + `]}]}`)},
		{"image_edits", "/v1/images/edits", writer.FormDataContentType(), prompt, types.RelayFormatOpenAIImage, form.Bytes()},
		{"responses_with_document", "/v1/responses", "application/json", prompt + " " + note, types.RelayFormatOpenAIResponses,
			[]byte(`{"model":"gpt","input":[{"role":"user","content":[` + imageInput + `,` + fileInput + `]}]}`)},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			waiting, release := context.WithCancel(t.Context())
			anchorArrived := make(chan struct{}, 1)
			type attempt struct {
				Image, Request [sha256.Size]byte
				Text           string
				Length         int64
				ActualLength   int
				MediaParts     int
				Key            string
			}
			attempts := make(chan attempt, 2)
			var calls atomic.Int32
			provider := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
				raw, err := io.ReadAll(request.Body)
				if !assert.NoError(t, err) {
					response.WriteHeader(http.StatusBadRequest)
					return
				}
				input := gjson.GetBytes(raw, "input")
				if input.Str == "Occupy the only audit worker." {
					anchorArrived <- struct{}{}
					select {
					case <-waiting.Done():
					case <-request.Context().Done():
					}
					_, _ = io.WriteString(response, `{"results":[{"category_scores":{"violence":0}}]}`)
					return
				}
				attempts <- attempt{Image: sha256.Sum256([]byte(input.Get("1.image_url.url").Str)), Request: sha256.Sum256(raw), Text: input.Get("0.text").Str,
					Length: request.ContentLength, ActualLength: len(raw), MediaParts: len(input.Array()), Key: request.Header.Get("Authorization")}
				if calls.Add(1) == 1 {
					response.WriteHeader(http.StatusTooManyRequests)
					return
				}
				_, _ = io.WriteString(response, `{"model":"omni-moderation-fixture","results":[{"category_scores":{"violence":0.99}}]}`)
			}))
			t.Cleanup(provider.Close)
			t.Cleanup(release)
			installModerationTestInstance(t, map[string]any{"url": provider.URL + "/v1/moderations", "auditMode": "observe", "auditWorkers": 1,
				"auditQueueLimit": 2, "auditRetryCount": 1, "auditTimeoutMs": 9000, "apiKey": "first-fixture", "apiKeys": []map[string]string{{"key": "second-fixture"}}})
			anchorCtx := context.WithValue(t.Context(), common.RequestIdKey, "anchor-"+fixture.name)
			anchor := requestplugin.NewPlan().Run(anchorCtx, requestplugin.Call{Stage: "ingress", Format: "openai_responses", Path: "/v1/responses", Model: "gpt",
				User: jsplugin.TransformUser{ID: 71}, Body: []byte(`{"model":"gpt","input":"Occupy the only audit worker."}`)})
			require.Nil(t, anchor.Rejected)
			require.Nil(t, anchor.Failed)
			select {
			case <-anchorArrived:
			case <-time.After(5 * time.Second):
				t.Fatal("the audit worker did not start")
			}
			requestID := "large-image-" + fixture.name
			clientCtx, cancel := context.WithCancel(context.WithValue(t.Context(), common.RequestIdKey, requestID))
			t.Cleanup(cancel)
			relayContext, _ := gin.CreateTestContext(httptest.NewRecorder())
			relayContext.Request = httptest.NewRequestWithContext(clientCtx, http.MethodPost, fixture.path, bytes.NewReader(fixture.body))
			relayContext.Request.Header.Set("Content-Type", fixture.contentType)
			relayContext.Set("id", 71)
			_, _, _, apiErr := requestplugin.SubmitIngress(relayContext, fixture.format, "gpt")
			require.Nil(t, apiErr)
			assert.Empty(t, attempts, "the large input must wait without holding the original request")
			storage, err := common.GetBodyStorage(relayContext)
			require.NoError(t, err)
			forwarded, err := storage.Bytes()
			require.NoError(t, err)
			assert.True(t, bytes.Equal(fixture.body, forwarded), "the model must receive unchanged bytes")
			common.CleanupBodyStorage(relayContext)
			cancel()
			release()

			var first attempt
			for index := range 2 {
				select {
				case actual := <-attempts:
					assert.Equal(t, expectedImage, actual.Image)
					assert.Equal(t, fixture.text, actual.Text)
					assert.Equal(t, 2, actual.MediaParts)
					assert.EqualValues(t, actual.ActualLength, actual.Length)
					if index == 0 {
						first = actual
					} else {
						assert.Equal(t, first.Request, actual.Request, "retry replays all of the selected image bytes")
						assert.NotEqual(t, first.Key, actual.Key)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("the detached image was not audited after the relay returned")
				}
			}
			require.EventuallyWithT(t, func(probe *assert.CollectT) {
				rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{RequestID: requestID, Limit: 1})
				if assert.NoError(probe, err) && assert.Len(probe, rows, 1) {
					assert.Equal(probe, model.ModerationAuditHit, rows[0].Decision)
					assert.Equal(probe, "omni-moderation-fixture", rows[0].ActualEngineModel)
				}
			}, 5*time.Second, 10*time.Millisecond)
		})
	}
}

func TestContentModerationTypeSafe(t *testing.T) {
	const path = "/v1/chat/completions"
	const chat = `{"messages":[{"role":"system","content":"private instructions"},{"role":"user","content":"first"},{"role":"assistant","content":"private reply"},{"role":"user","content":"second"}]}`
	resultBody := typeSafeModerationResult("jev-1.14.0", map[string]float64{"violence": 0.9, "sexual": 0.99})
	config := map[string]any{
		"engine": "typesafe", "scope": "all_user",
		"url": "https://openai.example.invalid/v1/moderations", "apiKey": "openai-fixture", "model": "openai-fixture-model",
		"typeSafeApiKey": "typesafe-fixture", "typeSafeModel": "jev-test", "typeSafeCategories": []string{"violence"},
	}
	t.Run("lists all default thresholds without setting overrides", func(t *testing.T) {
		plugin, found := jsplugin.DefaultRegistry.Generation().Get("content-moderation")
		require.True(t, found)
		field := gjson.GetBytes(plugin.Meta.ConfigSchemaJSON(), "properties.typeSafeThresholds")
		assert.JSONEq(t, `[
			{"category":"harassment","threshold":0.98},
			{"category":"harassment/threatening","threshold":0.90},
			{"category":"hate","threshold":0.65},
			{"category":"hate/threatening","threshold":0.65},
			{"category":"illicit","threshold":0.95},
			{"category":"illicit/violent","threshold":0.95},
			{"category":"self-harm","threshold":0.65},
			{"category":"self-harm/intent","threshold":0.85},
			{"category":"self-harm/instructions","threshold":0.65},
			{"category":"sexual","threshold":0.65},
			{"category":"sexual/minors","threshold":0.65},
			{"category":"violence","threshold":0.95},
			{"category":"violence/graphic","threshold":0.95}
		]`, field.Get("examples.0").Raw)
		raw, err := common.Marshal(config)
		require.NoError(t, err)
		validated, err := plugin.ValidateConfig(raw)
		require.NoError(t, err)
		assert.JSONEq(t, `[]`, gjson.GetBytes(validated, "typeSafeThresholds").Raw)
	})
	t.Run("uses its own credentials and sends only scoped text", func(t *testing.T) {
		result, calls, err := runModeration(t, config, "openai", path, chat, http.StatusOK, resultBody)
		require.NoError(t, err)
		assert.Equal(t, "continue", result.Action)
		require.Len(t, calls, 1)
		assert.Equal(t, "Bearer typesafe-fixture", calls[0].Authorization)
		assert.Equal(t, "jev-test", calls[0].Body["model"])
		assert.Equal(t, "first second", calls[0].Body["state"])
		assert.NotContains(t, calls[0].Body, "input")
		questions, ok := calls[0].Body["questions"].(map[string]any)
		require.True(t, ok)
		require.Len(t, questions, 13)
		require.Contains(t, questions, "violence")
		question, ok := questions["violence"].(map[string]any)
		require.True(t, ok)
		assert.Equal(t, "noul", question["type"])
	})
	t.Run("Gemini file images remain out of the TypeSafe payload", func(t *testing.T) {
		const body = `{"contents":[{"role":"user","parts":[{"text":"Review this"},{"fileData":{"mimeType":"image/png","fileUri":"https://images.example.invalid/current.png"}}]}]}`
		result, calls, err := runModeration(t, config, "gemini", "/v1beta/models/gemini-2.5-flash:generateContent", body, http.StatusOK, resultBody)
		require.NoError(t, err)
		require.Len(t, calls, 1)
		assert.Equal(t, "continue", result.Action)
		assert.Equal(t, "Review this", calls[0].Body["state"])
		assert.NotContains(t, calls[0].Body, "input")
	})
	t.Run("blocks on the configured threshold including equality", func(t *testing.T) {
		custom := maps.Clone(config)
		custom["typeSafeThresholds"] = []map[string]any{{"category": "violence", "threshold": 0.9}}
		result, calls, err := runModeration(t, custom, "openai", path, chat, http.StatusOK, resultBody)
		require.NoError(t, err)
		require.Len(t, calls, 1)
		assert.Equal(t, "reject", result.Action)
		assert.Equal(t, "moderation.flagged", result.Code)
		assert.Equal(t, "violence", result.RuleID)
	})
	t.Run("fails closed without calling the other engine", func(t *testing.T) {
		for _, testCase := range []struct {
			status int
			body   string
			want   string
		}{
			{http.StatusTooManyRequests, `{"detail":"secret upstream error"}`, "moderation API returned HTTP 429"},
			{http.StatusOK, `{"results":[]}`, "moderation API invalid_response"},
			{http.StatusOK, `{"model":"jev-fixture","answers":{"violence":{"type":"noul","noul":0.1}}}`, "moderation API invalid_response"},
			{http.StatusOK, typeSafeModerationResult("jev-fixture", map[string]float64{"violence": 1.2}), "moderation API invalid_response"},
			{http.StatusOK, typeSafeModerationResult(" ", nil), "moderation API invalid_response"},
			{http.StatusOK, typeSafeModerationResult("", nil), "moderation API invalid_response"},
		} {
			strict := maps.Clone(config)
			strict["auditErrorPolicy"], strict["auditRetryCount"] = "reject", 0
			_, calls, err := runModeration(t, strict, "openai", path, chat, testCase.status, testCase.body)
			var transformErr *jsplugin.TransformError
			require.ErrorAs(t, err, &transformErr)
			assert.Contains(t, transformErr.Thrown, testCase.want)
			assert.NotContains(t, transformErr.Thrown, "secret upstream error")
			assert.Len(t, calls, 1)
		}
	})
	t.Run("draft probe returns a redacted provider failure without changing live key health", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
			assert.Equal(t, "Bearer typesafe-fixture", request.Header.Get("Authorization"))
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, "private provider message")
		}))
		t.Cleanup(server.Close)
		fields := maps.Clone(config)
		fields["typeSafeUrl"], fields["auditErrorPolicy"], fields["auditRetryCount"] = server.URL+"/v1/systemone", "reject", 0
		plugin, found := jsplugin.DefaultRegistry.Generation().Get("content-moderation")
		require.True(t, found)
		encoded, err := common.Marshal(fields)
		require.NoError(t, err)
		validated, err := plugin.ValidateConfig(encoded)
		require.NoError(t, err)
		result := requestplugin.DryRun(t.Context(), requestplugin.DryRunInput{Format: "openai", Path: path, Model: "gpt-fixture", Body: []byte(chat),
			Instance: &request_plugin_setting.Instance{ID: "probe-fixture", Plugin: "content-moderation", Config: validated}})
		require.NotNil(t, result.Failed)
		require.Len(t, result.ModerationKeys, 1)
		probe := result.ModerationKeys[0]
		assert.Equal(t, "http_error", probe.Result)
		assert.Equal(t, http.StatusUnauthorized, probe.StatusCode)
		assert.NotNil(t, probe.LatencyMS)
		assert.EqualValues(t, 1, probe.Calls)
		public, err := common.Marshal(result)
		require.NoError(t, err)
		assert.NotContains(t, string(public), "typesafe-fixture")
		assert.NotContains(t, string(public), "private provider message")
		_, live := service.ModerationKeyHealth(validated)
		require.Len(t, live, 1)
		assert.Equal(t, "not_checked", live[0].Result)
		assert.Zero(t, live[0].Calls)
	})
	t.Run("uses all categories when none is selected", func(t *testing.T) {
		all := maps.Clone(config)
		delete(all, "typeSafeCategories")
		all["auditErrorPolicy"], all["auditRetryCount"] = "reject", 0
		result, calls, err := runModeration(t, all, "openai", path, chat, http.StatusOK, resultBody)
		require.NoError(t, err)
		assert.Equal(t, "reject", result.Action)
		assert.Equal(t, "sexual", result.RuleID)
		require.Len(t, calls, 1)
		questions, ok := calls[0].Body["questions"].(map[string]any)
		require.True(t, ok)
		assert.Len(t, questions, 13)
	})
	t.Run("audits System One question IDs, nested keys, extensions and state in order", func(t *testing.T) {
		const body = `{"model":"jev-latest","questions":{"question-id":{"type":"noul","instructions":{"inner-key":"check this"},"criteria":{"true":["yes",{"reason":"fits"}]},"tag":"custom"}},"extension-key":{"private-field":"client value"},"state":["<system-reminder>ordinary text</system-reminder>",{"state-key":"state value"}]}`
		const text = "question-id inner-key check this true yes reason fits tag custom extension-key private-field client value <system-reminder>ordinary text</system-reminder> state-key state value"
		for _, endpoint := range []string{"/v1/systemone", "/typesafe/v1/systemone", "/v1/tasks/typesafe"} {
			for _, fixture := range []struct{ body, text string }{
				{body, text},
				{`{"model":"jev-latest","questions":{"12":{"type":"noul","instructions":"first"},"2":{"type":"noul","instructions":"second"}},"state":{"12":"first heading","2":"second heading","note":"caption","note":"editorial note"}}`,
					"12 first 2 second 12 first heading 2 second heading note caption note editorial note"},
			} {
				result, calls, err := runModeration(t, config, "task", endpoint, fixture.body, http.StatusOK, resultBody)
				require.NoError(t, err)
				assert.Equal(t, "continue", result.Action)
				require.Len(t, calls, 1)
				assert.Equal(t, fixture.text, calls[0].Body["state"], endpoint)
			}
		}
	})
	t.Run("audits only the speech input with TypeSafe", func(t *testing.T) {
		const body = `{"model":"tts-fixture","input":"  Speak this text ","voice":"fixture-voice"}`
		result, calls, err := runModeration(t, config, "openai_audio", "/v1/audio/speech", body, http.StatusOK, resultBody)
		require.NoError(t, err)
		assert.Equal(t, "continue", result.Action)
		require.Len(t, calls, 1)
		assert.Equal(t, "Speak this text", calls[0].Body["state"])
	})
	t.Run("only a gateway generated audit call can reenter the native route", func(t *testing.T) {
		const requestBody = `{"model":"jev-latest", "questions":{"review":{"type":"noul"}}, "state":["example",{"field":"value"}]}`
		var active atomic.Int32
		var calls atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(httpWriter http.ResponseWriter, request *http.Request) {
			if active.Add(1) != 1 {
				active.Add(-1)
				httpWriter.WriteHeader(http.StatusLoopDetected)
				return
			}
			defer active.Add(-1)
			calls.Add(1)
			assert.Equal(t, "Bearer typesafe-fixture", request.Header.Get("Authorization"))
			assert.NotEmpty(t, request.Header.Get(service.ModerationSystemOneProofHeader))
			context, _ := gin.CreateTestContext(httpWriter)
			context.Request = request
			context.Set("id", 42)
			context.Set("token_id", 84)
			changed, steps, _, apiErr := requestplugin.SubmitIngress(context, types.RelayFormatTask, "jev-latest")
			assert.Nil(t, apiErr)
			assert.False(t, changed)
			assert.Empty(t, steps)
			assert.Empty(t, request.Header.Get(service.ModerationSystemOneProofHeader))
			storage, err := common.GetBodyStorage(context)
			if assert.NoError(t, err) {
				raw, err := storage.Bytes()
				assert.NoError(t, err)
				assert.Equal(t, "review example field value", gjson.GetBytes(raw, "state").Str)
				assert.Len(t, gjson.GetBytes(raw, "questions").Map(), 13)
				_ = storage.Close()
			}
			httpWriter.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(httpWriter, resultBody)
		}))
		t.Cleanup(server.Close)
		fields := maps.Clone(config)
		fields["typeSafeUrl"] = server.URL + "/v1/systemone"
		fields["typeSafeThresholds"] = []map[string]any{{"category": "violence", "threshold": 0.9}}
		fields["auditErrorPolicy"], fields["auditRetryCount"] = "reject", 0
		installModerationTestInstance(t, fields)

		var form bytes.Buffer
		writer := multipart.NewWriter(&form)
		require.NoError(t, writer.WriteField("request", requestBody))
		require.NoError(t, writer.Close())
		for _, fixture := range []struct {
			path, contentType, body, proof string
		}{
			{"/v1/systemone", "application/json", requestBody, ""},
			{"/typesafe/v1/systemone", writer.FormDataContentType(), form.String(), ""},
			{"/v1/systemone", "application/json", requestBody, "caller-supplied"},
		} {
			context, _ := gin.CreateTestContext(httptest.NewRecorder())
			context.Request = httptest.NewRequest(http.MethodPost, fixture.path, strings.NewReader(fixture.body))
			context.Request.Header.Set("Content-Type", fixture.contentType)
			context.Request.Header.Set("Authorization", "Bearer public-fixture")
			if fixture.proof != "" {
				context.Request.Header.Set(service.ModerationSystemOneProofHeader, fixture.proof)
			}
			context.Set("id", 71)
			context.Set("token_id", 72)
			changed, steps, _, apiErr := requestplugin.SubmitIngress(context, types.RelayFormatTask, "jev-latest")
			require.NotNil(t, apiErr)
			assert.Equal(t, http.StatusForbidden, apiErr.StatusCode)
			assert.False(t, changed)
			require.Len(t, steps, 1)
			assert.Equal(t, "reject", steps[0].Action)
			assert.Empty(t, context.Request.Header.Get(service.ModerationSystemOneProofHeader))
			storage, err := common.GetBodyStorage(context)
			require.NoError(t, err)
			raw, err := storage.Bytes()
			require.NoError(t, err)
			assert.Equal(t, fixture.body, string(raw))
			require.NoError(t, storage.Close())
		}
		assert.EqualValues(t, 3, calls.Load())
	})
	t.Run("sends one bounded Unicode prefix without rejecting long inputs", func(t *testing.T) {
		prefix := strings.Repeat("中", 11999) + "🌱"
		for _, testCase := range []struct {
			text      string
			truncated bool
		}{
			{text: prefix},
			{text: prefix + strings.Repeat("后", 33000), truncated: true},
		} {
			body, err := common.Marshal(map[string]string{"input": testCase.text})
			require.NoError(t, err)
			result, calls, err := runModeration(t, config, "openai_responses", "/v1/responses", string(body), http.StatusOK, resultBody)
			require.NoError(t, err)
			require.Equal(t, 1, len(calls))
			assert.True(t, calls[0].Body["state"] == prefix, "the sent state must be exactly 12,000 code points")
			assert.Equal(t, "continue", result.Action)
			assert.Equal(t, testCase.truncated, len(result.Notice) > 0)
		}
	})
	t.Run("rejects duplicate overrides on save", func(t *testing.T) {
		plugin, found := jsplugin.DefaultRegistry.Generation().Get("content-moderation")
		require.True(t, found)
		_, err := plugin.ValidateConfig(json.RawMessage(`{"engine":"typesafe","typeSafeThresholds":[{"category":"violence","threshold":0.9},{"category":"violence","threshold":0.8}]}`))
		require.ErrorContains(t, err, "only one threshold")
	})
}

func TestContentModerationPromptGuard(t *testing.T) {
	require.NoError(t, i18n.Init())
	longChunk := strings.Repeat("苗", 128)
	body := `{"model":"gpt","messages":[{"role":"user","content":"previous question"},{"role":"assistant","content":"prior answer"},{"role":"user","content":"` + longChunk + `🌱"}]}`
	for _, fixture := range []struct {
		name, answer, wantCode    string
		primaryStatus, wantStatus int
		legacy                    bool
		selected                  []string
		wantInputs                []string
	}{
		{"allows after checking the full current turn and prior answer", "Safety: Safe\nCategories: None", "", 200, 200, false, nil, []string{longChunk, "🌱", "prior answer"}},
		{"blocks an enabled elevated result", "Safety: Controversial\nCategories: PII", service.PromptGuardBlocked, 200, 403, false, nil, []string{longChunk}},
		{"disabled category warns but does not block", "Safety: Unsafe\nCategories: Violent", "", 200, 200, false, []string{"pii"}, []string{longChunk, "🌱", "prior answer"}},
		{"unknown categories do not pass unsafe responses", "Safety: Unsafe\nCategories: sample mismatch", service.PromptGuardBlocked, 200, 403, false, nil, []string{longChunk}},
		{"retries a different node on 429", "Safety: Unsafe\nCategories: Violent", service.PromptGuardBlocked, 429, 403, false, nil, []string{longChunk, longChunk}},
		{"invalid guard verdict fails closed without trying another node", "Safety: Safe\nSafety: Unsafe\nCategories: None", service.PromptGuardInvalid, 200, 503, false, nil, []string{longChunk}},
		{"primary 401 is terminal", "Safety: Safe\nCategories: None", service.PromptGuardUnavailable, 401, 503, false, nil, []string{longChunk}},
		{"legacy block takes precedence over guard outage", "Safety: Safe\nCategories: None", string(types.ErrorCodeContentPolicyViolation), 401, 403, true, nil, []string{longChunk}},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			var calls []string
			var legacyCalls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.URL.Path == "/v1/moderations" {
					legacyCalls.Add(1)
					_, _ = io.WriteString(writer, `{"results":[{"category_scores":{"violence":1}}]}`)
					return
				}
				assert.Equal(t, "Bearer guard-fixture", request.Header.Get("Authorization"))
				payload, err := io.ReadAll(request.Body)
				if !assert.NoError(t, err) {
					return
				}
				calls = append(calls, gjson.GetBytes(payload, "messages.0.content").Str)
				assert.Equal(t, "sileader/qwen3guard:0.6b", gjson.GetBytes(payload, "model").Str)
				assert.EqualValues(t, 64, gjson.GetBytes(payload, "max_tokens").Int())
				if request.URL.Path == "/primary" && fixture.primaryStatus != 200 {
					writer.WriteHeader(fixture.primaryStatus)
					return
				}
				result, _ := common.Marshal(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": fixture.answer}}}})
				_, _ = writer.Write(result)
			}))
			t.Cleanup(server.Close)
			mode := "off"
			if fixture.legacy {
				mode = "enforce"
			}
			fields := map[string]any{"auditMode": mode, "auditRetryCount": 0, "url": server.URL + "/v1/moderations", "promptGuardMode": "blocking", "promptGuardLatestTurnOnly": true,
				"blockMessage":          "Please revise this fixture",
				"promptGuardCategories": fixture.selected, "promptGuardEndpoints": []map[string]any{
					{"name": "primary", "url": server.URL + "/primary", "inputLimit": 128, "key": "guard-fixture"},
					{"name": "secondary", "url": server.URL + "/secondary", "inputLimit": 128, "key": "guard-fixture"},
				}}
			if fixture.selected == nil {
				delete(fields, "promptGuardCategories")
			}
			installModerationTestInstance(t, fields)
			ginContext, _ := gin.CreateTestContext(httptest.NewRecorder())
			requestCtx := context.WithValue(t.Context(), common.RequestIdKey, "guard-plugin-fixture")
			ginContext.Request = httptest.NewRequestWithContext(requestCtx, http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
			ginContext.Request.Header.Set("Content-Type", "application/json")
			ginContext.Request.Header.Set(service.PromptGuardProofHeader, "not-an-internal-proof")
			ginContext.Set("id", 71)
			ginContext.Set("token_id", 42)
			steps, _, apiErr := requestplugin.Ingress(ginContext, types.RelayFormatOpenAI)
			if fixture.wantCode != "" {
				require.NotNil(t, apiErr)
				assert.Equal(t, fixture.wantCode, string(apiErr.GetErrorCode()))
				assert.Equal(t, fixture.wantStatus, apiErr.StatusCode)
				if fixture.legacy {
					assert.Equal(t, "Please revise this fixture", apiErr.Error())
				}
				assert.NotContains(t, apiErr.Error(), fixture.answer)
			} else {
				assert.Nil(t, apiErr)
			}
			assert.Contains(t, fmt.Sprint(steps), service.PromptGuardEngine)
			assert.Equal(t, fixture.wantInputs, calls)
			if fixture.legacy {
				assert.EqualValues(t, 1, legacyCalls.Load())
			} else {
				assert.Zero(t, legacyCalls.Load())
			}
			assert.Empty(t, ginContext.Request.Header.Get(service.PromptGuardProofHeader))
			storage, err := common.GetBodyStorage(ginContext)
			require.NoError(t, err)
			text, err := storage.Bytes()
			require.NoError(t, err)
			assert.Equal(t, body, string(text))
			require.NoError(t, storage.Close())
		})
	}
}

// runReplyHook validates config as the host does when an instance is saved
// and calls the reply hook of a built-in plugin on one output.
func runReplyHook(t *testing.T, key, config string, stream, final bool, text string) jsplugin.ReplyResult {
	t.Helper()
	plugin, found := jsplugin.DefaultRegistry.Generation().Get(key)
	require.True(t, found, key)
	validated, err := plugin.ValidateConfig(json.RawMessage(config))
	require.NoError(t, err)
	ctx := jsplugin.WithFetcher(t.Context(), service.RequestPluginFetcher(plugin, validated))
	result, err := plugin.CallReply(ctx, jsplugin.TransformContext{
		Format:   "openai",
		Path:     "/v1/chat/completions",
		Model:    "gpt-test",
		Group:    "default",
		Instance: jsplugin.TransformInstance{ID: "rp_test0001", Name: "test"},
		Config:   validated,
	}, stream, []jsplugin.ReplyOutput{{Index: 0, Text: text, Final: final}})
	var transformErr *jsplugin.TransformError
	if errors.As(err, &transformErr) {
		require.NoError(t, err, transformErr.Thrown)
	}
	require.NoError(t, err)
	return result
}

// masked applies the masks of a result to text as the host does.
func masked(text string, result jsplugin.ReplyResult) string {
	units := []rune(text)
	var out strings.Builder
	position := 0
	masks := slices.SortedFunc(slices.Values(result.Masks), func(a, b jsplugin.ReplyMask) int { return a.Start - b.Start })
	for _, mask := range masks {
		// The texts here are plain ASCII and CJK: runes are UTF-16 units.
		out.WriteString(string(units[position:mask.Start]))
		out.WriteString("***")
		position = mask.End
	}
	out.WriteString(string(units[position:]))
	return out.String()
}

func TestRequestRedactReply(t *testing.T) {
	const text = "Mail jane.doe@example.com or call +14155550123, key Bearer abcdefghijklmnop0123456789 now."
	// Replies pass unless the instance asks for them, or when it has nothing
	// to mask.
	result := runReplyHook(t, "request-redact", `{}`, true, false, text)
	assert.Equal(t, jsplugin.ReplyResult{Action: "pass"}, result)
	result = runReplyHook(t, "request-redact", `{"replies": true, "categories": []}`, true, false, text)
	assert.Equal(t, jsplugin.ReplyResult{Action: "pass"}, result)

	result = runReplyHook(t, "request-redact", `{"replies": true}`, false, true, text)
	assert.Equal(t, 0, result.Hold)
	assert.Equal(t, "Mail *** or call ***, key Bearer *** now.", masked(text, result))
	var categories []string
	for _, mask := range result.Masks {
		categories = append(categories, mask.Category)
	}
	assert.ElementsMatch(t, []string{"email", "phone", "api_key"}, categories)

	// A stream holds back enough text for a match split across chunks.
	result = runReplyHook(t, "request-redact", `{"replies": true, "categories": ["email"], "rules": [{"pattern": "EMP-\\d{6}"}]}`, true, false, "id EMP-123456, call +14155550123")
	assert.Equal(t, 128, result.Hold)
	assert.Equal(t, "id ***, call +14155550123", masked("id EMP-123456, call +14155550123", result))
	assert.Equal(t, "custom", result.Masks[0].Category)
}

func TestRequestFilterReply(t *testing.T) {
	const keywords = `{"rules": [{"id": "falcon", "pattern": "Project Falcon"}, {"pattern": "codename"}], "message": "Not here", "replies": true}`
	assert.Equal(t, jsplugin.ReplyResult{Action: "pass"}, runReplyHook(t, "request-filter", `{"rules": [{"pattern": "falcon"}]}`, true, false, "project falcon"))
	assert.Equal(t, jsplugin.ReplyResult{Action: "pass"}, runReplyHook(t, "request-filter", `{"rules": [], "replies": true}`, true, false, "project falcon"))

	result := runReplyHook(t, "request-filter", keywords, true, false, "The plan is PROJECT FALCON.")
	assert.Equal(t, jsplugin.ReplyResult{Action: "stop", Code: "request_filtered", Message: "Not here", Findings: []jsplugin.TransformFinding{{Rule: "falcon", Count: 1}}}, result)

	// The hold covers the longest keyword; a regular expression gets a fixed
	// hold.
	result = runReplyHook(t, "request-filter", keywords, true, false, "nothing to see")
	assert.Equal(t, jsplugin.ReplyResult{Action: "continue", Hold: len("Project Falcon") - 1}, result)
	result = runReplyHook(t, "request-filter", `{"rules": [{"type": "regex", "pattern": "a+b"}], "replies": true}`, true, false, "nothing")
	assert.Equal(t, 256, result.Hold)
	result = runReplyHook(t, "request-filter", `{"rules": [{"id": "r", "type": "regex", "pattern": "a+b"}], "replies": true}`, false, true, "xaaab")
	assert.Equal(t, "stop", result.Action)
	assert.Empty(t, result.Message)
}

func TestContentModerationReply(t *testing.T) {
	var inputs []any
	flagged := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		inputs = append(inputs, gjson.GetBytes(raw, "input").Value())
		w.Header().Set("Content-Type", "application/json")
		if flagged {
			_, _ = w.Write([]byte(moderationResult(map[string]bool{"violence": true})))
			return
		}
		_, _ = w.Write([]byte(moderationResult(map[string]bool{"violence": false})))
	}))
	t.Cleanup(server.Close)
	config := `{"url": "` + server.URL + `/v1/moderations", "replies": true}`

	assert.Equal(t, jsplugin.ReplyResult{Action: "pass"}, runReplyHook(t, "content-moderation", `{"url": "`+server.URL+`/v1/moderations"}`, true, false, "text"))
	assert.Empty(t, inputs)

	// A stream holds its text until about 1000 characters gathered.
	result := runReplyHook(t, "content-moderation", config, true, false, "short text")
	assert.Equal(t, jsplugin.ReplyResult{Action: "continue", Hold: 8192}, result)
	assert.Empty(t, inputs)
	long := strings.Repeat("calm words ", 100)
	result = runReplyHook(t, "content-moderation", config, true, false, long)
	assert.Equal(t, jsplugin.ReplyResult{Action: "continue"}, result)
	assert.Equal(t, []any{strings.TrimSpace(long)}, inputs)

	// A non-stream reply is checked once; a flagged one stops.
	flagged = true
	result = runReplyHook(t, "content-moderation", config, false, true, "bad text")
	assert.Equal(t, "stop", result.Action)
	assert.Equal(t, "moderation.flagged", result.Code)
	assert.Equal(t, "内容审计命中风险规则，请调整输入后重试", result.Message)
	assert.Equal(t, []jsplugin.TransformFinding{{Rule: "violence", Category: "violence", Count: 1}}, result.Findings)
	assert.Len(t, inputs, 2)
}

func TestContentModerationLongText(t *testing.T) {
	var inputs []string
	flagged := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		if r.URL.Path == "/v1/systemone" {
			request := gjson.ParseBytes(raw)
			inputs = append(inputs, request.Get("state").Str)
			questions := request.Get("questions").Map()
			assert.Len(t, questions, 13)
			answers := make(map[string]map[string]any, len(questions))
			for category := range questions {
				answers[category] = map[string]any{"type": "noul", "noul": 0.1}
			}
			response, err := common.Marshal(map[string]any{"model": "fixture-jev", "answers": answers})
			require.NoError(t, err)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(response)
			return
		}
		inputs = append(inputs, gjson.GetBytes(raw, "input").String())
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(moderationResult(map[string]bool{"violence": flagged})))
	}))
	t.Cleanup(server.Close)
	config := map[string]any{"url": server.URL + "/v1/moderations"}
	prefix := strings.Repeat("界", 11999) + "🌱"
	long := prefix + strings.Repeat("后", 33000)
	body, err := common.Marshal(map[string]string{"model": "gpt", "input": long})
	require.NoError(t, err)
	result := dryRunBuiltInAs(t, "content-moderation", "openai_responses", "/v1/responses", config, string(body))
	assert.Nil(t, result.Rejected)
	require.Equal(t, 1, len(inputs))
	assert.True(t, inputs[0] == prefix, "the audit input is truncated without splitting Unicode")
	assert.True(t, gjson.GetBytes(result.Body, "input").String() == long, "the original request body keeps the full input")
	require.Len(t, result.Record, 1)
	assert.Contains(t, result.Record[0].Notice["en"], "first 12,000")

	inputs, flagged = nil, true
	result = dryRunBuiltInAs(t, "content-moderation", "openai_responses", "/v1/responses", config, string(body))
	require.NotNil(t, result.Rejected)
	assert.Equal(t, "moderation.flagged", result.Rejected.Code)
	require.Equal(t, 1, len(inputs))
	assert.True(t, inputs[0] == prefix)

	inputs, flagged = nil, false
	configJSON, err := common.Marshal(map[string]any{"url": server.URL + "/v1/moderations", "replies": true})
	require.NoError(t, err)
	reply := runReplyHook(t, "content-moderation", string(configJSON), false, true, long)
	assert.Equal(t, "continue", reply.Action)
	assert.Contains(t, reply.Notice["en"], "first 12,000")
	require.Equal(t, 1, len(inputs))
	assert.True(t, inputs[0] == prefix)

	t.Run("large unrelated history does not prevent the latest turn audit", func(t *testing.T) {
		previousLimit := constant.PluginMemoryLimitMB
		previousRegistry := jsplugin.DefaultRegistry
		constant.PluginMemoryLimitMB = 8
		jsplugin.DefaultRegistry = jsplugin.NewRegistry()
		t.Cleanup(func() { constant.PluginMemoryLimitMB, jsplugin.DefaultRegistry = previousLimit, previousRegistry })
		source, err := plugins.Source("content-moderation")
		require.NoError(t, err)
		plugin, err := jsplugin.DefaultRegistry.RegisterFactory(source, jsplugin.Options{Key: "content-moderation"})
		require.NoError(t, err)
		history := strings.Repeat("历史 ", (9<<20)/len("历史 "))
		const systemOneLead = "review Examine this state fields "
		fixtures := []struct {
			name, format, path, body, want string
			allUsers, image, keyword       bool
			typeSafe                       bool
		}{
			{name: "Responses keeps only the latest user text", format: "openai_responses", path: "/v1/responses", want: prefix,
				body: `{"input":[{"role":"assistant","content":"{{history}}"},{"role":"user","content":"{{current}}"}]}`},
			{name: "Responses tool output does not reopen the older user turn", format: "openai_responses", path: "/v1/responses",
				body: `{"input":[{"role":"user","content":"earlier turn"},{"type":"function_call_output","call_id":"fixture","output":"{{history}}"}]}`},
			{name: "later Responses input member wins", format: "openai_responses_compaction", path: "/v1/responses/compact", want: "actual input",
				body: `{"input":"{{history}}","\u0069nput":"actual input"}`},
			{name: "Claude trailing system frames leave the latest user turn selected", format: "claude", path: "/v1/messages", want: "latest Claude input",
				body: `{"messages":[{"role":"user","content":"earlier turn"},{"role":"user","content":"latest Claude input"},{"role":" SYSTEM ","content":"{{history}}"}]}`},
			{name: "Gemini preserves the current part and its image", format: "gemini", path: "/v1beta/models/gemini:generateContent", want: "latest caption", image: true,
				body: `{"contents":[{"role":"model","parts":[{"text":"{{history}}"}]},{"role":"user","parts":[{"text":"latest caption"},{"inlineData":{"mimeType":"image/png","data":"iVBORw0KGgo="}}]}]}`},
			{name: "Chat all-user scope omits only the assistant output", format: "openai", path: "/v1/chat/completions", want: "first user second user", allUsers: true,
				body: `{"messages":[{"role":"user","content":"first user"},{"role":"user","role":"assistant","content":"{{history}}"},{"role":"assistant","role":"user","content":"second user"}]}`},
			{name: "Alpha search preserves protocol order", format: "openai_alpha_search", path: "/v1/alpha/search", want: "responses chat gemini",
				body: `{"input":"responses","messages":[{"role":"user","content":"chat"}],"contents":[{"parts":[{"text":"gemini"}]}],"unused":"{{history}}"}`},
			{name: "large direct Responses text still reaches the scanner", format: "openai_responses", path: "/v1/responses", want: prefix,
				body: `{"input":"{{current}}{{history}}"}`},
			{name: "a separator at the first omitted code point does not hide truncation", format: "openai_responses_compaction", path: "/v1/responses/compact", want: prefix,
				body: `{"input":"{{prefix}} {{history}}"}`},
			{name: "TypeSafe receives the same long Responses prefix as OpenAI", format: "openai_responses", path: "/v1/responses", want: prefix, typeSafe: true,
				body: `{"input":"{{prefix}} {{history}}"}`},
			{name: "large direct Responses text still checks keywords after the cutoff", format: "openai_responses", path: "/v1/responses", keyword: true,
				body: `{"input":"{{current}}{{history}}tail\u00a0review marker"}`},
			{name: "structured Responses sends a bounded current text and one current image", format: "openai_responses", path: "/v1/responses", want: prefix, image: true,
				body: `{"input":[{"role":"assistant","content":[{"type":"input_image","image_url":"data:image/png;base64,YQ=="}]},{"role":"user","content":[{"type":"input_text","text":"{{prefix}} {{history}}"},{"type":"input_image","image_url":"data:image/png;base64,iVBORw0KGgo="}]}]}`},
			{name: "structured Responses matches a tail keyword across parts", format: "openai_responses", path: "/v1/responses", keyword: true,
				body: `{"input":[{"role":"user","content":[{"type":"input_text","text":"{{current}}{{history}}tail"},{"type":"input_text","text":"review\u00a0marker"}]}]}`},
			{name: "structured Chat all-user scope preserves text in turn order", format: "openai", path: "/v1/chat/completions", allUsers: true,
				want: "first note " + strings.Repeat("界", 12000-len("first note ")),
				body: `{"messages":[{"role":"user","content":"first note"},{"role":"assistant","content":"not a user turn"},{"role":"user","content":[{"type":"text","text":"{{prefix}} {{history}}"}]}]}`},
			{name: "structured Gemini sends the same bounded text and inline media", format: "gemini", path: "/v1beta/models/gemini:generateContent", want: prefix, image: true,
				body: `{"contents":[{"role":"user","parts":[{"type":"annotation","text":"{{prefix}} {{history}}"},{"inlineData":{"mimeType":"image/png","data":"iVBORw0KGgo="}}]}]}`},
			{name: "large Claude reminders do not consume the semantic cutoff", format: "claude", path: "/v1/messages", want: "current Claude question",
				body: `{"messages":[{"role":"user","content":[{"type":"text","text":"<system-reminder>{{history}}</system-reminder>"},{"type":"text","text":"current Claude question"}]}]}`},
			{name: "structured System One keeps question and state text in order", format: "task", path: "/v1/systemone", typeSafe: true,
				want: systemOneLead + strings.Repeat("界", 12000-len(systemOneLead)),
				body: `{"model":"jev","questions":{"review":{"type":"noul","instructions":"Examine this state"}},"state":{"fields":["{{prefix}} {{history}}"]}}`},
		}
		for _, fixture := range fixtures {
			t.Run(fixture.name, func(t *testing.T) {
				body := strings.NewReplacer("{{history}}", history, "{{current}}", long, "{{prefix}}", prefix).Replace(fixture.body)
				policy := maps.Clone(config)
				if fixture.allUsers {
					policy["scope"] = "all_user"
				}
				if fixture.keyword {
					policy["auditKeywords"] = "tail review marker"
				}
				if fixture.typeSafe {
					policy["engine"], policy["typeSafeUrl"] = "typesafe", server.URL+"/v1/systemone"
				}
				inputs = nil
				result := dryRunBuiltInAs(t, "content-moderation", fixture.format, fixture.path, policy, body)
				assert.True(t, string(result.Body) == body, "the original request body is unchanged")
				if fixture.keyword {
					require.NotNil(t, result.Rejected)
					assert.Equal(t, "moderation.keyword", result.Rejected.Code)
					assert.Empty(t, inputs)
					return
				}
				assert.Nil(t, result.Rejected)
				if fixture.want == "" {
					assert.Empty(t, inputs)
					return
				}
				require.Len(t, inputs, 1)
				if fixture.image {
					assert.Equal(t, fixture.want, gjson.Get(inputs[0], "0.text").Str)
					assert.Equal(t, "data:image/png;base64,iVBORw0KGgo=", gjson.Get(inputs[0], "1.image_url.url").Str)
					return
				}
				assert.True(t, inputs[0] == fixture.want, "the exact selected text reaches the scanner")
			})
		}
		t.Run("the scanner request proves the complete normalized text including its tail", func(t *testing.T) {
			body, err := common.Marshal(map[string]string{"input": "\t " + prefix + "\u00a0" + history + "\n final note "})
			require.NoError(t, err)
			settings, err := plugin.ValidateConfig(nil)
			require.NoError(t, err)
			var captured jsplugin.FetchRequest
			ctx := jsplugin.WithFetcher(t.Context(), func(_ context.Context, request jsplugin.FetchRequest) (jsplugin.FetchResponse, error) {
				captured = request
				return jsplugin.FetchResponse{Status: http.StatusOK, Body: []byte(moderationResult(map[string]bool{"violence": false}))}, nil
			})
			result, err := plugin.CallTransform(ctx, jsplugin.TransformContext{Stage: "ingress", Format: "openai_responses", Path: "/v1/responses", Config: settings}, jsplugin.TransformRequest{Body: body})
			require.NoError(t, err)
			assert.Equal(t, "continue", result.Action)
			assert.Contains(t, result.Notice["en"], "first 12,000")
			assert.True(t, captured.ModerationIncomplete)
			require.NotNil(t, captured.ModerationTextFingerprint)
			assert.True(t, captured.ModerationTextFingerprint.Prefix == prefix)
			assert.Equal(t, sha256.Sum256([]byte(prefix+" "+history+"final note")), captured.ModerationTextFingerprint.Digest)
		})
		t.Run("structured fingerprint includes only a complete selected document", func(t *testing.T) {
			body, err := common.Marshal(map[string]any{"input": []map[string]any{
				{"role": "user", "content": "older text"},
				{"role": "user", "content": []map[string]string{{"type": "input_text", "text": prefix + "\n" + history + "tail note"}}},
			}})
			require.NoError(t, err)
			settings, err := plugin.ValidateConfig(nil)
			require.NoError(t, err)
			for _, fixture := range []struct {
				name      string
				truncated bool
			}{{name: "complete document is included"}, {name: "partial document prevents fingerprint reuse", truncated: true}} {
				t.Run(fixture.name, func(t *testing.T) {
					media := moderationLongMediaFixture{
						attachments: []jsplugin.Attachment{
							{Ref: "[media:0]", Kind: "document", Path: "/input/0/content/1/file_data"},
							{Ref: "[media:1]", Kind: "document", Path: "/input/1/content/1/file_data"},
						},
						documents: map[string]jsplugin.MediaText{
							"[media:0]": {Text: "older document"},
							"[media:1]": {Text: "current\u00a0document", Truncated: fixture.truncated},
						},
					}
					var captured jsplugin.FetchRequest
					ctx := jsplugin.WithFetcher(t.Context(), func(_ context.Context, request jsplugin.FetchRequest) (jsplugin.FetchResponse, error) {
						captured = request
						return jsplugin.FetchResponse{Status: http.StatusOK, Body: []byte(moderationResult(map[string]bool{"violence": false}))}, nil
					})
					result, err := plugin.CallTransform(ctx, jsplugin.TransformContext{Stage: "ingress", Format: "openai_responses", Path: "/v1/responses", Config: settings, Media: media}, jsplugin.TransformRequest{Body: body})
					require.NoError(t, err)
					assert.Equal(t, "continue", result.Action)
					require.NotEmpty(t, captured.Body, result.Notice)
					assert.True(t, gjson.Get(captured.Body, "input").Str == prefix)
					assert.True(t, captured.ModerationIncomplete)
					if fixture.truncated {
						assert.Nil(t, captured.ModerationTextFingerprint)
						return
					}
					require.NotNil(t, captured.ModerationTextFingerprint)
					assert.Equal(t, sha256.Sum256([]byte(prefix+" "+history+"tail note current document")), captured.ModerationTextFingerprint.Digest)
				})
			}
		})
	})
}

type moderationLongMediaFixture struct {
	attachments []jsplugin.Attachment
	documents   map[string]jsplugin.MediaText
}

func (fixture moderationLongMediaFixture) Attachments() []jsplugin.Attachment {
	return fixture.attachments
}

func (fixture moderationLongMediaFixture) Media(string) (jsplugin.MediaInfo, bool) {
	return jsplugin.MediaInfo{}, false
}

func (fixture moderationLongMediaFixture) MediaText(_ context.Context, ref string, _ int) (jsplugin.MediaText, bool) {
	text, found := fixture.documents[ref]
	return text, found
}

func (fixture moderationLongMediaFixture) FetchBody(string) (io.Reader, int64, error) {
	return nil, 0, nil
}

func (fixture moderationLongMediaFixture) FetchModerationBody(string) (io.Reader, int64, error) {
	return nil, 0, nil
}

func (fixture moderationLongMediaFixture) ModerationImageDigest(string, int64) ([32]byte, int64, bool) {
	return [32]byte{}, 0, false
}

func TestReplyOptionOffDryRun(t *testing.T) {
	var auditRequests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		auditRequests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(moderationResult(map[string]bool{"violence": false})))
	}))
	t.Cleanup(server.Close)
	reply := "Mail jane.doe@example.com now."
	for key, raw := range map[string]string{
		"request-redact":     `{}`,
		"request-filter":     `{"rules": [{"pattern": "jane"}]}`,
		"content-moderation": `{"url": "` + server.URL + `/v1/moderations", "openAIAllowAnonymous": true}`,
	} {
		t.Run(key, func(t *testing.T) {
			plugin, found := jsplugin.DefaultRegistry.Generation().Get(key)
			require.True(t, found)
			config, err := plugin.ValidateConfig(json.RawMessage(raw))
			require.NoError(t, err)
			result := requestplugin.DryRun(t.Context(), requestplugin.DryRunInput{Format: "openai", Model: "gpt", Group: "default",
				Body: []byte(`{"model":"gpt","messages":[{"role":"user","content":"hello"}]}`), Reply: &reply,
				Instance: &request_plugin_setting.Instance{ID: "try", Name: "Try", Plugin: key, Config: config}})
			require.Nil(t, result.Failed)
			assert.JSONEq(t, `{"text":"`+reply+`","stopped":null}`, string(result.Reply))
			index := slices.IndexFunc(result.Steps, func(step requestplugin.Step) bool { return step.Stage == requestplugin.StageReply })
			if key == "content-moderation" {
				assert.Equal(t, -1, index, "disabled reply moderation does not emit an audit step")
				assert.EqualValues(t, 1, auditRequests.Load(), "only ingress reaches the audit provider")
			} else {
				require.GreaterOrEqual(t, index, 0)
				assert.Equal(t, "continue", result.Steps[index].Action)
				assert.Zero(t, result.Steps[index].Effects)
			}
			assert.False(t, slices.ContainsFunc(result.Record, func(entry relaycommon.RequestPluginRecord) bool { return entry.Stage == requestplugin.StageReply }))
		})
	}
}

func TestAutoReasoningDefaultRules(t *testing.T) {
	plugin, found := jsplugin.DefaultRegistry.Generation().Get("auto-reasoning")
	require.True(t, found)
	config, err := plugin.ValidateConfig(nil)
	require.NoError(t, err)
	assert.JSONEq(t, `[{"minTools":1,"effort":"high"},{"minTotalChars":4000,"effort":"high"}]`, gjson.GetBytes(config, "rules").Raw)
	assert.Equal(t, "", gjson.GetBytes(config, "defaultEffort").Str)
	for _, tc := range []struct {
		summary jsplugin.TransformSummary
		effort  string
	}{
		{jsplugin.TransformSummary{MessageCount: 4, ToolCount: 1}, "high"},
		{jsplugin.TransformSummary{MessageCount: 1, TotalTextLength: 4000}, "high"},
		{jsplugin.TransformSummary{MessageCount: 1, TotalTextLength: 3999}, ""},
	} {
		summary := tc.summary
		result := runRequestPlugin(t, "auto-reasoning", "request", `{}`, jsplugin.TransformRequest{Body: json.RawMessage(`{}`), Summary: &summary})
		if tc.effort == "" {
			assert.Nil(t, result.Effects)
			continue
		}
		effects, err := requestpatch.DecodeTransformEffects(result.Effects, requestpatch.EffectReasoningSet)
		require.NoError(t, err)
		assert.Equal(t, tc.effort, effects[0].Effort)
	}
}

func TestBuiltInRequestPluginSamples(t *testing.T) {
	for _, key := range []string{"auto-reasoning", "content-moderation", "image-compress", "param-override", "request-filter", "request-redact"} {
		t.Run(key, func(t *testing.T) {
			plugin, found := jsplugin.DefaultRegistry.Generation().Get(key)
			require.True(t, found)
			samples := plugin.Meta.Samples
			langs := map[string]int{}
			for _, sample := range samples {
				langs[sample.Lang]++
				assert.NotEmpty(t, sample.Name["en"])
				assert.NotEmpty(t, sample.Name["zh"])
				assert.Equal(t, "openai", sample.Format)
			}
			// One to three samples in each of English and Chinese.
			assert.Len(t, langs, 2)
			assert.GreaterOrEqual(t, langs["en"], 1)
			assert.LessOrEqual(t, langs["en"], 3)
			assert.Equal(t, langs["en"], langs["zh"])
		})
	}
	sample := func(key, lang string) jsplugin.Sample {
		plugin, _ := jsplugin.DefaultRegistry.Generation().Get(key)
		for _, sample := range plugin.Meta.Samples {
			if sample.Lang == lang {
				return sample
			}
		}
		t.Fatalf("%s has no %s sample", key, lang)
		return jsplugin.Sample{}
	}

	// The redaction samples carry an email and a phone number in the
	// request and in the reply.
	for _, lang := range []string{"en", "zh"} {
		redact := sample("request-redact", lang)
		result := runRequestPlugin(t, "request-redact", "ingress", `{}`, jsplugin.TransformRequest{Body: redact.Body})
		body, _ := applyEffects(t, string(redact.Body), result)
		assert.Equal(t, 2, strings.Count(gjson.Get(body, "messages.0.content").Str, "[REDACTED]"), lang)
		reply := runReplyHook(t, "request-redact", `{"replies": true}`, false, true, redact.Reply)
		assert.Len(t, reply.Masks, 2, lang)
	}
	// The filter samples hit the rule its schema shows as an example.
	for _, lang := range []string{"en", "zh"} {
		filter := sample("request-filter", lang)
		pattern := map[string]string{"en": "internal use only", "zh": "仅限内部使用"}[lang]
		result := runRequestPlugin(t, "request-filter", "ingress", `{"rules": [{"pattern": "`+pattern+`"}]}`, jsplugin.TransformRequest{Body: filter.Body})
		assert.Equal(t, "reject", result.Action, lang)
	}
	// The reasoning samples have a tool, so the default rules apply.
	assert.True(t, gjson.GetBytes(sample("auto-reasoning", "en").Body, "tools.0").Exists())
	assert.Equal(t, "[sample-image]", gjson.GetBytes(sample("image-compress", "zh").Body, "messages.0.content.1").Str)
	encoded, err := common.Marshal(sample("param-override", "en"))
	require.NoError(t, err)
	assert.False(t, gjson.GetBytes(encoded, "reply").Exists())
}

func TestRequestPluginsReadTaskSubmissions(t *testing.T) {
	// The built-ins read the prompts of task submissions where each vendor
	// puts them, negative prompts included, and leave a string content (a
	// Midjourney member) alone.
	body := `{
		"model": "veo",
		"prompt": "a@example.com walks",
		"negative_prompt": "b@example.com",
		"lyrics": "c@example.com",
		"input": {"prompt": "d@example.com", "negative_prompt": "e@example.com", "messages": [{"role": "user", "content": [{"type": "text", "text": "f@example.com"}]}]},
		"parameters": {"negative_prompt": "g@example.com"},
		"instances": [{"prompt": "h@example.com", "image": {"bytesBase64Encoded": "[media:0]"}}],
		"content": [{"type": "text", "text": "i@example.com --ratio 16:9"}, {"type": "image_url", "image_url": {"url": "[media:1]"}}],
		"customId": "j@example.com"
	}`
	result := runRequestPlugin(t, "request-redact", "ingress", `{"categories": ["email"]}`, jsplugin.TransformRequest{Body: json.RawMessage(body)})
	assert.Equal(t, []jsplugin.TransformFinding{{Rule: "email", Category: "email", Count: 9}}, result.Findings)
	patched, _ := applyEffects(t, body, result)
	assert.JSONEq(t, `{
		"model": "veo",
		"prompt": "[REDACTED] walks",
		"negative_prompt": "[REDACTED]",
		"lyrics": "[REDACTED]",
		"input": {"prompt": "[REDACTED]", "negative_prompt": "[REDACTED]", "messages": [{"role": "user", "content": [{"type": "text", "text": "[REDACTED]"}]}]},
		"parameters": {"negative_prompt": "[REDACTED]"},
		"instances": [{"prompt": "[REDACTED]", "image": {"bytesBase64Encoded": "[media:0]"}}],
		"content": [{"type": "text", "text": "[REDACTED] --ratio 16:9"}, {"type": "image_url", "image_url": {"url": "[media:1]"}}],
		"customId": "j@example.com"
	}`, patched)
	mj := `{"prompt": "a cat", "content": "k@example.com"}`
	result = runRequestPlugin(t, "request-redact", "ingress", `{"categories": ["email"]}`, jsplugin.TransformRequest{Body: json.RawMessage(mj)})
	assert.Empty(t, result.Findings)

	filter := `{"rules": [{"id": "falcon", "pattern": "Project Falcon"}]}`
	for _, body := range []string{
		`{"negative_prompt": "project falcon"}`,
		`{"instances": [{"prompt": "Project Falcon at dawn"}]}`,
		`{"gpt_description_prompt": "a song about Project Falcon"}`,
		`{"input": {"messages": [{"role": "user", "content": "Project Falcon"}]}}`,
	} {
		result = runRequestPlugin(t, "request-filter", "ingress", filter, jsplugin.TransformRequest{Body: json.RawMessage(body)})
		assert.Equal(t, "falcon", result.RuleID, body)
	}
	result = runRequestPlugin(t, "request-filter", "ingress", filter, jsplugin.TransformRequest{Body: json.RawMessage(`{"prompt": "a cat", "content": "Project Falcon"}`)})
	assert.Equal(t, "continue", result.Action)

	// On a form body the redactions are replace operations with string
	// values, the only change a form takes.
	form := `{"model": "sora-2", "prompt": "mail a@example.com", "seconds": "8", "tag": ["b@example.com", "x"]}`
	result = runRequestPlugin(t, "request-redact", "ingress", `{"categories": ["email"]}`, jsplugin.TransformRequest{Body: json.RawMessage(form), Form: true})
	effects, err := requestpatch.DecodeTransformEffects(result.Effects, requestpatch.EffectJSONPatch)
	require.NoError(t, err)
	for _, effect := range effects {
		for _, op := range effect.Ops {
			assert.Equal(t, "replace", op.Op)
			assert.Equal(t, gjson.String, gjson.ParseBytes(op.Value).Type)
		}
	}
	patched, _ = applyEffects(t, form, result)
	assert.JSONEq(t, `{"model": "sora-2", "prompt": "mail [REDACTED]", "seconds": "8", "tag": ["b@example.com", "x"]}`, patched)
}

func TestContentModerationTaskSubmissions(t *testing.T) {
	clean := moderationResult(map[string]bool{"violence": false})
	defaults := map[string]any{"apiKey": "sk-test"}
	cases := []struct {
		name, format, body, input string
	}{
		{"song prompts, negative prompt left out", "task", `{"model": "suno", "prompt": "a cat", "negative_prompt": "blood", "lyrics": "la la", "gpt_description_prompt": "calm"}`, "a cat la la calm"},
		{"input prompt and user messages", "task", `{"input": {"prompt": "a dog", "negative_prompt": "gore", "messages": [{"role": "system", "content": "be nice"}, {"role": "user", "content": "run"}]}}`, "a dog run"},
		{"instances and content parts", "task", `{"instances": [{"prompt": "a fox"}], "content": [{"type": "text", "text": "a horse"}, {"type": "image_url", "image_url": {"url": "[media:0]"}}]}`, "a fox a horse"},
		{"Midjourney prompt", "mj_proxy", `{"prompt": "a lighthouse --ar 16:9", "base64Array": []}`, "a lighthouse --ar 16:9"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result, calls, err := runModeration(t, defaults, tc.format, "/v1/videos", tc.body, http.StatusOK, clean)
			require.NoError(t, err)
			assert.Equal(t, "continue", result.Action)
			require.Len(t, calls, 1)
			assert.Equal(t, tc.input, calls[0].Body["input"])
		})
	}
}

// dryRunBuiltIn runs one instance of a built-in plugin through the host's
// dry run, attachments included.
func dryRunBuiltIn(t *testing.T, key string, config map[string]any, body string) requestplugin.DryRunResult {
	t.Helper()
	return dryRunBuiltInAs(t, key, "openai", "/v1/chat/completions", config, body)
}

// dryRunBuiltInAs is dryRunBuiltIn for a request of another format and path.
func dryRunBuiltInAs(t *testing.T, key, format, path string, config map[string]any, body string) requestplugin.DryRunResult {
	t.Helper()
	plugin, found := jsplugin.DefaultRegistry.Generation().Get(key)
	require.True(t, found, key)
	if key == "content-moderation" {
		config = maps.Clone(config)
		for field, anonymous := range map[string]string{"url": "openAIAllowAnonymous", "typeSafeUrl": "typeSafeAllowAnonymous"} {
			if endpoint, ok := config[field].(string); ok && strings.HasPrefix(endpoint, "http://127.0.0.1:") {
				if _, configured := config[anonymous]; !configured {
					config[anonymous] = true
				}
			}
		}
	}
	raw, err := common.Marshal(config)
	require.NoError(t, err)
	validated, err := plugin.ValidateConfig(raw)
	require.NoError(t, err)
	result := requestplugin.DryRun(t.Context(), requestplugin.DryRunInput{Format: format, Path: path, Model: "gpt", Group: "default",
		Body: []byte(body), Instance: &request_plugin_setting.Instance{ID: "try", Name: "Try", Plugin: key, Config: validated}})
	require.Nil(t, result.Failed)
	return result
}

func userContent(parts ...string) string {
	return `{"model":"gpt","messages":[{"role":"user","content":[{"type":"text","text":"Please read."},` + strings.Join(parts, ",") + `]}]}`
}

func fileAttachment(filename, mime string, data []byte) string {
	return `{"type":"file","file":{"filename":"` + filename + `","file_data":"data:` + mime + `;base64,` + base64.StdEncoding.EncodeToString(data) + `"}}`
}

const tinyImage = `{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}}`

// onePagePDF is a PDF whose one page shows text in Helvetica.
func onePagePDF(text string) []byte {
	content := "BT /F1 12 Tf 72 712 Td (" + text + ") Tj ET"
	objects := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(content), content),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
	}
	var pdf strings.Builder
	pdf.WriteString("%PDF-1.4\n")
	offsets := make([]int, len(objects))
	for index, object := range objects {
		offsets[index] = pdf.Len()
		fmt.Fprintf(&pdf, "%d 0 obj\n%s\nendobj\n", index+1, object)
	}
	xref := pdf.Len()
	fmt.Fprintf(&pdf, "xref\n0 %d\n0000000000 65535 f \n", len(objects)+1)
	for _, offset := range offsets {
		fmt.Fprintf(&pdf, "%010d 00000 n \n", offset)
	}
	fmt.Fprintf(&pdf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objects)+1, xref)
	return []byte(pdf.String())
}

// The keyword list matches in any letter case unless told otherwise, in the
// request text and in the text of its documents; images and files named by
// id are left alone.
func TestRequestFilterKeywords(t *testing.T) {
	config := map[string]any{"keywords": "Forbidden\n秘密"}
	result := dryRunBuiltIn(t, "request-filter", config, `{"model":"gpt","messages":[{"role":"user","content":"this is FORBIDDEN"}]}`)
	require.NotNil(t, result.Rejected)
	assert.Equal(t, "request_filtered", result.Rejected.Code)
	assert.Equal(t, "keywords", result.Steps[0].RuleID)
	assert.NotContains(t, result.Rejected.Message, "Forbidden")
	result = dryRunBuiltIn(t, "request-filter", map[string]any{"keywords": "Forbidden", "keywordsCaseSensitive": true}, `{"model":"gpt","messages":[{"role":"user","content":"this is FORBIDDEN"}]}`)
	assert.Nil(t, result.Rejected)

	for name, tc := range map[string]struct {
		part string
		mime string
	}{
		"text file":     {fileAttachment("a.txt", "text/plain", []byte("内部秘密")), "text/plain"},
		"PDF":           {fileAttachment("a.pdf", "application/pdf", onePagePDF("Forbidden plan")), "application/pdf"},
		"Claude text":   {`{"type":"document","source":{"type":"text","media_type":"text/plain","data":"top 秘密"}}`, ""},
		"after a match": {fileAttachment("a.txt", "text/plain", []byte("fine")), ""},
	} {
		t.Run(name, func(t *testing.T) {
			body := userContent(tc.part)
			if name == "after a match" {
				// The text matched first, so no attachment was read.
				body = strings.Replace(body, "Please read.", "Forbidden", 1)
			}
			result := dryRunBuiltIn(t, "request-filter", config, body)
			require.NotNil(t, result.Rejected)
			if tc.mime == "" {
				assert.Empty(t, result.Record[0].Attachments)
				return
			}
			assert.Equal(t, []relaycommon.RequestPluginAttachment{{Kind: "document", Mime: tc.mime, Status: "checked"}}, result.Record[0].Attachments)
		})
	}

	result = dryRunBuiltIn(t, "request-filter", config, userContent(fileAttachment("a.txt", "text/plain", []byte("fine")), tinyImage, `{"type":"file","file":{"file_id":"file-1"}}`))
	assert.Nil(t, result.Rejected)
	assert.Equal(t, []relaycommon.RequestPluginAttachment{
		{Kind: "document", Mime: "text/plain", Status: "checked"},
		{Kind: "image", Mime: "image/png", Status: "unchecked"},
		{Kind: "document", Status: "unchecked", Reason: "reference"},
	}, result.Record[0].Attachments)

	// Replies too, holding back the longest keyword.
	replies := `{"keywords": "Forbidden\nab", "replies": true}`
	assert.Equal(t, jsplugin.ReplyResult{Action: "stop", Code: "request_filtered", Findings: []jsplugin.TransformFinding{{Rule: "keywords", Count: 1}}},
		runReplyHook(t, "request-filter", replies, true, false, "this is forbidden"))
	assert.Equal(t, jsplugin.ReplyResult{Action: "continue", Hold: len("Forbidden") - 1}, runReplyHook(t, "request-filter", replies, true, false, "fine"))
}

// A migrated sensitive-word list checks at least the text the gateway's own
// check read: tool declarations, replayed tool calls and their results, chat
// message names, embedding and rerank inputs, and the whole body of the
// formats it read whole.
func TestRequestFilterLegacyCheckedText(t *testing.T) {
	const (
		chat      = "/v1/chat/completions"
		responses = "/v1/responses"
		gemini    = "/v1beta/models/gemini:generateContent"
	)
	user := `{"role":"user","content":"hi"}`
	cases := []struct {
		name, format, path, body string
	}{
		{"chat tool name", "openai", chat, `{"messages":[` + user + `],"tools":[{"type":"function","function":{"name":"falcon_lookup","parameters":{"type":"object"}}}]}`},
		{"chat tool description", "openai", chat, `{"messages":[` + user + `],"tools":[{"type":"function","function":{"name":"lookup","description":"Find Falcon files"}}]}`},
		{"chat tool parameter schema", "openai", chat, `{"messages":[` + user + `],"tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object","properties":{"q":{"type":"string","description":"a falcon id"}}}}}]}`},
		{"chat custom tool", "openai", chat, `{"messages":[` + user + `],"tools":[{"type":"custom","custom":{"name":"run","description":"falcon shell"}}]}`},
		{"chat tools declared on a message", "openai", chat, `{"messages":[{"role":"system","content":"s","tools":[{"type":"function","function":{"name":"falcon"}}]},` + user + `]}`},
		{"chat assistant tool call arguments", "openai", chat, `{"messages":[` + user + `,{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"lookup","arguments":"{\"q\":\"falcon\"}"}}]}]}`},
		{"chat assistant tool call name", "openai", chat, `{"messages":[` + user + `,{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"falcon","arguments":"{}"}}]}]}`},
		{"chat assistant custom tool call", "openai", chat, `{"messages":[` + user + `,{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"custom","custom":{"name":"run","input":"cat falcon.txt"}}]}]}`},
		{"chat message name", "openai", chat, `{"messages":[{"role":"user","name":"falcon","content":"hi"}]}`},
		{"responses tools", "openai_responses", responses, `{"input":"hi","tools":[{"type":"function","name":"lookup","description":"falcon","parameters":{}}]}`},
		{"responses function call", "openai_responses", responses, `{"input":[{"type":"function_call","call_id":"c1","name":"lookup","arguments":"{\"q\":\"falcon\"}"}]}`},
		{"responses custom tool call", "openai_responses", responses, `{"input":[{"type":"custom_tool_call","call_id":"c1","name":"run","input":"falcon"}]}`},
		{"responses custom tool output", "openai_responses", responses, `{"input":[{"type":"custom_tool_call_output","call_id":"c1","output":"falcon"}]}`},
		{"responses instructions as items", "openai_responses", responses, `{"input":"hi","instructions":[{"role":"developer","content":"falcon"}]}`},
		{"responses text format", "openai_responses", responses, `{"input":"hi","text":{"format":{"type":"json_schema","name":"out","schema":{"description":"falcon"}}}}`},
		{"responses metadata", "openai_responses", responses, `{"input":"hi","metadata":{"topic":"falcon"}}`},
		{"responses prompt template", "openai_responses", responses, `{"prompt":{"id":"pmpt_1","variables":{"topic":"falcon"}}}`},
		{"responses compaction input", "openai_responses_compaction", "/v1/responses/compact", `{"input":[{"type":"reasoning","summary":[{"type":"summary_text","text":"falcon"}]}]}`},
		{"claude tool use input", "claude", "/v1/messages", `{"messages":[` + user + `,{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"lookup","input":{"q":"falcon"}}]}]}`},
		{"claude tool use name", "claude", "/v1/messages", `{"messages":[` + user + `,{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"falcon","input":{}}]}]}`},
		{"claude tool result block", "claude", "/v1/messages", `{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":[{"type":"search_result","source":"s","title":"falcon","content":[]}]}]}]}`},
		{"claude tools", "claude", "/v1/messages", `{"messages":[` + user + `],"tools":[{"name":"lookup","description":"x","input_schema":{"type":"object","properties":{"falcon":{"type":"string"}}}}]}`},
		{"gemini function call", "gemini", gemini, `{"contents":[{"role":"model","parts":[{"functionCall":{"name":"lookup","args":{"q":"falcon"}}}]}]}`},
		{"gemini function response", "gemini", gemini, `{"contents":[{"role":"user","parts":[{"functionResponse":{"name":"lookup","response":{"result":"falcon"}}}]}]}`},
		{"gemini function declarations", "gemini", gemini, `{"contents":[{"role":"user","parts":[{"text":"hi"}]}],"tools":[{"functionDeclarations":[{"name":"lookup","description":"falcon"}]}]}`},
		{"gemini embedding", "gemini", "/v1beta/models/e:embedContent", `{"content":{"parts":[{"text":"falcon"}]}}`},
		{"gemini batch embedding", "gemini", "/v1beta/models/e:batchEmbedContents", `{"requests":[{"model":"models/e","content":{"parts":[{"text":"falcon"}]}}]}`},
		{"rerank query", "rerank", "/v1/rerank", `{"query":"falcon","documents":["a"]}`},
		{"rerank document", "rerank", "/v1/rerank", `{"query":"q","documents":["a","falcon"]}`},
		{"rerank document object", "rerank", "/v1/rerank", `{"query":"q","documents":[{"text":"falcon"}]}`},
		{"codex web search", "openai_alpha_search", "/v1/alpha/search", `{"id":"req_1","commands":{"search_query":[{"q":"falcon"}]}}`},
		{"deepseek search", "deepseek_tools", "/v1/tools/search", `{"query":"falcon","count":2}`},
	}
	config := map[string]any{"keywords": "falcon"}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := dryRunBuiltInAs(t, "request-filter", tc.format, tc.path, config, tc.body)
			require.NotNil(t, result.Rejected, tc.body)
			assert.Equal(t, "request_filtered", result.Rejected.Code)
			clean := strings.ReplaceAll(strings.ReplaceAll(tc.body, "falcon", "harbor"), "Falcon", "Harbor")
			assert.Nil(t, dryRunBuiltInAs(t, "request-filter", tc.format, tc.path, config, clean).Rejected, clean)
		})
	}

	// Ids and the model name were never checked.
	result := dryRunBuiltInAs(t, "request-filter", "openai", chat, config,
		`{"model":"falcon","messages":[`+user+`,{"role":"assistant","content":null,"tool_calls":[{"id":"falcon-1","type":"function","function":{"name":"lookup","arguments":"{}"}}]},{"role":"tool","tool_call_id":"falcon-1","content":"ok"}]}`)
	assert.Nil(t, result.Rejected)
}

// A text file read whole takes the redacted text. A PDF that holds a match
// cannot be rewritten: with the check before sending on it rejects the
// request, off it goes as it is and the record says so.
func TestRequestRedactAttachments(t *testing.T) {
	text := fileAttachment("notes.txt", "text/plain", []byte("mail jane.doe@example.com"))
	pdf := fileAttachment("cv.pdf", "application/pdf", onePagePDF("mail jane.doe@example.com"))
	clean := fileAttachment("clean.pdf", "application/pdf", onePagePDF("nothing here"))

	result := dryRunBuiltIn(t, "request-redact", map[string]any{}, userContent(text, clean, tinyImage))
	require.Nil(t, result.Rejected)
	assert.Equal(t, "data:text/plain;base64,"+base64.StdEncoding.EncodeToString([]byte("mail [REDACTED]")), gjson.GetBytes(result.Body, "messages.0.content.1.file.file_data").Str)
	assert.Equal(t, gjson.Get(userContent(clean), "messages.0.content.1.file.file_data").Str, gjson.GetBytes(result.Body, "messages.0.content.2.file.file_data").Str)
	assert.Equal(t, []relaycommon.RequestPluginAttachment{
		{Kind: "document", Mime: "text/plain", Status: "checked", Rewritten: true},
		{Kind: "document", Mime: "application/pdf", Status: "checked"},
		{Kind: "image", Mime: "image/png", Status: "unchecked"},
	}, result.Record[0].Attachments)
	assert.Equal(t, []relaycommon.RequestPluginCount{{Category: "email", Count: 1}}, result.Record[0].Findings)

	result = dryRunBuiltIn(t, "request-redact", map[string]any{}, userContent(pdf))
	require.NotNil(t, result.Rejected)
	assert.Equal(t, "sensitive_content", result.Rejected.Code)
	assert.Equal(t, "email", result.Steps[0].RuleID)

	body := userContent(pdf)
	result = dryRunBuiltIn(t, "request-redact", map[string]any{"finalCheck": "off"}, body)
	require.Nil(t, result.Rejected)
	assert.JSONEq(t, body, string(result.Body))
	assert.Equal(t, []relaycommon.RequestPluginAttachment{{Kind: "document", Mime: "application/pdf", Status: "unchecked", Reason: "not_rewritable"}}, result.Record[0].Attachments)
}

// More changed texts than the host takes json.patch operations still redact
// every one: the changes are written as replaces of the arrays that hold
// them, with the files of those arrays kept where they were.
func TestRequestRedactManyChanges(t *testing.T) {
	const count = 600
	messages := func(withImage bool) (string, string) {
		var body, want strings.Builder
		body.WriteString(`{"model":"gpt","messages":[`)
		want.WriteString(`{"model":"gpt","messages":[`)
		if withImage {
			body.WriteString(`{"role":"user","content":[{"type":"text","text":"from boss@example.com"},` + tinyImage + `]},`)
			want.WriteString(`{"role":"user","content":[{"type":"text","text":"from [REDACTED]"},` + tinyImage + `]},`)
		}
		for i := range count {
			if i > 0 {
				body.WriteString(",")
				want.WriteString(",")
			}
			fmt.Fprintf(&body, `{"role":"user","content":"mail user%d@example.com"}`, i)
			want.WriteString(`{"role":"user","content":"mail [REDACTED]"}`)
			if i == count/2 && withImage {
				body.WriteString(`,{"role":"user","content":[` + tinyImage + `]}`)
				want.WriteString(`,{"role":"user","content":[` + tinyImage + `]}`)
			}
		}
		body.WriteString(`],"system":"admin@example.com"}`)
		want.WriteString(`],"system":"[REDACTED]"}`)
		return body.String(), want.String()
	}

	body, want := messages(false)
	result := dryRunBuiltIn(t, "request-redact", map[string]any{}, body)
	require.Nil(t, result.Rejected)
	assert.JSONEq(t, want, string(result.Body))
	assert.Equal(t, []relaycommon.RequestPluginCount{{Category: "email", Count: count + 1}}, result.Record[0].Findings)
	assert.Equal(t, []string{"replace messages", "replace system"}, changeSummaries(result.Record[0].Changes))

	body, want = messages(true)
	result = dryRunBuiltIn(t, "request-redact", map[string]any{}, body)
	require.Nil(t, result.Rejected)
	assert.JSONEq(t, want, string(result.Body))
	assert.Equal(t, []relaycommon.RequestPluginCount{{Category: "email", Count: count + 2}}, result.Record[0].Findings)
}

// changeSummaries lists the op and path of each recorded change.
func changeSummaries(changes []relaycommon.RequestPluginChange) []string {
	summaries := make([]string, 0, len(changes))
	for _, change := range changes {
		summaries = append(summaries, change.Op+" "+change.Path)
	}
	return summaries
}

// Images in the user message go to the moderation API one per request, an
// inline one as its data and a remote one by URL; documents go as text.
func TestContentModerationImagesAndDocuments(t *testing.T) {
	var inputs []string
	flagImages := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/systemone" {
			inputs = append(inputs, gjson.GetBytes(raw, "state").Raw)
			_, _ = io.WriteString(w, typeSafeModerationResult("jev-fixture", nil))
			return
		}
		input := gjson.GetBytes(raw, "input")
		inputs = append(inputs, input.Raw)
		_, _ = w.Write([]byte(moderationResult(map[string]bool{"violence": flagImages && input.Get("0.type").Str == "image_url"})))
	}))
	t.Cleanup(server.Close)
	url := server.URL + "/v1/moderations"
	remote := `{"type":"image_url","image_url":{"url":"https://example.com/cat.png"}}`
	body := `{"model":"gpt","messages":[{"role":"user","content":"earlier"},{"role":"assistant","content":"ok"},{"role":"user","content":[{"type":"text","text":"Please read."},` +
		tinyImage + `,` + remote + `,` + fileAttachment("a.pdf", "application/pdf", onePagePDF("The plan")) + `]}]}`

	result := dryRunBuiltIn(t, "content-moderation", map[string]any{"url": url}, body)
	require.Nil(t, result.Rejected)
	require.Len(t, inputs, 1)
	parts := gjson.Parse(inputs[0]).Array()
	require.Len(t, parts, 2)
	assert.Equal(t, "Please read. The plan", parts[0].Get("text").Str)
	assert.Equal(t, "image_url", parts[1].Get("type").Str)
	assert.Contains(t, []string{"data:image/png;base64,iVBORw0KGgo=", "https://example.com/cat.png"}, parts[1].Get("image_url.url").Str)
	require.Len(t, result.Record, 1)
	var checkedKinds []string
	for _, attachment := range result.Record[0].Attachments {
		if attachment.Status == "checked" {
			checkedKinds = append(checkedKinds, attachment.Kind)
		}
	}
	assert.ElementsMatch(t, []string{"image", "document"}, checkedKinds)

	inputs = nil
	result = dryRunBuiltIn(t, "content-moderation", map[string]any{"url": url, "images": false}, body)
	require.Nil(t, result.Rejected)
	assert.Equal(t, []string{`"Please read. The plan"`}, inputs)

	// A message with only an image is checked; a flagged image rejects.
	inputs, flagImages = nil, true
	result = dryRunBuiltIn(t, "content-moderation", map[string]any{"url": url}, `{"model":"gpt","messages":[{"role":"user","content":[`+tinyImage+`]}]}`)
	require.NotNil(t, result.Rejected)
	assert.Equal(t, "moderation.flagged", result.Rejected.Code)
	assert.Equal(t, []string{`[{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}}]`}, inputs)

	inputs = nil
	const imageEdit = `{"model":"gpt-image-1","image":[{"image_url":"data:image/png;base64,iVBORw0KGgo="}]}`
	result = dryRunBuiltInAs(t, "content-moderation", "openai_image", "/v1/images/edits", map[string]any{"url": url}, imageEdit)
	require.NotNil(t, result.Rejected)
	assert.Equal(t, "moderation.flagged", result.Rejected.Code)
	assert.Equal(t, []string{`[{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}}]`}, inputs)

	inputs, flagImages = nil, false
	const remoteEdit = `{"model":"gpt-image-1", "image":[{"image_url":"https://example.invalid/edit.png"}]}`
	result = dryRunBuiltInAs(t, "content-moderation", "openai_image", "/v1/images/edits", map[string]any{"url": url}, remoteEdit)
	require.Nil(t, result.Rejected)
	assert.Equal(t, remoteEdit, string(result.Body))
	assert.Equal(t, []string{`[{"type":"image_url","image_url":{"url":"https://example.invalid/edit.png"}}]`}, inputs)

	t.Run("declared image roles accept direct URLs without reading unrelated text fields", func(t *testing.T) {
		const imageURL = "https://example.invalid/selected.png"
		for _, fixture := range []struct{ name, path, body string }{
			{"single source", "/v1/images/edits", `{"model":"gpt-image-1","image":"` + imageURL + `","preview":"https://example.invalid/other.png"}`},
			{"source list", "/v1/images/edits", `{"model":"gpt-image-1","images":["` + imageURL + `"]}`},
			{"source URL object", "/v1/images/edits", `{"model":"gpt-image-1","images":[{"url":"` + imageURL + `"}]}`},
			{"image conditioned generation", "/v1/images/generations", `{"model":"seedream-fixture","image":["` + imageURL + `"]}`},
			{"mask", "/v1/images/edits", `{"model":"gpt-image-1","mask":"   ` + imageURL + `   "}`},
			{"markup", "/v1/edits", `{"model":"gpt-image-1","markup":"` + imageURL + `"}`},
			{"prepared image request", "/v1/images/edits", `{"model":"gpt-image-1","image":"` + imageURL + `","prompt":"` + strings.Repeat(" ", 600<<10) + `"}`},
		} {
			t.Run(fixture.name, func(t *testing.T) {
				inputs = nil
				result := dryRunBuiltInAs(t, "content-moderation", "openai_image", fixture.path, map[string]any{"url": url}, fixture.body)
				require.Nil(t, result.Rejected)
				assert.Equal(t, fixture.body, string(result.Body))
				require.Len(t, inputs, 1)
				assert.JSONEq(t, `[{"type":"image_url","image_url":{"url":"`+imageURL+`"}}]`, inputs[0])
			})
		}
	})

	t.Run("image edit accepts inline bytes in an explicit image object", func(t *testing.T) {
		inputs = nil
		const body = `{"model":"gpt-image-1","image":[{"mime_type":"image/png","data":" iVBORw0KGgo= "}],"preview":{"image_url":"https://example.invalid/metadata.png","mime_type":"image/png","data":"YQ=="}}`
		result := dryRunBuiltInAs(t, "content-moderation", "openai_image", "/v1/images/edits", map[string]any{"url": url}, body)
		require.Nil(t, result.Failed)
		require.Nil(t, result.Rejected)
		assert.Equal(t, body, string(result.Body))
		require.Len(t, inputs, 1)
		assert.JSONEq(t, `[{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}}]`, inputs[0])
	})

	t.Run("multipart reference values are audited without modifying the form", func(t *testing.T) {
		installModerationTestInstance(t, map[string]any{"url": url, "auditRetryCount": 0})
		for _, fixture := range []struct{ name, reference, prompt, want string }{
			{"remote", "https://example.invalid/selected.png", "", `[{"type":"image_url","image_url":{"url":"https://example.invalid/selected.png"}}]`},
			{"inline", "data:image/png;base64,iVBORw0KGgo=", "", `[{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}}]`},
			{"temporary upload", "oss://fixture/current.png", "Review this caption", `"Review this caption"`},
		} {
			t.Run(fixture.name, func(t *testing.T) {
				inputs = nil
				var form bytes.Buffer
				writer := multipart.NewWriter(&form)
				require.NoError(t, writer.WriteField("model", "gpt-image-1"))
				require.NoError(t, writer.WriteField("image", "  "+fixture.reference+"  "))
				require.NoError(t, writer.WriteField("preview", "data:image/png;base64,YQ=="))
				if fixture.prompt != "" {
					require.NoError(t, writer.WriteField("prompt", fixture.prompt))
				}
				require.NoError(t, writer.Close())
				console, _ := gin.CreateTestContext(httptest.NewRecorder())
				console.Request = httptest.NewRequest(http.MethodPost, "/v1/images/edits", bytes.NewReader(form.Bytes()))
				console.Request.Header.Set("Content-Type", writer.FormDataContentType())
				console.Set("id", 71)
				t.Cleanup(func() { common.CleanupBodyStorage(console) })
				changed, _, records, failure := requestplugin.SubmitIngress(console, types.RelayFormatOpenAIImage, "gpt-image-1")
				require.Nil(t, failure)
				assert.False(t, changed)
				if fixture.prompt != "" {
					require.Len(t, records, 1)
					assert.Equal(t, []relaycommon.RequestPluginAttachment{{Kind: "image", Status: "unchecked", Reason: "reference"}}, records[0].Attachments)
				}
				storage, err := common.GetBodyStorage(console)
				require.NoError(t, err)
				forwarded, err := storage.Bytes()
				require.NoError(t, err)
				assert.Equal(t, form.Bytes(), forwarded)
				require.Len(t, inputs, 1)
				assert.JSONEq(t, fixture.want, inputs[0])
			})
		}
	})

	t.Run("data URLs in text fields stay text", func(t *testing.T) {
		const literal = "data:image/png;base64,YQ=="
		largeText := "data:image/png;base64," + strings.Repeat("A", 600<<10)
		for _, fixture := range []struct {
			name, format, path, body, want string
			engine                         string
		}{
			{"Chat string content", "openai", "/v1/chat/completions",
				`{"messages":[{"role":"user","content":"` + literal + `"}]}`, `"` + literal + `"`, "openai"},
			{"Responses text beside an actual image", "openai_responses", "/v1/responses",
				`{"input":[{"role":"user","content":[{"type":"input_text","text":"` + literal + `"},{"type":"input_image","image_url":"https://example.invalid/current.png"}]}]}`,
				`[{"type":"text","text":"` + literal + `"},{"type":"image_url","image_url":{"url":"https://example.invalid/current.png"}}]`, "openai"},
			{"large direct Responses input", "openai_responses", "/v1/responses",
				`{"input":"` + largeText + `"}`, `"` + largeText[:jsplugin.ModerationTextLimit] + `"`, "openai"},
			{"Claude literal document text", "claude", "/v1/messages",
				`{"messages":[{"role":"user","content":[{"type":"document","source":{"type":"text","media_type":"text/plain","data":"` + literal + `"}}]}]}`,
				`"` + literal + `"`, "openai"},
			{"System One state and question text", "task", "/v1/systemone",
				`{"questions":{"fixture":{"type":"noul","instructions":"` + literal + `"}},"state":{"nested":{"description":"` + literal + `"}}}`,
				`"fixture ` + literal + ` nested description ` + literal + `"`, "typesafe"},
		} {
			t.Run(fixture.name, func(t *testing.T) {
				inputs = nil
				result := dryRunBuiltInAs(t, "content-moderation", fixture.format, fixture.path,
					map[string]any{"engine": fixture.engine, "url": url, "typeSafeUrl": server.URL + "/v1/systemone"}, fixture.body)
				require.Nil(t, result.Rejected)
				assert.Equal(t, fixture.body, string(result.Body))
				require.Len(t, inputs, 1)
				assert.JSONEq(t, fixture.want, inputs[0])
			})
		}
		inputs = nil
		body := `{"input":"` + literal + `"}`
		keyword := dryRunBuiltInAs(t, "content-moderation", "openai_responses", "/v1/responses",
			map[string]any{"url": url, "auditKeywordMode": "keyword_only", "auditKeywords": "YQ=="}, body)
		require.NotNil(t, keyword.Rejected)
		assert.Equal(t, "moderation.keyword", keyword.Rejected.Code)
		assert.Equal(t, body, string(keyword.Body))
		assert.Empty(t, inputs)
	})

	t.Run("canonical image metadata is used only in the audit payload", func(t *testing.T) {
		for _, fixture := range []struct{ format, path, body, image string }{
			{"openai_responses", "/v1/responses", `{"model":"gpt","input":{"role":" USER ","type":" MESSAGE ","content":[{"type":" INPUT_TEXT ","text":"Review this"},{"type":" INPUT_IMAGE ","image_url":"  https://example.invalid/fixture.png \t"}]}}`, "https://example.invalid/fixture.png"},
			{"claude", "/v1/messages", `{"model":"claude","messages":[{"role":"user","content":[{"type":"text","text":"Review this"},{"type":" IMAGE ","source":{"type":" BASE64 ","mediaType":" image/png ","data":"iVBORw0KGgo="}}]}]}`, "data:image/png;base64,iVBORw0KGgo="},
			{"claude", "/v1/messages", `{"model":"claude","messages":[{"role":"user","content":[{"type":"text","text":"Review this"},{"type":" IMAGE ","source":{"type":" URL ","url":"  https://example.invalid/fixture.png "}}]}]}`, "https://example.invalid/fixture.png"},
			{"openai", "/v1/chat/completions", `{"messages":[{"role":"user","content":[{"type":"image_url","url":"https://example.invalid/older.png"}]},{"role":"user","content":[{"type":"text","text":"Review this"},{"type":"image_url","url":" https://example.invalid/fixture.png "}]}]}`, "https://example.invalid/fixture.png"},
			{"openai", "/v1/chat/completions", `{"messages":[{"role":"user","content":[{"type":"text","text":"Review this"},{"type":" IMAGE ","url":"https://example.invalid/fixture.png"}]}]}`, "https://example.invalid/fixture.png"},
			{"openai_responses", "/v1/responses", `{"input":[{"role":"user","content":[{"type":"input_text","text":"Review this"},{"type":"input_image","mime_type":"image\/png","data":" iVBORw0KGgo= "}]}]}`, "data:image/png;base64,iVBORw0KGgo="},
			{"openai_responses", "/v1/responses", `{"input":[{"role":"user","content":[{"type":"input_text","text":"Review this"},{"mimeType":"image/png","data":"iVBORw0KGgo="}]}]}`, "data:image/png;base64,iVBORw0KGgo="},
			{"openai_responses", "/v1/responses", `{"input":[{"role":"user","content":[{"type":"input_text","text":"Review this"},{"type":"input_image","media_type":"image/png","data":" data:image/png;base64,iVBORw0KGgo= "}]}]}`, "data:image/png;base64,iVBORw0KGgo="},
			{"openai_responses", "/v1/responses", `{"input":[{"role":"user","content":[{"type":"input_text","text":"` + strings.Repeat(" ", 600<<10) + `Review this"},{"type":"input_image","base64":" data:image/png;base64,iVBORw0KGgo= "}]}]}`, "data:image/png;base64,iVBORw0KGgo="},
			{"claude", "/v1/messages", `{"messages":[{"role":"user","content":[{"type":"text","text":"Review this"},{"type":"image","source":{"mediaType":"image/png","data":"iVBORw0KGgo="}}]}]}`, "data:image/png;base64,iVBORw0KGgo="},
			{"claude", "/v1/messages", `{"messages":[{"role":"user","content":[{"type":"text","text":"Review this"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":" data:image/png;base64,iVBORw0KGgo= "}}]}]}`, "data:image/png;base64,iVBORw0KGgo="},
		} {
			inputs = nil
			result := dryRunBuiltInAs(t, "content-moderation", fixture.format, fixture.path, map[string]any{"url": url}, fixture.body)
			require.Nil(t, result.Failed)
			require.Nil(t, result.Rejected)
			assert.Equal(t, fixture.body, string(result.Body))
			if assert.Len(t, inputs, 1, fixture.body) {
				assert.JSONEq(t, `[{"type":"text","text":"Review this"},{"type":"image_url","image_url":{"url":"`+fixture.image+`"}}]`, inputs[0], fixture.body)
			}
		}
	})

	t.Run("uses only the effective members of the request", func(t *testing.T) {
		for _, fixture := range []struct {
			name, format, path, body, want string
		}{
			{name: "Responses ignores an overwritten inline image", format: "openai_responses", path: "/v1/responses",
				body: `{"input":[{"role":"user","content":[{"type":"input_image","image_url":"data:image/png;base64,YQ=="}],"content":[{"type":"input_text","text":"Current text"}]}]}`,
				want: `"Current text"`},
			{name: "an escaped content key supersedes an earlier document", format: "openai_responses", path: "/v1/responses",
				body: `{"input":[{"role":"user","content":[` + fileAttachment("older.pdf", "application/pdf", onePagePDF("Older note")) +
					`],"\u0063ontent":[{"type":"input_text","text":"Current text"},` + fileAttachment("current.pdf", "application/pdf", onePagePDF("Current note")) + `]}]}`,
				want: `"Current text Current note"`},
			{name: "Chat uses the effective remote image URL", format: "openai", path: "/v1/chat/completions",
				body: `{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://example.invalid/older","url":"https://example.invalid/current"}}]}]}`,
				want: `[{"type":"image_url","image_url":{"url":"https://example.invalid/current"}}]`},
			{name: "Claude uses the effective MIME of an escaped inline source", format: "claude", path: "/v1/messages",
				body: `{"messages":[{"role":"user","content":[{"type":"text","text":"Current text"},{"type":"image","\u0073ource":{"type":"\u0062ase64","media_type":"application/pdf","media_type":"image/png","data":"iVBORw0KGgo="}}]}]}`,
				want: `[{"type":"text","text":"Current text"},{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}}]`},
			{name: "recognizes escaped remote image keys", format: "openai_responses", path: "/v1/responses",
				body: `{"input":[{"role":"user","content":[{"type":"input_\u0069mage","\u0069mage_url":"https://example.invalid/current"}]}]}`,
				want: `[{"type":"image_url","image_url":{"url":"https://example.invalid/current"}}]`},
			{name: "prepared Responses uses the effective text and document", format: "openai_responses", path: "/v1/responses",
				body: `{"input":[{"role":"user","content":[` + fileAttachment("older.pdf", "application/pdf", onePagePDF("Older note")) +
					`],"content":[{"type":"input_text","text":"` + strings.Repeat(" ", 600<<10) + `Current text"},` + fileAttachment("current.pdf", "application/pdf", onePagePDF("Current note")) + `]}]}`,
				want: `"Current text Current note"`},
		} {
			t.Run(fixture.name, func(t *testing.T) {
				inputs = nil
				result := dryRunBuiltInAs(t, "content-moderation", fixture.format, fixture.path, map[string]any{"url": url}, fixture.body)
				require.Nil(t, result.Failed)
				require.Nil(t, result.Rejected)
				assert.Equal(t, fixture.body, string(result.Body), "moderation must not rewrite the relayed JSON")
				require.Len(t, inputs, 1)
				assert.JSONEq(t, fixture.want, inputs[0])
			})
		}
	})

	t.Run("Claude tool results are not user attachments", func(t *testing.T) {
		inputs = nil
		body := `{"messages":[{"role":"user","content":"Check the tool result."},` +
			`{"role":"assistant","content":[{"type":"tool_use","id":"toolu_fixture","name":"catalog","input":{}}]},` +
			`{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_fixture","content":[` +
			`{"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBORw0KGgo="}},` +
			`{"type":"image","url":"https://example.invalid/tool.png"}]},` +
			`{"type":"text","text":"Continue with the summary."}]}]}`
		result := dryRunBuiltInAs(t, "content-moderation", "claude", "/v1/messages", map[string]any{"url": url}, body)
		require.Nil(t, result.Failed)
		require.Nil(t, result.Rejected)
		assert.Equal(t, body, string(result.Body))
		assert.Equal(t, []string{`"Continue with the summary."`}, inputs)
	})

	t.Run("only attachments in declared dialogue content are sent", func(t *testing.T) {
		const remote = "https://example.invalid/current-image"
		const note = "Current text"
		const remotePart = `{"type":"input_image","image_url":"` + remote + `"}`
		const metadataImage = `{"image_url":"https://example.invalid/metadata-image"}`
		metadataFile := fileAttachment("metadata.txt", "text/plain", []byte("This metadata is not user content"))
		for _, fixture := range []struct{ name, format, path, body, want string }{
			{"turn metadata is not chat content", "openai", "/v1/chat/completions",
				`{"messages":[{"role":"user","content":"` + note + `","metadata":` + metadataImage + `}]}`, `"` + note + `"`},
			{"part metadata is not Responses content", "openai_responses", "/v1/responses",
				`{"input":[{"role":"user","content":[{"type":"input_text","text":"` + note + `","metadata":` + metadataFile + `},` + remotePart + `]}]}`,
				`[{"type":"text","text":"` + note + `"},{"type":"image_url","image_url":{"url":"` + remote + `"}}]`},
			{"nested media metadata is not an attachment", "claude", "/v1/messages",
				`{"messages":[{"role":"user","content":[{"type":"text","text":"` + note + `"},{"type":"image","source":{"type":"url","url":"` + remote + `","metadata":` + metadataFile + `}}]}]}`,
				`[{"type":"text","text":"` + note + `"},{"type":"image_url","image_url":{"url":"` + remote + `"}}]`},
			{"prepared Responses input ignores metadata", "openai_responses", "/v1/responses",
				`{"input":{"role":"user","metadata":` + metadataImage + `,"content":[{"type":"input_text","text":"` + strings.Repeat(" ", 600<<10) + note + `"}]}}`, `"` + note + `"`},
			{"legacy completion prompt is not an attachment container", "openai", "/v1/completions",
				`{"prompt":"` + note + `","metadata":` + metadataImage + `}`, `"` + note + `"`},
		} {
			t.Run(fixture.name, func(t *testing.T) {
				inputs = nil
				result := dryRunBuiltInAs(t, "content-moderation", fixture.format, fixture.path, map[string]any{"url": url}, fixture.body)
				require.Nil(t, result.Rejected)
				assert.Equal(t, fixture.body, string(result.Body))
				require.Len(t, inputs, 1)
				assert.JSONEq(t, fixture.want, inputs[0])
			})
		}
	})

	t.Run("Gemini reviews declared file images in the current user turn", func(t *testing.T) {
		const latestImage = "https://images.example.invalid/current.png"
		const inlineImage = "data:image/png;base64,iVBORw0KGgo="
		for _, test := range []struct {
			name, filePart, want string
			images               bool
		}{
			{"camel case", `{"fileData":{"mimeType":"image/png","fileUri":"` + latestImage + `"}}`, latestImage, true},
			{"snake case", `{"file_data":{"mime_type":"image/png","file_uri":"` + latestImage + `"}}`, latestImage, true},
			{"spaced media declaration", `{"fileData":{"mimeType":" image/png ","fileUri":" ` + latestImage + ` "}}`, latestImage, true},
			{"inline URI uses the effective member", `{"file_data":{"mime_type":"image/png","file_uri":"https://example.invalid/older.png","file_uri":" ` + inlineImage + ` "}}`, inlineImage, true},
			{"images disabled", `{"fileData":{"mimeType":"image/png","fileUri":"` + latestImage + `"}}`, "", false},
			{"remote document", `{"fileData":{"mimeType":"application/pdf","fileUri":"https://images.example.invalid/notes.pdf"}}`, "", true},
			{"provider storage reference", `{"fileData":{"mimeType":"image/png","fileUri":"gs://fixture/current.png"}}`, "", true},
		} {
			t.Run(test.name, func(t *testing.T) {
				inputs = nil
				body := `{"model":"gemini-2.5-flash","contents":[{"role":"user","parts":[{"fileData":{"mimeType":"image/png","fileUri":"https://images.example.invalid/older.png"}}]},{"role":"model","parts":[{"text":"Previous answer"}]},{"role":"user","parts":[{"text":"Review this"},` + test.filePart + `]}]}`
				result := dryRunBuiltInAs(t, "content-moderation", "gemini", "/v1beta/models/gemini-2.5-flash:generateContent", map[string]any{"url": url, "images": test.images}, body)
				require.Nil(t, result.Failed)
				require.Nil(t, result.Rejected)
				assert.Equal(t, body, string(result.Body))
				require.Len(t, inputs, 1)
				if test.want != "" {
					assert.JSONEq(t, `[{"type":"text","text":"Review this"},{"type":"image_url","image_url":{"url":"`+test.want+`"}}]`, inputs[0])
				} else {
					assert.Equal(t, `"Review this"`, inputs[0])
				}
			})
		}
		inputs, flagImages = nil, true
		const imageOnly = `{"model":"gemini-2.5-flash","contents":[{"role":"user","parts":[{"fileData":{"mimeType":"image/png","fileUri":"` + latestImage + `"}}]}]}`
		result := dryRunBuiltInAs(t, "content-moderation", "gemini", "/v1beta/models/gemini-2.5-flash:generateContent", map[string]any{"url": url}, imageOnly)
		require.NotNil(t, result.Rejected)
		assert.Equal(t, "moderation.flagged", result.Rejected.Code)
		assert.Equal(t, []string{`[{"type":"image_url","image_url":{"url":"` + latestImage + `"}}]`}, inputs)
	})
	t.Run("Gemini tool data is not a user attachment", func(t *testing.T) {
		const toolPart = `{"functionResponse":{"name":"lookup","response":{"image_url":"https://example.invalid/tool.png"}}}`
		const userPart = `{"fileData":{"mimeType":"image/png","fileUri":"https://example.invalid/user.png"}}`
		for _, fixture := range []struct{ parts, input string }{
			{toolPart, ""},
			{`{"type":"annotation","text":"Review this"},` + toolPart, `"Review this"`},
			{`{"text":"Review this"},` + userPart, `[{"type":"text","text":"Review this"},{"type":"image_url","image_url":{"url":"https://example.invalid/user.png"}}]`},
		} {
			inputs, flagImages = nil, false
			body := `{"contents":[{"role":"user","parts":[` + fixture.parts + `]}]}`
			result := dryRunBuiltInAs(t, "content-moderation", "gemini", "/v1beta/models/gemini:generateContent", map[string]any{"url": url}, body)
			require.Nil(t, result.Failed)
			require.Nil(t, result.Rejected)
			assert.Equal(t, body, string(result.Body))
			if fixture.input == "" {
				assert.Empty(t, inputs)
			} else if assert.Len(t, inputs, 1) {
				assert.JSONEq(t, fixture.input, inputs[0])
			}
		}
	})
}
