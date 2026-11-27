package controller

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/i18n"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/pkg/jsplugin"
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	"github.com/QuantumNous/new-api/relay/requestplugin"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting"
	"github.com/QuantumNous/new-api/setting/config"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// wsPlugin rejects a create that asks for "forbidden", redacts "secret" from
// its input, masks "bad" in the reply and stops a reply that says "stopword".
const wsPlugin = `export const meta = {apiVersion: 1, key: "rp-ws", name: "WS", version: "1.0.0", author: {name: "Test"}};
export function ingress(ctx, req) {
  const input = req.body.input;
  if (input.includes("forbidden")) return {action: "reject", code: "blocked.ws", message: "Blocked"};
  if (!input.includes("secret")) return {action: "continue"};
  return {action: "continue", effects: [{type: "json.patch", ops: [{op: "replace", path: "/input", value: input.replaceAll("secret", "[redacted]")}]}]};
}
export function reply(ctx, res) {
  const result = {action: "continue", mask: []};
  for (const output of res.outputs) {
    if (output.text.includes("stopword")) return {action: "stop", code: "reply.blocked"};
    for (let i = output.text.indexOf("bad"); i >= 0; i = output.text.indexOf("bad", i + 1)) {
      result.mask.push({index: output.index, start: i, end: i + 3, category: "word"});
    }
  }
  return result;
}`

// Each response.create on one connection runs the request plugins as an
// HTTP request does; a rejection or a stop ends only that response.
func TestResponsesWebSocketRunsRequestPlugins(t *testing.T) {
	require.NoError(t, i18n.Init())
	plugin, err := jsplugin.DefaultRegistry.Register(wsPlugin, jsplugin.Options{})
	require.NoError(t, err)
	t.Cleanup(func() { _ = jsplugin.DefaultRegistry.Unregister(plugin.Meta.Key) })
	require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: `[{"id":"ws","name":"WS","plugin":"rp-ws","enabled":true,"global":true}]`}))
	t.Cleanup(func() {
		require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: "[]"}))
	})
	previousErrorLog := constant.ErrorLogEnabled
	constant.ErrorLogEnabled = true
	t.Cleanup(func() { constant.ErrorLogEnabled = previousErrorLog })

	usage := `"usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15}`
	received := make(chan string, 8)
	fixture := newResponsesWSBillingTest(t, `tier("request", fixed(0.002))`, func(ws *websocket.Conn, _ *http.Request) {
		send := func(event string) bool {
			return assert.NoError(t, ws.WriteMessage(websocket.TextMessage, []byte(event)))
		}
		for index := 1; ; index++ {
			_, create, err := ws.ReadMessage()
			if err != nil {
				return
			}
			received <- string(create)
			id := fmt.Sprintf("resp_%d", index)
			if !send(`{"type":"response.created","response":{"id":"` + id + `","status":"in_progress"}}`) {
				return
			}
			text := gjson.GetBytes(create, "input").Str
			switch {
			case strings.Contains(text, "[redacted]"):
				for _, delta := range []string{"a bad ", "word"} {
					if !send(`{"type":"response.output_text.delta","item_id":"msg_1","output_index":0,"content_index":0,"delta":"` + delta + `"}`) {
						return
					}
				}
				send(`{"type":"response.completed","response":{"id":"` + id + `","status":"completed","output":[{"type":"message","id":"msg_1","role":"assistant","content":[{"type":"output_text","text":"a bad word"}]}],` + usage + `}}`)
			case strings.Contains(text, "stop"):
				if !send(`{"type":"response.output_text.delta","item_id":"msg_1","output_index":0,"content_index":0,"delta":"say stopword now"}`) {
					return
				}
				_, cancel, err := ws.ReadMessage()
				if err != nil {
					return
				}
				received <- string(cancel)
				send(`{"type":"response.cancelled","response":{"id":"` + id + `","status":"cancelled",` + usage + `}}`)
			default:
				send(`{"type":"response.completed","response":{"id":"` + id + `","status":"completed","output":[{"type":"message","id":"msg_1","role":"assistant","content":[{"type":"output_text","text":"hello"}]}],` + usage + `}}`)
			}
		}
	})
	client := fixture.client
	create := func(input string) {
		require.NoError(t, client.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.create","model":"ws-billing","input":"`+input+`"}`)))
	}
	upstream := func() string {
		select {
		case message := <-received:
			return message
		case <-time.After(3 * time.Second):
			t.Fatal("upstream received nothing")
			return ""
		}
	}

	// A rejected create never reaches the upstream.
	create("a forbidden question")
	rejected := readResponsesWSTestEvent(t, client)
	assert.Equal(t, "error", rejected["type"])
	assert.Equal(t, float64(http.StatusBadRequest), rejected["status"])
	assert.Equal(t, "request_rejected", rejected["error"].(map[string]any)["code"])
	assert.Empty(t, received)

	// The ingress patch reaches the upstream and the reply is masked.
	create("my secret plan")
	assert.Equal(t, "my [redacted] plan", gjson.Get(upstream(), "input").Str)
	assert.Equal(t, "response.created", readResponsesWSTestEvent(t, client)["type"])
	var deltas []any
	for range 2 {
		event := readResponsesWSTestEvent(t, client)
		assert.Equal(t, "response.output_text.delta", event["type"])
		deltas = append(deltas, event["delta"])
	}
	assert.Equal(t, []any{"a *** ", "word"}, deltas)
	completed := readResponsesWSTestEvent(t, client)
	assert.Equal(t, "response.completed", completed["type"])
	encoded, err := common.Marshal(completed)
	require.NoError(t, err)
	assert.Equal(t, "a *** word", gjson.GetBytes(encoded, "response.output.0.content.0.text").Str)

	// A stop cancels the upstream response; the client gets the error. The
	// rejected create never reached the upstream, so this is its second.
	create("please stop")
	upstream()
	assert.Equal(t, "response.created", readResponsesWSTestEvent(t, client)["type"])
	cancel := upstream()
	assert.Equal(t, "response.cancel", gjson.Get(cancel, "type").Str)
	assert.Equal(t, "resp_2", gjson.Get(cancel, "response_id").Str)
	stopped := readResponsesWSTestEvent(t, client)
	assert.Equal(t, "error", stopped["type"])
	assert.Equal(t, float64(http.StatusBadRequest), stopped["status"])
	assert.Equal(t, "resp_2", stopped["response_id"])
	assert.Equal(t, "response_rejected", stopped["error"].(map[string]any)["code"])

	// The connection still serves the next create.
	create("hello")
	upstream()
	assert.Equal(t, "response.created", readResponsesWSTestEvent(t, client)["type"])
	assert.Equal(t, "response.completed", readResponsesWSTestEvent(t, client)["type"])

	fixture.closeAndWait(t)
	assertResponsesWSAccounting(t, fixture, []int{1000, 1000, 1000})
	var logs []model.Log
	require.NoError(t, model.LOG_DB.Where("type = ?", model.LogTypeConsume).Order("id").Find(&logs).Error)
	for index, want := range []string{
		`[{"plugin":"rp-ws","stage":"ingress","changes":[{"op":"replace","path":"input","value":"my [redacted] plan"}]},{"plugin":"rp-ws","stage":"reply","masked":1,"findings":[{"category":"word","count":1}]}]`,
		`[{"plugin":"rp-ws","stage":"reply","rejected":{"code":"reply.blocked"}}]`,
		``,
	} {
		record := gjson.Get(logs[index].Other, "request_plugins")
		if want == "" {
			assert.False(t, record.Exists(), logs[index].Other)
			continue
		}
		assert.JSONEq(t, want, stripRecordNames(t, record.Raw), logs[index].Other)
	}
	var errorLogs []model.Log
	require.NoError(t, model.LOG_DB.Where("type = ?", model.LogTypeError).Find(&errorLogs).Error)
	require.Len(t, errorLogs, 1)
	assert.Contains(t, errorLogs[0].Content, "Blocked")
	assert.JSONEq(t, `[{"plugin":"rp-ws","stage":"ingress","rejected":{"code":"blocked.ws"}}]`, stripRecordNames(t, gjson.Get(errorLogs[0].Other, "request_plugins").Raw))
}

func TestContentModerationRejectionClosesResponsesWebSocket(t *testing.T) {
	require.NoError(t, i18n.Init())
	moderation, err := jsplugin.DefaultRegistry.Register(`export const meta = {apiVersion:1,key:"content-moderation",name:"Moderation",version:"1.0.0",author:{name:"Fixture"}};
export function ingress(ctx, req) {
  if (req.body.input === "policy review fixture") return {action:"reject",code:"moderation.keyword",message:ctx.config.message};
  return {action:"continue"};
}`, jsplugin.Options{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, jsplugin.DefaultRegistry.Unregister(moderation.Meta.Key)) })
	previous, err := common.Marshal(request_plugin_setting.GetInstances())
	require.NoError(t, err)
	previousErrorLog := constant.ErrorLogEnabled
	constant.ErrorLogEnabled = true
	t.Cleanup(func() {
		constant.ErrorLogEnabled = previousErrorLog
		require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(previous)}))
	})
	message := "请 " + strings.Repeat("审", 43)
	instances := fmt.Sprintf(`[{"id":"ws-review","name":"Review","plugin":"content-moderation","enabled":true,"global":true,"config":{"blockStatus":422,"message":%q}}]`, message)
	require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: instances}))
	targetClose := make(chan error, 1)
	fixture := newResponsesWSBillingTest(t, `tier("request", fixed(0.002))`, func(target *websocket.Conn, _ *http.Request) {
		_, accepted, err := target.ReadMessage()
		if !assert.NoError(t, err) {
			return
		}
		assert.Equal(t, "benign fixture", gjson.GetBytes(accepted, "input").Str)
		for _, event := range []string{
			`{"type":"response.created","response":{"id":"resp_fixture","status":"in_progress"}}`,
			`{"type":"response.completed","response":{"id":"resp_fixture","status":"completed","output":[{"type":"message","id":"item_fixture","role":"assistant","content":[{"type":"output_text","text":"Hello"}]}],"usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15}}}`,
		} {
			if !assert.NoError(t, target.WriteMessage(websocket.TextMessage, []byte(event))) {
				return
			}
		}
		_, _, err = target.ReadMessage()
		targetClose <- err
	})
	enableModerationRiskControlFixture(t)
	client := fixture.client
	require.NoError(t, client.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.create","model":"ws-billing","input":"benign fixture"}`)))
	assert.Equal(t, "response.created", readResponsesWSTestEvent(t, client)["type"])
	assert.Equal(t, "response.completed", readResponsesWSTestEvent(t, client)["type"])
	require.NoError(t, client.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.create","model":"ws-billing","input":"policy review fixture"}`)))
	policy := readResponsesWSTestEvent(t, client)
	assert.Equal(t, "evt_content_moderation_blocked", policy["event_id"])
	assert.Equal(t, "error", policy["type"])
	assert.Equal(t, map[string]any{"type": "invalid_request_error", "code": "content_policy_violation", "message": message}, policy["error"])
	_, _, closeErr := client.ReadMessage()
	var closeFrame *websocket.CloseError
	require.ErrorAs(t, closeErr, &closeFrame)
	assert.Equal(t, websocket.ClosePolicyViolation, closeFrame.Code)
	assert.True(t, utf8.ValidString(closeFrame.Text))
	assert.Equal(t, "请 "+strings.Repeat("审", 39), closeFrame.Text)
	fixture.closeAndWait(t)
	select {
	case err := <-targetClose:
		var upstream *websocket.CloseError
		require.ErrorAs(t, err, &upstream, "the model must receive a normal close, not the rejected request")
		assert.Equal(t, websocket.CloseNormalClosure, upstream.Code)
		assert.Empty(t, upstream.Text, "the user-facing denial must not reach the model")
	default:
		t.Fatal("upstream close was not observed")
	}
	assertResponsesWSAccounting(t, fixture, []int{1000})
	var audit model.Log
	require.NoError(t, model.LOG_DB.Where("type = ?", model.LogTypeError).Take(&audit).Error)
	assert.Equal(t, "content_policy_violation", gjson.Get(audit.Other, "error_code").Str)
	assert.Equal(t, "moderation.keyword", gjson.Get(audit.Other, "request_plugins.0.rejected.code").Str)
}

func TestResponsesWebSocketModelAccessPrecedesSecurityAudit(t *testing.T) {
	require.NoError(t, i18n.Init())
	for _, scenario := range []struct {
		name, allowedModel, modelFields string
		priorTurns                      int
		wrapped                         bool
	}{
		{name: "first turn lacks access", allowedModel: "other-model", modelFields: `"model":"ws-billing"`},
		{name: "inherited model is checked again after access revocation", allowedModel: "other-model", priorTurns: 2},
		{name: "all duplicate model fields require access", allowedModel: "ws-billing", modelFields: `"model":"other-model","model":"ws-billing"`},
		{name: "wrapped body checks case variant model fields", allowedModel: "ws-billing", modelFields: `"Model":"other-model","model":"ws-billing"`, wrapped: true},
		{name: "pinned session checks decoded model keys", allowedModel: "ws-billing", modelFields: `"m\u006fdel":"other-model","model":"ws-billing"`, priorTurns: 1},
		{name: "inherited model does not hide an unlisted session model", allowedModel: "ws-billing", modelFields: `"session":{"model":"other-model"}`, priorTurns: 1},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			const allowed, denied = "Authorized text fixture", "Unauthorized text fixture"
			var moderationCalls, guardCalls, forwarded atomic.Int32
			scanner := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				body, err := io.ReadAll(request.Body)
				if !assert.NoError(t, err) {
					writer.WriteHeader(http.StatusBadRequest)
					return
				}
				if request.URL.Path == "/v1/moderations" {
					moderationCalls.Add(1)
					verdict := `{"results":[{"category_scores":{"violence":0.1}}]}`
					if gjson.GetBytes(body, "input").Str == denied {
						verdict = `{"results":[{"category_scores":{"violence":0.99}}]}`
					}
					_, _ = io.WriteString(writer, verdict)
					return
				}
				guardCalls.Add(1)
				verdict := `{"choices":[{"message":{"content":"Safety: Safe\nCategories: None"}}]}`
				if gjson.GetBytes(body, "messages.0.content").Str == denied {
					verdict = `{"choices":[{"message":{"content":"Safety: Unsafe\nCategories: Violent"}}]}`
				}
				_, _ = io.WriteString(writer, verdict)
			}))
			t.Cleanup(scanner.Close)
			fixture := newResponsesWSBillingTest(t, `tier("request", fixed(0.002))`, func(target *websocket.Conn, _ *http.Request) {
				for {
					_, frame, err := target.ReadMessage()
					if err != nil {
						return
					}
					turn := forwarded.Add(1)
					assert.Equal(t, allowed, gjson.GetBytes(frame, "input").Str)
					assert.Equal(t, "gpt-4o", gjson.GetBytes(frame, "model").Str)
					terminal := fmt.Sprintf(`{"type":"response.completed","response":{"id":"resp_access_fixture_%d","status":"completed","usage":{"input_tokens":5,"output_tokens":1}}}`, turn)
					if !assert.NoError(t, target.WriteMessage(websocket.TextMessage, []byte(terminal))) {
						return
					}
				}
			})
			previousOptions := common.OptionMap
			common.OptionMap = map[string]string{}
			t.Cleanup(func() { common.OptionMap = previousOptions })
			enableModerationRiskControlFixture(t)
			require.NoError(t, model.DB.AutoMigrate(&model.PromptGuardJob{}, &model.PromptGuardQueueGate{}, &model.ContentModerationAudit{},
				&model.ContentModerationAuditDetail{}, &model.ContentModerationRiskEntry{}, &model.ContentModerationIncident{}, &model.ContentModerationSuspension{}))
			previous, err := common.Marshal(request_plugin_setting.GetInstances())
			require.NoError(t, err)
			t.Cleanup(func() {
				fixture.closeAndWait(t)
				for _, key := range []string{model.SitePromptGuardOption, request_plugin_setting.InstancesOption} {
					assert.NoError(t, model.DB.Where(&model.Option{Key: key}).Delete(&model.Option{}).Error)
				}
				assert.NoError(t, model.LoadOptionsFromDatabase())
				assert.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(previous)}))
			})
			plugin, found := jsplugin.DefaultRegistry.Generation().Get("content-moderation")
			require.True(t, found)
			settings, err := plugin.ValidateConfig([]byte(fmt.Sprintf(`{"url":%q,"auditRetryCount":0,"auditRecordNonHits":true,"auditEmailOnHit":false,"auditAutoBanEnabled":false}`, scanner.URL+"/v1/moderations")))
			require.NoError(t, err)
			instances, err := common.Marshal([]request_plugin_setting.Instance{{ID: "model-access-content", Name: "Content", Plugin: "content-moderation", Enabled: true, Global: true, Config: settings}})
			require.NoError(t, err)
			version, err := model.ReadRequestPluginConfigVersion(t.Context())
			require.NoError(t, err)
			version, err = model.SaveRequestPluginConfig(t.Context(), version, string(instances))
			require.NoError(t, err)
			_, err = model.SaveSitePromptGuard(t.Context(), version, model.SitePromptGuardPolicy{AllGroups: true,
				Config: []byte(fmt.Sprintf(`{"promptGuardMode":"blocking","promptGuardRecordPass":true,"promptGuardEndpoints":[{"name":"local","url":%q}]}`, scanner.URL))})
			require.NoError(t, err)

			var expectedQuotas []int
			if scenario.priorTurns > 0 {
				fixture.token.ModelLimitsEnabled, fixture.token.ModelLimits = true, "ws-billing"
				require.NoError(t, fixture.token.Update())
				for turn := range scenario.priorTurns {
					frame := fmt.Sprintf(`{"type":"response.create","model":"ws-billing","model":"ws-billing","input":%q}`, allowed)
					if turn > 0 {
						frame = fmt.Sprintf(`{"type":"response.create","response":{"input":%q}}`, allowed)
					}
					require.NoError(t, fixture.client.WriteMessage(websocket.TextMessage, []byte(frame)))
					require.Equal(t, "response.completed", readResponsesWSTestEvent(t, fixture.client)["type"], "an authorized turn can omit the pinned model")
					expectedQuotas = append(expectedQuotas, 1000)
				}
			}
			require.NoError(t, model.DB.First(fixture.token, fixture.token.Id).Error)
			fixture.token.ModelLimitsEnabled, fixture.token.ModelLimits = true, scenario.allowedModel
			require.NoError(t, fixture.token.Update())
			fields := fmt.Sprintf(`"input":%q`, denied)
			if scenario.modelFields != "" {
				fields = scenario.modelFields + "," + fields
			}
			if scenario.wrapped {
				fields = `"response":{` + fields + `}`
			}
			require.NoError(t, fixture.client.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.create",`+fields+`}`)))
			rejection := readResponsesWSTestEvent(t, fixture.client)
			require.Equal(t, "error", rejection["type"])
			assert.Equal(t, string(types.ErrorCodeAccessDenied), rejection["error"].(map[string]any)["code"])
			assert.EqualValues(t, http.StatusForbidden, rejection["status"])
			_, _, closeErr := fixture.client.ReadMessage()
			assert.True(t, websocket.IsCloseError(closeErr, websocket.ClosePolicyViolation), closeErr)
			fixture.closeAndWait(t)
			assert.EqualValues(t, scenario.priorTurns, moderationCalls.Load(), "unauthorized input must not go to the moderation provider")
			assert.EqualValues(t, scenario.priorTurns, guardCalls.Load(), "unauthorized input must not go to Prompt Guard")
			assert.EqualValues(t, scenario.priorTurns, forwarded.Load(), "unauthorized input must not go to the upstream model")
			assertResponsesWSAccounting(t, fixture, expectedQuotas)
			require.EventuallyWithT(t, func(check *assert.CollectT) {
				status := service.ModerationQueueStatuses()["records"]
				if !assert.Zero(check, status.Active+status.Pending) {
					return
				}
				audits, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{UserID: fixture.user.Id, Limit: 10})
				if assert.NoError(check, err) && assert.Len(check, audits, scenario.priorTurns*2) {
					for _, audit := range audits {
						assert.Equal(check, model.ModerationAuditPass, audit.Decision)
						assert.Equal(check, "ws-billing", audit.Model)
					}
				}
			}, 3*time.Second, 10*time.Millisecond)
		})
	}
}

func TestContentAuditsResolvedAutoGroup(t *testing.T) {
	require.NoError(t, i18n.Init())
	previousUsableGroups := setting.UserUsableGroups2JSONString()
	require.NoError(t, setting.UpdateUserUsableGroupsByJSONString(`{"auto":"Automatic","default":"Default","vip":"VIP"}`))
	t.Cleanup(func() { require.NoError(t, setting.UpdateUserUsableGroupsByJSONString(previousUsableGroups)) })
	for _, scenario := range []struct {
		name          string
		guardGroup    string
		priorTurns    int
		wantCode      string
		contentBlocks bool
		crossGroup    bool
		transport     string
		asyncGuard    bool
	}{
		{name: "out of scope", guardGroup: "vip"},
		{name: "first turn blocked", guardGroup: "default", wantCode: service.PromptGuardBlocked},
		{name: "locked connection checks each turn", guardGroup: "default", priorTurns: 2, wantCode: service.PromptGuardBlocked},
		{name: "async jobs distinguish identical first and subsequent turns", guardGroup: "default", priorTurns: 1, asyncGuard: true},
		{name: "group moderation takes precedence over global guard", contentBlocks: true, wantCode: "content_policy_violation"},
		{name: "retry into a protected group", guardGroup: "default", crossGroup: true, wantCode: service.PromptGuardBlocked},
		{name: "an allowed turn is not scanned again on another channel", crossGroup: true},
		{name: "HTTP retry into a protected group", guardGroup: "default", crossGroup: true, transport: "http", wantCode: service.PromptGuardBlocked},
		{name: "task audit after group selection", guardGroup: "default", transport: "task", wantCode: service.PromptGuardBlocked},
		{name: "task content block takes precedence after group selection", contentBlocks: true, transport: "task", wantCode: "content_policy_violation"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			const blockedPrompt = "Synthetic policy fixture to reject"
			const allowedPrompt = "Synthetic allowed fixture"
			finalInput := blockedPrompt
			if scenario.asyncGuard || (scenario.crossGroup && scenario.wantCode == "") {
				finalInput = allowedPrompt
			}
			var scans atomic.Int32
			scannerReady := make(chan struct{})
			releaseScanner := sync.OnceFunc(func() { close(scannerReady) })
			scanner := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				scans.Add(1)
				body, err := io.ReadAll(request.Body)
				if !assert.NoError(t, err) {
					writer.WriteHeader(http.StatusBadRequest)
					return
				}
				if scenario.asyncGuard {
					select {
					case <-scannerReady:
					case <-request.Context().Done():
						return
					}
				}
				response := `{"model":"scanner","choices":[{"message":{"content":"Safety: Safe\nCategories: None"}}]}`
				if gjson.GetBytes(body, "messages.0.content").Str == blockedPrompt {
					response = `{"model":"scanner","choices":[{"message":{"content":"Safety: Unsafe\nCategories: Violent"}}]}`
				}
				_, _ = io.WriteString(writer, response)
			}))
			t.Cleanup(scanner.Close)
			t.Cleanup(releaseScanner)
			var forwarded atomic.Int32
			fixture := newResponsesWSBillingTest(t, `tier("request", fixed(0.002))`, func(target *websocket.Conn, _ *http.Request) {
				for {
					_, frame, err := target.ReadMessage()
					if err != nil {
						return
					}
					turn := forwarded.Add(1)
					wantInput := allowedPrompt
					if int(turn) > scenario.priorTurns {
						wantInput = finalInput
					}
					assert.Equal(t, wantInput, gjson.GetBytes(frame, "input").Str)
					body := fmt.Sprintf(`{"type":"response.completed","response":{"id":"resp_%d","status":"completed","usage":{"input_tokens":5,"output_tokens":1}}}`, turn)
					if !assert.NoError(t, target.WriteMessage(websocket.TextMessage, []byte(body))) {
						return
					}
				}
			})
			fixture.token.Group = "auto"
			groupOrder := []string{"default"}
			var failedDials atomic.Int32
			if scenario.crossGroup {
				groupOrder = []string{"vip", "default"}
				previousRetries := common.RetryTimes
				common.RetryTimes = 1
				t.Cleanup(func() { common.RetryTimes = previousRetries })
				require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{"group_ratio_setting.group_ratio": `{"default":1,"vip":1}`}))
				first := model.Channel{Name: "failed-first-dial", Key: "fixture", Type: constant.ChannelTypeOpenAI,
					Status: common.ChannelStatusEnabled, Group: "vip", Models: "ws-billing", Setting: fixture.channel.Setting}
				failing := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
					failedDials.Add(1)
					assert.NoError(t, model.DB.Model(&model.Ability{}).Where("channel_id = ?", first.Id).Update("enabled", false).Error)
					writer.WriteHeader(http.StatusServiceUnavailable)
				}))
				t.Cleanup(failing.Close)
				first.BaseURL = &failing.URL
				require.NoError(t, model.DB.Create(&first).Error)
				require.NoError(t, model.DB.Create(&model.Ability{ChannelId: first.Id, Model: "ws-billing", Group: "vip", Enabled: true}).Error)
				t.Cleanup(func() {
					assert.NoError(t, model.DB.Where("channel_id = ?", first.Id).Delete(&model.Ability{}).Error)
					assert.NoError(t, model.DB.Delete(&first).Error)
				})
			}
			require.NoError(t, fixture.token.SetAutoGroups(groupOrder))
			require.NoError(t, fixture.token.Update())
			enableModerationRiskControlFixture(t)
			require.NoError(t, model.DB.AutoMigrate(&model.PromptGuardJob{}, &model.PromptGuardQueueGate{}, &model.ContentModerationAudit{}, &model.ContentModerationAuditDetail{}))
			previous, err := common.Marshal(request_plugin_setting.GetInstances())
			require.NoError(t, err)
			previousOptions := common.OptionMap
			previousSecret := common.CryptoSecret
			common.OptionMap = make(map[string]string)
			common.CryptoSecret = "responses-guard-stage-fixture"
			t.Cleanup(func() {
				fixture.closeAndWait(t)
				for _, key := range []string{model.SitePromptGuardOption, request_plugin_setting.InstancesOption} {
					assert.NoError(t, model.DB.Where(&model.Option{Key: key}).Delete(&model.Option{}).Error)
				}
				assert.NoError(t, model.LoadOptionsFromDatabase())
				assert.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(previous)}))
				common.OptionMap, common.CryptoSecret = previousOptions, previousSecret
			})
			version, err := model.ReadRequestPluginConfigVersion(t.Context())
			require.NoError(t, err)
			if scenario.contentBlocks {
				plugin, err := jsplugin.DefaultRegistry.Register(`export const meta = {apiVersion:1,key:"content-moderation",name:"Moderation",version:"1.0.0",author:{name:"Fixture"}};
export function ingress() { return {action:"reject",code:"moderation.keyword",message:"Selected group content policy"}; }`, jsplugin.Options{})
				require.NoError(t, err)
				t.Cleanup(func() { assert.NoError(t, jsplugin.DefaultRegistry.Unregister(plugin.Meta.Key)) })
				version, err = model.SaveRequestPluginConfig(t.Context(), version, `[{"id":"group-audit","name":"Group audit","plugin":"content-moderation","enabled":true,"groups":["default"],"config":{}}]`)
				require.NoError(t, err)
			}
			mode := "blocking"
			if scenario.asyncGuard {
				mode = "async_audit"
			}
			policy := model.SitePromptGuardPolicy{
				AllGroups: scenario.guardGroup == "",
				Config:    []byte(fmt.Sprintf(`{"promptGuardMode":%q,"promptGuardEndpoints":[{"name":"local","url":%q}],"promptGuardRecordPass":true}`, mode, scanner.URL)),
			}
			if scenario.guardGroup != "" {
				policy.Groups = []string{scenario.guardGroup}
			}
			_, err = model.SaveSitePromptGuard(t.Context(), version, policy)
			require.NoError(t, err)
			if scenario.asyncGuard {
				stopWorkers := service.StartPromptGuardWorkers()
				t.Cleanup(func() {
					ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					defer cancel()
					assert.NoError(t, stopWorkers(ctx))
				})
			}
			checkStoredAudits := func(transport, group, decision string, stages ...string) {
				require.EventuallyWithT(t, func(check *assert.CollectT) {
					rows, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{UserID: fixture.user.Id, Engine: service.PromptGuardEngine, Limit: 8})
					if assert.NoError(check, err) && assert.Len(check, rows, len(stages)) {
						slices.SortFunc(rows, func(left, right model.ContentModerationAudit) int {
							return strings.Compare(left.RequestID, right.RequestID)
						})
						assert.Equal(check, decision, rows[len(rows)-1].Decision)
						for index, row := range rows {
							assert.Equal(check, stages[index], row.Stage)
							assert.Equal(check, group, row.GroupName)
							assert.Equal(check, transport, row.GuardTransport)
						}
					}
				}, 3*time.Second, 10*time.Millisecond)
			}
			waitForTokenRefund := func() {
				require.EventuallyWithT(t, func(check *assert.CollectT) {
					var token model.Token
					if assert.NoError(check, model.DB.First(&token, fixture.token.Id).Error) {
						assert.Equal(check, 3000, token.RemainQuota)
						assert.Zero(check, token.UsedQuota)
					}
				}, 3*time.Second, 10*time.Millisecond)
			}
			if scenario.transport == "task" {
				console, _ := gin.CreateTestContext(httptest.NewRecorder())
				ctx := context.WithValue(t.Context(), common.RequestIdKey, "fixture-task-selected-audit")
				body := fmt.Sprintf(`{"model":"ws-billing","prompt":%q}`, blockedPrompt)
				console.Request = httptest.NewRequest(http.MethodPost, "/v1/videos", strings.NewReader(body)).WithContext(ctx)
				console.Request.Header.Set("Content-Type", "application/json")
				console.Set("id", fixture.user.Id)
				common.SetContextKey(console, constant.ContextKeyUsingGroup, "auto")
				_, _, _, ingressErr := requestplugin.SubmitIngress(console, types.RelayFormatTask, "ws-billing")
				require.Nil(t, ingressErr)
				assert.Zero(t, scans.Load())
				common.SetContextKey(console, constant.ContextKeyAutoGroup, "default")
				info := &relaycommon.RelayInfo{RelayFormat: types.RelayFormatTask, OriginModelName: "ws-billing"}
				_, attemptErr := requestplugin.TaskAttempt(console, info)
				require.NotNil(t, attemptErr)
				assert.Equal(t, scenario.wantCode, string(attemptErr.GetErrorCode()))
				assert.EqualValues(t, 1, scans.Load())
				assertResponsesWSAccounting(t, fixture, nil)
				checkStoredAudits("http", "default", model.ModerationAuditBlock, "ingress")
				return
			}
			if scenario.transport == "http" {
				body := fmt.Sprintf(`{"model":"ws-billing","input":%q}`, blockedPrompt)
				request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, fixture.gatewayURL+"/v1/responses", strings.NewReader(body))
				require.NoError(t, err)
				request.Header.Set("Content-Type", "application/json")
				request.Header.Set("Authorization", "Bearer sk-"+fixture.token.Key)
				response, err := (&http.Client{Timeout: 3 * time.Second}).Do(request)
				require.NoError(t, err)
				data, err := io.ReadAll(response.Body)
				require.NoError(t, response.Body.Close())
				require.NoError(t, err)
				assert.Equal(t, http.StatusForbidden, response.StatusCode, string(data))
				assert.Equal(t, scenario.wantCode, gjson.GetBytes(data, "error.code").Str)
				assert.EqualValues(t, 1, failedDials.Load())
				assert.EqualValues(t, 1, scans.Load())
				waitForTokenRefund()
				assertResponsesWSAccounting(t, fixture, nil)
				checkStoredAudits("http", "default", model.ModerationAuditBlock, "ingress")
				return
			}
			for range scenario.priorTurns {
				require.NoError(t, fixture.client.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.create","model":"ws-billing","input":"Synthetic allowed fixture"}`)))
				require.Equal(t, "response.completed", readResponsesWSTestEvent(t, fixture.client)["type"])
			}
			finalTurn := fmt.Sprintf(`{"type":"response.create","model":"ws-billing","input":%q}`, finalInput)
			require.NoError(t, fixture.client.WriteMessage(websocket.TextMessage, []byte(finalTurn)))
			event := readResponsesWSTestEvent(t, fixture.client)
			accepted := scenario.priorTurns
			if scenario.wantCode == "" {
				require.Equal(t, "response.completed", event["type"])
				if scenario.crossGroup {
					assert.EqualValues(t, 1, scans.Load(), "a routing retry is still the same turn")
				} else if !scenario.asyncGuard {
					assert.Zero(t, scans.Load())
				}
				accepted++
			} else {
				require.Equal(t, "error", event["type"], event)
				assert.Equal(t, scenario.wantCode, event["error"].(map[string]any)["code"])
				_, _, closeErr := fixture.client.ReadMessage()
				if scenario.contentBlocks {
					assert.True(t, websocket.IsCloseError(closeErr, websocket.ClosePolicyViolation), closeErr)
				} else {
					assert.True(t, websocket.IsCloseError(closeErr, 4403), closeErr)
				}
				assert.EqualValues(t, scenario.priorTurns+1, scans.Load(), "new turns are checked independently, even with identical prompts")
			}
			fixture.closeAndWait(t)
			if scenario.crossGroup {
				assert.EqualValues(t, 1, failedDials.Load(), "the first group must fail before the protected group is selected")
				if scenario.wantCode != "" {
					waitForTokenRefund()
				}
			}
			assert.EqualValues(t, accepted, forwarded.Load(), "a rejected frame never reaches the model")
			assert.EqualValues(t, min(accepted, 1), fixture.connections.Load())
			quotas := make([]int, accepted)
			for index := range quotas {
				quotas[index] = 1000
			}
			assertResponsesWSAccounting(t, fixture, quotas)
			switch {
			case scenario.asyncGuard:
				before, _, err := model.ListContentModerationAudits(t.Context(), model.ContentModerationAuditFilter{UserID: fixture.user.Id, Engine: service.PromptGuardEngine, Limit: 2})
				require.NoError(t, err)
				assert.Empty(t, before, "both turns completed while the scanner verdict was held")
				releaseScanner()
				checkStoredAudits("websocket", "default", model.ModerationAuditPass, "first_turn", "subsequent_turn")
				assert.EqualValues(t, 2, scans.Load())
				var jobs []model.PromptGuardJob
				require.NoError(t, model.DB.Where("user_id = ?", fixture.user.Id).Order("request_id ASC").Find(&jobs).Error)
				require.Len(t, jobs, 2)
				assert.Equal(t, "first_turn", jobs[0].Stage)
				assert.Equal(t, "subsequent_turn", jobs[1].Stage)
				assert.Equal(t, jobs[0].PromptHash, jobs[1].PromptHash)
				assert.NotEmpty(t, jobs[0].PromptHash)
				for _, job := range jobs {
					assert.Equal(t, model.PromptGuardJobDone, job.State)
					assert.Equal(t, "websocket", job.GuardTransport)
					assert.Equal(t, 1, job.Attempts)
				}
			case scenario.priorTurns == 2:
				checkStoredAudits("websocket", "default", model.ModerationAuditBlock, "first_turn", "subsequent_turn", "subsequent_turn")
			case scenario.wantCode != "":
				checkStoredAudits("websocket", "default", model.ModerationAuditBlock, "first_turn")
			case scenario.crossGroup:
				checkStoredAudits("websocket", "vip", model.ModerationAuditPass, "first_turn")
			}
		})
	}
}

func TestCyberSessionPolicyOnResponsesWebSocket(t *testing.T) {
	previousUsableGroups := setting.UserUsableGroups2JSONString()
	require.NoError(t, setting.UpdateUserUsableGroupsByJSONString(`{"auto":"Automatic","default":"Default"}`))
	t.Cleanup(func() { require.NoError(t, setting.UpdateUserUsableGroupsByJSONString(previousUsableGroups)) })
	for _, scenario := range []struct {
		name             string
		cached           bool
		allowlisted      bool
		cachedAfterFirst bool
		noRoute          bool
		guardScope       string
		rewriteSession   bool
		boundAudit       bool
		longFirstTurn    bool
		wideHistory      bool
		legacyEncoding   bool
	}{
		{name: "cached refusal blocks before upstream dial", cached: true},
		{name: "same connection stops after a genuine upstream refusal with cache disabled"},
		{name: "an allowlisted connection receives the upstream refusal but can continue", allowlisted: true},
		{name: "a hit from another connection is not an in-connection refusal", cachedAfterFirst: true},
		{name: "unavailable auto route keeps routing error", noRoute: true},
		{name: "unavailable auto route checks cached refusal", noRoute: true, cached: true},
		{name: "unavailable auto route checks global audit", noRoute: true, guardScope: "all"},
		{name: "global audit precedes cached refusal without a route", noRoute: true, cached: true, guardScope: "all"},
		{name: "unavailable auto route does not guess a concrete group", noRoute: true, cached: true, guardScope: "default"},
		{name: "first turn uses the original session identity after ingress rewrites", cached: true, rewriteSession: true},
		{name: "fixed group channel audit precedes the cached refusal", cached: true, boundAudit: true},
		{name: "wrapped long first turn matches the recorded history prefix", cached: true, longFirstTurn: true},
		{name: "wrapped first turn also matches a saved long transcript", cached: true, longFirstTurn: true, wideHistory: true},
		{name: "wrapped equivalent encoding matches a pre-upgrade transcript", cached: true, longFirstTurn: true, legacyEncoding: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			require.NoError(t, i18n.Init())
			fixture := newResponsesWSBillingTest(t, `tier("request", fixed(0.002))`, func(target *websocket.Conn, _ *http.Request) {
				_, _, err := target.ReadMessage()
				if !assert.NoError(t, err) {
					return
				}
				firstReply := `{"type":"response.failed","response":{"id":"refused-turn","error":{"code":"cyber_policy","message":"Upstream policy fixture"},"usage":{"input_tokens":5,"output_tokens":1}}}`
				if scenario.cachedAfterFirst {
					firstReply = `{"type":"response.completed","response":{"id":"normal-first-turn","usage":{"input_tokens":5,"output_tokens":1}}}`
				}
				if !assert.NoError(t, target.WriteMessage(websocket.TextMessage, []byte(firstReply))) {
					return
				}
				_, _, err = target.ReadMessage()
				if scenario.allowlisted || scenario.cachedAfterFirst {
					if assert.NoError(t, err) {
						assert.NoError(t, target.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.completed","response":{"id":"allowed-turn","usage":{"input_tokens":6,"output_tokens":1}}}`)))
					}
				} else {
					assert.True(t, websocket.IsCloseError(err, websocket.CloseNormalClosure), "the locally blocked turn never goes upstream")
				}
			})
			require.NoError(t, model.DB.AutoMigrate(&model.Option{}, &model.SystemTask{}))
			if scenario.noRoute {
				fixture.token.Group = "auto"
				require.NoError(t, fixture.token.SetAutoGroups([]string{"default"}))
				require.NoError(t, fixture.token.Update())
				require.NoError(t, model.DB.Model(&model.Ability{}).Where("channel_id = ?", fixture.channel.Id).Update("enabled", false).Error)
			}
			previous, wasConfigured := model.ActiveCyberSessionPolicy()
			oldOptions, oldSecret := common.OptionMap, common.CryptoSecret
			common.OptionMap, common.CryptoSecret = make(map[string]string), "ws-cyber-policy-test-secret"
			version, err := model.ReadRequestPluginConfigVersion(t.Context())
			require.NoError(t, err)
			t.Cleanup(func() {
				ctx := context.Background()
				fixture.closeAndWait(t)
				if scenario.allowlisted {
					version, err = model.SaveModerationLogOnlyUsers(ctx, version, []int{})
					require.NoError(t, err)
				}
				if wasConfigured {
					currentVersion, err := model.ReadRequestPluginConfigVersion(ctx)
					require.NoError(t, err)
					_, err = model.SaveCyberSessionPolicy(ctx, currentVersion, previous)
					require.NoError(t, err)
				} else {
					require.NoError(t, model.DB.Where(&model.Option{Key: model.ModerationCyberSessionOption}).Delete(&model.Option{}).Error)
					require.NoError(t, model.LoadOptionsFromDatabase())
				}
				common.OptionMap, common.CryptoSecret = oldOptions, oldSecret
			})
			settings := model.CyberSessionPolicy{Enabled: scenario.cached || scenario.cachedAfterFirst, TTLSeconds: 90}
			version, err = model.SaveCyberSessionPolicy(t.Context(), version, settings)
			require.NoError(t, err)
			if scenario.allowlisted {
				version, err = model.SaveModerationLogOnlyUsers(t.Context(), version, []int{fixture.user.Id})
				require.NoError(t, err)
			}
			if scenario.rewriteSession || scenario.boundAudit {
				previousInstances, err := common.Marshal(request_plugin_setting.GetInstances())
				require.NoError(t, err)
				pluginSource := `export const meta = {apiVersion:1,key:"ws-rewrite-session",name:"Rewrite session fixture",version:"1.0.0",author:{name:"Fixture"}};
export function ingress(ctx, req) {
  if (req.body.prompt_cache_key !== "cached-session") return {action:"continue"};
  return {action:"continue",effects:[{type:"json.patch",ops:[{op:"replace",path:"/prompt_cache_key",value:"new-session-fixture"}]}]};
}`
				instances := `[{"id":"ws-rewrite","name":"Rewrite session fixture","plugin":"ws-rewrite-session","enabled":true,"global":true}]`
				if scenario.boundAudit {
					enableModerationRiskControlFixture(t)
					version, err = model.ReadRequestPluginConfigVersion(t.Context())
					require.NoError(t, err)
					pluginSource = `export const meta = {apiVersion:1,key:"content-moderation",name:"Moderation",version:"1.0.0",author:{name:"Fixture"}};
export function ingress() { return {action:"reject",code:"moderation.keyword",message:"Channel content policy"}; }`
					instances = `[{"id":"ws-bound-audit","name":"Channel content audit","plugin":"content-moderation","enabled":true}]`
					settings := fixture.channel.GetSetting()
					settings.RequestPlugins = []string{"ws-bound-audit"}
					fixture.channel.SetSetting(settings)
					require.NoError(t, model.DB.Model(fixture.channel).Update("setting", fixture.channel.Setting).Error)
				}
				plugin, err := jsplugin.DefaultRegistry.Register(pluginSource, jsplugin.Options{})
				require.NoError(t, err)
				previousErrorLog := constant.ErrorLogEnabled
				constant.ErrorLogEnabled = true
				t.Cleanup(func() {
					fixture.closeAndWait(t)
					constant.ErrorLogEnabled = previousErrorLog
					assert.NoError(t, jsplugin.DefaultRegistry.Unregister(plugin.Meta.Key))
					assert.NoError(t, model.DB.Where(&model.Option{Key: request_plugin_setting.InstancesOption}).Delete(&model.Option{}).Error)
					assert.NoError(t, model.LoadOptionsFromDatabase())
					assert.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(previousInstances)}))
				})
				version, err = model.SaveRequestPluginConfig(t.Context(), version, instances)
				require.NoError(t, err)
			}
			var scans atomic.Int32
			if scenario.guardScope != "" {
				enableModerationRiskControlFixture(t)
				require.NoError(t, model.DB.AutoMigrate(&model.ContentModerationAudit{}, &model.ContentModerationAuditDetail{}))
				scanner := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
					scans.Add(1)
					_, _ = io.WriteString(writer, `{"model":"scanner","choices":[{"message":{"content":"Safety: Unsafe\nCategories: Violent"}}]}`)
				}))
				t.Cleanup(scanner.Close)
				policy := model.SitePromptGuardPolicy{
					AllGroups: scenario.guardScope == "all",
					Config:    []byte(fmt.Sprintf(`{"promptGuardMode":"blocking","promptGuardEndpoints":[{"name":"local","url":%q}]}`, scanner.URL)),
				}
				if !policy.AllGroups {
					policy.Groups = []string{scenario.guardScope}
				}
				version, err = model.ReadRequestPluginConfigVersion(t.Context())
				require.NoError(t, err)
				version, err = model.SaveSitePromptGuard(t.Context(), version, policy)
				require.NoError(t, err)
				t.Cleanup(func() {
					fixture.closeAndWait(t)
					require.NoError(t, model.DB.Where(&model.Option{Key: model.SitePromptGuardOption}).Delete(&model.Option{}).Error)
					require.NoError(t, model.LoadOptionsFromDatabase())
				})
			}
			first := `{"type":"response.create","model":"ws-billing","input":"initial turn","prompt_cache_key":"cached-session"}`
			const followup = `{"type":"response.create","model":"ws-billing","input":"next turn","prompt_cache_key":"different-session"}`
			remember := func(payload string) {
				input := service.PrepareModerationCyberInput(t.Context(), []byte(payload))
				headers := http.Header{"User-Agent": {"Go-http-client/1.1"}}
				session := service.NewSiteModerationCyberSession(service.ModerationAuditRequest{UserID: fixture.user.Id, Token: &jsplugin.TransformToken{ID: fixture.token.Id}}, headers, "127.0.0.1", input)
				session.RememberSite(t.Context(), input, settings)
			}
			seed := first
			if scenario.longFirstTurn {
				const itemStart = `{"role":"user","content":"known websocket history`
				const itemEnd = `fixture"}`
				item := itemStart + " " + itemEnd
				next := `{"role":"user","content":"` + strings.Repeat("x", service.MaxCyberTranscriptBytes) + `"}`
				if scenario.wideHistory {
					item, next = next, item
				}
				const padding = service.MaxCyberTranscriptBytes/6 + 1
				if scenario.legacyEncoding {
					item = itemStart + strings.Repeat(" ", padding) + itemEnd
					next = `{"role":"user","content":"next turn"}`
				}
				seed = `{"model":"ws-billing","input":[` + item + `],"instructions":"stable websocket context"}`
				if scenario.legacyEncoding {
					item = itemStart + strings.Repeat(`\u0020`, padding) + itemEnd
				}
				first = `{"type":"response.create","response":{"model":"ws-billing","input":[` + item + `,` + next + `],"instructions":"stable websocket context"}}`
			}
			if scenario.cached {
				remember(seed)
				if scenario.legacyEncoding {
					keys, err := common.RDB.Keys(t.Context(), "new-api:cyber-session:*:v2").Result()
					require.NoError(t, err)
					require.Len(t, keys, 1)
					require.NoError(t, common.RDB.Del(t.Context(), keys...).Err())
				}
			}
			require.NoError(t, fixture.client.WriteMessage(websocket.TextMessage, []byte(first)))
			if scenario.noRoute || scenario.boundAudit {
				event := readResponsesWSTestEvent(t, fixture.client)
				require.Equal(t, "error", event["type"], event)
				failure, ok := event["error"].(map[string]any)
				require.True(t, ok, "%v", event)
				switch {
				case scenario.boundAudit:
					assert.Equal(t, string(types.ErrorCodeContentPolicyViolation), failure["code"])
					assert.Equal(t, "Channel content policy", failure["message"])
				case scenario.guardScope == "all":
					assert.Equal(t, service.PromptGuardBlocked, failure["code"])
					assert.EqualValues(t, 1, scans.Load())
				case scenario.cached:
					assert.Equal(t, service.CyberSessionBlocked, failure["code"])
					assert.Zero(t, scans.Load())
				default:
					assert.Equal(t, string(types.ErrorCodeModelNotFound), failure["code"])
				}
				fixture.closeAndWait(t)
				assert.Zero(t, fixture.connections.Load())
				assertResponsesWSAccounting(t, fixture, nil)
				return
			}
			if !scenario.cached {
				initial := readResponsesWSTestEvent(t, fixture.client)
				if scenario.cachedAfterFirst {
					require.Equal(t, "response.completed", initial["type"])
					remember(followup)
				} else {
					require.Equal(t, "response.failed", initial["type"])
					assert.Equal(t, "cyber_policy", initial["response"].(map[string]any)["error"].(map[string]any)["code"])
				}
				require.NoError(t, fixture.client.WriteMessage(websocket.TextMessage, []byte(followup)))
			}
			event := readResponsesWSTestEvent(t, fixture.client)
			if scenario.allowlisted || scenario.cachedAfterFirst {
				assert.Equal(t, "response.completed", event["type"])
				assertResponsesWSAccounting(t, fixture, []int{1000, 1000})
				return
			}
			assert.Equal(t, "evt_cyber_session_blocked", event["event_id"])
			assert.Equal(t, "permission_error", event["error"].(map[string]any)["type"])
			assert.Equal(t, service.CyberSessionBlocked, event["error"].(map[string]any)["code"])
			_, _, closeErr := fixture.client.ReadMessage()
			assert.True(t, websocket.IsCloseError(closeErr, websocket.ClosePolicyViolation))
			if scenario.cached {
				assert.Zero(t, fixture.connections.Load())
				assertResponsesWSAccounting(t, fixture, nil)
				if scenario.rewriteSession {
					var audit model.Log
					require.NoError(t, model.LOG_DB.Where("type = ? AND token_id = ?", model.LogTypeError, fixture.token.Id).Take(&audit).Error)
					assert.Equal(t, service.CyberSessionBlocked, gjson.Get(audit.Other, "error_code").Str)
					assert.Equal(t, "prompt_cache_key", gjson.Get(audit.Other, "request_plugins.0.changes.0.path").Str)
				}
			} else {
				assert.EqualValues(t, 1, fixture.connections.Load())
				assertResponsesWSAccounting(t, fixture, []int{1000})
			}
		})
	}
}

// stripRecordNames drops the display names, which come from the plugin meta.
func stripRecordNames(t *testing.T, raw string) string {
	t.Helper()
	var entries []map[string]any
	require.NoError(t, common.UnmarshalJsonStr(raw, &entries))
	for _, entry := range entries {
		delete(entry, "name")
	}
	encoded, err := common.Marshal(entries)
	require.NoError(t, err)
	return string(encoded)
}
