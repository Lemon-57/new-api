package router

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/i18n"
	"github.com/QuantumNous/new-api/middleware"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/pkg/jsplugin"
	"github.com/QuantumNous/new-api/plugins"
	"github.com/QuantumNous/new-api/relaykit/dto"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting/ratio_setting"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestListModelsSupportsOpenAIAndGeminiAuthentication(t *testing.T) {
	setupRelayRouterTestDB(t)

	user := model.User{
		Username: "models-user",
		Status:   common.UserStatusEnabled,
		Group:    "default",
		Quota:    100,
	}
	require.NoError(t, model.DB.Create(&user).Error)
	require.NoError(t, model.DB.Create(&model.Token{
		UserId:         user.Id,
		Key:            "modelstestkey",
		Status:         common.TokenStatusEnabled,
		ExpiredTime:    -1,
		UnlimitedQuota: true,
	}).Error)

	engine := gin.New()
	SetRelayRouter(engine)

	tests := []struct {
		name           string
		path           string
		headerName     string
		expectedObject string
		expectedField  string
	}{
		{
			name:           "OpenAI bearer token",
			path:           "/v1/models",
			headerName:     "Authorization",
			expectedObject: "list",
			expectedField:  "data",
		},
		{
			name:          "Gemini API key header",
			path:          "/v1/models",
			headerName:    "x-goog-api-key",
			expectedField: "models",
		},
		{
			name:          "Gemini API key query",
			path:          "/v1/models?key=modelstestkey",
			expectedField: "models",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			if test.headerName != "" {
				value := "modelstestkey"
				if test.headerName == "Authorization" {
					value = "Bearer " + value
				}
				request.Header.Set(test.headerName, value)
			}

			engine.ServeHTTP(recorder, request)

			require.Equal(t, http.StatusOK, recorder.Code)
			var payload map[string]any
			require.NoError(t, common.Unmarshal(recorder.Body.Bytes(), &payload))
			assert.Contains(t, payload, test.expectedField)
			assert.NotContains(t, payload, "error")
			if test.expectedObject != "" {
				assert.Equal(t, test.expectedObject, payload["object"])
			}
		})
	}
}

func TestGeminiRelayHandsLongRunningPredictionToPluginRoute(t *testing.T) {
	setupRelayRouterTestDB(t)
	require.NoError(t, i18n.Init())
	user := model.User{Username: "veo-user", Status: common.UserStatusEnabled, Group: "default", Quota: 100}
	require.NoError(t, model.DB.Create(&user).Error)
	require.NoError(t, model.DB.Create(&model.Token{UserId: user.Id, Key: "veotestkey", Status: common.TokenStatusEnabled, ExpiredTime: -1, UnlimitedQuota: true}).Error)

	engine := gin.New()
	SetRelayRouter(engine)
	source, err := plugins.Source("google")
	require.NoError(t, err)
	registry := jsplugin.NewRegistry()
	_, err = registry.RegisterFactory(source, jsplugin.Options{Key: "google"})
	require.NoError(t, err)
	// The plugin route authenticates as in production, then names itself.
	handlers := func(generation *jsplugin.RoutingGeneration, group jsplugin.RouteGroup) []gin.HandlerFunc {
		production := productionPluginRouteHandlers(generation, group)
		return []gin.HandlerFunc{production[0], production[1], production[2], func(c *gin.Context) {
			c.String(http.StatusOK, "plugin %s for user %d", group.Bindings[0].Plugin.Meta.Key, c.GetInt("id"))
		}}
	}
	require.NoError(t, registry.SetGenerationPreparer(newPluginGenerationBuilder(engine.Routes(), nil, handlers).prepare))
	require.Empty(t, registry.RoutingErrors())
	previousRegistry := defaultPluginDispatcher.registry
	defaultPluginDispatcher.registry = registry
	t.Cleanup(func() { defaultPluginDispatcher.registry = previousRegistry })
	engine.NoRoute(defaultPluginDispatcher.dispatch)

	for _, testCase := range []struct {
		method   string
		path     string
		toPlugin bool
	}{
		{method: http.MethodPost, path: "/v1beta/models/veo-3.1-generate-preview:predictLongRunning", toPlugin: true},
		{method: http.MethodGet, path: "/v1beta/models/veo-3.1-generate-preview/operations/task_sample", toPlugin: true},
		{method: http.MethodPost, path: "/v1beta/models/gemini-2.5-flash:generateContent"},
	} {
		t.Run(testCase.path, func(t *testing.T) {
			request := httptest.NewRequest(testCase.method, testCase.path, strings.NewReader(`{}`))
			request.Header.Set("x-goog-api-key", "veotestkey")
			recorder := httptest.NewRecorder()
			engine.ServeHTTP(recorder, request)

			if testCase.toPlugin {
				assert.Equal(t, fmt.Sprintf("plugin google for user %d", user.Id), recorder.Body.String())
				return
			}
			// The relay looks for a Gemini channel serving the model; there is none.
			assert.Equal(t, http.StatusServiceUnavailable, recorder.Code)
			assert.Contains(t, recorder.Body.String(), `"code":"model_not_found"`)
		})
	}
}

func TestHTTPCyberSessionAdmissionFollowsModeration(t *testing.T) {
	setupRelayRouterTestDB(t)
	require.NoError(t, i18n.Init())
	previousPrices := ratio_setting.ModelPrice2JSONString()
	require.NoError(t, ratio_setting.UpdateModelPriceByJSONString(`{"gpt-4o-mini":0.002}`))
	t.Cleanup(func() { require.NoError(t, ratio_setting.UpdateModelPriceByJSONString(previousPrices)) })
	require.NoError(t, model.DB.AutoMigrate(&model.Option{}, &model.SystemTask{}, &model.Channel{}, &model.Log{}))
	previous, wasConfigured := model.ActiveCyberSessionPolicy()
	previousRiskControl := model.ActiveModerationRiskControl().Err() == nil
	previousOptions, previousRedis, previousSecret := common.OptionMap, common.RDB, common.CryptoSecret
	previousRedisEnabled := common.RedisEnabled
	cache := miniredis.RunT(t)
	require.NoError(t, common.InitModerationRedisClient("redis://"+cache.Addr()))
	t.Cleanup(func() { require.NoError(t, common.InitModerationRedisClient("")) })
	common.OptionMap, common.RDB, common.RedisEnabled, common.CryptoSecret = make(map[string]string), nil, false, "site-cyber-http-test-secret"
	version, err := model.ReadRequestPluginConfigVersion(t.Context())
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx := context.Background()
		if wasConfigured {
			_, err := model.SaveCyberSessionPolicy(ctx, version, previous)
			require.NoError(t, err)
		} else {
			require.NoError(t, model.DB.Where(&model.Option{Key: model.ModerationCyberSessionOption}).Delete(&model.Option{}).Error)
			require.NoError(t, model.LoadOptionsFromDatabase())
		}
		current, err := model.ReadRequestPluginConfigVersion(ctx)
		require.NoError(t, err)
		_, err = model.SaveModerationRiskControl(ctx, current, previousRiskControl)
		require.NoError(t, err)
		common.OptionMap, common.RDB, common.CryptoSecret = previousOptions, previousRedis, previousSecret
		common.RedisEnabled = previousRedisEnabled
	})
	version, err = model.SaveModerationRiskControl(t.Context(), version, false)
	require.NoError(t, err)
	version, err = model.SaveCyberSessionPolicy(t.Context(), version, model.CyberSessionPolicy{Enabled: true, TTLSeconds: 20})
	require.NoError(t, err)
	user := model.User{Username: "site-cyber-fixture", Status: common.UserStatusEnabled, Group: "default", Quota: 100000, AffCode: "cyr1", Setting: `{"billing_preference":"wallet_only"}`}
	require.NoError(t, model.DB.Create(&user).Error)
	for _, key := range []string{"sitecyberkey", "separatetoken"} {
		require.NoError(t, model.DB.Create(&model.Token{UserId: user.Id, Key: key, Status: common.TokenStatusEnabled, ExpiredTime: -1, UnlimitedQuota: true}).Error)
	}
	var forwarded atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":{"type":"invalid_request_error","code":"cyber_policy","message":"Upstream policy fixture"}}`)
	}))
	t.Cleanup(upstream.Close)
	channel := model.Channel{Type: constant.ChannelTypeOpenAI, Key: "fixture-upstream", Status: common.ChannelStatusEnabled,
		Name: "site-cyber-fixture", Group: "default", Models: "gpt-4o-mini", BaseURL: &upstream.URL}
	require.NoError(t, model.DB.Create(&channel).Error)
	require.NoError(t, model.DB.Create(&model.Ability{ChannelId: channel.Id, Model: "gpt-4o-mini", Group: "default", Enabled: true}).Error)
	var taskBridge, rewrittenSessionKey string
	var storedOnDisk bool
	engine := gin.New()
	engine.Use(middleware.BodyStorageCleanup(), func(c *gin.Context) {
		if c.Request.ContentLength > service.MaxCyberTranscriptBytes {
			storage, err := common.GetBodyStorage(c)
			require.NoError(t, err)
			storedOnDisk = storage.IsDisk()
		}
		c.Next()
		if pinned, ok := c.Value(jsplugin.ContextKeyPinnedEndpoint).(jsplugin.PinnedEndpoint); ok && pinned.Plugin != nil {
			taskBridge = pinned.Plugin.Meta.Key
		}
		if storage, ok := c.Value(common.KeyBodyStorage).(common.BodyStorage); ok && storage.Size() <= service.MaxCyberTranscriptBytes {
			if body, err := storage.Bytes(); err == nil {
				rewrittenSessionKey = gjson.GetBytes(body, "prompt_cache_key").Str
			}
		}
	})
	SetTaskPluginProtocolRouter(engine)
	SetRelayRouter(engine)
	call := func(path, key, body string) *httptest.ResponseRecorder {
		taskBridge, rewrittenSessionKey = "", ""
		storedOnDisk = false
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer sk-"+key)
		request.Header.Set("Content-Type", "application/json")
		if !gjson.Get(body, "prompt_cache_key").Exists() {
			request.Header.Set("Session-Id", "session-fixture")
		}
		recorder := httptest.NewRecorder()
		engine.ServeHTTP(recorder, request)
		return recorder
	}
	const activeRequest = `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"ordinary policy test"}]}`
	refusal := call("/v1/chat/completions", "sitecyberkey", activeRequest)
	require.Equal(t, http.StatusForbidden, refusal.Code, refusal.Body.String())
	assert.Equal(t, "cyber_policy", gjson.Get(refusal.Body.String(), "error.code").Str)
	require.EqualValues(t, 1, forwarded.Load())
	const unavailableModel = `{"model":"not-configured","input":"continuation"}`
	for _, path := range []string{"/v1/chat/completions", "/v1/responses", "/v1/responses/compact", "/v1/messages"} {
		stopped := call(path, "sitecyberkey", unavailableModel)
		require.Equal(t, http.StatusForbidden, stopped.Code, stopped.Body.String())
		assert.Equal(t, "permission_error", gjson.Get(stopped.Body.String(), "error.type").Str)
		if path == "/v1/messages" {
			assert.Equal(t, "error", gjson.Get(stopped.Body.String(), "type").Str)
			assert.False(t, gjson.Get(stopped.Body.String(), "error.code").Exists())
		} else {
			assert.Equal(t, service.CyberSessionBlocked, gjson.Get(stopped.Body.String(), "error.code").Str)
		}
	}
	t.Run("live content checks and Prompt Guard decide before the cached refusal", func(t *testing.T) {
		previousInstances, err := common.Marshal(request_plugin_setting.GetInstances())
		require.NoError(t, err)
		registerRelayPlugin(t, `export const meta = {apiVersion:1,key:"content-moderation",name:"Moderation",version:"1.0.0",author:{name:"Fixture"}};
export function ingress(ctx, req) {
  const body = JSON.stringify(req.body);
  if (body.includes("moderation-priority-fixture") || body.includes("retry-bound-audit-fixture")) return {action:"reject",code:"moderation.flagged",message:"Fixture content rejected"};
  return {action:"continue"};
}`)
		const global = `[{"id":"priority-audit","name":"Priority audit","plugin":"content-moderation","enabled":true,"global":true,"config":{"blockStatus":422}}]`
		version, err = model.SaveRequestPluginConfig(t.Context(), version, global)
		require.NoError(t, err)
		version, err = model.SaveModerationRiskControl(t.Context(), version, true)
		require.NoError(t, err)
		t.Cleanup(func() {
			ctx := context.Background()
			require.NoError(t, model.DB.Where(&model.Option{Key: model.SitePromptGuardOption}).Delete(&model.Option{}).Error)
			version, err = model.SaveRequestPluginConfig(ctx, version, string(previousInstances))
			require.NoError(t, err)
			version, err = model.SaveModerationRiskControl(ctx, version, false)
			require.NoError(t, err)
		})
		var guardCalls atomic.Int32
		scanner := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			guardCalls.Add(1)
			data, err := io.ReadAll(request.Body)
			if !assert.NoError(t, err) {
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
			prompt := gjson.GetBytes(data, "messages.0.content").Str
			response := `{"choices":[{"message":{"content":"Safety: Safe\nCategories: None"}}]}`
			if strings.Contains(prompt, "priority-fixture") {
				response = `{"choices":[{"message":{"content":"Safety: Unsafe\nCategories: Violent"}}]}`
			}
			_, _ = io.WriteString(writer, response)
		}))
		t.Cleanup(scanner.Close)
		policy := model.SitePromptGuardPolicy{AllGroups: true, Config: []byte(fmt.Sprintf(`{"promptGuardMode":"blocking","promptGuardEndpoints":[{"name":"fixture","url":%q}]}`, scanner.URL))}
		version, err = model.SaveSitePromptGuard(t.Context(), version, policy)
		require.NoError(t, err)
		for _, test := range []struct {
			path, body, wantCode string
			wantStatus           int
		}{
			{"/v1/chat/completions", `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"moderation-priority-fixture"}]}`, "content_policy_violation", 422},
			{"/v1/responses", `{"model":"gpt-4o-mini","input":[{"role":"user","content":[{"type":" INPUT_TEXT ","text":"guard-priority-fixture"}]}],"stream":true}`, service.PromptGuardBlocked, http.StatusForbidden},
			{"/v1/responses/compact", `{"model":"gpt-4o-mini","input":"moderation-priority-fixture"}`, "content_policy_violation", 422},
			{"/v1/messages", `{"model":"gpt-4o-mini","max_tokens":32,"messages":[{"role":"user","content":"moderation-priority-fixture"}]}`, "", 422},
			{"/v1/responses", `{"model":"not-configured","input":"moderation-priority-fixture"}`, "content_policy_violation", 422},
			{"/v1/chat/completions", activeRequest, service.CyberSessionBlocked, http.StatusForbidden},
		} {
			before := guardCalls.Load()
			response := call(test.path, "sitecyberkey", test.body)
			require.Equal(t, test.wantStatus, response.Code, response.Body.String())
			assert.Contains(t, response.Header().Get("Content-Type"), "application/json")
			assert.Equal(t, test.wantCode, gjson.Get(response.Body.String(), "error.code").Str, response.Body.String())
			if test.path == "/v1/messages" {
				assert.Equal(t, "content_policy_violation", gjson.Get(response.Body.String(), "error.type").Str)
			}
			assert.Equal(t, before+1, guardCalls.Load(), "each admitted HTTP request runs one Prompt Guard evaluation")
		}
		t.Run("non CyberPolicy routes still audit eligible input when routing fails", func(t *testing.T) {
			for _, fixture := range []struct {
				path, field string
				gemini      bool
			}{
				{path: "/v1/embeddings", field: `"input":"%s"`},
				{path: "/v1/alpha/search", field: `"input":"%s"`},
				{path: "/v1/tools/search", field: `"query":"%s"`},
				{path: "/v1/audio/speech", field: `"input":"%s"`},
				{path: "/v1/images/generations", field: `"prompt":"%s"`},
				{path: "/v1/images/edits", field: `"prompt":"%s"`},
				{path: "/v1beta/models/not-configured:generateContent", field: `"contents":[{"role":"user","parts":[{"type":"metadata","text":"%s"}]}]`, gemini: true},
			} {
				for _, check := range []struct {
					text, code string
					status     int
				}{
					{"moderation-priority-fixture", "content_policy_violation", 422},
					{"guard-priority-fixture", service.PromptGuardBlocked, http.StatusForbidden},
					{"ordinary routing fixture", "model_not_found", http.StatusServiceUnavailable},
				} {
					before := guardCalls.Load()
					body := `{"model":"not-configured",` + fmt.Sprintf(fixture.field, check.text) + `}`
					response := call(fixture.path, "sitecyberkey", body)
					assert.Equal(t, check.status, response.Code, "%s: %s", fixture.path, response.Body.String())
					if fixture.gemini && check.status != http.StatusServiceUnavailable {
						assert.EqualValues(t, check.status, gjson.Get(response.Body.String(), "error.code").Int())
						if check.code == service.PromptGuardBlocked {
							assert.Equal(t, check.code, gjson.Get(response.Body.String(), "error.details.0.reason").Str)
						}
					} else {
						assert.Equal(t, check.code, gjson.Get(response.Body.String(), "error.code").Str, fixture.path)
					}
					assert.Equal(t, before+1, guardCalls.Load(), fixture.path)
				}
			}
		})
		version, err = model.SaveRequestPluginConfig(t.Context(), version, strings.Replace(global, `"global":true`, `"global":false`, 1))
		require.NoError(t, err)
		channel.SetSetting(dto.ChannelSettings{RequestPlugins: []string{"priority-audit"}})
		require.NoError(t, model.DB.Model(&channel).Update("setting", channel.Setting).Error)
		for _, path := range []string{"/v1/responses", "/v1/embeddings"} {
			response := call(path, "sitecyberkey", `{"model":"gpt-4o-mini","input":"moderation-priority-fixture"}`)
			assert.Equal(t, 422, response.Code, "%s: %s", path, response.Body.String())
			assert.Equal(t, "content_policy_violation", gjson.Get(response.Body.String(), "error.code").Str, path)
		}
		t.Run("non CyberPolicy retry audits the new channel without repeating Prompt Guard", func(t *testing.T) {
			previousRetries := common.RetryTimes
			common.RetryTimes = 1
			t.Cleanup(func() { common.RetryTimes = previousRetries })
			var failedCalls atomic.Int32
			failing := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				failedCalls.Add(1)
				writer.Header().Set("Content-Type", "application/json")
				writer.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(writer, `{"error":{"code":"fixture_unavailable","message":"First channel is unavailable"}}`)
			}))
			t.Cleanup(failing.Close)
			first := model.Channel{Type: constant.ChannelTypeOpenAI, Key: "fixture-first", Status: common.ChannelStatusEnabled,
				Name: "first-audit-retry", Group: "default", Models: "gpt-4o-mini", BaseURL: &failing.URL}
			require.NoError(t, model.DB.Create(&first).Error)
			require.NoError(t, model.DB.Create(&model.Ability{ChannelId: first.Id, Model: "gpt-4o-mini", Group: "default", Enabled: true, Priority: new(int64(10))}).Error)
			t.Cleanup(func() {
				require.NoError(t, model.DB.Where("channel_id = ?", first.Id).Delete(&model.Ability{}).Error)
				require.NoError(t, model.DB.Delete(&first).Error)
			})
			before := guardCalls.Load()
			response := call("/v1/embeddings", "sitecyberkey", `{"model":"gpt-4o-mini","input":"retry-bound-audit-fixture"}`)
			assert.Equal(t, 422, response.Code, response.Body.String())
			assert.Equal(t, "content_policy_violation", gjson.Get(response.Body.String(), "error.code").Str)
			assert.EqualValues(t, 1, failedCalls.Load())
			assert.Equal(t, before+1, guardCalls.Load())
			assert.EqualValues(t, 1, forwarded.Load(), "the newly selected channel must not receive the locally rejected request")
		})

		require.NoError(t, model.DB.AutoMigrate(&model.Task{}))
		taskChannel := model.Channel{Type: constant.ChannelTypeSora, Key: "fixture-task-upstream", Status: common.ChannelStatusEnabled,
			Name: "site-cyber-task-fixture", Group: "default", Models: "sora-2", BaseURL: &upstream.URL, Setting: channel.Setting}
		require.NoError(t, model.DB.Create(&taskChannel).Error)
		require.NoError(t, model.DB.Create(&model.Ability{ChannelId: taskChannel.Id, Model: "sora-2", Group: "default", Enabled: true}).Error)
		for _, test := range []struct {
			body, wantCode string
			wantStatus     int
		}{
			{`{"model":"sora-2","input":"moderation-priority-fixture"}`, "content_policy_violation", 422},
			{`{"model":"sora-2","input":"ordinary task fixture"}`, service.CyberSessionBlocked, http.StatusForbidden},
		} {
			response := call("/v1/responses", "sitecyberkey", test.body)
			require.Equal(t, "sora", taskBridge)
			require.Equal(t, test.wantStatus, response.Code, response.Body.String())
			assert.Equal(t, test.wantCode, gjson.Get(response.Body.String(), "error.code").Str)
		}
		var tasks int64
		require.NoError(t, model.DB.Model(&model.Task{}).Count(&tasks).Error)
		assert.Zero(t, tasks)

		registerRelayPlugin(t, `export const meta = {apiVersion:1,key:"rp-session-fixture",name:"Rewrite session fixture",version:"1.0.0",author:{name:"Fixture"}};
export function ingress(ctx, req) {
  if (req.body.prompt_cache_key !== "session-fixture") return {action:"continue"};
  return {action:"continue",effects:[{type:"json.patch",ops:[{op:"replace",path:"/prompt_cache_key",value:"different-fixture-key"}]}]};
}`)
		version, err = model.SaveRequestPluginConfig(t.Context(), version, `[{"id":"rewrite-fixture","name":"Rewrite fixture","plugin":"rp-session-fixture","enabled":true,"global":true}]`)
		require.NoError(t, err)
		response := call("/v1/responses", "sitecyberkey", `{"model":"gpt-4o-mini","input":"safe synthetic input","prompt_cache_key":"session-fixture"}`)
		require.Equal(t, http.StatusForbidden, response.Code, response.Body.String())
		assert.Equal(t, "different-fixture-key", rewrittenSessionKey, "the request plugin ran before the denial")
		assert.Equal(t, service.CyberSessionBlocked, gjson.Get(response.Body.String(), "error.code").Str, "the cached decision must use the original client session")
		assert.EqualValues(t, 1, forwarded.Load(), "local decisions must not contact the model")
		var storedUser model.User
		require.NoError(t, model.DB.First(&storedUser, user.Id).Error)
		assert.Equal(t, user.Quota, storedUser.Quota)
		assert.Zero(t, storedUser.UsedQuota)
	})
	assert.Equal(t, http.StatusServiceUnavailable, call("/v1/responses", "separatetoken", unavailableModel).Code, "matching session signals on another token remain separate")
	assert.NotEqual(t, http.StatusForbidden, call("/v1/moderations", "sitecyberkey", unavailableModel).Code, "the site gate does not cover the moderation API itself")
	version, err = model.SaveModerationLogOnlyUsers(t.Context(), version, []int{user.Id})
	require.NoError(t, err)
	assert.Equal(t, http.StatusServiceUnavailable, call("/v1/responses", "sitecyberkey", unavailableModel).Code, "the site allowlist takes effect even while the audit switch is off")
	version, err = model.SaveModerationLogOnlyUsers(t.Context(), version, []int{})
	require.NoError(t, err)
	version, err = model.SaveCyberSessionPolicy(t.Context(), version, model.CyberSessionPolicy{TTLSeconds: 20})
	require.NoError(t, err)
	assert.Equal(t, http.StatusServiceUnavailable, call("/v1/responses", "sitecyberkey", unavailableModel).Code, "disabling the site policy stops enforcing existing cache records")
	version, err = model.SaveCyberSessionPolicy(t.Context(), version, model.CyberSessionPolicy{Enabled: true, TTLSeconds: 20})
	require.NoError(t, err)
	assert.Equal(t, http.StatusForbidden, call("/v1/responses", "sitecyberkey", unavailableModel).Code, "toggling the site policy does not clear unexpired hits")
	cache.FastForward(21 * time.Second)
	assert.Equal(t, http.StatusServiceUnavailable, call("/v1/responses", "sitecyberkey", unavailableModel).Code, "the actual site TTL releases the cached rejection")
	assert.EqualValues(t, 1, forwarded.Load())

	t.Run("long continuations use the same admission gate in memory and on disk", func(t *testing.T) {
		const firstItem = `{"role":"user","content":"known transcript fixture"}`
		const prefix = `{"model":"gpt-4o-mini","input":[` + firstItem
		const contextStart = `],"instructions":"stable instructions`
		const contextEnd = `fixture","prompt_cache_key":""}`
		const padding = service.MaxCyberTranscriptBytes/6 + 1
		seed := call("/v1/responses", "sitecyberkey", prefix+contextStart+strings.Repeat(" ", padding)+contextEnd)
		require.Equal(t, "cyber_policy", gjson.Get(seed.Body.String(), "error.code").Str, seed.Body.String())
		for _, key := range cache.Keys() {
			if strings.HasPrefix(key, "new-api:cyber-session:") && strings.HasSuffix(key, ":v2") {
				cache.Del(key)
			}
		}
		previousInstances, err := common.Marshal(request_plugin_setting.GetInstances())
		require.NoError(t, err)
		registerRelayPlugin(t, `export const meta = {apiVersion:1,key:"legacy-prefix-fixture",name:"History rewrite fixture",version:"1.0.0",author:{name:"Fixture"}};
export function ingress() {
  return {action:"continue",effects:[{type:"json.patch",ops:[{op:"replace",path:"/instructions",value:"rewritten context"},{op:"replace",path:"/prompt_cache_key",value:"rewritten-prefix-fixture"}]}]};
}`)
		version, err = model.SaveRequestPluginConfig(t.Context(), version, `[{"id":"prefix-rewrite","name":"History rewrite fixture","plugin":"legacy-prefix-fixture","enabled":true,"global":true}]`)
		require.NoError(t, err)
		t.Cleanup(func() {
			var err error
			version, err = model.SaveRequestPluginConfig(context.Background(), version, string(previousInstances))
			require.NoError(t, err)
		})
		long := prefix + `,{"role":"user","content":"next turn"}` + contextStart + strings.Repeat(`\u0020`, padding) + contextEnd
		before := forwarded.Load()
		previousDisk := common.GetDiskCacheConfig()
		t.Cleanup(func() { common.SetDiskCacheConfig(previousDisk) })
		for _, useDisk := range []bool{false, true} {
			common.SetDiskCacheConfig(common.DiskCacheConfig{Enabled: useDisk, ThresholdMB: 0, MaxSizeMB: 16, Path: t.TempDir()})
			response := call("/v1/responses", "sitecyberkey", long)
			assert.Equal(t, useDisk, storedOnDisk)
			assert.Equal(t, "rewritten-prefix-fixture", rewrittenSessionKey, "the ingress plugin replaced the original body storage")
			assert.Equal(t, http.StatusForbidden, response.Code, response.Body.String())
			assert.Equal(t, service.CyberSessionBlocked, gjson.Get(response.Body.String(), "error.code").Str)
			assert.Equal(t, before, forwarded.Load(), "the cached history decision prevents relay")
		}
	})

	t.Run("a first refusal on a long transcript protects the next turn", func(t *testing.T) {
		previousDisk := common.GetDiskCacheConfig()
		t.Cleanup(func() { common.SetDiskCacheConfig(previousDisk) })
		for _, useDisk := range []bool{false, true} {
			common.SetDiskCacheConfig(common.DiskCacheConfig{Enabled: useDisk, ThresholdMB: 0, MaxSizeMB: 16, Path: t.TempDir()})
			seed := fmt.Sprintf(`{"model":"gpt-4o-mini","input":[{"role":"user","content":%q},{"role":"assistant","content":"A garden plan"},{"role":"user","content":"First follow-up"}],"instructions":"long-seed-%t","prompt_cache_key":""}`,
				strings.Repeat("林", service.MaxCyberTranscriptBytes/3+1), useDisk)
			before := forwarded.Load()
			response := call("/v1/responses", "sitecyberkey", seed)
			require.Equal(t, http.StatusForbidden, response.Code, response.Body.String())
			require.Equal(t, "cyber_policy", gjson.Get(response.Body.String(), "error.code").Str)
			assert.Equal(t, useDisk, storedOnDisk)
			assert.Equal(t, before+1, forwarded.Load())
			continuation := strings.Replace(seed, "First follow-up", "Revised follow-up", 1)
			response = call("/v1/responses", "sitecyberkey", continuation)
			require.Equal(t, http.StatusForbidden, response.Code, response.Body.String())
			assert.Equal(t, service.CyberSessionBlocked, gjson.Get(response.Body.String(), "error.code").Str)
			assert.Equal(t, useDisk, storedOnDisk)
			assert.Equal(t, before+1, forwarded.Load(), "an exact saved history prefix stops the next relay")
		}
	})
}

func setupRelayRouterTestDB(t *testing.T) {
	t.Helper()

	gin.SetMode(gin.TestMode)
	originalIsMasterNode := common.IsMasterNode
	originalRedisEnabled := common.RedisEnabled
	originalSQLitePath := common.SQLitePath
	originalMainDatabaseType := common.MainDatabaseType()
	originalLogDatabaseType := common.LogDatabaseType()
	originalSQLDSN, hadSQLDSN := os.LookupEnv("SQL_DSN")

	common.IsMasterNode = false
	common.RedisEnabled = false
	common.SQLitePath = fmt.Sprintf("file:%s?mode=memory&cache=shared", strings.ReplaceAll(t.Name(), "/", "_"))
	common.SetDatabaseTypes(common.DatabaseTypeSQLite, common.DatabaseTypeSQLite)
	require.NoError(t, os.Setenv("SQL_DSN", "local"))
	require.NoError(t, model.InitDB())
	model.LOG_DB = model.DB
	require.NoError(t, model.DB.AutoMigrate(&model.User{}, &model.Token{}, &model.Ability{}))

	t.Cleanup(func() {
		if sqlDB, err := model.DB.DB(); err == nil {
			_ = sqlDB.Close()
		}
		common.IsMasterNode = originalIsMasterNode
		common.RedisEnabled = originalRedisEnabled
		common.SQLitePath = originalSQLitePath
		common.SetDatabaseTypes(originalMainDatabaseType, originalLogDatabaseType)
		if hadSQLDSN {
			require.NoError(t, os.Setenv("SQL_DSN", originalSQLDSN))
		} else {
			require.NoError(t, os.Unsetenv("SQL_DSN"))
		}
	})
}
