package controller

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/middleware"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/pkg/jsplugin"
	"github.com/QuantumNous/new-api/relay/helper"
	"github.com/QuantumNous/new-api/relay/requestplugin"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"

	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
	"gorm.io/gorm"
)

// maxRequestPluginOptionBytes bounds the stored instance list. It fits a
// full keyword list, and stays under MySQL's default max_allowed_packet of
// 4 MiB.
const maxRequestPluginOptionBytes = 3 << 20

// Bounds of an instance's models.
const (
	maxRequestPluginModels     = 100
	maxRequestPluginModelRunes = 128
)

// maxRequestPluginDryRunReplyBytes bounds the sample answer of a dry run.
const maxRequestPluginDryRunReplyBytes = 16 << 10

type requestPluginInstancesRequest struct {
	Instances                  []request_plugin_setting.Instance `json:"instances"`
	ExpectedVersion            int64                             `json:"expected_config_version"`
	ConfirmPromptGuardBlocking bool                              `json:"confirm_prompt_guard_blocking"`
}

func GetRequestPluginInstances(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	// Binding an instance to a channel needs no config, and a config may
	// hold the key of a service the root user set up.
	if c.GetInt("role") < common.RoleRootUser {
		instances := request_plugin_setting.GetInstances()
		bindable := make([]request_plugin_setting.Instance, len(instances))
		for i, instance := range instances {
			instance.Config = nil
			bindable[i] = instance
		}
		common.ApiSuccess(c, gin.H{"instances": bindable})
		return
	}
	snapshot, err := model.ReadContentModerationConfigSnapshot(c.Request.Context())
	if err != nil {
		common.ApiErrorStatus(c, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	writeRequestPluginConfig(c, snapshot)
}

// UpdateRequestPluginInstances replaces the instance list whole, in the order
// given. Each config is saved as the plugin validated it, with its defaults.
func UpdateRequestPluginInstances(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var request requestPluginInstancesRequest
	if err := common.DecodeJson(c.Request.Body, &request); err != nil || request.Instances == nil || request.ExpectedVersion < 1 {
		common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	snapshot, err := model.ReadContentModerationConfigSnapshot(c.Request.Context())
	if err != nil {
		common.ApiErrorStatus(c, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	if snapshot.Version != request.ExpectedVersion {
		common.ApiErrorStatus(c, http.StatusConflict, common.NewMessage("Request processing changed. Reload before saving again."), gin.H{"code": "prompt_audit_config_conflict"})
		return
	}
	previous := snapshot.Instances
	instances, err := normalizeRequestPluginInstances(request.Instances, previous, true)
	if err != nil {
		common.ApiErrorStatus(c, http.StatusBadRequest, err)
		return
	}
	activatesBlocking := false
	for _, instance := range instances {
		if snapshot.SitePromptGuardConfigured() || !hasBlockingPromptGuard(instance) {
			continue
		}
		alreadyBlocking := slices.ContainsFunc(previous, func(saved request_plugin_setting.Instance) bool {
			return saved.ID == instance.ID && hasBlockingPromptGuard(saved)
		})
		if !alreadyBlocking {
			activatesBlocking = true
			break
		}
	}
	if activatesBlocking && !request.ConfirmPromptGuardBlocking {
		common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Confirm before enabling synchronous Prompt Guard."), gin.H{"code": "prompt_audit_blocking_confirmation_required"})
		return
	}
	for index, instance := range instances {
		if instance.Plugin != "content-moderation" {
			continue
		}
		if service.ModerationProxyReferences(instance.Config) != ([2]string{}) {
			if _, ok := middleware.GetSessionAuthIdentity(c); !ok || c.GetInt("role") != common.RoleRootUser {
				common.ApiErrorStatus(c, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
				return
			}
			instance.Config, err = service.BindSavedModerationProxies(instance.Config, snapshot.Proxies)
			if err != nil {
				common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Saved audit proxy unavailable"))
				return
			}
		}
		var saved json.RawMessage
		for _, candidate := range previous {
			if candidate.ID == instance.ID && candidate.Plugin == instance.Plugin {
				saved = candidate.Config
				break
			}
		}
		if service.HasDraftModerationKeys(instance.Config) {
			if _, ok := middleware.GetSessionAuthIdentity(c); !ok || c.GetInt("role") != common.RoleRootUser {
				common.ApiErrorStatus(c, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
				return
			}
		}
		instance.Config, err = service.PreserveModerationProviderKeys(instance.Config, saved, false)
		if err != nil {
			message := "Invalid parameters"
			switch {
			case errors.Is(err, service.ErrModerationKeysManagedSeparately):
				message = "Change saved moderation keys in key management."
			case errors.Is(err, service.ErrModerationKeyDestinationChanged):
				message = "Clear saved moderation keys before changing their destination."
			}
			common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage(message))
			return
		}
		instances[index].Config, err = service.ProtectPromptGuardKeys(instance.Config, saved, instance.ID, true)
		if err != nil {
			common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
			return
		}
	}
	encoded, err := common.Marshal(instances)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	if len(encoded) > maxRequestPluginOptionBytes {
		common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Request plugin settings must not exceed {{max}} bytes", map[string]any{"max": maxRequestPluginOptionBytes}))
		return
	}
	version, err := model.SaveRequestPluginConfig(c.Request.Context(), request.ExpectedVersion, string(encoded))
	if errors.Is(err, model.ErrRequestPluginConfigConflict) {
		common.ApiErrorStatus(c, http.StatusConflict, common.NewMessage("Request processing changed. Reload before saving again."), gin.H{"code": "prompt_audit_config_conflict"})
		return
	}
	if err != nil {
		common.ApiErrorStatus(c, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	recordManageAudit(c, "request_plugin.config_updated", map[string]any{"config_version": version, "instance_count": len(instances), "prompt_guard_blocking_activated": activatesBlocking})
	snapshot.Instances, snapshot.Version = instances, version
	writeRequestPluginConfig(c, snapshot)
}

func UpdateModerationRiskControl(console *gin.Context) {
	console.Header("Cache-Control", "no-store")
	if _, ok := middleware.GetSessionAuthIdentity(console); !ok || console.GetInt("role") != common.RoleRootUser {
		common.ApiErrorStatus(console, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
		return
	}
	console.Request.Body = http.MaxBytesReader(console.Writer, console.Request.Body, 2048)
	var request struct {
		Enabled                    *bool `json:"risk_control_enabled"`
		ExpectedVersion            int64 `json:"expected_config_version"`
		ConfirmPromptGuardBlocking bool  `json:"confirm_prompt_guard_blocking"`
	}
	if err := common.DecodeJsonBody(console.Request.Body, &request); err != nil || request.Enabled == nil || request.ExpectedVersion < 1 {
		common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	enabled := *request.Enabled
	ctx := console.Request.Context()
	if enabled && !request.ConfirmPromptGuardBlocking {
		snapshot, err := model.ReadRequestPluginConfigSnapshot(ctx)
		if err != nil {
			common.ApiErrorStatus(console, http.StatusInternalServerError, common.NewMessage("Please try again later."))
			return
		}
		if snapshot.Version != request.ExpectedVersion {
			common.ApiErrorStatus(console, http.StatusConflict, common.NewMessage("Request processing changed. Reload before saving again."), gin.H{"code": "prompt_audit_config_conflict"})
			return
		}
		blocking := false
		if snapshot.SitePromptGuard != nil {
			blocking = gjson.GetBytes(snapshot.SitePromptGuard.Config, "promptGuardMode").Str == "blocking"
		} else {
			blocking = slices.ContainsFunc(snapshot.Instances, hasBlockingPromptGuard)
		}
		if !snapshot.RiskControlEnabled && blocking {
			common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Confirm before enabling synchronous Prompt Guard."), gin.H{"code": "prompt_audit_blocking_confirmation_required"})
			return
		}
	}
	version, err := model.SaveModerationRiskControl(ctx, request.ExpectedVersion, enabled)
	if errors.Is(err, model.ErrRequestPluginConfigConflict) {
		common.ApiErrorStatus(console, http.StatusConflict, common.NewMessage("Request processing changed. Reload before saving again."), gin.H{"code": "prompt_audit_config_conflict"})
		return
	}
	if err != nil {
		common.ApiErrorStatus(console, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	data := gin.H{"config_version": version, "risk_control_enabled": enabled}
	recordManageAudit(console, "request_plugin.risk_control_updated", data)
	common.ApiSuccess(console, data)
}

func hasBlockingPromptGuard(instance request_plugin_setting.Instance) bool {
	return instance.Enabled && instance.Plugin == "content-moderation" && gjson.GetBytes(instance.Config, "promptGuardMode").Str == "blocking"
}

func GetCyberSessionPolicy(console *gin.Context) {
	console.Header("Cache-Control", "no-store")
	if _, ok := middleware.GetSessionAuthIdentity(console); !ok || console.GetInt("role") != common.RoleRootUser {
		common.ApiErrorStatus(console, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
		return
	}
	snapshot, err := model.ReadContentModerationConfigSnapshot(console.Request.Context())
	if err != nil {
		common.ApiErrorStatus(console, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	policy := model.CyberSessionPolicy{TTLSeconds: model.DefaultCyberSessionTTLSeconds}
	legacy := false
	if snapshot.CyberSession != nil {
		policy = *snapshot.CyberSession
	} else {
		legacy = slices.ContainsFunc(snapshot.Instances, func(instance request_plugin_setting.Instance) bool {
			if !instance.Enabled || instance.Plugin != "content-moderation" {
				return false
			}
			config := gjson.ParseBytes(instance.Config)
			return config.Get("auditCyberSessionBlock").Bool() && config.Get("auditCyberPolicy").Type != gjson.False
		})
	}
	common.ApiSuccess(console, gin.H{"config_version": snapshot.Version, "enabled": policy.Enabled, "ttl_seconds": policy.TTLSeconds,
		"max_ttl_seconds": model.MaxCyberSessionTTLSeconds, "legacy_instance_settings": legacy,
		"cache_configured": common.ModerationRedisClient() != nil && len(common.CryptoSecret) >= 16})
}

func UpdateCyberSessionPolicy(console *gin.Context) {
	console.Header("Cache-Control", "no-store")
	if _, ok := middleware.GetSessionAuthIdentity(console); !ok || console.GetInt("role") != common.RoleRootUser {
		common.ApiErrorStatus(console, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
		return
	}
	console.Request.Body = http.MaxBytesReader(console.Writer, console.Request.Body, 1024)
	var request service.CyberSessionPolicyContext
	if err := common.DecodeJsonBody(console.Request.Body, &request); err != nil {
		common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	policy, valid := request.Policy()
	if !valid {
		common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	ctx := console.Request.Context()
	current, err := model.ReadRequestPluginConfigVersion(ctx)
	if err != nil {
		common.ApiErrorStatus(console, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	if current != request.ExpectedVersion {
		common.ApiErrorStatus(console, http.StatusConflict, common.NewMessage("Request processing changed. Reload before saving again."), gin.H{"code": "prompt_audit_config_conflict"})
		return
	}
	payload, err := common.Marshal(request)
	if err != nil {
		common.ApiErrorStatus(console, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	proof := middleware.RequireSecurityProof(console, service.VerificationOperation{Scope: service.VerificationScopeCyberSessionPolicy, Context: payload})
	if proof == nil {
		return
	}
	version, err := model.SaveCyberSessionPolicy(ctx, request.ExpectedVersion, policy)
	if errors.Is(err, model.ErrRequestPluginConfigConflict) {
		common.ApiErrorStatus(console, http.StatusConflict, common.NewMessage("Request processing changed. Reload before saving again."), gin.H{"code": "prompt_audit_config_conflict"})
		return
	}
	if err != nil {
		common.ApiErrorStatus(console, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	recordManageAudit(console, "request_plugin.cyber_session_policy_updated", map[string]any{"config_version": version, "enabled": policy.Enabled, "ttl_seconds": policy.TTLSeconds, "verification_method": proof.Method})
	common.ApiSuccess(console, gin.H{"config_version": version, "enabled": policy.Enabled, "ttl_seconds": policy.TTLSeconds})
}

func ListModerationAllowlist(console *gin.Context) {
	console.Header("Cache-Control", "no-store")
	if _, ok := middleware.GetSessionAuthIdentity(console); !ok || console.GetInt("role") != common.RoleRootUser {
		common.ApiErrorStatus(console, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
		return
	}
	ctx := console.Request.Context()
	snapshot, err := model.ReadContentModerationConfigSnapshot(ctx)
	if err != nil {
		common.ApiErrorStatus(console, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	type userLabel struct {
		ID       int    `json:"id"`
		Username string `json:"username"`
		Email    string `json:"email"`
	}
	users := make([]userLabel, 0, len(snapshot.LogOnlyUserIDs))
	for ids := range slices.Chunk(snapshot.LogOnlyUserIDs, 400) {
		var batch []userLabel
		if err := model.DB.WithContext(ctx).Model(&model.User{}).Select("id", "username", "email").Where("id IN ?", ids).Find(&batch).Error; err != nil {
			common.ApiErrorStatus(console, http.StatusInternalServerError, common.NewMessage("Please try again later."))
			return
		}
		users = append(users, batch...)
	}
	common.ApiSuccess(console, gin.H{"config_version": snapshot.Version, "risk_control_log_only_user_ids": snapshot.LogOnlyUserIDs, "users": users})
}

func UpdateModerationAllowlist(console *gin.Context) {
	console.Header("Cache-Control", "no-store")
	if _, ok := middleware.GetSessionAuthIdentity(console); !ok || console.GetInt("role") != common.RoleRootUser {
		common.ApiErrorStatus(console, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
		return
	}
	console.Request.Body = http.MaxBytesReader(console.Writer, console.Request.Body, model.MaxModerationLogOnlyUsersBytes+1024)
	var request service.ModerationAllowlistContext
	if err := common.DecodeJsonBody(console.Request.Body, &request); err != nil || request.ExpectedVersion < 1 || request.ExpectedVersion > 1<<53-1 {
		common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	ids, err := model.NormalizeModerationLogOnlyUsers(request.UserIDs)
	if err != nil {
		common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	ctx := console.Request.Context()
	current, err := model.ReadRequestPluginConfigVersion(ctx)
	if err != nil {
		common.ApiErrorStatus(console, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	if current != request.ExpectedVersion {
		common.ApiErrorStatus(console, http.StatusConflict, common.NewMessage("Request processing changed. Reload before saving again."), gin.H{"code": "prompt_audit_config_conflict"})
		return
	}
	request.UserIDs = ids
	payload, err := common.Marshal(request)
	if err != nil {
		common.ApiErrorStatus(console, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	proof := middleware.RequireSecurityProof(console, service.VerificationOperation{Scope: service.VerificationScopeModerationAllowlist, Context: payload})
	if proof == nil {
		return
	}
	version, err := model.SaveModerationLogOnlyUsers(ctx, request.ExpectedVersion, ids)
	if errors.Is(err, model.ErrRequestPluginConfigConflict) {
		common.ApiErrorStatus(console, http.StatusConflict, common.NewMessage("Request processing changed. Reload before saving again."), gin.H{"code": "prompt_audit_config_conflict"})
		return
	}
	if err != nil {
		common.ApiErrorStatus(console, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	recordManageAudit(console, "request_plugin.moderation_allowlist_updated", map[string]any{"config_version": version, "user_count": len(ids), "verification_method": proof.Method})
	common.ApiSuccess(console, gin.H{"config_version": version, "risk_control_log_only_user_ids": ids})
}

func writeRequestPluginConfig(c *gin.Context, snapshot model.RequestPluginConfigSnapshot) {
	instances := snapshot.Instances
	if instances == nil {
		instances = []request_plugin_setting.Instance{}
	}
	moderation, available := jsplugin.DefaultRegistry.GetIgnoringMasterSwitch("content-moderation")
	for index, instance := range instances {
		if instance.Plugin != "content-moderation" {
			continue
		}
		view, err := service.PromptGuardConfigForConsole(instance.Config)
		if err == nil {
			view, err = service.ModerationConfigWithoutProviderKeys(view)
		}
		if err == nil && available {
			view, err = preserveSavedModerationAuditOptions(moderation, view, instance.Config)
		}
		if err == nil && available {
			fields := gjson.GetBytes(moderation.Meta.ConfigSchemaJSON(), "properties")
			view, err = service.PreserveModerationAnonymousEndpoint(view, instance.Config, fields)
		}
		if err != nil {
			common.ApiErrorStatus(c, http.StatusInternalServerError, common.NewMessage("Please try again later."))
			return
		}
		instances[index].Config = view
	}
	data := gin.H{"instances": instances, "config_version": snapshot.Version, "risk_control_enabled": snapshot.RiskControlEnabled}
	if snapshot.SitePromptGuardConfigured() {
		data["site_prompt_guard_configured"] = true
	}
	common.ApiSuccess(c, data)
}

func preserveSavedModerationAuditOptions(plugin *jsplugin.LoadedPlugin, draft, saved json.RawMessage) (json.RawMessage, error) {
	view := gjson.ParseBytes(draft)
	if !view.IsObject() {
		return draft, nil
	}
	fields := gjson.GetBytes(plugin.Meta.ConfigSchemaJSON(), "properties")
	previous := gjson.ParseBytes(saved)
	for _, field := range []string{"auditEmailOnBan", "auditStoreExcerpt"} {
		if view.Get(field).Exists() || fields.Get(field+".type").Str != "boolean" {
			continue
		}
		value := "false"
		if previous.Get(field).Type == gjson.True {
			value = "true"
		}
		var err error
		draft, err = sjson.SetRawBytes(draft, field, []byte(value))
		if err != nil {
			return nil, err
		}
	}
	return draft, nil
}

// normalizeRequestPluginInstances checks an instance list and returns it as
// it is saved: ids filled in, names trimmed and configs validated. An enabled
// instance needs an available plugin; a disabled one may keep a plugin that
// was removed or switched off, so the rest of the list can still be saved.
func normalizeRequestPluginInstances(instances, previous []request_plugin_setting.Instance, saving bool) ([]request_plugin_setting.Instance, error) {
	normalized := make([]request_plugin_setting.Instance, 0, len(instances))
	ids := make(map[string]bool, len(instances))
	savedScopes := map[string]*request_plugin_setting.Scope{}
	for _, saved := range request_plugin_setting.GetInstances() {
		if saved.PluginScope != nil {
			savedScopes[saved.ID] = saved.PluginScope
		}
	}
	for _, instance := range instances {
		if instance.ID != "" {
			if instance.ID == model.SitePromptGuardInstanceID {
				return nil, common.NewMessage("Invalid parameters")
			}
			if ids[instance.ID] {
				return nil, common.NewMessage("Request plugin instance id {{id}} is used more than once", map[string]any{"id": instance.ID})
			}
			ids[instance.ID] = true
		}
	}
	for _, instance := range instances {
		instance.Name = strings.TrimSpace(instance.Name)
		if instance.Name == "" || utf8.RuneCountInString(instance.Name) > 64 {
			return nil, common.NewMessage("Request plugin instance names must be 1 to 64 characters")
		}
		creating := saving && instance.ID == ""
		if instance.ID == "" {
			for instance.ID == "" || ids[instance.ID] {
				instance.ID = "rp_" + strings.ToLower(rand.Text()[:8])
			}
			ids[instance.ID] = true
		}
		if instance.Groups == nil {
			instance.Groups = []string{}
		}
		for _, group := range instance.Groups {
			if strings.TrimSpace(group) == "" {
				return nil, common.NewMessage("Request plugin instance {{name}} has an empty group", map[string]any{"name": instance.Name})
			}
		}
		models := make([]string, 0, len(instance.Models))
		for _, name := range instance.Models {
			name = strings.TrimSpace(name)
			if name == "" {
				return nil, common.NewMessage("Request plugin instance {{name}} has an empty model name", map[string]any{"name": instance.Name})
			}
			if utf8.RuneCountInString(name) > maxRequestPluginModelRunes {
				return nil, common.NewMessage("Request plugin instance {{name}} has a model name longer than {{max}} characters", map[string]any{"name": instance.Name, "max": maxRequestPluginModelRunes})
			}
			if !slices.Contains(models, name) {
				models = append(models, name)
			}
		}
		if len(models) > maxRequestPluginModels {
			return nil, common.NewMessage("Request plugin instance {{name}} lists more than {{max}} models", map[string]any{"name": instance.Name, "max": maxRequestPluginModels})
		}
		instance.Models = models
		if len(instance.Config) == 0 || string(instance.Config) == "null" {
			instance.Config = json.RawMessage("{}")
		}
		// Request processing does not follow the plugin master switch.
		plugin, ok := jsplugin.DefaultRegistry.GetIgnoringMasterSwitch(instance.Plugin)
		if ok && !plugin.Meta.HasTransformPart() {
			return nil, common.NewMessage("Plugin {{plugin}} has no request processing hooks", map[string]any{"plugin": instance.Plugin})
		}
		if instance.PluginScope != nil {
			// The confirmed scope is the plugin's current one, sent back as
			// the administrator saw it. A saved instance may keep the scope
			// it confirmed before, so other edits of the list still save.
			var declared *jsplugin.TransformScope
			if ok {
				declared = plugin.Meta.Scope
			}
			saved := savedScopes[instance.ID]
			confirmsDeclared := declared != nil && instance.PluginScope.Equal(declared.Models, declared.ChannelTypes)
			keepsSaved := saved != nil && saved.Equal(instance.PluginScope.Models, instance.PluginScope.ChannelTypes)
			if !confirmsDeclared && !keepsSaved {
				return nil, common.NewMessage("Plugin {{plugin}} changed where it runs; review it again before saving", map[string]any{"plugin": instance.Plugin})
			}
			instance.Global, instance.Groups, instance.Models = false, []string{}, []string{}
			instance.PluginScope = instance.PluginScope.Clone()
		}
		if !ok {
			if instance.Enabled {
				return nil, common.NewMessage("Plugin {{plugin}} is not installed or is turned off", map[string]any{"plugin": instance.Plugin})
			}
			normalized = append(normalized, instance)
			continue
		}
		if instance.Plugin == "content-moderation" {
			saved := slices.IndexFunc(previous, func(candidate request_plugin_setting.Instance) bool {
				return candidate.ID == instance.ID && candidate.Plugin == instance.Plugin
			})
			if saved >= 0 {
				var err error
				instance.Config, err = preserveSavedModerationAuditOptions(plugin, instance.Config, previous[saved].Config)
				if err != nil {
					return nil, common.NewMessage("Invalid parameters")
				}
			}
			fields := gjson.GetBytes(plugin.Meta.ConfigSchemaJSON(), "properties")
			var stored json.RawMessage
			if saved >= 0 && saving {
				stored = previous[saved].Config
			}
			var err error
			instance.Config, err = service.PreserveModerationAnonymousEndpoint(instance.Config, stored, fields)
			if err != nil {
				return nil, common.NewMessage("Invalid parameters")
			}
			if fields.Get("auditAutoBanEnabled.type").Str == "boolean" && fields.Get("auditBanThreshold.type").Str == "integer" {
				if saved >= 0 {
					stored = previous[saved].Config
				}
				instance.Config, err = service.FillModerationSuspensionSettings(instance.Config, stored, creating)
				if err != nil {
					return nil, common.NewMessage("Invalid parameters")
				}
			}
		}
		config, err := plugin.ValidateConfig(instance.Config)
		if err != nil {
			return nil, common.NewMessage("Request plugin instance {{name}} has an invalid config: {{error}}", map[string]any{"name": instance.Name, "error": err.Error()})
		}
		if instance.Plugin == "content-moderation" {
			if service.HasManagedModerationKeys(instance.Config) {
				return nil, common.NewMessage("Invalid parameters")
			}
			fields := gjson.GetBytes(plugin.Meta.ConfigSchemaJSON(), "properties")
			if fields.Get("auditAutoBanEnabled.type").Str == "boolean" && fields.Get("auditBanThreshold.type").Str == "integer" && fields.Get("auditBanHits.type").Str == "integer" {
				config, err = service.NormalizeModerationSuspensionConfig(config)
				if err != nil {
					return nil, common.NewMessage("Invalid parameters")
				}
			}
		}
		instance.Config = config
		normalized = append(normalized, instance)
	}
	return normalized, nil
}

type requestPluginDryRunRequest struct {
	Format    string          `json:"format"`
	Path      string          `json:"path"`
	Model     string          `json:"model"`
	Group     string          `json:"group"`
	ChannelID int             `json:"channel_id"`
	Body      json.RawMessage `json:"body"`
	// Reply is an answer text to run the reply checks on.
	Reply *string `json:"reply"`
	// Instance is an unsaved instance to run alone instead of the saved ones.
	Instance *request_plugin_setting.Instance `json:"instance"`
}

// DryRunRequestPlugins runs the saved instances on a request body as a relay
// request would, with a channel's bindings, without sending or charging it.
// Given an unsaved instance, it runs that one alone, as the editor tries it.
func DryRunRequestPlugins(c *gin.Context) {
	var request requestPluginDryRunRequest
	if err := common.DecodeJson(c.Request.Body, &request); err != nil {
		common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	var body map[string]any
	if request.Format == "" || request.Model == "" || common.Unmarshal(request.Body, &body) != nil || body == nil {
		common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("A dry run needs a format, a model and a JSON object body"))
		return
	}
	if request.Reply != nil && len(*request.Reply) > maxRequestPluginDryRunReplyBytes {
		common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("A dry run reply must not exceed {{max}} bytes", map[string]any{"max": maxRequestPluginDryRunReplyBytes}))
		return
	}
	if request.Instance == nil {
		site, _ := model.ActiveSitePromptGuard()
		if _, ok := middleware.GetSessionAuthIdentity(c); !ok && (site.Enabled || slices.ContainsFunc(request_plugin_setting.GetInstances(), func(instance request_plugin_setting.Instance) bool {
			return instance.Enabled && instance.Plugin == "content-moderation" && (service.HasManagedModerationKeys(instance.Config) || service.HasDraftModerationKeys(instance.Config))
		})) {
			common.ApiErrorStatus(c, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
			return
		}
	}
	input := requestplugin.DryRunInput{
		Format:         request.Format,
		Path:           request.Path,
		Model:          request.Model,
		Group:          request.Group,
		Body:           request.Body,
		ModifierEffort: helper.ModelModifierEffort(request.Model),
		User:           jsplugin.TransformUser{ID: c.GetInt("id"), Username: c.GetString("username")},
		Reply:          request.Reply,
	}
	if request.Instance != nil {
		instance := *request.Instance
		instance.Enabled = true
		if strings.TrimSpace(instance.Name) == "" {
			instance.Name = instance.Plugin
		}
		previous := request_plugin_setting.GetInstances()
		normalized, err := normalizeRequestPluginInstances([]request_plugin_setting.Instance{instance}, previous, false)
		if err != nil {
			common.ApiErrorStatus(c, http.StatusBadRequest, err)
			return
		}
		if instance.Plugin == "content-moderation" {
			if service.ModerationProxyReferences(normalized[0].Config) != ([2]string{}) {
				if _, ok := middleware.GetSessionAuthIdentity(c); !ok || c.GetInt("role") != common.RoleRootUser {
					common.ApiErrorStatus(c, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
					return
				}
			}
			var saved json.RawMessage
			for _, candidate := range previous {
				if candidate.ID == instance.ID && candidate.Plugin == instance.Plugin {
					saved = candidate.Config
					break
				}
			}
			if service.HasManagedModerationKeys(saved) || service.HasDraftModerationKeys(saved) {
				if _, ok := middleware.GetSessionAuthIdentity(c); !ok || c.GetInt("role") != common.RoleRootUser {
					common.ApiErrorStatus(c, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
					return
				}
			}
			normalized[0].Config, err = service.PreserveModerationProviderKeys(normalized[0].Config, saved, true)
			if err != nil {
				common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
				return
			}
			normalized[0].Config, err = service.ProtectPromptGuardKeys(normalized[0].Config, saved, normalized[0].ID, false)
			if err != nil {
				common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
				return
			}
		}
		input.Instance = &normalized[0]
	}
	if request.ChannelID > 0 {
		channel, err := model.GetChannelById(request.ChannelID, false)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Channel does not exist"))
			return
		}
		if err != nil {
			common.ApiError(c, err)
			return
		}
		input.Channel = &jsplugin.TransformChannel{ID: channel.Id, Type: channel.Type}
		input.Bound = channel.GetSetting().RequestPlugins
	}
	common.ApiSuccess(c, requestplugin.DryRun(c.Request.Context(), input))
}
