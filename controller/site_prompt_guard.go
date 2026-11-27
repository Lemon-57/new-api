package controller

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/middleware"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/pkg/jsplugin"
	"github.com/QuantumNous/new-api/service"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func sitePromptGuardConfigSession(console *gin.Context) bool {
	console.Header("Cache-Control", "no-store")
	if _, ok := middleware.GetSessionAuthIdentity(console); !ok || console.GetInt("role") != common.RoleRootUser {
		common.ApiErrorStatus(console, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
		return false
	}
	return true
}

func GetSitePromptGuardConfig(console *gin.Context) {
	if !sitePromptGuardConfigSession(console) {
		return
	}
	snapshot, err := model.ReadSitePromptGuardConfigSnapshot(console.Request.Context())
	if err != nil && !errors.Is(err, model.ErrInvalidSitePromptGuard) {
		common.ApiErrorStatus(console, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	writeSitePromptGuardConfig(console, snapshot)
}

func UpdateSitePromptGuardConfig(console *gin.Context) {
	if !sitePromptGuardConfigSession(console) {
		return
	}
	console.Request.Body = http.MaxBytesReader(console.Writer, console.Request.Body, 2*model.MaxSitePromptGuardBytes)
	var request struct {
		service.SitePromptGuardUpdate
		ConfirmBlocking bool `json:"confirm_prompt_guard_blocking"`
	}
	if err := common.DecodeJsonBody(console.Request.Body, &request); err != nil {
		common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	operation, err := request.Verification()
	var policy model.SitePromptGuardPolicy
	if err != nil || common.UnmarshalJsonStr(request.PolicyJSON, &policy) != nil {
		common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	if _, err := policy.Instance(); err != nil {
		common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	ctx := console.Request.Context()
	snapshot, err := model.ReadSitePromptGuardConfigSnapshot(ctx)
	if err != nil && !errors.Is(err, model.ErrInvalidSitePromptGuard) {
		common.ApiErrorStatus(console, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	if snapshot.Version != request.ExpectedVersion {
		common.ApiErrorStatus(console, http.StatusConflict, common.NewMessage("Request processing changed. Reload before saving again."))
		return
	}
	policy, err = service.NormalizeSitePromptGuard(policy, snapshot)
	if err != nil {
		message := "Invalid parameters"
		if errors.Is(err, service.ErrSitePromptGuardInsecureEndpoint) {
			message = err.Error()
		}
		common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage(message))
		return
	}
	mode := gjson.GetBytes(policy.Config, "promptGuardMode").Str
	if mode == "blocking" && !request.ConfirmBlocking {
		common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Confirm before enabling synchronous Prompt Guard."))
		return
	}
	proof := middleware.RequireSecurityProof(console, operation)
	if proof == nil {
		return
	}
	version, err := model.SaveSitePromptGuard(ctx, snapshot.Version, policy)
	if errors.Is(err, model.ErrRequestPluginConfigConflict) {
		common.ApiErrorStatus(console, http.StatusConflict, common.NewMessage("Request processing changed. Reload before saving again."))
		return
	}
	if err != nil {
		common.ApiErrorStatus(console, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	snapshot.Version, snapshot.SitePromptGuard = version, &policy
	recordManageAudit(console, "request_plugin.site_prompt_guard_updated", map[string]any{"config_version": version, "mode": mode, "all_groups": policy.AllGroups,
		"group_count": len(policy.Groups), "endpoint_count": len(gjson.GetBytes(policy.Config, "promptGuardEndpoints").Array()), "verification_method": proof.Method})
	writeSitePromptGuardConfig(console, snapshot)
}

func writeSitePromptGuardConfig(console *gin.Context, snapshot model.RequestPluginConfigSnapshot) {
	configured := snapshot.SitePromptGuardConfigured()
	policy := model.SitePromptGuardPolicy{AllGroups: !configured, Groups: []string{}, Config: json.RawMessage(`{"promptGuardMode":"off","promptGuardWorkers":4,"promptGuardQueueLimit":32768,"promptGuardEndpoints":[],"promptGuardCategories":[]}`)}
	if snapshot.SitePromptGuard != nil {
		policy = *snapshot.SitePromptGuard
	}
	view, err := service.PromptGuardConfigForConsole(policy.Config)
	if err == nil && !gjson.GetBytes(view, "auditStoreExcerpt").Exists() {
		value := "true"
		if configured {
			value = "false"
		}
		view, err = sjson.SetRawBytes(view, "auditStoreExcerpt", []byte(value))
	}
	if err != nil {
		common.ApiErrorStatus(console, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	policy.Config = view
	fields := map[string]json.RawMessage{}
	for _, meta := range jsplugin.DefaultRegistry.Snapshot().Factory {
		if meta.Key != "content-moderation" {
			continue
		}
		gjson.GetBytes(meta.ConfigSchemaJSON(), "properties").ForEach(func(key, value gjson.Result) bool {
			if strings.HasPrefix(key.Str, "promptGuard") || key.Str == "auditStoreExcerpt" {
				fields[key.Str] = json.RawMessage(value.Raw)
			}
			return true
		})
		break
	}
	data := gin.H{"instance_id": model.SitePromptGuardInstanceID, "config_version": snapshot.Version, "policy": policy,
		"configured": configured, "risk_control_enabled": snapshot.RiskControlEnabled, "schema": gin.H{"type": "object", "properties": fields}}
	if configured && snapshot.SitePromptGuard == nil {
		data["policy_load_error"] = "invalid_site_prompt_guard"
	}
	common.ApiSuccess(console, data)
}
