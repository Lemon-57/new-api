package controller

import (
	"errors"
	"net/http"
	"slices"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/middleware"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
	"github.com/gin-gonic/gin"
)

func moderationKeyManagerSession(console *gin.Context) bool {
	console.Header("Cache-Control", "no-store")
	if _, ok := middleware.GetSessionAuthIdentity(console); !ok || console.GetInt("role") != common.RoleRootUser {
		common.ApiErrorStatus(console, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
		return false
	}
	return true
}

func GetModerationProviderKeys(console *gin.Context) {
	if !moderationKeyManagerSession(console) {
		return
	}
	instanceID := console.Query("instance_id")
	if instanceID == "" || len(instanceID) > 128 {
		common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	snapshot, err := model.ReadContentModerationConfigSnapshot(console.Request.Context())
	if err != nil {
		common.ApiErrorStatus(console, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	for _, instance := range snapshot.Instances {
		if instance.ID == instanceID && instance.Plugin == "content-moderation" {
			common.ApiSuccess(console, gin.H{"config_version": snapshot.Version, "engines": service.ModerationProviderKeyDirectory(instance.Config, instance.ID)})
			return
		}
	}
	common.ApiErrorStatus(console, http.StatusNotFound, common.NewMessage("Moderation instance not found."))
}

func UpdateModerationProviderKeys(console *gin.Context) {
	if !moderationKeyManagerSession(console) {
		return
	}
	console.Request.Body = http.MaxBytesReader(console.Writer, console.Request.Body, 220<<10)
	var request service.ModerationProviderKeyUpdate
	if err := common.DecodeJsonBody(console.Request.Body, &request); err != nil {
		common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	operation, err := request.Verification()
	if err != nil {
		common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	ctx := console.Request.Context()
	snapshot, err := model.ReadContentModerationConfigSnapshot(ctx)
	if err != nil {
		common.ApiErrorStatus(console, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	if snapshot.Version != request.ExpectedVersion {
		common.ApiErrorStatus(console, http.StatusConflict, common.NewMessage("Request processing changed. Reload before saving again."))
		return
	}
	index := slices.IndexFunc(snapshot.Instances, func(instance request_plugin_setting.Instance) bool {
		return instance.ID == request.InstanceID && instance.Plugin == "content-moderation"
	})
	if index < 0 {
		common.ApiErrorStatus(console, http.StatusNotFound, common.NewMessage("Moderation instance not found."))
		return
	}
	proof := middleware.RequireSecurityProof(console, operation)
	if proof == nil {
		return
	}
	instance := &snapshot.Instances[index]
	instance.Config, err = service.UpdateModerationProviderKeyConfig(instance.Config, request)
	if errors.Is(err, service.ErrModerationKeySelectionChanged) {
		common.ApiErrorStatus(console, http.StatusConflict, common.NewMessage("Request processing changed. Reload before saving again."))
		return
	}
	if err != nil {
		common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Unable to update moderation keys."))
		return
	}
	encoded, err := common.Marshal(snapshot.Instances)
	if err != nil || len(encoded) > maxRequestPluginOptionBytes {
		common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Request plugin settings must not exceed {{max}} bytes", map[string]any{"max": maxRequestPluginOptionBytes}))
		return
	}
	version, err := model.SaveRequestPluginConfig(ctx, snapshot.Version, string(encoded))
	if errors.Is(err, model.ErrRequestPluginConfigConflict) {
		common.ApiErrorStatus(console, http.StatusConflict, common.NewMessage("Request processing changed. Reload before saving again."))
		return
	}
	if err != nil {
		common.ApiErrorStatus(console, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	engines := service.ModerationProviderKeyDirectory(instance.Config, instance.ID)
	recordManageAudit(console, "request_plugin.moderation_provider_keys_updated", map[string]any{
		"instance_id": instance.ID, "engine": request.Engine, "mode": request.Mode, "key_count": len(engines[request.Engine].Keys),
		"config_version": version, "verification_method": proof.Method,
	})
	common.ApiSuccess(console, gin.H{"config_version": version, "engines": engines})
}
