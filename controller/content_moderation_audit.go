package controller

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/logger"
	"github.com/QuantumNous/new-api/middleware"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/pkg/jsplugin"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"gorm.io/gorm"
)

type moderationAuditQuery struct {
	RequestID  string `form:"request_id" json:"request_id,omitempty" binding:"max=128"`
	InstanceID string `form:"instance_id" json:"instance_id,omitempty" binding:"max=128"`
	Stage      string `form:"stage" json:"stage,omitempty" binding:"omitempty,oneof=ingress first_turn subsequent_turn reply upstream"`
	Decision   string `form:"decision" json:"decision,omitempty" binding:"max=24"`
	Engine     string `form:"engine" json:"engine,omitempty" binding:"omitempty,oneof=openai typesafe prompt_guard"`
	Model      string `form:"model" json:"model,omitempty" binding:"max=128"`
	Category   string `form:"category" json:"category,omitempty" binding:"max=128"`
	PromptHash string `form:"prompt_hash" json:"prompt_hash,omitempty" binding:"omitempty,len=64,hexadecimal"`
	RiskLevel  string `form:"risk_level" json:"risk_level,omitempty" binding:"omitempty,oneof=low medium high critical"`
	Keyword    string `form:"keyword" json:"keyword,omitempty" binding:"max=128"`
	Search     string `form:"-" json:"search,omitempty" binding:"max=128"`
	UserID     int    `form:"user_id" json:"user_id,omitempty" binding:"min=0"`
	APIKeyID   int    `form:"api_key_id" json:"api_key_id,omitempty" binding:"min=0"`
	GroupName  string `form:"group_name" json:"group_name,omitempty" binding:"max=64"`
	Endpoint   string `form:"endpoint" json:"endpoint,omitempty" binding:"max=192"`
	BeforeID   int    `form:"before_id" json:"before_id,omitempty" binding:"min=0"`
	Start      int64  `form:"start" json:"start,omitempty" binding:"min=0"`
	End        int64  `form:"end" json:"end,omitempty" binding:"min=0"`
	Limit      int    `form:"limit" json:"limit,omitempty" binding:"omitempty,min=1,max=100"`
}

type moderationAuditListQuery struct {
	moderationAuditQuery
	Page     *int `form:"page" json:"page,omitempty" binding:"omitempty,min=1,max=1000000"`
	PageSize *int `form:"page_size" json:"page_size,omitempty" binding:"omitempty,min=1,max=100"`
}

type moderationAuditItem struct {
	model.ContentModerationAudit
	UserStatus      string                             `json:"user_status"`
	HasRiskHash     bool                               `json:"has_risk_hash,omitempty"`
	RiskFingerprint string                             `json:"risk_fingerprint,omitempty"`
	IssueSummaries  *[]service.PromptGuardIssueSummary `json:"issue_summaries,omitempty"`
}

func (query moderationAuditQuery) filter() model.ContentModerationAuditFilter {
	query = query.canonical()
	return model.ContentModerationAuditFilter{
		RequestID: query.RequestID, InstanceID: query.InstanceID, Stage: query.Stage, Decision: query.Decision,
		Engine: query.Engine, Model: query.Model, Category: query.Category,
		PromptHash: query.PromptHash, RiskLevel: query.RiskLevel, Keyword: query.Keyword, Search: query.Search,
		UserID: query.UserID, APIKeyID: query.APIKeyID, GroupName: query.GroupName, Endpoint: query.Endpoint,
		BeforeID: query.BeforeID, Start: query.Start, End: query.End, Limit: query.Limit,
	}
}

func (query moderationAuditQuery) canonical() moderationAuditQuery {
	query.RequestID, query.InstanceID = strings.TrimSpace(query.RequestID), strings.TrimSpace(query.InstanceID)
	query.Model, query.Decision, query.Category = strings.TrimSpace(query.Model), strings.TrimSpace(query.Decision), strings.TrimSpace(query.Category)
	query.GroupName, query.Endpoint = strings.TrimSpace(query.GroupName), strings.TrimSpace(query.Endpoint)
	query.PromptHash, query.Keyword = strings.ToLower(query.PromptHash), strings.TrimSpace(query.Keyword)
	query.Search = strings.TrimSpace(query.Search)
	return query
}

func (query moderationAuditQuery) valid() bool {
	return model.ValidContentModerationDecisionFilter(query.Decision) && !strings.ContainsFunc(query.Search, unicode.IsControl) &&
		(query.End == 0 || query.Start <= query.End)
}

func ListContentModerationAudits(c *gin.Context) {
	listContentModerationAudits(c, false)
}

func SearchContentModerationAudits(c *gin.Context) {
	listContentModerationAudits(c, true)
}

func listContentModerationAudits(c *gin.Context, search bool) {
	c.Header("Cache-Control", "no-store")
	if _, ok := middleware.GetSessionAuthIdentity(c); !ok || c.GetInt("role") != common.RoleRootUser {
		common.ApiErrorStatus(c, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
		return
	}
	var request moderationAuditListQuery
	var err error
	if search {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 16<<10)
		err = c.ShouldBindJSON(&request)
	} else {
		err = c.ShouldBindQuery(&request)
	}
	query := request.moderationAuditQuery.canonical()
	numbered := request.Page != nil || request.PageSize != nil
	if err != nil || !query.valid() || (search && query.Search == "") || (!search && c.Request.URL.Query().Has("search")) ||
		(numbered && (query.BeforeID > 0 || query.Limit > 0)) {
		common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	if query.Limit == 0 {
		query.Limit = 25
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	var rows []model.ContentModerationAudit
	var more bool
	var page model.ContentModerationAuditPage
	if numbered {
		number, size := 1, 0
		if request.Page != nil {
			number = *request.Page
		}
		if request.PageSize != nil {
			size = *request.PageSize
		}
		rows, page, err = model.ListContentModerationAuditPage(ctx, query.filter(), number, size)
	} else {
		rows, more, err = model.ListContentModerationAudits(ctx, query.filter())
	}
	if err != nil {
		logger.LogWarn(c, common.LogText("failed to read content moderation audits"))
		common.ApiErrorStatus(c, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	next := 0
	if more {
		next = rows[len(rows)-1].ID
	}
	result := gin.H{"items": moderationAuditItems(c, ctx, rows), "next_before_id": next}
	if numbered {
		result["page"], result["page_size"], result["total"] = page.Page, page.PageSize, page.Total
	}
	common.ApiSuccess(c, result)
}

func GetContentModerationAudit(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if _, ok := middleware.GetSessionAuthIdentity(c); !ok || c.GetInt("role") != common.RoleRootUser {
		common.ApiErrorStatus(c, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
		return
	}
	auditID, err := strconv.Atoi(c.Param("id"))
	if err != nil || auditID <= 0 {
		common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	row, err := model.GetContentModerationAudit(ctx, auditID)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		common.ApiErrorStatus(c, http.StatusNotFound, common.NewMessage("No content audit records"))
		return
	}
	if err != nil {
		logger.LogWarn(c, common.LogText("failed to read content moderation audits"))
		common.ApiErrorStatus(c, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	common.ApiSuccess(c, moderationAuditItems(c, ctx, []model.ContentModerationAudit{row})[0])
}

func moderationAuditItems(c *gin.Context, ctx context.Context, rows []model.ContentModerationAudit) []moderationAuditItem {
	accountStatuses, err := model.ContentModerationAccountStatuses(ctx, rows)
	if err != nil {
		logger.LogWarn(c, common.LogText("failed to read moderation account statuses"))
	}
	items := make([]moderationAuditItem, len(rows))
	for index, row := range rows {
		items[index] = moderationAuditItem{
			ContentModerationAudit: row,
			UserStatus:             accountStatuses[row.UserID],
			HasRiskHash:            row.RiskHash != "" && (row.Decision == model.ModerationAuditBlock || row.Decision == model.ModerationAuditHit || row.Decision == model.ModerationAuditHistory),
			IssueSummaries:         service.PromptGuardAuditIssues(row),
		}
		if items[index].HasRiskHash {
			items[index].RiskFingerprint = model.NormalizeModerationRiskFingerprint(row.RiskHash)
		}
	}
	return items
}

func ReadPromptGuardAuditInput(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if _, ok := middleware.GetSessionAuthIdentity(c); !ok || c.GetInt("role") != common.RoleRootUser {
		common.ApiErrorStatus(c, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
		return
	}
	auditID, err := strconv.Atoi(c.Param("id"))
	if err != nil || auditID <= 0 {
		common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	proofContext, err := common.Marshal(service.PromptAuditInputContext{AuditID: auditID})
	if err != nil {
		common.ApiErrorStatus(c, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	proof := middleware.RequireSecurityProof(c, service.VerificationOperation{Scope: service.VerificationScopePromptAuditInput, Context: proofContext})
	if proof == nil {
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 3*time.Second)
	defer cancel()
	text, err := service.ReadPromptGuardAuditInput(ctx, auditID)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		common.ApiErrorStatus(c, http.StatusNotFound, common.NewMessage("No content audit records"))
		return
	}
	if err != nil {
		common.ApiErrorStatus(c, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	recordManageAudit(c, "request_plugin.audit_input_read", map[string]any{"moderation_audit_id": auditID, "verification_method": proof.Method})
	common.ApiSuccess(c, gin.H{"full_prompt": text})
}

func DeleteContentModerationAuditRiskHash(c *gin.Context) {
	auditID, err := strconv.Atoi(c.Param("id"))
	if err != nil || auditID <= 0 {
		common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 3*time.Second)
	defer cancel()
	cleared, err := model.DeleteContentModerationRiskHash(ctx, auditID)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		common.ApiErrorStatus(c, http.StatusNotFound, common.NewMessage("No content audit records"))
		return
	}
	if err != nil {
		common.ApiErrorStatus(c, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	recordManageAudit(c, "request_plugin.risk_hash_removed", map[string]any{"moderation_audit_id": auditID, "updated_rows": cleared.UpdatedAudits, "removed_hashes": cleared.RemovedHashes})
	common.ApiSuccess(c, nil)
}

func ClearContentModerationInstanceRiskHashes(c *gin.Context) {
	instanceID := strings.TrimSpace(c.Query("instance_id"))
	if instanceID == "" || len(instanceID) > 128 {
		common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 3*time.Second)
	defer cancel()
	cleared, err := model.ClearContentModerationRiskHashes(ctx, instanceID)
	if err != nil {
		common.ApiErrorStatus(c, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	recordManageAudit(c, "request_plugin.risk_hashes_cleared", map[string]any{"instance_id": instanceID, "updated_rows": cleared.UpdatedAudits, "removed_hashes": cleared.RemovedHashes})
	common.ApiSuccess(c, nil)
}

func DeleteModerationRiskFingerprint(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if _, ok := middleware.GetSessionAuthIdentity(c); !ok || c.GetInt("role") != common.RoleRootUser {
		common.ApiErrorStatus(c, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1024)
	var request struct {
		Fingerprint string `json:"fingerprint"`
	}
	if err := c.ShouldBindJSON(&request); err != nil || model.NormalizeModerationRiskFingerprint(request.Fingerprint) == "" {
		common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 3*time.Second)
	defer cancel()
	cleared, err := model.DeleteContentModerationRiskFingerprint(ctx, request.Fingerprint)
	if err != nil {
		common.ApiErrorStatus(c, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	recordManageAudit(c, "request_plugin.risk_hash_removed", map[string]any{"updated_rows": cleared.UpdatedAudits, "removed_hashes": cleared.RemovedHashes})
	common.ApiSuccess(c, cleared)
}

func ClearAllModerationRiskHashes(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if _, ok := middleware.GetSessionAuthIdentity(c); !ok || c.GetInt("role") != common.RoleRootUser {
		common.ApiErrorStatus(c, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1024)
	var request map[string]common.RawMessage
	var confirmed bool
	if err := c.ShouldBindJSON(&request); err != nil || len(request) != 1 || common.Unmarshal(request["confirm"], &confirmed) != nil || !confirmed || len(c.Request.URL.RawQuery) != 0 {
		common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	proof := middleware.RequireSecurityProof(c, service.VerificationOperation{Scope: service.VerificationScopeModerationRiskHashesClear})
	if proof == nil {
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 3*time.Second)
	defer cancel()
	cleared, err := model.ClearAllContentModerationRiskHashes(ctx)
	if err != nil {
		common.ApiErrorStatus(c, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	recordManageAudit(c, "request_plugin.risk_hashes_cleared", map[string]any{"scope": "all", "updated_rows": cleared.UpdatedAudits,
		"removed_hashes": cleared.RemovedHashes, "verification_method": proof.Method})
	common.ApiSuccess(c, cleared)
}

func ContentModerationStatus(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	loaded, _ := jsplugin.DefaultRegistry.GetIgnoringMasterSwitch("content-moderation")
	version := ""
	if loaded != nil {
		version = loaded.Meta.Version
	}
	instances := make([]gin.H, 0)
	configured := request_plugin_setting.GetInstances()
	activation := model.ActiveSitePromptGuardActivation()
	siteGuard, siteConfigured := activation.Instance, activation.Configured
	revision := model.ActiveRequestPluginConfigRevision()
	canAudit := loaded != nil && slices.Contains(loaded.Meta.RequiredCapabilities, jsplugin.CapabilityModerationAudit)
	observations := service.ModerationObservationStatuses(configured, canAudit && revision.RiskControlEnabled)
	now := time.Now()
	for _, instance := range configured {
		if instance.Plugin == "content-moderation" {
			engine, keys := service.ModerationKeyHealth(instance.Config)
			availableKeys := 0
			for _, key := range keys {
				if !key.Anonymous && key.Result != "configuration_error" && !key.RetryAt.After(now) {
					availableKeys++
				}
			}
			config := gjson.ParseBytes(instance.Config)
			auditMode := config.Get("auditMode").String()
			switch auditMode {
			case "off", "enforce", "observe":
			case "":
				auditMode = "enforce"
			default:
				auditMode = "unavailable"
			}
			observation := observations[instance.ID]
			effectiveAuditMode := auditMode
			if !instance.Enabled || !revision.RiskControlEnabled {
				effectiveAuditMode = "off"
			} else if auditMode != "off" && !observation.Accepting {
				effectiveAuditMode = "unavailable"
			}
			if effectiveAuditMode == "unavailable" {
				observation.Accepting, observation.IdleWorkers = false, 0
			}
			guardMode := config.Get("promptGuardMode").Str
			if siteConfigured || !revision.RiskControlEnabled || !instance.Enabled || loaded == nil || guardMode == "" {
				guardMode = "off"
			}
			instances = append(instances, gin.H{"instance_id": instance.ID, "name": instance.Name, "engine": engine, "keys": keys, "available_key_count": availableKeys,
				"enabled": instance.Enabled, "audit_mode": auditMode, "effective_audit_mode": effectiveAuditMode, "prompt_guard_mode": guardMode,
				"prompt_guard": service.PromptGuardEndpointHealth(instance), "automatic_suspension": service.ReadModerationSuspensionSettings(instance.Config), "observation": observation})
		}
	}
	if siteGuard != nil {
		guardMode := "off"
		if activation.GuardControl.Err() == nil && siteGuard.Enabled {
			guardMode = gjson.GetBytes(siteGuard.Config, "promptGuardMode").Str
		}
		instances = append(instances, gin.H{"instance_id": siteGuard.ID, "name": siteGuard.Name, "engine": service.PromptGuardEngine,
			"prompt_guard_mode": guardMode, "prompt_guard": service.PromptGuardEndpointHealth(*siteGuard)})
	}
	status := gin.H{"node": common.NodeName, "version": version, "instances": instances, "queues": service.ModerationQueueStatuses(),
		"synchronous": service.ModerationSynchronousChecks(), "failures": service.ModerationFailures(),
		"risk_control_enabled": revision.RiskControlEnabled, "active_config_version": revision.Version, "config_loaded_at": revision.LoadedAt, "config_load_error": revision.LoadError,
		"blocking_activation_degraded": revision.BlockingActivationDegraded}
	if c.Query("runtime_only") == "1" {
		status["runtime_only"] = true
		status["prompt_guard_telemetry"] = service.ReadPromptGuardTelemetry(activation.ConfigVersion)
		common.ApiSuccess(c, status)
		return
	}
	ctx, stop := context.WithTimeout(c.Request.Context(), time.Second)
	defer stop()
	expectedVersion, versionErr := model.ReadRequestPluginConfigVersion(ctx)
	if versionErr != nil {
		expectedVersion = revision.ExpectedVersion
	}
	guardRuntime := service.PromptGuardRuntime(ctx, configured)
	if guardRuntime.Status != "off" && guardRuntime.HealthReason != "blocking_activation_degraded" {
		if !siteConfigured && loaded == nil {
			guardRuntime.Status, guardRuntime.HealthReason, guardRuntime.EffectiveMode = "degraded", "plugin_unavailable", "off"
		} else if versionErr != nil {
			guardRuntime.Status, guardRuntime.HealthReason = "degraded", "config_read_failed"
		} else if revision.LoadError != "" && (!siteConfigured || expectedVersion != guardRuntime.ConfigVersion) {
			guardRuntime.Status, guardRuntime.HealthReason = "degraded", "config_reload_failed"
		} else if guardRuntime.Status == "running" && expectedVersion != guardRuntime.ConfigVersion {
			guardRuntime.Status, guardRuntime.HealthReason = "stale", "config_version_mismatch"
		}
	}
	canProbeKeys := canAudit && versionErr == nil && revision.ContentConfigSynchronized(expectedVersion)
	status["can_manage_hashes"], status["can_delete_audits"], status["can_manage_all_hashes"], status["can_search_audits"] = true, true, true, true
	status["can_poll_runtime"] = true
	status["can_probe_keys"] = canProbeKeys
	status["can_probe_sample"] = canProbeKeys && loaded != nil && slices.Contains(loaded.Meta.RequiredCapabilities, jsplugin.CapabilityModerationInput)
	status["expected_config_version"], status["config_read_failed"], status["prompt_guard_runtime"] = expectedVersion, versionErr != nil, guardRuntime
	if cleanup := service.LastModerationRetentionCleanup(ctx); cleanup != nil {
		status["last_cleanup_at"] = cleanup.At
		status["last_cleanup_deleted_hit"] = cleanup.DeletedHit
		status["last_cleanup_deleted_non_hit"] = cleanup.DeletedNonHit
	}
	countCtx, cancelCount := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancelCount()
	if count, err := model.CountContentModerationRiskHashes(countCtx, time.Now().Unix()); err == nil {
		status["flagged_hash_count"] = count
	}
	common.ApiSuccess(c, status)
}

type savedModerationProbeTarget struct {
	InstanceID      string `json:"instance_id" binding:"max=128"`
	Engine          string `json:"engine" binding:"omitempty,oneof=openai typesafe"`
	ExpectedVersion int64  `json:"expected_config_version" binding:"required,min=1"`
	ExpectedNode    string `json:"expected_node" binding:"max=128"`
}

func (target savedModerationProbeTarget) synchronized(console *gin.Context) bool {
	readCtx, cancelRead := context.WithTimeout(console.Request.Context(), time.Second)
	version, err := model.ReadRequestPluginConfigVersion(readCtx)
	cancelRead()
	if err != nil {
		common.ApiErrorStatus(console, http.StatusServiceUnavailable, common.NewMessage("Please try again later."))
		return false
	}
	revision := model.ActiveRequestPluginConfigRevision()
	if target.ExpectedVersion != version || !revision.ContentConfigSynchronized(version) || target.ExpectedNode != common.NodeName {
		common.ApiErrorStatus(console, http.StatusConflict, common.NewMessage("Configuration not synchronized"))
		return false
	}
	return true
}

func (target savedModerationProbeTarget) resolve(console *gin.Context) (request_plugin_setting.Instance, bool) {
	if target.InstanceID == "" {
		common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return request_plugin_setting.Instance{}, false
	}
	if !target.synchronized(console) {
		return request_plugin_setting.Instance{}, false
	}
	instances := request_plugin_setting.GetInstances()
	index := slices.IndexFunc(instances, func(instance request_plugin_setting.Instance) bool {
		return instance.ID == target.InstanceID && instance.Plugin == "content-moderation"
	})
	if index < 0 {
		common.ApiErrorStatus(console, http.StatusNotFound, common.NewMessage("Invalid parameters"))
		return request_plugin_setting.Instance{}, false
	}
	instance := instances[index]
	if model.RequestPluginInstanceConfigVersion(instance) != target.ExpectedVersion {
		common.ApiErrorStatus(console, http.StatusConflict, common.NewMessage("Configuration not synchronized"))
		return request_plugin_setting.Instance{}, false
	}
	return instance, true
}

func ProbeContentModerationKeys(console *gin.Context) {
	console.Header("Cache-Control", "no-store")
	if _, ok := middleware.GetSessionAuthIdentity(console); !ok || console.GetInt("role") != common.RoleRootUser {
		common.ApiErrorStatus(console, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
		return
	}
	console.Request.Body = http.MaxBytesReader(console.Writer, console.Request.Body, 4<<10)
	var request struct {
		savedModerationProbeTarget
		AfterSlot int `json:"after_slot" binding:"min=0,max=100"`
	}
	if err := console.ShouldBindJSON(&request); err != nil {
		common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	instance, ok := request.resolve(console)
	if !ok {
		return
	}
	plugin, _ := jsplugin.DefaultRegistry.GetIgnoringMasterSwitch("content-moderation")
	started := time.Now()
	result, err := service.ProbeSavedModerationKeys(console.Request.Context(), plugin, instance.Config, request.Engine, request.AfterSlot)
	if errors.Is(err, service.ErrModerationProbeBusy) {
		common.ApiErrorStatus(console, http.StatusTooManyRequests, common.NewMessage("Too many requests"))
		return
	}
	if err != nil {
		common.ApiErrorStatus(console, http.StatusServiceUnavailable, common.NewMessage("Probe failed"))
		return
	}
	available := 0
	for _, key := range result.Keys {
		if key.Result == "ok" {
			available++
		}
	}
	params := map[string]any{"instance_id": instance.ID, "engine": result.Engine, "config_version": request.ExpectedVersion,
		"after_slot": request.AfterSlot, "tested": len(result.Keys), "available": available, "latency_ms": time.Since(started).Milliseconds()}
	const action = "request_plugin.moderation_keys_probe"
	auditInfo := &model.AuditRequestInfo{Method: console.Request.Method, Route: console.FullPath(), Path: console.FullPath(), Status: http.StatusOK, Success: available > 0 && available == len(result.Keys)}
	model.RecordOperationAuditLog(console.GetInt("id"), console.GetInt("role"), auditContentEN(action, params), console.ClientIP(), action, params, auditOperatorInfo(console), auditInfo, console)
	markAuditLogged(console)
	common.ApiSuccess(console, gin.H{"node": common.NodeName, "config_version": request.ExpectedVersion, "engine": result.Engine, "keys": result.Keys, "next_after_slot": result.NextAfterSlot})
}

var moderationSampleBodySlot = make(chan struct{}, 1)

func TestContentModerationSample(console *gin.Context) {
	console.Header("Cache-Control", "no-store")
	if _, ok := middleware.GetSessionAuthIdentity(console); !ok || console.GetInt("role") != common.RoleRootUser {
		common.ApiErrorStatus(console, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
		return
	}
	select {
	case moderationSampleBodySlot <- struct{}{}:
		defer func() { <-moderationSampleBodySlot }()
	default:
		common.ApiErrorStatus(console, http.StatusTooManyRequests, common.NewMessage("Too many requests"))
		return
	}
	console.Request.Body = http.MaxBytesReader(console.Writer, console.Request.Body, service.MaxModerationSampleBodyBytes)
	var request struct {
		savedModerationProbeTarget
		service.ModerationSample
		DraftConfig json.RawMessage `json:"draft_config"`
	}
	if err := console.ShouldBindJSON(&request); err != nil || len(request.DraftConfig) > 256<<10 {
		common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	var config json.RawMessage
	if request.DraftConfig == nil || request.InstanceID != "" {
		instance, ok := request.resolve(console)
		if !ok {
			return
		}
		config = instance.Config
	} else if !request.synchronized(console) {
		return
	}
	plugin, _ := jsplugin.DefaultRegistry.GetIgnoringMasterSwitch("content-moderation")
	started := time.Now()
	var result service.ModerationSampleResult
	var err error
	if request.DraftConfig == nil {
		result, err = service.RunSavedModerationSample(console.Request.Context(), plugin, config, request.Engine, request.ModerationSample)
	} else {
		result, err = service.RunDraftModerationSample(console.Request.Context(), plugin, request.DraftConfig, config, request.Engine, request.ModerationSample)
	}
	switch {
	case errors.Is(err, service.ErrModerationProbeBusy):
		common.ApiErrorStatus(console, http.StatusTooManyRequests, common.NewMessage("Too many requests"))
		return
	case errors.Is(err, service.ErrModerationSampleInput):
		common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	case err != nil:
		common.ApiErrorStatus(console, http.StatusServiceUnavailable, common.NewMessage("Probe failed"))
		return
	}
	params := map[string]any{"instance_id": request.InstanceID, "engine": result.Engine, "config_version": request.ExpectedVersion,
		"result": result.Status, "image_count": result.ImageCount, "latency_ms": time.Since(started).Milliseconds()}
	if request.DraftConfig != nil {
		params["draft"] = true
	}
	const action = "request_plugin.moderation_sample"
	auditInfo := &model.AuditRequestInfo{Method: console.Request.Method, Route: console.FullPath(), Path: console.FullPath(), Status: http.StatusOK, Success: result.Audit != nil}
	model.RecordOperationAuditLog(console.GetInt("id"), console.GetInt("role"), auditContentEN(action, params), console.ClientIP(), action, params, auditOperatorInfo(console), auditInfo, console)
	markAuditLogged(console)
	common.ApiSuccess(console, struct {
		Node          string `json:"node"`
		ConfigVersion int64  `json:"config_version"`
		service.ModerationSampleResult
	}{Node: common.NodeName, ConfigVersion: request.ExpectedVersion, ModerationSampleResult: result})
}

func ProbeContentModerationPromptGuard(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if _, ok := middleware.GetSessionAuthIdentity(c); !ok || c.GetInt("role") != common.RoleRootUser {
		common.ApiErrorStatus(c, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 16<<10)
	var request struct {
		InstanceID string                         `json:"instance_id" binding:"max=128"`
		Endpoint   string                         `json:"endpoint" binding:"max=64"`
		Draft      *service.PromptGuardProbeDraft `json:"draft"`
	}
	if err := c.ShouldBindJSON(&request); err != nil {
		common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	hasDraft, hasEndpoint := request.Draft != nil, strings.TrimSpace(request.Endpoint) != ""
	if hasDraft == hasEndpoint || (hasEndpoint && request.InstanceID == "") {
		common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	var instance request_plugin_setting.Instance
	if request.InstanceID == model.SitePromptGuardInstanceID {
		var configured bool
		instance, configured = model.ActiveSitePromptGuard()
		if !configured && hasEndpoint {
			common.ApiErrorStatus(c, http.StatusNotFound, common.NewMessage("Invalid parameters"))
			return
		}
		if !configured {
			instance.ID = model.SitePromptGuardInstanceID
		}
	} else if request.InstanceID != "" {
		for _, candidate := range request_plugin_setting.GetInstances() {
			if candidate.ID == request.InstanceID && candidate.Plugin == "content-moderation" {
				instance = candidate
				break
			}
		}
		if instance.ID == "" {
			common.ApiErrorStatus(c, http.StatusNotFound, common.NewMessage("Invalid parameters"))
			return
		}
	}
	var result service.PromptGuardProbeResult
	endpoint := "draft"
	if request.Draft != nil {
		result = service.ProbePromptGuardDraft(c.Request.Context(), instance, *request.Draft)
	} else {
		var found bool
		result, found = service.ProbePromptGuardEndpoint(c.Request.Context(), instance, request.Endpoint)
		if !found {
			common.ApiErrorStatus(c, http.StatusNotFound, common.NewMessage("Invalid parameters"))
			return
		}
		endpoint = result.Name
	}
	params := map[string]any{
		"instance_id": instance.ID, "endpoint": endpoint, "result": result.Status, "error_code": result.ErrorCode,
		"http_status": result.HTTPStatus, "latency_ms": result.LatencyMS, "token_applied": result.TokenApplied, "retryable": result.Retryable,
	}
	const action = "request_plugin.prompt_guard_probe"
	auditInfo := &model.AuditRequestInfo{Method: c.Request.Method, Route: c.FullPath(), Path: c.FullPath(), Status: http.StatusOK, Success: result.OK}
	model.RecordOperationAuditLog(c.GetInt("id"), c.GetInt("role"), auditContentEN(action, params), c.ClientIP(), action, params, auditOperatorInfo(c), auditInfo, c)
	markAuditLogged(c)
	common.ApiSuccess(c, result)
}

func ReleaseContentModerationAuditSuspension(c *gin.Context) {
	auditID, parseErr := strconv.Atoi(c.Param("id"))
	if parseErr != nil || auditID <= 0 {
		common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	event, err := model.ContentModerationSuspensionAudit(c.Request.Context(), auditID)
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		common.ApiErrorStatus(c, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	if !event.AutoDisabled || event.ReleasedAt > 0 {
		common.ApiErrorStatus(c, http.StatusConflict, common.NewMessage("The moderation suspension changed"))
		return
	}
	proof := requireAdminUserProof(c, service.VerificationScopeAdminUserManage, service.AdminUserManageContext{UserID: event.UserID, Action: "enable"})
	if proof == nil {
		return
	}
	releaseModerationSuspension(c, event.UserID, auditID, proof.Method)
}

func GetContentModerationUserSuspension(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if _, ok := middleware.GetSessionAuthIdentity(c); !ok || c.GetInt("role") != common.RoleRootUser {
		common.ApiErrorStatus(c, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
		return
	}
	userID, err := strconv.Atoi(c.Param("id"))
	if err != nil || userID <= 0 {
		common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	suspension, err := model.ActiveContentModerationSuspension(c.Request.Context(), userID)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		common.ApiSuccess(c, nil)
		return
	}
	if err != nil {
		common.ApiErrorStatus(c, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	common.ApiSuccess(c, gin.H{"audit_id": suspension.AuditID})
}

func ReleaseContentModerationUserSuspension(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if _, ok := middleware.GetSessionAuthIdentity(c); !ok || c.GetInt("role") != common.RoleRootUser {
		common.ApiErrorStatus(c, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
		return
	}
	userID, err := strconv.Atoi(c.Param("id"))
	if err != nil || userID <= 0 {
		common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1024)
	var request struct {
		AuditID int `json:"audit_id"`
	}
	if err := c.ShouldBindJSON(&request); err != nil || request.AuditID <= 0 {
		common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	proof := requireAdminUserProof(c, service.VerificationScopeModerationSuspension, service.ModerationSuspensionContext{UserID: userID, AuditID: request.AuditID})
	if proof != nil {
		releaseModerationSuspension(c, userID, request.AuditID, proof.Method)
	}
}

func releaseModerationSuspension(c *gin.Context, userID, auditID int, verificationMethod string) {
	if err := model.ReleaseContentModerationSuspension(c.Request.Context(), userID, auditID); err != nil {
		if errors.Is(err, model.ErrModerationSuspensionChanged) || errors.Is(err, gorm.ErrRecordNotFound) {
			common.ApiErrorStatus(c, http.StatusConflict, common.NewMessage("The moderation suspension changed"))
		} else {
			common.ApiErrorStatus(c, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		}
		return
	}
	if err := service.RefreshAfterModerationStatusChange(userID, "content_moderation_released"); err != nil {
		logger.LogWarn(c, common.LogText("failed to publish a content moderation account status"))
	}
	recordManageAuditFor(c, userID, "user.manage", map[string]any{"action": "enable", "id": userID, "moderation_audit_id": auditID, "verification_method": verificationMethod})
	common.ApiSuccess(c, nil)
}
