package controller

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/logger"
	"github.com/QuantumNous/new-api/middleware"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
	"github.com/gin-gonic/gin"
)

const moderationDeleteConfirmationTTL = 5 * time.Minute

type moderationDeleteClaims struct {
	FilterHash    string `json:"filter_hash"`
	SnapshotMaxID int    `json:"snapshot_max_id"`
	AsOf          int64  `json:"as_of"`
	ConfigVersion int64  `json:"config_version"`
	ExpiresAt     int64  `json:"expires_at"`
}

func moderationDeleteFilterHash(filter model.ContentModerationAuditFilter, snapshotMaxID int) string {
	data, _ := common.Marshal(struct {
		Filter        model.ContentModerationAuditFilter
		SnapshotMaxID int
	}{filter, snapshotMaxID})
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func moderationDeleteSignature(identity model.AuthSessionIdentity, payload string) string {
	data, _ := common.Marshal([]any{identity.UserID, identity.SessionID, identity.UserAuthVersion, identity.SessionVersion, payload})
	return common.GenerateHMAC("content-moderation/delete-preview/v2\x00" + string(data))
}

func PreviewModerationAuditDelete(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	identity, ok := middleware.GetSessionAuthIdentity(c)
	if !ok || len(common.CryptoSecret) < 16 {
		common.ApiErrorStatus(c, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
		return
	}
	var query moderationAuditQuery
	if err := c.ShouldBindJSON(&query); err != nil || !validModerationDeleteFilter(query) {
		common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Select a valid start and end time to preview deletion."), gin.H{"code": "prompt_audit_invalid_delete_filter"})
		return
	}
	filter := query.filter()
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	snapshot, err := model.PreviewContentModerationDelete(ctx, filter)
	if err != nil {
		common.ApiErrorStatus(c, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	claims := moderationDeleteClaims{FilterHash: moderationDeleteFilterHash(filter, snapshot.SnapshotMaxID), SnapshotMaxID: snapshot.SnapshotMaxID,
		AsOf: snapshot.AsOf, ConfigVersion: snapshot.ConfigVersion, ExpiresAt: time.Now().Add(moderationDeleteConfirmationTTL).Unix()}
	confirmation := ""
	if snapshot.MatchedCount > 0 {
		data, _ := common.Marshal(claims)
		payload := base64.RawURLEncoding.EncodeToString(data)
		confirmation = payload + "." + moderationDeleteSignature(identity, payload)
	}
	recordManageAudit(c, "request_plugin.audit_delete_preview", map[string]any{"matched_count": snapshot.MatchedCount, "snapshot_max_id": snapshot.SnapshotMaxID})
	common.ApiSuccess(c, gin.H{"matched_count": snapshot.MatchedCount, "snapshot_max_id": claims.SnapshotMaxID, "filter_hash": claims.FilterHash,
		"confirmation_token": confirmation, "expires_at": claims.ExpiresAt, "filter_summary": query.canonical()})
}

func DeleteModerationAuditsByFilter(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	identity, ok := middleware.GetSessionAuthIdentity(c)
	if !ok || len(common.CryptoSecret) < 16 {
		common.ApiErrorStatus(c, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
		return
	}
	var request struct {
		Filter            moderationAuditQuery `json:"filter"`
		FilterHash        string               `json:"filter_hash" binding:"required,len=64"`
		SnapshotMaxID     int                  `json:"snapshot_max_id" binding:"required,gt=0"`
		ConfirmationToken string               `json:"confirmation_token" binding:"required,max=512"`
		Confirm           bool                 `json:"confirm"`
	}
	if err := c.ShouldBindJSON(&request); err != nil || !request.Confirm || !validModerationDeleteFilter(request.Filter) {
		common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	payload, signature, found := strings.Cut(request.ConfirmationToken, ".")
	filter := request.Filter.filter()
	var claims moderationDeleteClaims
	data, err := base64.RawURLEncoding.DecodeString(payload)
	if !found || err != nil || !hmac.Equal([]byte(signature), []byte(moderationDeleteSignature(identity, payload))) || common.Unmarshal(data, &claims) != nil ||
		claims.ExpiresAt <= time.Now().Unix() || claims.ConfigVersion <= 0 || claims.SnapshotMaxID != request.SnapshotMaxID || claims.FilterHash != request.FilterHash ||
		claims.FilterHash != moderationDeleteFilterHash(filter, request.SnapshotMaxID) {
		common.ApiErrorStatus(c, http.StatusConflict, common.NewMessage("Deletion preview is no longer valid. Preview again."), gin.H{"code": "prompt_audit_invalid_delete_confirmation"})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 20*time.Second)
	defer cancel()
	deleted, err := model.DeleteContentModerationAuditsByFilter(ctx, filter, model.ModerationAuditDeleteSnapshot{
		SnapshotMaxID: claims.SnapshotMaxID, AsOf: claims.AsOf, ConfigVersion: claims.ConfigVersion,
	})
	if errors.Is(err, model.ErrRequestPluginConfigConflict) && deleted.DeletedEvents == 0 {
		common.ApiErrorStatus(c, http.StatusConflict, common.NewMessage("Deletion preview is no longer valid. Preview again."), gin.H{"code": "prompt_audit_invalid_delete_confirmation"})
		return
	}
	writeModerationAuditDeleteResult(c, deleted, err, map[string]any{"snapshot_max_id": claims.SnapshotMaxID})
}

func validModerationDeleteFilter(query moderationAuditQuery) bool {
	return query.Start > 0 && query.End > query.Start && query.BeforeID == 0 && query.Limit == 0 && query.valid()
}

func DeleteModerationAudit(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	deleteModerationAuditIDs(c, []int{id})
}

func BatchDeleteModerationAudits(c *gin.Context) {
	var request struct {
		IDs []int `json:"ids" binding:"required,min=1,max=500,dive,gt=0"`
	}
	if err := c.ShouldBindJSON(&request); err != nil {
		common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	deleteModerationAuditIDs(c, request.IDs)
}

func deleteModerationAuditIDs(c *gin.Context, ids []int) {
	c.Header("Cache-Control", "no-store")
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	deleted, err := model.DeleteContentModerationAuditIDs(ctx, ids)
	writeModerationAuditDeleteResult(c, deleted, err, map[string]any{"requested_count": len(ids)})
}

func writeModerationAuditDeleteResult(c *gin.Context, deleted model.ModerationAuditDeleteResult, err error, fields map[string]any) {
	service.RemovePromptGuardPayloads(c.Request.Context(), deleted.Payloads)
	fields["deleted_events"], fields["deleted_jobs"], fields["complete"] = deleted.DeletedEvents, deleted.DeletedJobs, err == nil
	if err == nil || deleted.DeletedEvents != 0 {
		recordManageAudit(c, "request_plugin.audit_records_deleted", fields)
	}
	if err != nil {
		logger.LogWarn(c, common.LogText("failed to delete content moderation audits"))
		if deleted.DeletedEvents == 0 {
			common.ApiErrorStatus(c, http.StatusInternalServerError, common.NewMessage("Please try again later."))
			return
		}
	}
	common.ApiSuccess(c, gin.H{"deleted_events": deleted.DeletedEvents, "deleted_jobs": deleted.DeletedJobs, "complete": err == nil})
}
