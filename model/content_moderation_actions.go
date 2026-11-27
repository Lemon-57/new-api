package model

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type ContentModerationIncident struct {
	ID           int    `gorm:"primaryKey"`
	Key          string `gorm:"column:incident_key;size:64;uniqueIndex;not null"`
	Kind         string `gorm:"size:24"`
	UserID       int    `gorm:"index:idx_moderation_incident_user_created,priority:1;not null"`
	CreatedAt    int64  `gorm:"index;index:idx_moderation_incident_user_created,priority:2;not null"`
	OccurredAtNS int64
}

type ContentModerationSuspension struct {
	UserID        int `gorm:"primaryKey;autoIncrement:false"`
	AuditID       int `gorm:"index"`
	AuthVersion   int64
	ClearedAt     int64
	LastAutoBanNS int64
}

func afterModerationBan(createdAt, occurredAt, cutoff int64) bool {
	return cutoff == 0 || createdAt > cutoff/int64(time.Second) || (createdAt == cutoff/int64(time.Second) && occurredAt > cutoff)
}

type ModerationActionResult struct {
	Email     string
	Recipient string
	Language  string
	Disabled  bool
	NotifyHit bool
	NotifyBan bool
}

var ErrModerationSuspensionChanged = errors.New("the moderation suspension changed")

type ModerationIncidentPolicy struct {
	HitNotice          bool
	BanNotice          bool
	BanHits            int
	WindowHours        int
	ExcludeCyberPolicy bool
}

func (event *ContentModerationAudit) CountsAsIncident() bool {
	return event.UserID > 0 && event.Engine != ModerationAuditPromptGuard && event.Mode != "only_record" &&
		event.Category != "" && event.FailureClass == "" &&
		(event.Decision == ModerationAuditBlock || event.Decision == ModerationAuditHit || event.Decision == ModerationAuditCyberPolicy)
}

func ApplyContentModerationIncident(ctx context.Context, event *ContentModerationAudit, policy ModerationIncidentPolicy) (ModerationActionResult, error) {
	var action ModerationActionResult
	if !event.CountsAsIncident() {
		return action, nil
	}
	windowHours := request_plugin_setting.ModerationBanWindowHours(policy.WindowHours)
	countCurrent := !policy.ExcludeCyberPolicy || event.Decision != ModerationAuditCyberPolicy
	var violationCount *int64
	err := moderationAuditDB(ctx).Transaction(func(tx *gorm.DB) error {
		if event.ID <= 0 {
			var saved ContentModerationAudit
			if err := tx.Select("id").Where("event_key = ?", event.EventKey).Take(&saved).Error; err != nil {
				return err
			}
			event.ID = saved.ID
		}
		var user User
		if err := lockForUpdate(tx).Select("id", "role", "status", "email", "setting", "username", "display_name").First(&user, event.UserID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil
			}
			return err
		}
		var stored ContentModerationAudit
		if err := lockForUpdate(tx).Select("id", "created_at", "expires_at").Where("id = ? AND event_key = ? AND user_id = ?", event.ID, event.EventKey, user.Id).Take(&stored).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil
			}
			return err
		}
		var detail ContentModerationAuditDetail
		if err := tx.Select("violation_count").Where("audit_id = ?", stored.ID).Limit(1).Find(&detail).Error; err != nil {
			return err
		}
		if detail.ViolationCount != nil {
			violationCount = detail.ViolationCount
			return nil
		}
		var suspension ContentModerationSuspension
		if err := tx.Where("user_id = ?", user.Id).Limit(1).Find(&suspension).Error; err != nil {
			return err
		}
		cutoff := suspension.LastAutoBanNS
		if cutoff == 0 && suspension.AuditID > 0 {
			var original ContentModerationAudit
			if err := tx.Select("created_at").Where("id = ? AND user_id = ? AND auto_disabled = ?", suspension.AuditID, user.Id, true).Limit(1).Find(&original).Error; err != nil {
				return err
			}
			if original.CreatedAt > 0 {
				cutoff = time.Unix(original.CreatedAt, int64(time.Second)-1).UnixNano()
			}
		}
		occurredAt := event.OccurredAtNS
		createdAt := stored.CreatedAt
		if occurredAt > 0 {
			createdAt = occurredAt / int64(time.Second)
		}
		var hits int64
		if afterModerationBan(createdAt, occurredAt, cutoff) {
			digest := sha256.Sum256([]byte(strconv.Itoa(user.Id) + "\x00" + event.RequestID))
			incident := ContentModerationIncident{Key: hex.EncodeToString(digest[:]), UserID: user.Id, CreatedAt: createdAt, OccurredAtNS: occurredAt, Kind: event.Decision}
			var existing ContentModerationIncident
			result := tx.Where("incident_key = ?", incident.Key).Limit(1).Find(&existing)
			if result.Error != nil {
				return result.Error
			}
			newIncident := result.RowsAffected == 0
			upgraded := !newIncident && existing.Kind == ModerationAuditCyberPolicy && event.Decision != ModerationAuditCyberPolicy &&
				afterModerationBan(existing.CreatedAt, existing.OccurredAtNS, cutoff)
			if newIncident {
				if err := tx.Create(&incident).Error; err != nil {
					return err
				}
			} else if upgraded {
				if err := tx.Model(&existing).Update("kind", event.Decision).Error; err != nil {
					return err
				}
			}
			if countCurrent {
				since := createdAt - int64(windowHours)*3600
				count := tx.Model(&ContentModerationIncident{}).Where("user_id = ? AND created_at >= ?", user.Id, since)
				if cutoff > 0 {
					second := cutoff / int64(time.Second)
					count = count.Where("(created_at > ? OR (created_at = ? AND occurred_at_ns > ?))", second, second, cutoff)
				}
				if policy.ExcludeCyberPolicy {
					count = count.Where("(kind IS NULL OR kind <> ?)", ModerationAuditCyberPolicy)
				}
				if err := count.Count(&hits).Error; err != nil {
					return err
				}
			}
			active := user.Status == common.UserStatusEnabled
			action.NotifyHit = active && newIncident && policy.HitNotice
			checkBan := active && user.Role == common.RoleCommonUser && countCurrent && policy.BanHits > 0 && (newIncident || upgraded)
			if checkBan && hits >= int64(policy.BanHits) {
				version, err := IncrementUserAuthVersionWithTx(tx, user.Id)
				if err != nil {
					return err
				}
				if err := tx.Model(&User{}).Where("id = ?", user.Id).Update("status", common.UserStatusDisabled).Error; err != nil {
					return err
				}
				suspension.UserID, suspension.AuditID, suspension.AuthVersion = user.Id, event.ID, version
				suspension.LastAutoBanNS = time.Now().UnixNano()
				if err := tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "user_id"}}, DoUpdates: clause.AssignmentColumns([]string{"audit_id", "auth_version", "last_auto_ban_ns"})}).Create(&suspension).Error; err != nil {
					return err
				}
				action.Disabled, action.NotifyBan = true, policy.BanNotice
			}
		}
		violationCount = new(hits)
		snapshot := ContentModerationAuditDetail{AuditID: stored.ID, ExpiresAt: stored.ExpiresAt, ViolationCount: violationCount}
		if err := tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "audit_id"}}, DoUpdates: clause.AssignmentColumns([]string{"violation_count"})}).Create(&snapshot).Error; err != nil {
			return err
		}
		fields := make(map[string]any, 3)
		if action.Disabled {
			fields["auto_disabled"] = true
		}
		if action.NotifyHit || action.NotifyBan {
			action.Email, action.Language = user.Email, user.GetSetting().Language
			action.Recipient = user.DisplayName
			if action.Recipient == "" {
				action.Recipient = user.Username
			}
		}
		if action.NotifyHit {
			fields["hit_email"] = "queued"
		}
		if action.NotifyBan {
			fields["ban_email"] = "queued"
		}
		if len(fields) == 0 {
			return nil
		}
		return tx.Model(&ContentModerationAudit{}).Where("id = ?", event.ID).Updates(fields).Error
	})
	if err != nil {
		return ModerationActionResult{}, err
	}
	event.ViolationCount = violationCount
	return action, nil
}

func SetContentModerationMailStatus(ctx context.Context, auditID int, suspension bool, outcome string) error {
	column := "hit_email"
	if suspension {
		column = "ban_email"
	}
	return moderationAuditDB(ctx).Model(&ContentModerationAudit{}).Where("id = ?", auditID).Update(column, outcome).Error
}

func ActiveContentModerationSuspension(ctx context.Context, userID int) (ContentModerationSuspension, error) {
	database := moderationAuditDB(ctx)
	version := database.Model(&User{}).Select("auth_version").Where("id = ? AND role = ? AND status = ? AND auth_version > 0",
		userID, common.RoleCommonUser, common.UserStatusDisabled)
	var suspension ContentModerationSuspension
	err := database.Where("user_id = ? AND audit_id > 0 AND auth_version = (?)", userID, version).Take(&suspension).Error
	return suspension, err
}

func ReleaseContentModerationSuspension(ctx context.Context, userID, auditID int) error {
	return moderationAuditDB(ctx).Transaction(func(tx *gorm.DB) error {
		var user User
		if err := lockForUpdate(tx).Select("id", "role", "status", "auth_version").First(&user, userID).Error; err != nil {
			return err
		}
		var suspension ContentModerationSuspension
		result := tx.Where("user_id = ? AND audit_id = ?", userID, auditID).Limit(1).Find(&suspension)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 0 || suspension.AuthVersion <= 0 || user.AuthVersion != suspension.AuthVersion || user.Status != common.UserStatusDisabled || user.Role != common.RoleCommonUser {
			return ErrModerationSuspensionChanged
		}
		if _, err := IncrementUserAuthVersionWithTx(tx, userID); err != nil {
			return err
		}
		if err := tx.Model(&User{}).Where("id = ?", userID).Update("status", common.UserStatusEnabled).Error; err != nil {
			return err
		}
		return clearModerationSuspension(tx, suspension, time.Now().Unix())
	})
}

func clearModerationSuspension(tx *gorm.DB, suspension ContentModerationSuspension, now int64) error {
	if err := tx.Model(&ContentModerationSuspension{}).Where("user_id = ?", suspension.UserID).Updates(map[string]any{"auth_version": 0, "cleared_at": now}).Error; err != nil {
		return err
	}
	return tx.Model(&ContentModerationAudit{}).Where("id = ? AND user_id = ?", suspension.AuditID, suspension.UserID).Update("released_at", now).Error
}

func SetUserStatusManually(userID, status, actorRole int) (bool, error) {
	changed := false
	err := DB.Transaction(func(tx *gorm.DB) error {
		var user User
		if err := lockForUpdate(tx).Select("id", "role", "status").First(&user, userID).Error; err != nil {
			return err
		}
		if (actorRole != common.RoleRootUser && actorRole <= user.Role) || (user.Role == common.RoleRootUser && status == common.UserStatusDisabled) {
			return ErrModerationSuspensionChanged
		}
		if status != user.Status {
			if _, err := IncrementUserAuthVersionWithTx(tx, userID); err != nil {
				return err
			}
			if err := tx.Model(&User{}).Where("id = ?", userID).Update("status", status).Error; err != nil {
				return err
			}
			changed = true
		}
		var suspension ContentModerationSuspension
		result := tx.Where("user_id = ? AND auth_version > 0", userID).Limit(1).Find(&suspension)
		if result.Error != nil || result.RowsAffected == 0 {
			return result.Error
		}
		return clearModerationSuspension(tx, suspension, time.Now().Unix())
	})
	return changed && err == nil, err
}

func DeleteExpiredModerationIncidents(ctx context.Context, now int64) error {
	database := moderationAuditDB(ctx)
	snapshot, err := readRequestPluginConfigOptions(database, []any{RequestPluginConfigVersionOption, request_plugin_setting.InstancesOption})
	if err != nil {
		return err
	}
	retentionHours := 90 * 24
	for _, instance := range snapshot.Instances {
		if instance.Plugin != "content-moderation" || instance.ID == "" {
			continue
		}
		var settings struct {
			WindowHours int `json:"auditBanWindowHours"`
		}
		if len(instance.Config) != 0 && common.Unmarshal(instance.Config, &settings) != nil {
			return errors.New("invalid saved content moderation counting window")
		}
		retentionHours = max(retentionHours, request_plugin_setting.ModerationBanWindowHours(settings.WindowHours))
	}
	cutoff := now - int64(retentionHours)*3600
	var ids []int
	if err := database.Model(&ContentModerationIncident{}).Where("created_at < ?", cutoff).Order("created_at ASC").Limit(500).Pluck("id", &ids).Error; err != nil || len(ids) == 0 {
		return err
	}
	return database.Transaction(func(tx *gorm.DB) error {
		version, err := lockRequestPluginConfigVersion(tx)
		if err != nil {
			return err
		}
		if version != snapshot.Version {
			return ErrRequestPluginConfigConflict
		}
		return tx.Where("id IN ? AND created_at < ?", ids, cutoff).Delete(&ContentModerationIncident{}).Error
	})
}
