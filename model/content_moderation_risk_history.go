package model

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"

	"gorm.io/gorm"
)

type ContentModerationRiskEntry struct {
	Fingerprint string `gorm:"primaryKey;size:64"`
	InstanceID  string `gorm:"size:128;not null;index"`
	Category    string `gorm:"size:128"`
}

type ModerationRiskHashRemoval struct {
	UpdatedAudits int64 `json:"updated_rows"`
	RemovedHashes int64 `json:"removed_hashes"`
}

var moderationRiskEngines = []string{"openai", "typesafe"}
var moderationRiskSeedDecisions = []string{ModerationAuditBlock, ModerationAuditHit}

func NormalizeModerationRiskFingerprint(value string) string {
	value = strings.TrimSpace(value)
	if len(value) != sha256.Size*2 {
		return ""
	}
	var digest [sha256.Size]byte
	if _, err := hex.Decode(digest[:], []byte(value)); err != nil {
		return ""
	}
	return strings.ToLower(value)
}

func (event *ContentModerationAudit) seedsRiskHistory() bool {
	return event.RiskHash != "" && event.Stage == "ingress" && event.Mode != "only_record" &&
		slices.Contains(moderationRiskEngines, event.Engine) && slices.Contains(moderationRiskSeedDecisions, event.Decision)
}

func legacyModerationRiskHistory(database *gorm.DB, now int64) *gorm.DB {
	return database.Model(&ContentModerationAudit{}).Where("expires_at > ? AND stage = ? AND mode <> ? AND engine IN ? AND decision IN ?",
		now, "ingress", "only_record", moderationRiskEngines, moderationRiskSeedDecisions)
}

func CountContentModerationRiskHashes(ctx context.Context, now int64) (int64, error) {
	database := moderationAuditDB(ctx)
	stored := database.Model(&ContentModerationRiskEntry{}).Select("fingerprint").Where("fingerprint <> ?", "")
	legacy := legacyModerationRiskHistory(database, now).Select("risk_hash AS fingerprint").Where("risk_hash <> ?", "")
	var count int64
	err := database.Table("(? UNION ?) AS moderation_risk_fingerprints", stored, legacy).Count(&count).Error
	return count, err
}

func ContentModerationHistory(ctx context.Context, fingerprint string, now int64) (string, bool, error) {
	if fingerprint == "" {
		return "", false, nil
	}
	database := moderationAuditDB(ctx)
	var entry ContentModerationRiskEntry
	result := database.Select("category").Where("fingerprint = ?", fingerprint).Limit(1).Find(&entry)
	if result.Error != nil || result.RowsAffected != 0 {
		return entry.Category, result.RowsAffected == 1, result.Error
	}
	var event ContentModerationAudit
	result = legacyModerationRiskHistory(database, now).Select("category").Where("risk_hash = ?", fingerprint).Order("id DESC").Limit(1).Find(&event)
	return event.Category, result.RowsAffected == 1, result.Error
}

func DeleteContentModerationRiskHash(ctx context.Context, auditID int) (ModerationRiskHashRemoval, error) {
	var removed ModerationRiskHashRemoval
	err := moderationAuditDB(ctx).Transaction(func(tx *gorm.DB) error {
		var event ContentModerationAudit
		if err := tx.Select("risk_hash").First(&event, auditID).Error; err != nil {
			return err
		}
		if event.RiskHash == "" {
			return nil
		}
		var err error
		removed, err = removeContentModerationRiskHashes(tx, "", event.RiskHash)
		return err
	})
	if err != nil {
		return ModerationRiskHashRemoval{}, err
	}
	return removed, nil
}

func ClearContentModerationRiskHashes(ctx context.Context, instanceID string) (ModerationRiskHashRemoval, error) {
	if instanceID == "" {
		return ModerationRiskHashRemoval{}, gorm.ErrMissingWhereClause
	}
	return clearModerationRiskHashScope(ctx, instanceID, "")
}

func DeleteContentModerationRiskFingerprint(ctx context.Context, fingerprint string) (ModerationRiskHashRemoval, error) {
	fingerprint = NormalizeModerationRiskFingerprint(fingerprint)
	if fingerprint == "" {
		return ModerationRiskHashRemoval{}, gorm.ErrMissingWhereClause
	}
	return clearModerationRiskHashScope(ctx, "", fingerprint)
}

func ClearAllContentModerationRiskHashes(ctx context.Context) (ModerationRiskHashRemoval, error) {
	return clearModerationRiskHashScope(ctx, "", "")
}

func clearModerationRiskHashScope(ctx context.Context, instanceID, fingerprint string) (ModerationRiskHashRemoval, error) {
	var removed ModerationRiskHashRemoval
	err := moderationAuditDB(ctx).Transaction(func(tx *gorm.DB) error {
		var err error
		removed, err = removeContentModerationRiskHashes(tx, instanceID, fingerprint)
		return err
	})
	if err != nil {
		return ModerationRiskHashRemoval{}, err
	}
	return removed, nil
}

func removeContentModerationRiskHashes(tx *gorm.DB, instanceID, fingerprint string) (ModerationRiskHashRemoval, error) {
	audits := tx.Model(&ContentModerationAudit{}).Where("risk_hash <> ?", "")
	entries := tx.Where("fingerprint <> ?", "")
	if instanceID != "" {
		stored := tx.Model(&ContentModerationRiskEntry{}).Select("fingerprint")
		owned := tx.Model(&ContentModerationRiskEntry{}).Select("fingerprint").Where("instance_id = ?", instanceID)
		audits = audits.Where("(instance_id = ? AND risk_hash NOT IN (?)) OR risk_hash IN (?)", instanceID, stored, owned)
		entries = entries.Where("instance_id = ?", instanceID)
	}
	if fingerprint != "" {
		audits = audits.Where("risk_hash = ?", fingerprint)
		entries = entries.Where("fingerprint = ?", fingerprint)
	}
	updated := audits.Update("risk_hash", "")
	if updated.Error != nil {
		return ModerationRiskHashRemoval{}, updated.Error
	}
	deleted := entries.Delete(&ContentModerationRiskEntry{})
	return ModerationRiskHashRemoval{UpdatedAudits: updated.RowsAffected, RemovedHashes: deleted.RowsAffected}, deleted.Error
}
