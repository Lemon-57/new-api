package model

import (
	"context"
	"errors"
	"time"

	"gorm.io/gorm"
)

const MaxModerationAuditDeleteIDs = 500
const moderationAuditDeleteBatch = 200

type ModerationAuditDeleteSnapshot struct {
	MatchedCount  int64 `json:"matched_count"`
	SnapshotMaxID int   `json:"snapshot_max_id"`
	AsOf          int64 `json:"-" gorm:"-"`
	ConfigVersion int64 `json:"-" gorm:"-"`
}

type ModerationAuditDeleteResult struct {
	DeletedEvents int64
	DeletedJobs   int64
	Payloads      []PromptGuardJobRef
}

func PreviewContentModerationDelete(ctx context.Context, filter ContentModerationAuditFilter) (ModerationAuditDeleteSnapshot, error) {
	if filter.Start <= 0 || filter.End <= filter.Start || filter.BeforeID != 0 || filter.Limit != 0 {
		return ModerationAuditDeleteSnapshot{}, gorm.ErrMissingWhereClause
	}
	var snapshot ModerationAuditDeleteSnapshot
	asOf := time.Now().Unix()
	database := moderationAuditDB(ctx)
	policies, err := readModerationRetentionPolicies(database)
	if err != nil {
		return snapshot, err
	}
	query := policies.expiryScope(contentModerationAuditQuery(database, filter), asOf, false).
		Where("created_at <= ? AND (released_at IS NULL OR released_at < ?)", asOf, asOf)
	err = deletableModerationAudits(query).Select("COUNT(*) AS matched_count, COALESCE(MAX(id), 0) AS snapshot_max_id").Scan(&snapshot).Error
	snapshot.AsOf, snapshot.ConfigVersion = asOf, policies.version
	return snapshot, err
}

func DeleteContentModerationAuditIDs(ctx context.Context, ids []int) (ModerationAuditDeleteResult, error) {
	if len(ids) == 0 || len(ids) > MaxModerationAuditDeleteIDs {
		return ModerationAuditDeleteResult{}, errors.New("invalid moderation audit delete batch")
	}
	for _, id := range ids {
		if id <= 0 {
			return ModerationAuditDeleteResult{}, errors.New("invalid moderation audit identifier")
		}
	}
	return deleteModerationAuditBatch(ctx, len(ids), func(tx *gorm.DB) (*gorm.DB, error) {
		return tx.Model(&ContentModerationAudit{}).Where("id IN ?", ids), nil
	})
}

func DeleteContentModerationAuditsByFilter(ctx context.Context, filter ContentModerationAuditFilter, snapshot ModerationAuditDeleteSnapshot) (ModerationAuditDeleteResult, error) {
	if filter.Start <= 0 || filter.End <= filter.Start || filter.BeforeID != 0 || filter.Limit != 0 || snapshot.SnapshotMaxID <= 0 || snapshot.AsOf <= 0 || snapshot.ConfigVersion <= 0 {
		return ModerationAuditDeleteResult{}, gorm.ErrMissingWhereClause
	}
	now := time.Now().Unix()
	var total ModerationAuditDeleteResult
	for {
		deleted, err := deleteModerationAuditBatch(ctx, moderationAuditDeleteBatch, func(tx *gorm.DB) (*gorm.DB, error) {
			version, err := lockRequestPluginConfigVersion(tx)
			if err != nil {
				return nil, err
			}
			if version != snapshot.ConfigVersion {
				return nil, ErrRequestPluginConfigConflict
			}
			policies, err := readModerationRetentionPolicies(tx)
			if err != nil {
				return nil, err
			}
			return policies.expiryScope(contentModerationAuditQuery(tx, filter), now, false).
				Where("id <= ? AND created_at <= ? AND (released_at IS NULL OR released_at < ?)", snapshot.SnapshotMaxID, snapshot.AsOf, snapshot.AsOf), nil
		})
		total.DeletedEvents += deleted.DeletedEvents
		total.DeletedJobs += deleted.DeletedJobs
		total.Payloads = append(total.Payloads, deleted.Payloads...)
		if err != nil || deleted.DeletedEvents < moderationAuditDeleteBatch {
			return total, err
		}
	}
}

func deletableModerationAudits(query *gorm.DB) *gorm.DB {
	return query.Where("(auto_disabled IS NULL OR auto_disabled = ? OR released_at > 0)", false)
}

func deleteModerationAuditBatch(ctx context.Context, limit int, scoped func(*gorm.DB) (*gorm.DB, error)) (ModerationAuditDeleteResult, error) {
	var deleted ModerationAuditDeleteResult
	err := moderationAuditDB(ctx).Transaction(func(tx *gorm.DB) error {
		query, err := scoped(tx)
		if err != nil {
			return err
		}
		var ids []int
		if err := lockForUpdate(deletableModerationAudits(query)).Order("id ASC").Limit(limit).Pluck("id", &ids).Error; err != nil || len(ids) == 0 {
			return err
		}
		deleted, err = deleteSelectedModerationAudits(tx, ids)
		return err
	})
	if err != nil {
		return ModerationAuditDeleteResult{}, err
	}
	return deleted, nil
}

func deleteSelectedModerationAudits(tx *gorm.DB, ids []int) (ModerationAuditDeleteResult, error) {
	result := deletableModerationAudits(tx).Where("id IN ?", ids).Delete(&ContentModerationAudit{})
	if result.Error != nil {
		return ModerationAuditDeleteResult{}, result.Error
	}
	if result.RowsAffected != int64(len(ids)) {
		return ModerationAuditDeleteResult{}, errors.New("moderation audit deletion scope changed")
	}
	deleted := ModerationAuditDeleteResult{DeletedEvents: result.RowsAffected}
	if err := tx.Where("audit_id IN ?", ids).Delete(&ContentModerationAuditDetail{}).Error; err != nil {
		return ModerationAuditDeleteResult{}, err
	}
	var jobs []PromptGuardJob
	if err := tx.Select("id", "event_key").Where("audit_id IN ? AND state IN ?", ids, []PromptGuardJobState{PromptGuardJobDone, PromptGuardJobFailed}).Find(&jobs).Error; err != nil {
		return ModerationAuditDeleteResult{}, err
	}
	if len(jobs) == 0 {
		return deleted, nil
	}
	jobIDs := make([]int64, 0, len(jobs))
	for _, job := range jobs {
		jobIDs = append(jobIDs, job.ID)
		deleted.Payloads = append(deleted.Payloads, job.Ref())
	}
	result = tx.Where("id IN ?", jobIDs).Delete(&PromptGuardJob{})
	deleted.DeletedJobs = result.RowsAffected
	return deleted, result.Error
}
