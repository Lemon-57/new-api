package model

import (
	"context"
	"time"

	"gorm.io/gorm"
)

type PromptGuardJobCounts struct {
	Staging    int64 `json:"staging"`
	Queued     int64 `json:"queued"`
	Processing int64 `json:"processing"`
	Retry      int64 `json:"retry"`
	Done       int64 `json:"done"`
	Failed     int64 `json:"failed"`
}

func (counts PromptGuardJobCounts) Active() int64 {
	return counts.Staging + counts.Queued + counts.Processing + counts.Retry
}

func CountPromptGuardJobs(ctx context.Context) (PromptGuardJobCounts, error) {
	var counts PromptGuardJobCounts
	var results []struct {
		State PromptGuardJobState
		Total int64
	}
	if err := moderationAuditDB(ctx).Model(&PromptGuardJob{}).Select("state, COUNT(*) AS total").Group("state").Scan(&results).Error; err != nil {
		return counts, err
	}
	for _, result := range results {
		switch result.State {
		case PromptGuardJobStaging:
			counts.Staging = result.Total
		case PromptGuardJobQueued:
			counts.Queued = result.Total
		case PromptGuardJobProcessing:
			counts.Processing = result.Total
		case PromptGuardJobRetry:
			counts.Retry = result.Total
		case PromptGuardJobDone:
			counts.Done = result.Total
		case PromptGuardJobFailed:
			counts.Failed = result.Total
		}
	}
	return counts, nil
}

func DuePromptGuardJobs(ctx context.Context, instances []string, now time.Time) (map[string]int, error) {
	var rows []struct {
		InstanceID string
		Total      int
	}
	err := moderationAuditDB(ctx).Model(&PromptGuardJob{}).
		Where("instance_id IN ? AND state IN ? AND next_attempt_at <= ? AND payload_expires_at > ?", instances, promptGuardReadyStates, now.Unix(), now.Unix()).
		Select("instance_id, COUNT(*) AS total").Group("instance_id").Scan(&rows).Error
	if err != nil {
		return nil, err
	}
	counts := make(map[string]int, len(rows))
	for _, row := range rows {
		counts[row.InstanceID] = row.Total
	}
	return counts, nil
}

type PromptGuardJobFilter struct {
	State      PromptGuardJobState
	RequestID  string
	InstanceID string
	BeforeID   int64
	Limit      int
}

func ValidPromptGuardJobState(state PromptGuardJobState) bool {
	switch state {
	case "", PromptGuardJobStaging, PromptGuardJobQueued, PromptGuardJobProcessing, PromptGuardJobRetry, PromptGuardJobDone, PromptGuardJobFailed:
		return true
	default:
		return false
	}
}

func ListPromptGuardJobs(ctx context.Context, filter PromptGuardJobFilter) ([]PromptGuardJob, bool, error) {
	query := moderationAuditDB(ctx).Session(&gorm.Session{QueryFields: true}).Model(&PromptGuardJob{})
	if filter.State != "" {
		query = query.Where("state = ?", filter.State)
	}
	if filter.RequestID != "" {
		query = query.Where("request_id = ?", filter.RequestID)
	}
	if filter.InstanceID != "" {
		query = query.Where("instance_id = ?", filter.InstanceID)
	}
	if filter.BeforeID > 0 {
		query = query.Where("id < ?", filter.BeforeID)
	}
	limit := min(max(filter.Limit, 1), 100)
	jobs := make([]PromptGuardJob, 0, limit+1)
	if err := query.Order("id DESC").Limit(limit + 1).Find(&jobs).Error; err != nil {
		return nil, false, err
	}
	more := len(jobs) > limit
	if more {
		jobs = jobs[:limit]
	}
	return jobs, more, nil
}

type PromptGuardJobRecovery struct {
	Ref           PromptGuardJobRef
	PreviousState PromptGuardJobState
	State         PromptGuardJobState
	ErrorCode     string
}

func ReclaimPromptGuardJobs(ctx context.Context, now time.Time, stagingTimeout time.Duration) ([]PromptGuardJobRecovery, error) {
	database := moderationAuditDB(ctx).Session(&gorm.Session{QueryFields: true})
	var jobs []PromptGuardJob
	stamp := now.Unix()
	if err := database.Where("(state = ? AND updated_at <= ?) OR (state = ? AND lease_until <= ?) OR (state IN ? AND payload_expires_at <= ?)",
		PromptGuardJobStaging, now.Add(-stagingTimeout).Unix(), PromptGuardJobProcessing, stamp, promptGuardReadyStates, stamp).
		Order("updated_at ASC, id ASC").Limit(100).Find(&jobs).Error; err != nil {
		return nil, err
	}
	var recovered []PromptGuardJobRecovery
	for _, job := range jobs {
		query := database.Model(&PromptGuardJob{}).Where("id = ? AND state = ? AND claim_version = ?", job.ID, job.State, job.ClaimVersion)
		recovery := PromptGuardJobRecovery{Ref: job.Ref(), PreviousState: job.State, State: PromptGuardJobFailed, ErrorCode: "payload_expired"}
		if job.State == PromptGuardJobStaging {
			recovery.ErrorCode = "staging_timeout"
		}
		if job.State == PromptGuardJobProcessing {
			recovery.ErrorCode = "processing_lease_expired"
			query = query.Where("lease_until <= ?", stamp)
			if job.Attempts < MaxPromptGuardJobAttempts && job.PayloadExpiresAt > stamp {
				recovery.State = PromptGuardJobRetry
			}
		}
		updates := promptGuardTerminalFields(PromptGuardJobFailed, recovery.ErrorCode, stamp)
		if recovery.State == PromptGuardJobRetry {
			updates = map[string]any{"state": PromptGuardJobRetry, "lease_until": 0, "next_attempt_at": stamp, "updated_at": stamp, "last_error_code": recovery.ErrorCode}
		}
		result := query.Updates(updates)
		if result.Error != nil {
			return recovered, result.Error
		}
		if result.RowsAffected == 1 {
			recovered = append(recovered, recovery)
		}
	}
	return recovered, nil
}

func DeleteExpiredPromptGuardJobs(ctx context.Context, now int64) ([]PromptGuardJobRef, error) {
	var removed []PromptGuardJobRef
	err := moderationAuditDB(ctx).Transaction(func(tx *gorm.DB) error {
		audits := tx.Model(&ContentModerationAudit{}).Select("id")
		query := tx.Model(&PromptGuardJob{}).Where("retain_until <= ? AND state IN ? AND audit_id NOT IN (?)", now,
			[]PromptGuardJobState{PromptGuardJobDone, PromptGuardJobFailed}, audits)
		var jobs []PromptGuardJob
		if err := lockForUpdate(query).Select("id", "event_key").Order("retain_until ASC, id ASC").Limit(500).Find(&jobs).Error; err != nil {
			return err
		}
		if len(jobs) == 0 {
			return nil
		}
		ids := make([]int64, 0, len(jobs))
		for _, job := range jobs {
			ids = append(ids, job.ID)
			removed = append(removed, job.Ref())
		}
		return tx.Where("id IN ?", ids).Delete(&PromptGuardJob{}).Error
	})
	if err != nil {
		return nil, err
	}
	return removed, nil
}
