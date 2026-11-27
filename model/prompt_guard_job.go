package model

import (
	"context"
	"errors"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type PromptGuardJobState string

const (
	PromptGuardJobStaging      PromptGuardJobState = "staging"
	PromptGuardJobQueued       PromptGuardJobState = "queued"
	PromptGuardJobProcessing   PromptGuardJobState = "processing"
	PromptGuardJobRetry        PromptGuardJobState = "retry"
	PromptGuardJobDone         PromptGuardJobState = "done"
	PromptGuardJobFailed       PromptGuardJobState = "failed"
	MaxPromptGuardJobAttempts                      = 3
	MaxPromptGuardPayloadBytes                     = 16 << 20
	maxPromptGuardActiveJobs                       = 100000
)

var (
	ErrPromptGuardQueueFull = errors.New("prompt guard queue full")
	ErrPromptGuardLeaseLost = errors.New("prompt guard claim expired or replaced")
)

var promptGuardActiveStates = []PromptGuardJobState{PromptGuardJobStaging, PromptGuardJobQueued, PromptGuardJobProcessing, PromptGuardJobRetry}
var promptGuardReadyStates = []PromptGuardJobState{PromptGuardJobQueued, PromptGuardJobRetry}

type PromptGuardJob struct {
	ID                         int64               `json:"id" gorm:"primaryKey"`
	EventKey                   string              `json:"-" gorm:"size:64;uniqueIndex;not null"`
	InstanceID                 string              `json:"instance_id" gorm:"size:128;not null;index:idx_guard_due,priority:1"`
	InstanceName               string              `json:"instance_name" gorm:"size:128"`
	RequestID                  string              `json:"request_id" gorm:"size:128;index"`
	UserID                     int                 `json:"user_id"`
	APIKeyID                   int                 `json:"api_key_id,omitempty"`
	APIKeyName                 string              `json:"api_key_name,omitempty" gorm:"size:128"`
	GroupName                  string              `json:"group_name,omitempty" gorm:"size:64"`
	Endpoint                   string              `json:"endpoint,omitempty" gorm:"size:192"`
	Model                      string              `json:"model,omitempty" gorm:"size:128"`
	Stage                      string              `json:"stage" gorm:"size:16"`
	Mode                       string              `json:"mode" gorm:"size:16"`
	PromptHash                 string              `json:"prompt_hash,omitempty" gorm:"size:64"`
	InputExcerpt               string              `json:"input_excerpt,omitempty" gorm:"size:240"`
	ConfigVersion              int64               `json:"config_version,omitempty"`
	ConfigHash                 string              `json:"-" gorm:"size:64"`
	State                      PromptGuardJobState `json:"state" gorm:"size:16;not null;index;index:idx_guard_due,priority:2"`
	Attempts                   int                 `json:"attempts"`
	ClaimVersion               int64               `json:"-"`
	NextAttemptAt              int64               `json:"next_attempt_at,omitempty" gorm:"index:idx_guard_due,priority:3"`
	LeaseUntil                 int64               `json:"-" gorm:"index"`
	PayloadExpiresAt           int64               `json:"-" gorm:"index"`
	PayloadBytes               int                 `json:"-"`
	EnqueuedAtMS               int64               `json:"-"`
	QueueDelayMS               *int64              `json:"-" gorm:"-"`
	StartedAt                  int64               `json:"started_at,omitempty"`
	FinishedAt                 int64               `json:"finished_at,omitempty"`
	LastErrorCode              string              `json:"last_error_code,omitempty" gorm:"size:64"`
	AuditID                    int                 `json:"audit_id,omitempty" gorm:"index"`
	CreatedAt                  int64               `json:"created_at" gorm:"autoCreateTime:false"`
	UpdatedAt                  int64               `json:"updated_at" gorm:"autoUpdateTime:false"`
	RetainUntil                int64               `json:"-" gorm:"index"`
	PromptGuardRequestMetadata `gorm:"embedded"`
}

type PromptGuardQueueGate struct {
	ID int `gorm:"primaryKey;autoIncrement:false"`
}

type PromptGuardJobRef struct {
	ID       int64
	EventKey string
}

func (job PromptGuardJob) Ref() PromptGuardJobRef {
	return PromptGuardJobRef{ID: job.ID, EventKey: job.EventKey}
}

func AdmitPromptGuardJob(ctx context.Context, job *PromptGuardJob, capacity int, now time.Time) (bool, error) {
	if job.EventKey == "" || job.InstanceID == "" || capacity < 1 || job.PayloadBytes < 1 || job.PayloadBytes > MaxPromptGuardPayloadBytes || job.PayloadExpiresAt <= now.Unix() {
		return false, errors.New("invalid prompt guard admission")
	}
	inserted := false
	err := moderationAuditDB(ctx).Transaction(func(tx *gorm.DB) error {
		gate := PromptGuardQueueGate{ID: 1}
		if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&gate).Error; err != nil {
			return err
		}
		if err := lockForUpdate(tx).Take(&gate, 1).Error; err != nil {
			return err
		}
		var existing PromptGuardJob
		result := tx.Select("id").Where("event_key = ?", job.EventKey).Limit(1).Find(&existing)
		if result.Error != nil || result.RowsAffected != 0 {
			return result.Error
		}
		var usage struct {
			Jobs  int64
			Bytes int64
		}
		if err := tx.Model(&PromptGuardJob{}).Where("state IN ?", promptGuardActiveStates).Select("COUNT(*) AS jobs, COALESCE(SUM(payload_bytes), 0) AS bytes").Scan(&usage).Error; err != nil {
			return err
		}
		if usage.Jobs >= maxPromptGuardActiveJobs || usage.Bytes+int64(job.PayloadBytes) > MaxPromptGuardPayloadBytes {
			return ErrPromptGuardQueueFull
		}
		var active int64
		if err := tx.Model(&PromptGuardJob{}).Where("instance_id = ? AND state IN ?", job.InstanceID, promptGuardActiveStates).Count(&active).Error; err != nil {
			return err
		}
		if active >= int64(capacity) {
			return ErrPromptGuardQueueFull
		}
		job.State, job.UpdatedAt, job.EnqueuedAtMS = PromptGuardJobStaging, now.Unix(), 0
		inserted = true
		return tx.Create(job).Error
	})
	return inserted && err == nil, err
}

func PublishPromptGuardJob(ctx context.Context, ref PromptGuardJobRef, now time.Time) error {
	result := moderationAuditDB(ctx).Model(&PromptGuardJob{}).Where("id = ? AND event_key = ? AND state = ? AND payload_expires_at > ?", ref.ID, ref.EventKey, PromptGuardJobStaging, now.Unix()).Updates(map[string]any{
		"state": PromptGuardJobQueued, "next_attempt_at": now.Unix(), "updated_at": now.Unix(), "enqueued_at_ms": now.UnixMilli(),
	})
	return requirePromptGuardTransition(result)
}

func FailStagingPromptGuardJob(ctx context.Context, ref PromptGuardJobRef, code string, now time.Time) error {
	result := moderationAuditDB(ctx).Model(&PromptGuardJob{}).Where("id = ? AND event_key = ? AND state = ?", ref.ID, ref.EventKey, PromptGuardJobStaging).Updates(promptGuardTerminalFields(PromptGuardJobFailed, code, now.Unix()))
	return requirePromptGuardTransition(result)
}

func ClaimPromptGuardJob(ctx context.Context, instanceID string, now time.Time, lease time.Duration) (*PromptGuardJob, error) {
	database := moderationAuditDB(ctx).Session(&gorm.Session{QueryFields: true})
	for range 4 {
		var job PromptGuardJob
		eligible := database.Where("instance_id = ? AND state IN ? AND next_attempt_at <= ? AND payload_expires_at > ? AND attempts < ?", instanceID, promptGuardReadyStates, now.Unix(), now.Unix(), MaxPromptGuardJobAttempts)
		if err := eligible.Order("next_attempt_at ASC, id ASC").Take(&job).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil, nil
			}
			return nil, err
		}
		leaseUntil := now.Add(lease).Unix()
		result := database.Model(&PromptGuardJob{}).Where("id = ? AND event_key = ? AND state = ? AND claim_version = ?", job.ID, job.EventKey, job.State, job.ClaimVersion).Updates(map[string]any{
			"state": PromptGuardJobProcessing, "attempts": job.Attempts + 1, "claim_version": job.ClaimVersion + 1, "lease_until": leaseUntil,
			"started_at": now.Unix(), "updated_at": now.Unix(), "next_attempt_at": 0,
		})
		if result.Error != nil {
			return nil, result.Error
		}
		if result.RowsAffected == 1 {
			job.State, job.LeaseUntil, job.StartedAt = PromptGuardJobProcessing, leaseUntil, now.Unix()
			if claimAtMS := now.UnixMilli(); job.EnqueuedAtMS > 0 && claimAtMS >= job.EnqueuedAtMS {
				job.QueueDelayMS = new(claimAtMS - job.EnqueuedAtMS)
			}
			job.Attempts++
			job.ClaimVersion++
			return &job, nil
		}
	}
	return nil, nil
}

func RefreshPromptGuardLease(ctx context.Context, job *PromptGuardJob, now time.Time, lease time.Duration) error {
	database := moderationAuditDB(ctx)
	stamp, deadline := now.Unix(), now.Add(lease).Unix()
	updated := ownedPromptGuardJob(database, job, stamp).Where("lease_until < ?", deadline).Updates(map[string]any{
		"lease_until": deadline, "updated_at": stamp,
	})
	if updated.Error != nil || updated.RowsAffected != 0 {
		return requirePromptGuardTransition(updated)
	}
	var current PromptGuardJob
	return requirePromptGuardTransition(ownedPromptGuardJob(database, job, stamp).Where("lease_until >= ?", deadline).Select("id").Limit(1).Find(&current))
}

func RetryPromptGuardJob(ctx context.Context, job *PromptGuardJob, code string, now, retryAt time.Time) error {
	if job.Attempts >= MaxPromptGuardJobAttempts || retryAt.Unix() >= job.PayloadExpiresAt {
		return errors.New("prompt guard retry out of budget")
	}
	result := ownedPromptGuardJob(moderationAuditDB(ctx), job, now.Unix()).Updates(map[string]any{
		"state": PromptGuardJobRetry, "next_attempt_at": retryAt.Unix(), "lease_until": 0, "updated_at": now.Unix(), "last_error_code": code,
	})
	return requirePromptGuardTransition(result)
}

func FinishPromptGuardJob(ctx context.Context, job *PromptGuardJob, code string, event *ContentModerationAudit, now time.Time) error {
	state := PromptGuardJobDone
	if code != "" {
		state = PromptGuardJobFailed
	}
	return moderationAuditDB(ctx).Transaction(func(tx *gorm.DB) error {
		if err := requirePromptGuardTransition(ownedPromptGuardJob(tx, job, now.Unix()).Updates(promptGuardTerminalFields(state, code, now.Unix()))); err != nil {
			return err
		}
		return attachPromptGuardAudit(tx, job, event)
	})
}

func RecordSynchronousPromptGuardJob(ctx context.Context, job *PromptGuardJob, code string, event *ContentModerationAudit, now time.Time) error {
	job.State, job.LastErrorCode = PromptGuardJobDone, code
	if code != "" {
		job.State = PromptGuardJobFailed
	}
	job.Attempts, job.StartedAt, job.FinishedAt, job.UpdatedAt = 1, job.CreatedAt, now.Unix(), now.Unix()
	return moderationAuditDB(ctx).Transaction(func(tx *gorm.DB) error {
		result := tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "event_key"}}, DoNothing: true}).Create(job)
		if result.Error != nil || result.RowsAffected == 0 || job.ID <= 0 {
			return result.Error
		}
		return attachPromptGuardAudit(tx, job, event)
	})
}

func attachPromptGuardAudit(tx *gorm.DB, job *PromptGuardJob, event *ContentModerationAudit) error {
	if event == nil {
		return nil
	}
	if event.EventKey != job.EventKey || event.Engine != ModerationAuditPromptGuard {
		return errors.New("prompt guard event does not match the job")
	}
	event.GuardJobID = job.ID
	event.QueueDelayMS = job.QueueDelayMS
	event.PromptGuardRequestMetadata = job.PromptGuardRequestMetadata
	if err := storeContentModerationAudit(tx, event); err != nil {
		return err
	}
	if event.ID <= 0 {
		if err := tx.Select("id").Where("event_key = ?", event.EventKey).Take(event).Error; err != nil {
			return err
		}
	}
	return tx.Model(&PromptGuardJob{}).Where("id = ?", job.ID).Updates(map[string]any{
		"audit_id": event.ID, "retain_until": event.ExpiresAt, "input_excerpt": event.InputExcerpt,
	}).Error
}

func ownedPromptGuardJob(database *gorm.DB, job *PromptGuardJob, now int64) *gorm.DB {
	return database.Model(&PromptGuardJob{}).Where("id = ? AND event_key = ? AND state = ? AND claim_version = ? AND lease_until > ?", job.ID, job.EventKey, PromptGuardJobProcessing, job.ClaimVersion, now)
}

func promptGuardTerminalFields(state PromptGuardJobState, code string, now int64) map[string]any {
	return map[string]any{"state": state, "last_error_code": code, "lease_until": 0, "next_attempt_at": 0, "finished_at": now, "updated_at": now, "payload_bytes": 0}
}

func requirePromptGuardTransition(result *gorm.DB) error {
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return ErrPromptGuardLeaseLost
	}
	return nil
}
