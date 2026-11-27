package service

import (
	"context"
	"errors"
	"os"
	"sync/atomic"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/logger"
	"github.com/QuantumNous/new-api/model"
)

const moderationRetentionStatusKey = "new-api:moderation-retention:last-cleanup:v1"

type ModerationRetentionStatus struct {
	At            time.Time `json:"last_cleanup_at"`
	DeletedHit    int64     `json:"last_cleanup_deleted_hit"`
	DeletedNonHit int64     `json:"last_cleanup_deleted_non_hit"`
}

var lastModerationCleanup atomic.Pointer[ModerationRetentionStatus]

func LastModerationRetentionCleanup(ctx context.Context) *ModerationRetentionStatus {
	local := lastModerationCleanup.Load()
	client := common.ModerationRedisClient()
	if client == nil {
		return local
	}
	bounded, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	raw, err := client.Get(bounded, moderationRetentionStatusKey).Bytes()
	if err != nil || len(raw) > 512 {
		return local
	}
	var shared ModerationRetentionStatus
	if common.Unmarshal(raw, &shared) != nil || shared.At.IsZero() || shared.DeletedHit < 0 || shared.DeletedNonHit < 0 || (local != nil && !shared.At.After(local.At)) {
		return local
	}
	return &shared
}

func StartContentModerationRetention() {
	if !common.IsMasterNode && os.Getenv("CONTENT_MODERATION_RETENTION_OWNER") != "true" {
		return
	}
	go func() {
		timer := time.NewTimer(5 * time.Minute)
		defer timer.Stop()
		for range timer.C {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
			err := sweepContentModerationRetention(ctx, time.Now())
			cancel()
			if err != nil {
				logger.LogWarn(context.Background(), common.LogText("content moderation retention cleanup failed"))
				timer.Reset(10 * time.Minute)
				continue
			}
			timer.Reset(24 * time.Hour)
		}
	}()
	go func() {
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			now := time.Now()
			payloads, guardErr := model.CleanupExpiredPromptGuardAudits(ctx, now, 500)
			detailErr := model.DeleteExpiredContentModerationAuditDetails(ctx, now.Unix(), 500)
			incidentErr := model.DeleteExpiredModerationIncidents(ctx, now.Unix())
			jobs, jobErr := model.DeleteExpiredPromptGuardJobs(ctx, now.Unix())
			cancel()
			RemovePromptGuardPayloads(context.Background(), append(payloads, jobs...))
			if errors.Join(guardErr, detailErr, incidentErr, jobErr) != nil {
				logger.LogWarn(context.Background(), common.LogText("content moderation retention cleanup failed"))
			}
		}
	}()
}

func sweepContentModerationRetention(ctx context.Context, cutoff time.Time) error {
	const batchSize = 500
	var status ModerationRetentionStatus
	for {
		bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
		batch, err := model.CleanupExpiredContentModeration(bounded, cutoff, batchSize)
		cancel()
		if err != nil {
			return err
		}
		RemovePromptGuardPayloads(ctx, batch.Payloads)
		status.DeletedHit += batch.DeletedHit
		status.DeletedNonHit += batch.DeletedNonHit
		if !batch.More {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	status.At = time.Now()
	lastModerationCleanup.Store(&status)
	if client := common.ModerationRedisClient(); client != nil {
		if raw, err := common.Marshal(status); err == nil {
			bounded, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
			defer cancel()
			_ = client.Set(bounded, moderationRetentionStatusKey, raw, 0).Err()
		}
	}
	return nil
}
