package model

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
	"gorm.io/gorm"
)

const moderationRetentionDay = 86400

var moderationHitDecisions = []string{ModerationAuditBlock, ModerationAuditHit, ModerationAuditHistory, ModerationAuditCyberPolicy, ModerationAuditFlag}

type ModerationRetentionDays struct {
	HitDays    int `json:"auditHitRetentionDays"`
	NonHitDays int `json:"auditNonHitRetentionDays"`
}

func (policy ModerationRetentionDays) Expiry(createdAt int64, decision string) int64 {
	if slices.Contains(moderationHitDecisions, decision) {
		return createdAt + policy.hitSeconds()
	}
	return createdAt + policy.nonHitSeconds()
}

func (policy ModerationRetentionDays) hitSeconds() int64 {
	if policy.HitDays == 0 {
		return 180 * moderationRetentionDay
	}
	return int64(min(3650, max(1, policy.HitDays))) * moderationRetentionDay
}

func (policy ModerationRetentionDays) nonHitSeconds() int64 {
	if policy.NonHitDays == 0 {
		return 3 * moderationRetentionDay
	}
	return int64(min(3, max(1, policy.NonHitDays))) * moderationRetentionDay
}

type moderationRetentionPolicies struct {
	version int64
	days    map[string]ModerationRetentionDays
}

func readModerationRetentionPolicies(database *gorm.DB) (moderationRetentionPolicies, error) {
	snapshot, err := readRequestPluginConfigOptions(database, []any{RequestPluginConfigVersionOption, request_plugin_setting.InstancesOption})
	if err != nil {
		return moderationRetentionPolicies{}, err
	}
	policies := moderationRetentionPolicies{version: snapshot.Version, days: make(map[string]ModerationRetentionDays)}
	for _, instance := range snapshot.Instances {
		if instance.Plugin != "content-moderation" || instance.ID == "" {
			continue
		}
		var policy ModerationRetentionDays
		if len(instance.Config) > 0 && common.Unmarshal(instance.Config, &policy) != nil {
			return moderationRetentionPolicies{}, errors.New("invalid saved moderation retention configuration")
		}
		policies.days[instance.ID] = policy
	}
	return policies, nil
}

func (policies moderationRetentionPolicies) expiryScope(query *gorm.DB, now int64, expired bool) *gorm.DB {
	if len(policies.days) == 0 {
		if expired {
			return query.Where("expires_at <= ?", now)
		}
		return query.Where("expires_at > ?", now)
	}
	ids := slices.Sorted(maps.Keys(policies.days))
	var lifetime strings.Builder
	args := make([]any, 0, len(ids)+2)
	lifetime.WriteString("(CASE WHEN engine IN ? THEN CASE instance_id")
	args = append(args, []string{"openai", "typesafe"})
	for _, id := range ids {
		policy := policies.days[id]
		lifetime.WriteString(" WHEN ? THEN created_at + CASE WHEN decision IN ? THEN ")
		lifetime.WriteString(strconv.FormatInt(policy.hitSeconds(), 10))
		lifetime.WriteString(" ELSE ")
		lifetime.WriteString(strconv.FormatInt(policy.nonHitSeconds(), 10))
		lifetime.WriteString(" END")
		args = append(args, id, moderationHitDecisions)
	}
	lifetime.WriteString(" ELSE expires_at END ELSE expires_at END)")
	if expired {
		lifetime.WriteString(" <= ?")
	} else {
		lifetime.WriteString(" > ?")
	}
	return query.Where(lifetime.String(), append(args, now)...)
}

type ModerationRetentionCleanup struct {
	DeletedHit    int64
	DeletedNonHit int64
	Payloads      []PromptGuardJobRef
	More          bool
}

func CleanupExpiredContentModeration(ctx context.Context, now time.Time, batch int) (ModerationRetentionCleanup, error) {
	return cleanupExpiredModerationAudits(ctx, now, batch, false)
}

func CleanupExpiredPromptGuardAudits(ctx context.Context, now time.Time, batch int) ([]PromptGuardJobRef, error) {
	cleanup, err := cleanupExpiredModerationAudits(ctx, now, batch, true)
	return cleanup.Payloads, err
}

func cleanupExpiredModerationAudits(ctx context.Context, now time.Time, batch int, promptGuard bool) (ModerationRetentionCleanup, error) {
	batch = min(1000, max(1, batch))
	database := moderationAuditDB(ctx)
	var policies moderationRetentionPolicies
	expired := database.Model(&ContentModerationAudit{}).Where("engine = ? AND expires_at <= ?", ModerationAuditPromptGuard, now.Unix())
	if !promptGuard {
		var err error
		policies, err = readModerationRetentionPolicies(database)
		if err != nil {
			return ModerationRetentionCleanup{}, err
		}
		expired = policies.expiryScope(database.Model(&ContentModerationAudit{}).Where("engine <> ?", ModerationAuditPromptGuard), now.Unix(), true)
	}
	var candidates []int
	if err := deletableModerationAudits(expired).Order("id ASC").Limit(batch).Pluck("id", &candidates).Error; err != nil || len(candidates) == 0 {
		return ModerationRetentionCleanup{}, err
	}
	var cleanup ModerationRetentionCleanup
	err := database.Transaction(func(tx *gorm.DB) error {
		if !promptGuard {
			version, err := lockRequestPluginConfigVersion(tx)
			if err != nil {
				return err
			}
			if version != policies.version {
				return ErrRequestPluginConfigConflict
			}
		}
		var events []ContentModerationAudit
		eligible := deletableModerationAudits(tx.Where("id IN ?", candidates))
		if err := lockForUpdate(eligible).Select("id", "decision").Order("id ASC").Find(&events).Error; err != nil {
			return err
		}
		if len(events) == 0 {
			return nil
		}
		ids := make([]int, 0, len(events))
		for _, event := range events {
			ids = append(ids, event.ID)
			if slices.Contains(moderationHitDecisions, event.Decision) {
				cleanup.DeletedHit++
			} else {
				cleanup.DeletedNonHit++
			}
		}
		deleted, err := deleteSelectedModerationAudits(tx, ids)
		cleanup.Payloads = deleted.Payloads
		return err
	})
	if err != nil {
		return ModerationRetentionCleanup{}, err
	}
	cleanup.More = len(candidates) == batch
	return cleanup, nil
}
