package model

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/setting/config"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/schema"
)

type releasedContentModerationAudit struct {
	ID           int    `gorm:"primaryKey"`
	EventKey     string `gorm:"size:64;uniqueIndex;not null"`
	RequestID    string `gorm:"size:128;index;not null"`
	UserID       int    `gorm:"index:idx_content_audit_user_created,priority:1;not null"`
	InstanceID   string `gorm:"size:128;index;not null"`
	InstanceName string `gorm:"size:128;not null"`
	Model        string `gorm:"size:128"`
	Engine       string `gorm:"size:16;not null"`
	EngineModel  string `gorm:"size:128"`
	Stage        string `gorm:"size:16;not null"`
	Mode         string `gorm:"size:16;not null"`
	Decision     string `gorm:"size:24;index;not null"`
	Category     string `gorm:"size:128"`
	Scores       string `gorm:"type:text"`
	Thresholds   string `gorm:"type:text"`
	InputExcerpt string `gorm:"type:text"`
	FailureClass string `gorm:"size:32"`
	HitEmail     string `gorm:"size:16"`
	BanEmail     string `gorm:"size:16"`
	AutoDisabled bool
	ReleasedAt   int64
	RiskHash     string `gorm:"size:64;index:idx_content_audit_hash_expires,priority:1"`
	CreatedAt    int64  `gorm:"index:idx_content_audit_user_created,priority:2;not null"`
	ExpiresAt    int64  `gorm:"index;index:idx_content_audit_hash_expires,priority:2;not null"`
}

type releasedContentModerationIncident struct {
	ID        int    `gorm:"primaryKey"`
	Key       string `gorm:"column:incident_key;size:64;uniqueIndex;not null"`
	UserID    int    `gorm:"index:idx_moderation_incident_user_created,priority:1;not null"`
	CreatedAt int64  `gorm:"index;index:idx_moderation_incident_user_created,priority:2;not null"`
}

type releasedContentModerationSuspension struct {
	UserID      int `gorm:"primaryKey;autoIncrement:false"`
	AuditID     int `gorm:"index"`
	AuthVersion int64
	ClearedAt   int64
}

func TestContentModerationAuditDatabaseMatrix(t *testing.T) {
	for _, engine := range []string{"sqlite", "mysql", "postgres"} {
		t.Run(engine, func(t *testing.T) {
			var driver gorm.Dialector
			switch engine {
			case "sqlite":
				driver = sqlite.Open(":memory:")
			case "mysql":
				dsn := os.Getenv("TEST_MYSQL_DSN")
				if dsn == "" {
					t.Skip("TEST_MYSQL_DSN not configured")
				}
				driver = mysql.Open(dsn)
			case "postgres":
				dsn := os.Getenv("TEST_POSTGRES_DSN")
				if dsn == "" {
					t.Skip("TEST_POSTGRES_DSN not configured")
				}
				driver = postgres.Open(dsn)
			}
			db, err := gorm.Open(driver, &gorm.Config{NamingStrategy: schema.NamingStrategy{TablePrefix: "mod_audit_test_"}})
			require.NoError(t, err)
			sqlDB, err := db.DB()
			require.NoError(t, err)
			sqlDB.SetMaxOpenConns(1)
			previousDB, previousType := DB, common.MainDatabaseType()
			DB = db
			common.SetMainDatabaseType(common.DatabaseType(engine))
			useUserCacheMiniRedis(t)
			models := []any{&ContentModerationAudit{}, &ContentModerationAuditDetail{}, &ContentModerationIncident{}, &ContentModerationSuspension{},
				&ContentModerationRiskEntry{}, &PromptGuardJob{}, &PromptGuardQueueGate{}, &User{}, &Option{}, &SystemTask{}}
			t.Cleanup(func() {
				assert.NoError(t, db.Migrator().DropTable(models...))
				DB = previousDB
				common.SetMainDatabaseType(previousType)
				assert.NoError(t, sqlDB.Close())
			})
			query := "SELECT version()"
			if engine == "sqlite" {
				query = "SELECT sqlite_version()"
			}
			var version string
			require.NoError(t, db.Raw(query).Scan(&version).Error)
			t.Logf("database version: %s", version)
			require.NoError(t, db.AutoMigrate(&User{}))
			user := User{Username: "moderation-fixture", Email: "recipient@example.invalid", Role: common.RoleCommonUser, Status: common.UserStatusEnabled, AuthVersion: 1, AffCode: "ma1"}
			admin := User{Username: "moderation-admin", Role: common.RoleAdminUser, Status: common.UserStatusEnabled, AuthVersion: 1, AffCode: "ma2"}
			require.NoError(t, db.Create(&user).Error)
			require.NoError(t, db.Create(&admin).Error)
			for range 2 {
				require.NoError(t, db.AutoMigrate(models...))
			}
			now := time.Now().Unix()
			ctx := t.Context()
			t.Run("automatic_ban_boundary_survives_release_and_late_same_second_records", func(t *testing.T) {
				account := User{Username: "ban-watermark", Role: common.RoleCommonUser, Status: common.UserStatusEnabled, AuthVersion: 1, AffCode: "ban-clock"}
				require.NoError(t, db.Create(&account).Error)
				makeEvent := func(name, request string, stamp time.Time) ContentModerationAudit {
					event := ContentModerationAudit{EventKey: name, RequestID: request, UserID: account.Id, InstanceID: "ban-boundary",
						Engine: "openai", Stage: "ingress", Mode: "enforce", Decision: ModerationAuditBlock, Category: "violence",
						CreatedAt: stamp.Unix(), OccurredAtNS: stamp.UnixNano(), ExpiresAt: now + 3600}
					require.NoError(t, StoreContentModerationAudit(ctx, &event))
					return event
				}
				trigger := makeEvent("trigger-ban", "trigger-ban", time.Now().Add(-time.Second))
				action, err := ApplyContentModerationIncident(ctx, &trigger, ModerationIncidentPolicy{BanHits: 1})
				require.NoError(t, err)
				require.True(t, action.Disabled)
				suspension, err := ActiveContentModerationSuspension(ctx, account.Id)
				require.NoError(t, err)
				watermark := time.Unix(0, suspension.LastAutoBanNS)
				require.Positive(t, suspension.LastAutoBanNS)
				policy := ModerationIncidentPolicy{BanHits: 3, HitNotice: true}
				before := makeEvent("late-before-ban", "late-before-ban", watermark.Add(-time.Nanosecond))
				action, err = ApplyContentModerationIncident(ctx, &before, policy)
				require.NoError(t, err)
				assert.Equal(t, ModerationActionResult{}, action)
				assert.Equal(t, new(int64(0)), before.ViolationCount)
				during := makeEvent("during-suspension", "during-suspension", watermark.Add(time.Nanosecond))
				require.NoError(t, db.Model(&during).Update("created_at", watermark.Unix()-2).Error)
				during.CreatedAt = watermark.Unix() - 2
				action, err = ApplyContentModerationIncident(ctx, &during, policy)
				require.NoError(t, err)
				assert.Equal(t, ModerationActionResult{}, action, "an already suspended user is not banned or emailed again")
				assert.Equal(t, new(int64(1)), during.ViolationCount, "the finding happened after the ban even though request admission preceded it")
				require.NoError(t, ReleaseContentModerationSuspension(ctx, account.Id, trigger.ID))
				var released ContentModerationSuspension
				require.NoError(t, db.First(&released, "user_id = ?", account.Id).Error)
				require.Positive(t, released.ClearedAt)
				assert.Equal(t, suspension.LastAutoBanNS, released.LastAutoBanNS)
				replayed := makeEvent("during-suspension-duplicate", "during-suspension", watermark.Add(2*time.Nanosecond))
				action, err = ApplyContentModerationIncident(ctx, &replayed, policy)
				require.NoError(t, err)
				assert.Equal(t, ModerationActionResult{}, action)
				assert.Equal(t, new(int64(1)), replayed.ViolationCount)
				next := makeEvent("after-release", "after-release", watermark.Add(time.Millisecond))
				action, err = ApplyContentModerationIncident(ctx, &next, policy)
				require.NoError(t, err)
				assert.False(t, action.Disabled)
				assert.Equal(t, new(int64(2)), next.ViolationCount, "the hit after ban but before release still counts")
				_, err = SetUserStatusManually(account.Id, common.UserStatusDisabled, common.RoleRootUser)
				require.NoError(t, err)
				_, err = SetUserStatusManually(account.Id, common.UserStatusEnabled, common.RoleRootUser)
				require.NoError(t, err)
				require.NoError(t, db.First(&released, "user_id = ?", account.Id).Error)
				assert.Equal(t, suspension.LastAutoBanNS, released.LastAutoBanNS, "manual status changes do not create a new ban boundary")
			})
			t.Run("legacy_suspension_upgrade_only_uses_evidenced_bans", func(t *testing.T) {
				prefix := db.NamingStrategy.TableName("phase_two_legacy_")
				legacyDB, err := gorm.Open(driver, &gorm.Config{NamingStrategy: schema.NamingStrategy{TablePrefix: prefix}})
				require.NoError(t, err)
				legacySQL, err := legacyDB.DB()
				require.NoError(t, err)
				legacySQL.SetMaxOpenConns(1)
				name := legacyDB.NamingStrategy.TableName("ContentModerationSuspension")
				legacyModels := []any{&ContentModerationAudit{}, &ContentModerationAuditDetail{}, &ContentModerationIncident{}, &ContentModerationSuspension{}, &User{}}
				require.NoError(t, legacyDB.Table(name).AutoMigrate(&releasedContentModerationSuspension{}))
				require.NoError(t, legacyDB.AutoMigrate(&ContentModerationAudit{}, &User{}))
				DB = legacyDB
				t.Cleanup(func() {
					DB = db
					assert.NoError(t, legacyDB.Migrator().DropTable(legacyModels...))
					assert.NoError(t, legacySQL.Close())
				})
				for _, known := range []bool{true, false} {
					id := 611
					if !known {
						id++
					}
					name := fmt.Sprintf("legacy-watermark-%d", id)
					account := User{Id: id, Username: name, AffCode: name, Role: common.RoleCommonUser, Status: common.UserStatusEnabled, AuthVersion: 3}
					require.NoError(t, legacyDB.Create(&account).Error)
					old := ContentModerationAudit{EventKey: name, RequestID: name, UserID: id, InstanceID: "legacy-boundary",
						Engine: "openai", Stage: "ingress", Mode: "enforce", Decision: ModerationAuditBlock, Category: "violence",
						AutoDisabled: known, CreatedAt: now - 180, ExpiresAt: now + 3600}
					require.NoError(t, legacyDB.Create(&old).Error)
					require.NoError(t, legacyDB.Table(legacyDB.NamingStrategy.TableName("ContentModerationSuspension")).Create(&releasedContentModerationSuspension{
						UserID: id, AuditID: old.ID, ClearedAt: now - 60,
					}).Error)
				}
				for range 2 {
					require.NoError(t, legacyDB.AutoMigrate(legacyModels...))
				}
				for _, id := range []int{611, 612} {
					var suspension ContentModerationSuspension
					require.NoError(t, legacyDB.First(&suspension, "user_id = ?", id).Error)
					assert.Zero(t, suspension.LastAutoBanNS, "migration does not invent a ban timestamp")
					assert.Equal(t, now-60, suspension.ClearedAt)
					event := ContentModerationAudit{EventKey: fmt.Sprintf("late-old-%d", id), RequestID: fmt.Sprintf("late-old-%d", id),
						UserID: id, InstanceID: "legacy-boundary", Engine: "openai", Stage: "ingress", Mode: "observe", Decision: ModerationAuditHit,
						Category: "violence", CreatedAt: now - 200, ExpiresAt: now + 3600}
					require.NoError(t, StoreContentModerationAudit(ctx, &event))
					_, err := ApplyContentModerationIncident(ctx, &event, ModerationIncidentPolicy{})
					require.NoError(t, err)
					if id == 611 {
						assert.Equal(t, new(int64(0)), event.ViolationCount)
					} else {
						assert.Equal(t, new(int64(1)), event.ViolationCount)
					}
				}
			})
			t.Run("rolling_count_without_mail_or_suspension", func(t *testing.T) {
				account := User{Username: "count-fixture", Role: common.RoleCommonUser, Status: common.UserStatusEnabled, AuthVersion: 7, AffCode: "mc7"}
				require.NoError(t, db.Create(&account).Error)
				policy := ModerationIncidentPolicy{WindowHours: 1, ExcludeCyberPolicy: true}
				var auditIDs []int
				t.Cleanup(func() {
					if len(auditIDs) != 0 {
						_, err := DeleteContentModerationAuditIDs(ctx, auditIDs)
						assert.NoError(t, err)
					}
					require.NoError(t, db.Where("user_id = ?", account.Id).Delete(&ContentModerationIncident{}).Error)
				})
				var first ContentModerationAudit
				for _, fixture := range []struct {
					name, request, engine, decision, mode string
					created                               int64
					want                                  *int64
				}{
					{"outside-window", "old", "openai", ModerationAuditHit, "observe", now - 3605, new(int64(1))},
					{"first", "shared", "openai", ModerationAuditBlock, "enforce", now - 4, new(int64(1))},
					{"duplicate", "shared", "typesafe", ModerationAuditHit, "observe", now - 4, new(int64(1))},
					{"log-only", "trusted", "openai", ModerationAuditHit, "only_record", now - 3, nil},
					{"known-hash", "history", "openai", ModerationAuditHistory, "enforce", now - 3, nil},
					{"guard", "guard", ModerationAuditPromptGuard, ModerationAuditBlock, "enforce", now - 3, nil},
					{"excluded-cyber", "cyber", "openai", ModerationAuditCyberPolicy, "post_upstream", now - 1, new(int64(0))},
					{"second", "new-hit", "typesafe", ModerationAuditHit, "observe", now, new(int64(2))},
				} {
					event := ContentModerationAudit{EventKey: "rolling-" + fixture.name, RequestID: "rolling-" + fixture.request, UserID: account.Id,
						InstanceID: "rolling-" + fixture.engine, Engine: fixture.engine, Stage: "ingress", Mode: fixture.mode, Decision: fixture.decision,
						Category: "violence", CreatedAt: fixture.created, ExpiresAt: now + 3600, MatchedCategories: []string{"violence"},
						ContentModerationAuditMetadata: ContentModerationAuditMetadata{ActualEngineModel: "score-fixture"}}
					require.NoError(t, StoreContentModerationAudit(ctx, &event))
					auditIDs = append(auditIDs, event.ID)
					actions, err := ApplyContentModerationIncident(ctx, &event, policy)
					require.NoError(t, err, fixture.name)
					assert.Equal(t, ModerationActionResult{}, actions, fixture.name)
					assert.Equal(t, fixture.want, event.ViolationCount, fixture.name)
					rows, _, err := ListContentModerationAudits(ctx, ContentModerationAuditFilter{RequestID: event.RequestID, InstanceID: event.InstanceID, Limit: 1})
					require.NoError(t, err, fixture.name)
					require.Len(t, rows, 1, fixture.name)
					assert.Equal(t, fixture.want, rows[0].ViolationCount, fixture.name)
					assert.Equal(t, event.MatchedCategories, rows[0].MatchedCategories, fixture.name)
					assert.Equal(t, event.ActualEngineModel, rows[0].ActualEngineModel, fixture.name)
					assert.False(t, rows[0].AutoDisabled, fixture.name)
					if fixture.name == "first" {
						first = event
					}
				}
				replay, err := ApplyContentModerationIncident(ctx, &first, ModerationIncidentPolicy{HitNotice: true, BanHits: 1, WindowHours: 1})
				require.NoError(t, err)
				assert.Equal(t, ModerationActionResult{}, replay, "a saved count must not replay notification or suspension")
				assert.Equal(t, new(int64(1)), first.ViolationCount)
				var storedUser User
				require.NoError(t, db.First(&storedUser, account.Id).Error)
				assert.Equal(t, common.UserStatusEnabled, storedUser.Status)
				assert.Equal(t, account.AuthVersion, storedUser.AuthVersion)
			})
			t.Run("one_year_window_counts_and_retains_eligible_incidents", func(t *testing.T) {
				const day = 24 * 60 * 60
				option := Option{Key: request_plugin_setting.InstancesOption, Value: `[
					{"id":"default-window","name":"Default window","plugin":"content-moderation","enabled":true,"config":{}},
					{"id":"long-window","name":"Long window","plugin":"content-moderation","enabled":false,"config":{"auditAutoBanEnabled":false,"auditBanWindowHours":8760}}
				]`}
				require.NoError(t, db.Create(&option).Error)
				t.Cleanup(func() {
					assert.NoError(t, db.Delete(&Option{Key: option.Key}).Error)
					assert.NoError(t, db.Delete(&Option{Key: RequestPluginConfigVersionOption}).Error)
					assert.NoError(t, db.Where("user_id = ?", user.Id).Delete(&ContentModerationIncident{}).Error)
				})
				entries := []ContentModerationIncident{
					{Key: "within-default-retention", UserID: user.Id, Kind: ModerationAuditHit, CreatedAt: now - 89*day},
					{Key: "older-than-90-days", UserID: user.Id, Kind: ModerationAuditHit, CreatedAt: now - 200*day},
					{Key: "window-boundary", UserID: user.Id, Kind: ModerationAuditHit, CreatedAt: now - 365*day},
					{Key: "outside-window", UserID: user.Id, Kind: ModerationAuditHit, CreatedAt: now - 365*day - 1},
				}
				require.NoError(t, db.Create(&entries).Error)
				event := ContentModerationAudit{EventKey: "annual-window-hit", RequestID: "annual-window-hit", UserID: user.Id,
					InstanceID: "long-window", Engine: "typesafe", Stage: "ingress", Mode: "observe", Decision: ModerationAuditHit,
					Category: "violence", CreatedAt: now, ExpiresAt: now + day}
				require.NoError(t, StoreContentModerationAudit(ctx, &event))
				t.Cleanup(func() {
					_, err := DeleteContentModerationAuditIDs(ctx, []int{event.ID})
					assert.NoError(t, err)
				})
				actions, err := ApplyContentModerationIncident(ctx, &event, ModerationIncidentPolicy{WindowHours: 8760})
				require.NoError(t, err)
				assert.Equal(t, ModerationActionResult{}, actions, "counting does not enable automatic suspension")
				assert.Equal(t, new(int64(4)), event.ViolationCount, "count the eligible hits older than 90 days and on the inclusive boundary")
				require.NoError(t, DeleteExpiredModerationIncidents(ctx, now))
				var retained []string
				require.NoError(t, db.Model(&ContentModerationIncident{}).Where("id IN ?", []int{entries[0].ID, entries[1].ID, entries[2].ID, entries[3].ID}).Pluck("incident_key", &retained).Error)
				assert.ElementsMatch(t, []string{"within-default-retention", "older-than-90-days", "window-boundary"}, retained)
				require.NoError(t, db.Model(&Option{Key: option.Key}).Update("value", `[{"id":"default-window","name":"Default window","plugin":"content-moderation","enabled":true,"config":{}}]`).Error)
				require.NoError(t, DeleteExpiredModerationIncidents(ctx, now))
				retained = nil
				require.NoError(t, db.Model(&ContentModerationIncident{}).Where("id IN ?", []int{entries[0].ID, entries[1].ID, entries[2].ID, entries[3].ID}).Pluck("incident_key", &retained).Error)
				assert.Equal(t, []string{"within-default-retention"}, retained)
				var storedUser User
				require.NoError(t, db.First(&storedUser, user.Id).Error)
				assert.Equal(t, common.UserStatusEnabled, storedUser.Status)
				assert.Equal(t, user.AuthVersion, storedUser.AuthVersion)
			})
			t.Run("score_summary_keeps_its_match_and_filter_distinct", func(t *testing.T) {
				blocked := ContentModerationAudit{EventKey: "separate-score-fixture", RequestID: "separate-score-fixture", InstanceID: "score-fixture",
					Engine: "openai", Stage: "ingress", Mode: "enforce", Decision: ModerationAuditBlock, CreatedAt: now, ExpiresAt: now + 3600,
					Category: "violence", MatchedCategories: []string{"violence", "violence/graphic"}, Scores: `{"harassment":0.97,"violence":0.95,"violence/graphic":0.96}`,
					Thresholds:                     `{"harassment":0.98,"violence":0.95,"violence/graphic":0.95}`,
					ContentModerationAuditMetadata: ContentModerationAuditMetadata{CoverageIncomplete: true}}
				allowed := ContentModerationAudit{EventKey: "zero-score-fixture", RequestID: "zero-score-fixture", InstanceID: blocked.InstanceID,
					Engine: "typesafe", Stage: "ingress", Mode: "enforce", Decision: ModerationAuditPass, CreatedAt: now, ExpiresAt: now + 3600,
					Scores: `{"violence":0,"harassment":0}`}
				require.NoError(t, StoreContentModerationAudit(ctx, &blocked))
				require.NoError(t, StoreContentModerationAudit(ctx, &allowed))
				t.Cleanup(func() {
					deleted, err := DeleteContentModerationAuditIDs(ctx, []int{blocked.ID, allowed.ID})
					require.NoError(t, err)
					assert.EqualValues(t, 2, deleted.DeletedEvents)
				})
				filter := ContentModerationAuditFilter{InstanceID: blocked.InstanceID, Category: "violence", Limit: 2}
				rows, _, err := ListContentModerationAudits(ctx, filter)
				require.NoError(t, err)
				require.Len(t, rows, 1)
				assert.Equal(t, "violence", rows[0].Category)
				assert.Equal(t, "harassment", rows[0].HighestCategory)
				require.NotNil(t, rows[0].HighestScore)
				assert.Equal(t, 0.97, *rows[0].HighestScore)
				assert.Equal(t, blocked.MatchedCategories, rows[0].MatchedCategories)
				assert.True(t, rows[0].CoverageIncomplete)
				filter.Category = "harassment"
				rows, _, err = ListContentModerationAudits(ctx, filter)
				require.NoError(t, err)
				assert.Empty(t, rows, "the highest score is not a match for the primary category filter")
				rows, _, err = ListContentModerationAudits(ctx, ContentModerationAuditFilter{RequestID: allowed.RequestID, Limit: 1})
				require.NoError(t, err)
				require.Len(t, rows, 1)
				assert.Equal(t, "harassment", rows[0].HighestCategory)
				require.NotNil(t, rows[0].HighestScore)
				assert.Zero(t, *rows[0].HighestScore, "zero is an observed score, not missing data")
				assert.Empty(t, rows[0].MatchedCategories)
			})
			t.Run("request_processing_config_version", func(t *testing.T) {
				previous, err := common.Marshal(request_plugin_setting.GetInstances())
				require.NoError(t, err)
				previousOptions := common.OptionMap
				previousRevision := requestPluginActiveRevision.Load()
				previousPolicy := requestPolicySnapshot.Load()
				common.OptionMap = make(map[string]string)
				requestPluginActiveRevision.Store(nil)
				t.Cleanup(func() {
					if active := requestPluginActiveRevision.Load(); active != nil && active.pauseRiskControl != nil {
						active.pauseRiskControl()
					}
					require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(previous)}))
					common.OptionMap = previousOptions
					requestPluginActiveRevision.Store(previousRevision)
					requestPolicySnapshot.Store(previousPolicy)
				})
				fresh, err := ReadRequestPluginConfigSnapshot(ctx)
				require.NoError(t, err)
				assert.False(t, fresh.RiskControlEnabled)
				assert.Equal(t, []int{}, fresh.LogOnlyUserIDs)
				assert.Nil(t, fresh.CyberSession)
				settings, configured := ActiveCyberSessionPolicy()
				assert.False(t, configured)
				assert.Equal(t, CyberSessionPolicy{TTLSeconds: 3600}, settings)
				require.NoError(t, db.Create(&Option{Key: request_plugin_setting.InstancesOption, Value: `[{"id":"legacy","name":"Saved before versioning","plugin":"content-moderation","enabled":true,"config":{}}]`}).Error)
				require.NoError(t, LoadOptionsFromDatabase())
				require.True(t, ActiveRequestPluginConfigRevision().RiskControlEnabled, "an already running installation is not paused by upgrade")
				legacyRun := ActiveModerationRiskControl()
				legacy, version, err := ReadRequestPluginConfig(ctx)
				require.NoError(t, err)
				require.Len(t, legacy, 1)
				assert.EqualValues(t, 1, version)
				ready := make(chan struct{})
				results := make(chan error, 2)
				for _, id := range []string{"writer-one", "writer-two"} {
					go func() {
						<-ready
						_, err := SaveRequestPluginConfig(ctx, version, fmt.Sprintf(`[{"id":%q,"plugin":"content-moderation","enabled":true,"global":true,"config":{"auditAutoBanEnabled":false}}]`, id))
						results <- err
					}()
				}
				close(ready)
				first, second := <-results, <-results
				if first == nil {
					require.ErrorIs(t, second, ErrRequestPluginConfigConflict)
				} else {
					require.ErrorIs(t, first, ErrRequestPluginConfigConflict)
					require.NoError(t, second)
				}
				winner, next, err := ReadRequestPluginConfig(ctx)
				require.NoError(t, err)
				require.Len(t, winner, 1)
				assert.Contains(t, []string{"writer-one", "writer-two"}, winner[0].ID)
				assert.EqualValues(t, 2, next)
				active := request_plugin_setting.GetInstances()
				require.Len(t, active, 1)
				assert.Equal(t, winner[0].ID, active[0].ID)
				encoded, err := common.Marshal(winner)
				require.NoError(t, err)
				unchanged, err := SaveRequestPluginConfig(ctx, next, string(encoded))
				require.NoError(t, err)
				_, err = SaveRequestPluginConfig(ctx, next, `[]`)
				assert.ErrorIs(t, err, ErrRequestPluginConfigConflict, "saving identical settings still changes the revision")
				narrowed := winner[0]
				narrowed.Global, narrowed.Groups = false, []string{"review-group"}
				scoped, err := common.Marshal([]request_plugin_setting.Instance{narrowed})
				require.NoError(t, err)
				scopedVersion, err := SaveRequestPluginConfig(ctx, unchanged, string(scoped))
				require.NoError(t, err)
				assert.Zero(t, RequestPluginInstanceConfigVersion(active[0]), "a scope-only update cannot identify the previous execution policy as current")
				assert.Equal(t, scopedVersion, RequestPluginInstanceConfigVersion(narrowed))
				activeRevision := ActiveRequestPluginConfigRevision()
				versionOption := Option{Key: RequestPluginConfigVersionOption}
				instancesOption := Option{Key: request_plugin_setting.InstancesOption}
				require.NoError(t, db.Model(&Option{}).Where(&versionOption).Update("value", "broken-version").Error)
				require.NoError(t, db.Model(&Option{}).Where(&instancesOption).Update("value", "[]").Error)
				require.NoError(t, LoadOptionsFromDatabase())
				invalidVersion := ActiveRequestPluginConfigRevision()
				assert.Equal(t, "invalid_config_version", invalidVersion.LoadError)
				assert.Equal(t, scopedVersion, invalidVersion.Version)
				assert.Equal(t, activeRevision.LoadedAt, invalidVersion.LoadedAt)
				assert.Equal(t, scopedVersion, RequestPluginInstanceConfigVersion(narrowed))
				require.Len(t, request_plugin_setting.GetInstances(), 1, "invalid revisions must not swap the active instance list")
				require.NoError(t, db.Model(&Option{}).Where(&versionOption).Update("value", fmt.Sprint(scopedVersion)).Error)
				require.NoError(t, db.Model(&Option{}).Where(&instancesOption).Update("value", "not-a-config").Error)
				require.NoError(t, LoadOptionsFromDatabase())
				assert.Equal(t, "invalid_config", ActiveRequestPluginConfigRevision().LoadError)
				require.Len(t, request_plugin_setting.GetInstances(), 1)
				require.NoError(t, db.Model(&Option{}).Where(&instancesOption).Update("value", string(scoped)).Error)
				require.NoError(t, LoadOptionsFromDatabase())
				assert.Empty(t, ActiveRequestPluginConfigRevision().LoadError, "a successful reload clears the error without requiring a new revision")

				const proxyID = "fc859ef2-555e-41cc-be9e-6bbc443ed9bb"
				require.NoError(t, db.Create(&Option{Key: ModerationProxyCatalogOption,
					Value: `[{"id":"` + proxyID + `","name":"Legacy proxy","sealed_url":"legacy-ciphertext"}]`}).Error)
				require.NoError(t, LoadOptionsFromDatabase())
				legacyProxy, ok := ActiveModerationProxy(proxyID)
				require.True(t, ok)
				assert.Zero(t, legacyProxy.ExpiresAt)
				expiring := legacyProxy
				expiring.ExpiresAt = time.Unix(now, 0).Add(time.Hour).Unix()
				expiringVersion, err := SaveModerationProxyCatalog(ctx, scopedVersion, []ModerationProxy{expiring})
				require.NoError(t, err)
				snapshot, err := ReadRequestPluginConfigSnapshot(ctx)
				require.NoError(t, err)
				assert.Equal(t, expiringVersion, snapshot.Version)
				assert.Equal(t, []ModerationProxy{expiring}, snapshot.Proxies)
				require.Len(t, snapshot.Instances, 1)
				assert.Equal(t, narrowed.ID, snapshot.Instances[0].ID)

				replacement := expiring
				replacement.SealedURL, replacement.ExpiresAt = "replacement-ciphertext", 0
				_, err = SaveModerationProxyCatalog(ctx, scopedVersion, []ModerationProxy{replacement})
				require.ErrorIs(t, err, ErrRequestPluginConfigConflict)
				currentVersion, err := SaveModerationProxyCatalog(ctx, expiringVersion, []ModerationProxy{replacement})
				require.NoError(t, err)
				require.NoError(t, LoadOptionsFromDatabase())
				loaded, ok := ActiveModerationProxy(proxyID)
				require.True(t, ok)
				assert.Equal(t, replacement, loaded)
				assert.NoError(t, legacyRun.Err(), "unrelated writes and reloads do not invalidate live work")

				pausedVersion, err := SaveModerationRiskControl(ctx, currentVersion, false)
				require.NoError(t, err)
				assert.ErrorIs(t, legacyRun.Err(), context.Canceled)
				assert.False(t, ActiveRequestPluginConfigRevision().RiskControlEnabled)
				paused, err := ReadRequestPluginConfigSnapshot(ctx)
				require.NoError(t, err)
				assert.Equal(t, pausedVersion, paused.Version)
				assert.False(t, paused.RiskControlEnabled)
				assert.Equal(t, snapshot.Instances, paused.Instances, "a pause does not rewrite the instance or automatic suspension settings")
				assert.Equal(t, []ModerationProxy{replacement}, paused.Proxies)
				_, err = SaveRequestPluginConfig(ctx, currentVersion, `[]`)
				require.ErrorIs(t, err, ErrRequestPluginConfigConflict)

				require.NoError(t, db.Model(&Option{}).Where(&Option{Key: ModerationRiskControlOption}).Update("value", "true").Error)
				require.NoError(t, db.Model(&Option{}).Where(&versionOption).Update("value", fmt.Sprint(pausedVersion+1)).Error)
				require.NoError(t, LoadOptionsFromDatabase())
				assert.True(t, ActiveRequestPluginConfigRevision().RiskControlEnabled)
				assert.Equal(t, pausedVersion+1, ActiveRequestPluginConfigRevision().Version)
				assert.NoError(t, ActiveModerationRiskControl().Err())
				assert.ErrorIs(t, legacyRun.Err(), context.Canceled, "resuming does not revive the previously paused work")
				require.False(t, ModerationLogOnlyUser(12), "old configurations do not grant a new exemption")

				allowlistVersion, err := SaveModerationLogOnlyUsers(ctx, pausedVersion+1, []int{34, 12, 12})
				require.NoError(t, err)
				assert.True(t, ModerationLogOnlyUser(12))
				assert.True(t, ModerationLogOnlyUser(34))
				assert.False(t, ModerationLogOnlyUser(13))
				saved, err := ReadRequestPluginConfigSnapshot(ctx)
				require.NoError(t, err)
				assert.Equal(t, []int{12, 34}, saved.LogOnlyUserIDs)
				assert.Equal(t, paused.Instances, saved.Instances)
				assert.Equal(t, paused.Proxies, saved.Proxies)
				assert.True(t, saved.RiskControlEnabled)
				_, err = SaveModerationLogOnlyUsers(ctx, allowlistVersion, []int{77, -2})
				assert.ErrorIs(t, err, ErrInvalidModerationLogOnlyUsers)
				_, err = SaveModerationLogOnlyUsers(ctx, pausedVersion+1, []int{})
				assert.ErrorIs(t, err, ErrRequestPluginConfigConflict)
				assert.False(t, ModerationLogOnlyUser(77))
				assert.True(t, ModerationLogOnlyUser(12))

				allowlistOption := Option{Key: ModerationLogOnlyUsersOption}
				require.NoError(t, db.Model(&Option{}).Where(&allowlistOption).Update("value", `[77,0]`).Error)
				require.NoError(t, LoadOptionsFromDatabase())
				assert.True(t, ModerationLogOnlyUser(12), "a malformed reload retains the last good membership")
				assert.False(t, ModerationLogOnlyUser(77))
				assert.NotEmpty(t, ActiveRequestPluginConfigRevision().LoadError)
				require.NoError(t, db.Model(&Option{}).Where(&allowlistOption).Update("value", `[34]`).Error)
				require.NoError(t, db.Model(&Option{}).Where(&versionOption).Update("value", fmt.Sprint(allowlistVersion+1)).Error)
				require.NoError(t, LoadOptionsFromDatabase())
				assert.False(t, ModerationLogOnlyUser(12), "a reloaded revision revokes removed membership")
				assert.True(t, ModerationLogOnlyUser(34))
				assert.Empty(t, ActiveRequestPluginConfigRevision().LoadError)

				site := CyberSessionPolicy{Enabled: true, TTLSeconds: 7200}
				siteVersion, err := SaveCyberSessionPolicy(ctx, allowlistVersion+1, site)
				require.NoError(t, err)
				_, err = SaveCyberSessionPolicy(ctx, allowlistVersion+1, CyberSessionPolicy{TTLSeconds: 3600})
				assert.ErrorIs(t, err, ErrRequestPluginConfigConflict)
				_, err = SaveCyberSessionPolicy(ctx, siteVersion, CyberSessionPolicy{TTLSeconds: MaxCyberSessionTTLSeconds + 1})
				assert.ErrorIs(t, err, ErrInvalidCyberSessionPolicy)
				require.NoError(t, LoadOptionsFromDatabase())
				settings, configured = ActiveCyberSessionPolicy()
				assert.True(t, configured)
				assert.Equal(t, site, settings)

				pauseVersion, err := SaveModerationRiskControl(ctx, siteVersion, false)
				require.NoError(t, err)
				require.NoError(t, LoadOptionsFromDatabase())
				settings, configured = ActiveCyberSessionPolicy()
				assert.True(t, configured)
				assert.Equal(t, site, settings, "pausing audit does not change independent session settings")
				assert.True(t, ModerationLogOnlyUser(34))
				afterPause, err := ReadRequestPluginConfigSnapshot(ctx)
				require.NoError(t, err)
				assert.Equal(t, paused.Instances, afterPause.Instances)
				assert.False(t, afterPause.RiskControlEnabled)
				disabled := CyberSessionPolicy{TTLSeconds: 120}
				_, err = SaveCyberSessionPolicy(ctx, pauseVersion, disabled)
				require.NoError(t, err)
				settings, configured = ActiveCyberSessionPolicy()
				assert.True(t, configured, "an explicit off value supersedes old instance settings")
				assert.Equal(t, disabled, settings)
				cyberOption := Option{Key: ModerationCyberSessionOption}
				require.NoError(t, db.Model(&Option{}).Where(&cyberOption).Update("value", `{"enabled":true,"ttl_seconds":0}`).Error)
				require.NoError(t, LoadOptionsFromDatabase())
				settings, configured = ActiveCyberSessionPolicy()
				assert.True(t, configured)
				assert.Equal(t, disabled, settings, "a malformed revision cannot silently activate blocking")
				assert.Equal(t, "invalid_cyber_session_policy", ActiveRequestPluginConfigRevision().LoadError)
				restored, err := common.Marshal(disabled)
				require.NoError(t, err)
				require.NoError(t, db.Model(&Option{}).Where(&cyberOption).Update("value", string(restored)).Error)
				require.NoError(t, LoadOptionsFromDatabase())
				assert.Empty(t, ActiveRequestPluginConfigRevision().LoadError)
				t.Run("blocking_activation_without_a_usable_snapshot", func(t *testing.T) {
					const blocking = `{"all_groups":false,"groups":["review-group"],"config":{"promptGuardMode":"blocking","promptGuardEndpoints":[{"name":"scanner","url":"https://guard.example.invalid/v1/chat/completions"}]}}`
					const invalidScope = `{"all_groups":"bad value","groups":["review-group"],"config":{"promptGuardMode":"blocking"}}`
					if active := requestPluginActiveRevision.Load(); active != nil && active.pauseRiskControl != nil {
						active.pauseRiskControl()
					}
					requestPluginActiveRevision.Store(nil)
					readFailure, cancel := context.WithCancel(ctx)
					cancel()
					DB = db.WithContext(readFailure)
					err := LoadOptionsFromDatabase()
					DB = db
					require.ErrorIs(t, err, context.Canceled)
					assert.False(t, ActiveSitePromptGuardActivation().Degraded, "a read failure at startup cannot imply a blocking policy")
					guardOption := Option{Key: SitePromptGuardOption, Value: invalidScope}
					require.NoError(t, db.Create(&guardOption).Error)
					t.Cleanup(func() {
						assert.NoError(t, db.Where(&Option{Key: SitePromptGuardOption}).Delete(&Option{}).Error)
						assert.NoError(t, db.Model(&Option{}).Where(&cyberOption).Update("value", string(restored)).Error)
						assert.NoError(t, db.Model(&Option{}).Where(&versionOption).Update("value", fmt.Sprint(pauseVersion+1)).Error)
						assert.NoError(t, db.Model(&Option{}).Where(&Option{Key: ModerationRiskControlOption}).Update("value", "false").Error)
						assert.NoError(t, LoadOptionsFromDatabase())
					})
					require.NoError(t, db.Model(&Option{}).Where(&Option{Key: ModerationRiskControlOption}).Update("value", "true").Error)
					require.ErrorIs(t, LoadOptionsFromDatabase(), ErrInvalidSitePromptGuard)
					activation := ActiveSitePromptGuardActivation()
					assert.NoError(t, activation.RiskControl.Err(), "a cold node applies the independently valid content policy")
					assert.Equal(t, pauseVersion+1, ActiveRequestPluginConfigRevision().Version)
					assert.True(t, activation.Degraded)
					assert.False(t, activation.DegradedFor("review-group"), "a malformed scope cannot create a blocking scope")
					assert.False(t, activation.DegradedFor("unrelated"))
					require.NoError(t, db.Model(&Option{}).Where(&Option{Key: SitePromptGuardOption}).Update("value", blocking).Error)
					require.NoError(t, db.Model(&Option{}).Where(&versionOption).Update("value", "broken-version").Error)
					require.ErrorIs(t, LoadOptionsFromDatabase(), errInvalidRequestPluginVersion)
					activation = ActiveSitePromptGuardActivation()
					assert.Nil(t, activation.Instance)
					assert.True(t, activation.DegradedFor("review-group"))
					assert.False(t, activation.DegradedFor("unrelated"))
					require.NoError(t, db.Model(&Option{}).Where(&versionOption).Update("value", fmt.Sprint(pauseVersion+2)).Error)
					for _, fixture := range []struct{ name, config string }{
						{"endpoint_field_type", `"promptGuardEndpoints":"invalid"`},
						{"no_enabled_endpoint", `"promptGuardEndpoints":[{"name":"scanner","url":"https://guard.example.invalid","enabled":false}]`},
						{"invalid_endpoint_address", `"promptGuardEndpoints":[{"name":"scanner","url":"not a URL"}]`},
						{"invalid_worker_bound", `"promptGuardWorkers":33,"promptGuardEndpoints":[{"name":"scanner","url":"https://guard.example.invalid"}]`},
						{"invalid_queue_bound", `"promptGuardQueueLimit":100001,"promptGuardEndpoints":[{"name":"scanner","url":"https://guard.example.invalid"}]`},
						{"invalid_scanner", `"promptGuardCategories":["fixture-not-a-scanner"],"promptGuardEndpoints":[{"name":"scanner","url":"https://guard.example.invalid"}]`},
					} {
						t.Run(fixture.name, func(t *testing.T) {
							stored := `{"all_groups":false,"groups":["review-group"],"config":{"promptGuardMode":"blocking",` + fixture.config + `}}`
							require.NoError(t, db.Model(&Option{}).Where(&Option{Key: SitePromptGuardOption}).Update("value", stored).Error)
							assert.ErrorIs(t, RefreshRequestPluginConfig(ctx, pauseVersion+2), ErrInvalidSitePromptGuard)
							activation := ActiveSitePromptGuardActivation()
							assert.Nil(t, activation.Instance, "a malformed policy is not an active blocking snapshot")
							assert.True(t, activation.DegradedFor("review-group"))
							assert.False(t, activation.DegradedFor("unrelated"))
							assert.Equal(t, "invalid_site_prompt_guard", ActiveRequestPluginConfigRevision().LoadError)
							view, err := ReadSitePromptGuardConfigSnapshot(ctx)
							assert.ErrorIs(t, err, ErrInvalidSitePromptGuard)
							assert.True(t, view.SitePromptGuardConfigured())
							assert.Nil(t, view.SitePromptGuard)
						})
					}
					require.NoError(t, db.Model(&Option{}).Where(&Option{Key: SitePromptGuardOption}).Update("value", blocking).Error)
					require.NoError(t, LoadOptionsFromDatabase())
					assert.False(t, ActiveSitePromptGuardActivation().Degraded)
					require.NotNil(t, ActiveSitePromptGuardActivation().Instance)
					DB = db.WithContext(readFailure)
					err = LoadOptionsFromDatabase()
					DB = db
					require.ErrorIs(t, err, context.Canceled)
					activation = ActiveSitePromptGuardActivation()
					assert.False(t, activation.Degraded, "a transient read failure retains a usable blocking policy")
					require.NotNil(t, activation.Instance)
					assert.NoError(t, activation.RiskControl.Err())
					require.NoError(t, db.Model(&Option{}).Where(&cyberOption).Update("value", "unreadable").Error)
					require.NoError(t, LoadOptionsFromDatabase())
					assert.False(t, ActiveSitePromptGuardActivation().Degraded, "an unrelated invalid option cannot invalidate the unchanged blocking policy")
					assert.Equal(t, "invalid_cyber_session_policy", ActiveRequestPluginConfigRevision().LoadError)
					loaded := requestPluginActiveRevision.Swap(nil)
					if loaded.pauseRiskControl != nil {
						loaded.pauseRiskControl()
					}
					if loaded.pauseSiteGuard != nil {
						loaded.pauseSiteGuard()
					}
					require.NoError(t, LoadOptionsFromDatabase())
					activation = ActiveSitePromptGuardActivation()
					require.NotNil(t, activation.Instance, "a cold node can load the validated site policy separately")
					assert.Equal(t, pauseVersion+2, activation.ConfigVersion)
					assert.False(t, activation.Degraded)
					assert.NoError(t, activation.GuardControl.Err())
					assert.ErrorIs(t, ActiveModerationRiskControl().Err(), context.Canceled, "other settings have not been trusted on this node")
					_, err = SaveModerationRiskControl(ctx, activation.ConfigVersion, false)
					require.NoError(t, err)
					assert.ErrorIs(t, activation.GuardControl.Err(), context.Canceled, "a committed master pause cancels the independent guard gate")
					assert.ErrorIs(t, ActiveSitePromptGuardActivation().GuardControl.Err(), context.Canceled)
				})
			})
			t.Run("delete_preview_snapshot_and_active_suspension", func(t *testing.T) {
				const name = "delete-fixture"
				makeEvent := func(key string) ContentModerationAudit {
					return ContentModerationAudit{
						EventKey: key, RequestID: key, UserID: user.Id, InstanceID: name, InstanceName: name, Model: "test-model",
						Stage: "ingress", Engine: "prompt_guard", Category: "violent", Decision: ModerationAuditBlock, Mode: "enforce", CreatedAt: now - 30, ExpiresAt: now + 3600,
						InputExcerpt:                   "Redacted acceptance 100%_ok",
						ContentModerationAuditMetadata: ContentModerationAuditMetadata{GroupName: "pro", APIKeyID: 51, Endpoint: "/v1/responses", PromptHash: strings.Repeat("c", 64), GuardRiskLevel: "critical", GuardChunkCount: 2},
					}
				}
				protected := makeEvent("protected-delete-fixture")
				protected.AutoDisabled = true
				require.NoError(t, StoreContentModerationAudit(ctx, &protected))
				other := makeEvent("non-matching-delete-fixture")
				other.Endpoint = "/v1/chat/completions"
				require.NoError(t, StoreContentModerationAudit(ctx, &other))
				batch := make([]ContentModerationAudit, 201)
				for index := range batch {
					batch[index] = makeEvent(fmt.Sprintf("delete-batch-%d", index))
				}
				require.NoError(t, db.CreateInBatches(&batch, 75).Error)
				details := make([]ContentModerationAuditDetail, len(batch))
				for index, event := range batch {
					details[index] = ContentModerationAuditDetail{AuditID: event.ID, ExpiresAt: event.ExpiresAt, ContentModerationAuditMetadata: event.ContentModerationAuditMetadata}
				}
				require.NoError(t, db.CreateInBatches(&details, 75).Error)
				opaque := []byte(strings.Repeat("\x00opaque\xff", 24577))
				require.NoError(t, db.Model(&ContentModerationAuditDetail{}).Where("audit_id = ?", batch[0].ID).Updates(map[string]any{
					"has_full_prompt": true, "full_prompt_ciphertext": opaque,
				}).Error)
				key, encrypted, err := ReadPromptGuardAuditInput(ctx, batch[0].ID, now)
				require.NoError(t, err)
				assert.Equal(t, batch[0].EventKey, key)
				assert.True(t, string(opaque) == string(encrypted), "a large encrypted prompt must round-trip without truncation")
				_, _, err = ReadPromptGuardAuditInput(ctx, batch[0].ID, batch[0].ExpiresAt)
				assert.ErrorIs(t, err, gorm.ErrRecordNotFound)
				linkedJob := PromptGuardJob{EventKey: batch[0].EventKey, InstanceID: name, State: PromptGuardJobDone, AuditID: batch[0].ID}
				protectedJob := PromptGuardJob{EventKey: protected.EventKey, InstanceID: name, State: PromptGuardJobDone, AuditID: protected.ID}
				require.NoError(t, db.Create(&linkedJob).Error)
				require.NoError(t, db.Create(&protectedJob).Error)
				filter := ContentModerationAuditFilter{InstanceID: name, Start: now - 60, End: now, Engine: "prompt_guard", GroupName: "pro", APIKeyID: 51, Endpoint: "/v1/responses", Keyword: "100%_", RiskLevel: "critical", PromptHash: strings.Repeat("c", 64)}
				rows, _, err := ListContentModerationAudits(ctx, ContentModerationAuditFilter{PromptHash: filter.PromptHash, Limit: 5})
				require.NoError(t, err)
				require.Len(t, rows, 5)
				assert.Equal(t, "critical", rows[0].GuardRiskLevel)
				assert.Equal(t, 2, rows[0].GuardChunkCount)
				wildcard, _, err := ListContentModerationAudits(ctx, ContentModerationAuditFilter{PromptHash: filter.PromptHash, Keyword: "acceptance%", Limit: 5})
				require.NoError(t, err)
				assert.Empty(t, wildcard, "excerpt searches treat SQL wildcards as literal text")
				snapshot, err := PreviewContentModerationDelete(ctx, filter)
				require.NoError(t, err)
				assert.EqualValues(t, len(batch), snapshot.MatchedCount)
				assert.Equal(t, batch[len(batch)-1].ID, snapshot.SnapshotMaxID)
				later := makeEvent("new-delete-fixture")
				require.NoError(t, StoreContentModerationAudit(ctx, &later))
				deleted, err := DeleteContentModerationAuditsByFilter(ctx, filter, snapshot)
				require.NoError(t, err)
				assert.EqualValues(t, len(batch), deleted.DeletedEvents)
				assert.EqualValues(t, 1, deleted.DeletedJobs)
				assert.Equal(t, []PromptGuardJobRef{linkedJob.Ref()}, deleted.Payloads)
				_, _, err = ReadPromptGuardAuditInput(ctx, batch[0].ID, now)
				assert.ErrorIs(t, err, gorm.ErrRecordNotFound)
				require.NoError(t, db.First(&PromptGuardJob{}, protectedJob.ID).Error)
				var kept []ContentModerationAudit
				require.NoError(t, db.Where("instance_id = ?", name).Order("id").Find(&kept).Error)
				require.Len(t, kept, 3)
				assert.Equal(t, []string{protected.EventKey, other.EventKey, later.EventKey}, []string{kept[0].EventKey, kept[1].EventKey, kept[2].EventKey})
				var count int64
				require.NoError(t, db.Model(&ContentModerationAuditDetail{}).Where("audit_id >= ? AND audit_id <= ?", batch[0].ID, snapshot.SnapshotMaxID).Count(&count).Error)
				assert.Zero(t, count)
				deleted, err = DeleteContentModerationAuditIDs(ctx, []int{protected.ID, other.ID, later.ID, later.ID})
				require.NoError(t, err)
				assert.EqualValues(t, 2, deleted.DeletedEvents)
				var protectedAfter ContentModerationAudit
				require.NoError(t, db.First(&protectedAfter, protected.ID).Error)
				assert.True(t, protectedAfter.AutoDisabled)
				require.NoError(t, db.Model(&protectedAfter).Update("released_at", now).Error)
				deleted, err = DeleteContentModerationAuditIDs(ctx, []int{protected.ID})
				require.NoError(t, err)
				assert.EqualValues(t, 1, deleted.DeletedEvents)
				assert.EqualValues(t, 1, deleted.DeletedJobs)
			})
			t.Run("combined_search_preserves_filters_and_limits_deletion_scope", func(t *testing.T) {
				const instanceID = "audit-search-fixture"
				base := ContentModerationAudit{UserID: user.Id, InstanceID: instanceID, Engine: "typesafe", Stage: "ingress",
					Decision: ModerationAuditHit, Mode: "observe", CreatedAt: now - 5, ExpiresAt: now + 3600}
				store := func(requestID string) ContentModerationAudit {
					event := base
					event.EventKey, event.RequestID = requestID, requestID
					return event
				}
				request := store("needle-request")
				modelMatch := store("search-model")
				modelMatch.Model = "Needle-model"
				excerpt := store("search-excerpt")
				excerpt.InputExcerpt = "Needle literal %_! excerpt"
				token := store("search-token")
				token.APIKeyName = "Needle token"
				email := store("search-email")
				email.UserEmail, email.GroupName = "needle@example.test", "search-group"
				guard := store("search-existing-guard")
				guard.Engine, guard.GuardUserEmail = ModerationAuditPromptGuard, "old.needle@example.test"
				guardUsername := store("search-guard-username")
				guardUsername.Engine, guardUsername.GuardUsername = ModerationAuditPromptGuard, "stored-reviewer"
				guardDigest := store("search-guard-digest")
				guardDigest.Engine, guardDigest.PromptHash = ModerationAuditPromptGuard, strings.Repeat("a", 24)+"0123456789abcdef"+strings.Repeat("b", 24)
				control := store("search-no-match")
				for _, event := range []*ContentModerationAudit{&request, &modelMatch, &excerpt, &token, &email, &guard, &guardUsername, &guardDigest, &control} {
					require.NoError(t, StoreContentModerationAudit(ctx, event))
				}
				rows, more, err := ListContentModerationAudits(ctx, ContentModerationAuditFilter{InstanceID: instanceID, Search: "nEEDLE", Limit: 20})
				require.NoError(t, err)
				assert.False(t, more)
				assert.Len(t, rows, 6)
				rows, more, err = ListContentModerationAudits(ctx, ContentModerationAuditFilter{InstanceID: instanceID, Search: "%_!", Limit: 20})
				require.NoError(t, err)
				require.Len(t, rows, 1)
				assert.Equal(t, excerpt.ID, rows[0].ID)
				assert.False(t, more)
				for _, search := range []struct {
					name string
					term string
					id   int
				}{
					{"stored_username", "sTORED-rEVIEWER", guardUsername.ID},
					{"prompt_hash_fragment", "6789ABCDEFBB", guardDigest.ID},
				} {
					t.Run(search.name, func(t *testing.T) {
						rows, _, err := ListContentModerationAudits(ctx, ContentModerationAuditFilter{InstanceID: instanceID, Engine: ModerationAuditPromptGuard, Search: search.term, Limit: 20})
						require.NoError(t, err)
						require.Len(t, rows, 1)
						assert.Equal(t, search.id, rows[0].ID)
					})
				}
				rows, _, err = ListContentModerationAudits(ctx, ContentModerationAuditFilter{InstanceID: "another-instance", Search: "needle", Limit: 20})
				require.NoError(t, err)
				assert.Empty(t, rows, "matches must not bypass an exact filter")
				filter := ContentModerationAuditFilter{InstanceID: instanceID, GroupName: email.GroupName, Search: "EXAMPLE.TEST", Start: now - 10, End: now}
				snapshot, err := PreviewContentModerationDelete(ctx, filter)
				require.NoError(t, err)
				assert.EqualValues(t, 1, snapshot.MatchedCount)
				assert.Equal(t, email.ID, snapshot.SnapshotMaxID)
				removed, err := DeleteContentModerationAuditsByFilter(ctx, filter, snapshot)
				require.NoError(t, err)
				assert.EqualValues(t, 1, removed.DeletedEvents)
				assert.ErrorIs(t, db.First(&ContentModerationAudit{}, email.ID).Error, gorm.ErrRecordNotFound)
				require.NoError(t, db.First(&ContentModerationAudit{}, control.ID).Error)
				require.NoError(t, db.First(&ContentModerationAudit{}, guard.ID).Error)
			})
			t.Run("prompt_guard_sql_lifecycle", func(t *testing.T) {
				ctx := t.Context()
				start := time.Unix(now, 0)
				const instanceID = "guard-sql-lifecycle"
				newJob := func(key string) PromptGuardJob {
					return PromptGuardJob{EventKey: key, InstanceID: instanceID, RequestID: key, CreatedAt: now,
						PayloadBytes: 128, PayloadExpiresAt: start.Add(30 * time.Minute).Unix(), RetainUntil: start.Add(time.Hour).Unix()}
				}
				job := newJob("sql-lease-fixture")
				job.PayloadBytes = MaxPromptGuardPayloadBytes - 64
				job.PromptGuardRequestMetadata = PromptGuardRequestMetadata{GuardProtocol: "gemini", GuardTransport: "http", GuardUsername: "matrix-reviewer",
					GuardUserEmail: "reviewer@example.invalid", GuardPromptLength: 321, GuardMessageCount: 2}
				accepted, err := AdmitPromptGuardJob(ctx, &job, 1, start)
				require.NoError(t, err)
				require.True(t, accepted)
				assert.Equal(t, PromptGuardJobStaging, job.State)
				duplicate := newJob(job.EventKey)
				accepted, err = AdmitPromptGuardJob(ctx, &duplicate, 1, start)
				require.NoError(t, err)
				assert.False(t, accepted)
				full := newJob("sql-full-fixture")
				full.PayloadBytes = 64
				_, err = AdmitPromptGuardJob(ctx, &full, 1, start)
				require.ErrorIs(t, err, ErrPromptGuardQueueFull)
				byteFull := newJob("sql-byte-full-fixture")
				byteFull.InstanceID = "another-guard-instance"
				_, err = AdmitPromptGuardJob(ctx, &byteFull, 2, start)
				require.ErrorIs(t, err, ErrPromptGuardQueueFull, "all instances share the durable byte budget")
				claim, err := ClaimPromptGuardJob(ctx, instanceID, start, time.Minute)
				require.NoError(t, err)
				assert.Nil(t, claim)
				publishedAt := start.Add(200 * time.Millisecond)
				firstClaimAt := start.Add(875 * time.Millisecond)
				require.NoError(t, PublishPromptGuardJob(ctx, job.Ref(), publishedAt))
				first, err := ClaimPromptGuardJob(ctx, instanceID, firstClaimAt, time.Minute)
				require.NoError(t, err)
				require.NotNil(t, first)
				assert.Equal(t, publishedAt.UnixMilli(), first.EnqueuedAtMS, "staging is not time spent in the published queue")
				assert.Equal(t, new(int64(675)), first.QueueDelayMS, "same-second claims still report elapsed milliseconds")
				assert.EqualValues(t, 1, first.ClaimVersion)
				require.NoError(t, RefreshPromptGuardLease(ctx, first, firstClaimAt, time.Minute), "a same-second renewal must still verify ownership")
				require.NoError(t, RefreshPromptGuardLease(ctx, first, start.Add(30*time.Second), time.Minute))
				require.NoError(t, RefreshPromptGuardLease(ctx, first, start.Add(5*time.Second), time.Minute), "a delayed heartbeat cannot roll back a newer deadline")
				recovered, err := ReclaimPromptGuardJobs(ctx, start.Add(70*time.Second), 2*time.Minute)
				require.NoError(t, err)
				assert.Empty(t, recovered, "a live lease produces no recovery event")
				claim, err = ClaimPromptGuardJob(ctx, instanceID, start.Add(70*time.Second), time.Minute)
				require.NoError(t, err)
				assert.Nil(t, claim, "renewal keeps an active claim")
				expired := start.Add(90 * time.Second)
				require.ErrorIs(t, RefreshPromptGuardLease(ctx, first, expired, time.Minute), ErrPromptGuardLeaseLost)
				require.ErrorIs(t, FinishPromptGuardJob(ctx, first, "", nil, expired), ErrPromptGuardLeaseLost)
				recovered, err = ReclaimPromptGuardJobs(ctx, expired, 2*time.Minute)
				require.NoError(t, err)
				assert.Equal(t, []PromptGuardJobRecovery{{Ref: job.Ref(), PreviousState: PromptGuardJobProcessing, State: PromptGuardJobRetry, ErrorCode: "processing_lease_expired"}}, recovered)
				second, err := ClaimPromptGuardJob(ctx, instanceID, expired, time.Minute)
				require.NoError(t, err)
				require.NotNil(t, second)
				assert.EqualValues(t, 2, second.ClaimVersion)
				require.ErrorIs(t, RefreshPromptGuardLease(ctx, first, expired, time.Minute), ErrPromptGuardLeaseLost, "a stale owner cannot treat a replacement lease as its own")
				require.NoError(t, RefreshPromptGuardLease(ctx, second, expired, time.Minute))
				require.ErrorIs(t, FinishPromptGuardJob(ctx, first, "", nil, expired.Add(time.Second)), ErrPromptGuardLeaseLost)
				next := expired.Add(30 * time.Second)
				require.NoError(t, RetryPromptGuardJob(ctx, second, "prompt_guard_unavailable", expired, next))
				claim, err = ClaimPromptGuardJob(ctx, instanceID, next.Add(-time.Second), time.Minute)
				require.NoError(t, err)
				assert.Nil(t, claim)
				lastClaimAt := next.Add(975 * time.Millisecond)
				last, err := ClaimPromptGuardJob(ctx, instanceID, lastClaimAt, time.Minute)
				require.NoError(t, err)
				require.NotNil(t, last)
				assert.Equal(t, MaxPromptGuardJobAttempts, last.Attempts)
				assert.Error(t, RetryPromptGuardJob(ctx, last, "prompt_guard_unavailable", next, next.Add(time.Second)))
				invalid := ContentModerationAudit{EventKey: "not-this-job", Engine: "prompt_guard"}
				require.Error(t, FinishPromptGuardJob(ctx, last, "", &invalid, next))
				pending, _, err := ListPromptGuardJobs(ctx, PromptGuardJobFilter{InstanceID: instanceID, State: PromptGuardJobProcessing, Limit: 2})
				require.NoError(t, err)
				require.Len(t, pending, 1, "a failed event insert does not complete the task")
				review := ContentModerationAudit{EventKey: job.EventKey, RequestID: job.RequestID, UserID: user.Id, InstanceID: instanceID,
					Engine: "prompt_guard", Stage: "ingress", Decision: ModerationAuditHit, Mode: "observe", CreatedAt: now, ExpiresAt: now + 3600,
					ContentModerationAuditMetadata: ContentModerationAuditMetadata{GuardRiskLevel: "critical", GuardCategoryFacts: `{"known":{"pii":3}}`}}
				require.NoError(t, FinishPromptGuardJob(ctx, last, "", &review, lastClaimAt))
				require.ErrorIs(t, FinishPromptGuardJob(ctx, last, "", &review, lastClaimAt), ErrPromptGuardLeaseLost)
				finished, _, err := ListPromptGuardJobs(ctx, PromptGuardJobFilter{RequestID: job.RequestID, Limit: 2})
				require.NoError(t, err)
				require.Len(t, finished, 1)
				assert.Equal(t, PromptGuardJobDone, finished[0].State)
				assert.Equal(t, review.ID, finished[0].AuditID)
				assert.Zero(t, finished[0].PayloadBytes)
				rows, _, err := ListContentModerationAudits(ctx, ContentModerationAuditFilter{RequestID: job.RequestID, Limit: 2})
				require.NoError(t, err)
				require.Len(t, rows, 1)
				assert.Equal(t, finished[0].ID, rows[0].GuardJobID)
				assert.Equal(t, job.PromptGuardRequestMetadata, rows[0].PromptGuardRequestMetadata)
				assert.Equal(t, new(int64(120775)), rows[0].QueueDelayMS, "retry keeps the original publish time and the claimed millisecond")
				assert.JSONEq(t, `{"known":{"pii":3}}`, rows[0].GuardCategoryFacts)
				stalled := newJob("sql-staging-timeout-fixture")
				stalled.PayloadBytes = MaxPromptGuardPayloadBytes
				accepted, err = AdmitPromptGuardJob(ctx, &stalled, 1, next)
				require.NoError(t, err)
				require.True(t, accepted)
				recovered, err = ReclaimPromptGuardJobs(ctx, next.Add(3*time.Minute), 2*time.Minute)
				require.NoError(t, err)
				assert.Equal(t, []PromptGuardJobRecovery{{Ref: stalled.Ref(), PreviousState: PromptGuardJobStaging, State: PromptGuardJobFailed, ErrorCode: "staging_timeout"}}, recovered)
				status, err := CountPromptGuardJobs(ctx)
				require.NoError(t, err)
				assert.Zero(t, status.Active())
				assert.EqualValues(t, 1, status.Done)
				assert.EqualValues(t, 1, status.Failed)
				purged, err := DeleteExpiredPromptGuardJobs(ctx, start.Add(2*time.Hour).Unix())
				require.NoError(t, err)
				assert.Equal(t, []PromptGuardJobRef{stalled.Ref()}, purged, "an audit still owns its completed task")
			})
			t.Run("prompt_guard_capacity_is_shared_by_writers", func(t *testing.T) {
				if engine != "sqlite" {
					sqlDB.SetMaxOpenConns(4)
					t.Cleanup(func() { sqlDB.SetMaxOpenConns(1) })
				}
				start := time.Unix(now, 0)
				ready := make(chan struct{})
				type admittedJob struct {
					ref PromptGuardJobRef
					err error
				}
				results := make(chan admittedJob, 2)
				for _, name := range []string{"capacity-guard-one", "capacity-guard-two"} {
					go func() {
						<-ready
						job := PromptGuardJob{EventKey: name, InstanceID: "guard-race", CreatedAt: now, PayloadBytes: 128,
							PayloadExpiresAt: start.Add(time.Hour).Unix()}
						_, err := AdmitPromptGuardJob(t.Context(), &job, 1, start)
						results <- admittedJob{ref: job.Ref(), err: err}
					}()
				}
				close(ready)
				first, second := <-results, <-results
				if first.err != nil {
					first, second = second, first
				}
				require.NoError(t, first.err)
				require.ErrorIs(t, second.err, ErrPromptGuardQueueFull)
				require.NoError(t, PublishPromptGuardJob(t.Context(), first.ref, start))
				claims := make(chan *PromptGuardJob, 2)
				failures := make(chan error, 2)
				ready = make(chan struct{})
				for range 2 {
					go func() {
						<-ready
						job, err := ClaimPromptGuardJob(t.Context(), "guard-race", start, time.Minute)
						claims <- job
						failures <- err
					}()
				}
				close(ready)
				require.NoError(t, <-failures)
				require.NoError(t, <-failures)
				winner, other := <-claims, <-claims
				if winner == nil {
					winner, other = other, winner
				}
				require.NotNil(t, winner)
				require.Nil(t, other)
				require.NoError(t, FinishPromptGuardJob(t.Context(), winner, "", nil, start))
			})
			store := func(key, request, decision, mode string, userID int, created int64) ContentModerationAudit {
				event := ContentModerationAudit{EventKey: key, RequestID: request, UserID: userID, InstanceID: "fixture", InstanceName: "Fixture", Stage: "ingress", Engine: "openai", Category: "violence", Decision: decision, Mode: mode, CreatedAt: created, ExpiresAt: created + 86400, RiskHash: "fixture-hash"}
				require.NoError(t, StoreContentModerationAudit(ctx, &event))
				return event
			}
			first := store("first", "request-one", ModerationAuditHit, "observe", user.Id, now-5)
			actions, err := ApplyContentModerationIncident(ctx, &first, ModerationIncidentPolicy{HitNotice: true, BanNotice: true, BanHits: 2, WindowHours: 24})
			require.NoError(t, err)
			assert.True(t, actions.NotifyHit)
			assert.Equal(t, user.Email, actions.Email)
			assert.False(t, actions.Disabled)

			repeated := store("repeated", "request-one", ModerationAuditHit, "observe", user.Id, now-4)
			actions, err = ApplyContentModerationIncident(ctx, &repeated, ModerationIncidentPolicy{HitNotice: true, BanNotice: true, BanHits: 2, WindowHours: 24})
			require.NoError(t, err)
			assert.Zero(t, actions)
			trusted := store("trusted", "request-trusted", ModerationAuditHit, "only_record", user.Id, now-3)
			actions, err = ApplyContentModerationIncident(ctx, &trusted, ModerationIncidentPolicy{HitNotice: true, BanNotice: true, BanHits: 1, WindowHours: 24})
			require.NoError(t, err)
			assert.Zero(t, actions)

			second := store("second", "request-two", ModerationAuditBlock, "enforce", user.Id, now-2)
			actions, err = ApplyContentModerationIncident(ctx, &second, ModerationIncidentPolicy{BanNotice: true, BanHits: 2, WindowHours: 24})
			require.NoError(t, err)
			assert.True(t, actions.Disabled)
			assert.True(t, actions.NotifyBan)
			assert.False(t, actions.NotifyHit)
			var read User
			require.NoError(t, db.First(&read, user.Id).Error)
			assert.Equal(t, common.UserStatusDisabled, read.Status)
			assert.Greater(t, read.AuthVersion, user.AuthVersion)
			assert.Equal(t, user.Email, read.Email)
			require.ErrorIs(t, ReleaseContentModerationSuspension(ctx, user.Id, first.ID), ErrModerationSuspensionChanged)
			require.NoError(t, ReleaseContentModerationSuspension(ctx, user.Id, second.ID))
			require.ErrorIs(t, ReleaseContentModerationSuspension(ctx, user.Id, second.ID), ErrModerationSuspensionChanged)
			var released User
			require.NoError(t, db.First(&released, user.Id).Error)
			assert.Equal(t, common.UserStatusEnabled, released.Status)
			assert.Greater(t, released.AuthVersion, read.AuthVersion)

			adminHit := store("admin", "admin-request", ModerationAuditBlock, "enforce", admin.Id, now)
			actions, err = ApplyContentModerationIncident(ctx, &adminHit, ModerationIncidentPolicy{BanNotice: true, BanHits: 1, WindowHours: 24})
			require.NoError(t, err)
			assert.False(t, actions.Disabled)
			releaseAudit, err := ContentModerationSuspensionAudit(ctx, second.ID)
			require.NoError(t, err)
			next := store("manual", "manual-request", ModerationAuditBlock, "enforce", user.Id, releaseAudit.ReleasedAt+1)
			actions, err = ApplyContentModerationIncident(ctx, &next, ModerationIncidentPolicy{BanNotice: true, BanHits: 1, WindowHours: 24})
			require.NoError(t, err)
			require.True(t, actions.Disabled)
			changed, err := SetUserStatusManually(user.Id, common.UserStatusDisabled, common.RoleRootUser)
			require.NoError(t, err)
			assert.False(t, changed)
			err = ReleaseContentModerationSuspension(ctx, user.Id, next.ID)
			require.True(t, errors.Is(err, ErrModerationSuspensionChanged))

			t.Run("upstream_policy_count_and_notification", func(t *testing.T) {
				account := User{Username: "moderation-cyber", Email: "cyber@example.invalid", Role: common.RoleCommonUser, Status: common.UserStatusEnabled, AuthVersion: 1, AffCode: "ma3"}
				require.NoError(t, db.Create(&account).Error)
				event := ContentModerationAudit{EventKey: "cyber-first", RequestID: "cyber-1", UserID: account.Id, InstanceID: "cyber-fixture",
					Engine: "openai", Stage: "upstream", Mode: "post_upstream", Decision: ModerationAuditCyberPolicy, Category: ModerationAuditCyberPolicy,
					CreatedAt: now - 4, ExpiresAt: now + 86400, ContentModerationAuditMetadata: ContentModerationAuditMetadata{UpstreamStatus: 200}}
				require.NoError(t, StoreContentModerationAudit(ctx, &event))
				policy := ModerationIncidentPolicy{HitNotice: true, BanHits: 2, WindowHours: 24, ExcludeCyberPolicy: true}
				result, err := ApplyContentModerationIncident(ctx, &event, policy)
				require.NoError(t, err)
				assert.True(t, result.NotifyHit)
				assert.False(t, result.Disabled)
				duplicate, err := ApplyContentModerationIncident(ctx, &event, policy)
				require.NoError(t, err)
				assert.Zero(t, duplicate)
				recorded, _, err := ListContentModerationAudits(ctx, ContentModerationAuditFilter{RequestID: event.RequestID, Decision: ModerationAuditCyberPolicy, Stage: "upstream", Limit: 1})
				require.NoError(t, err)
				require.Len(t, recorded, 1)
				assert.Equal(t, 200, recorded[0].UpstreamStatus)
				assert.Equal(t, new(int64(0)), recorded[0].ViolationCount)
				assert.Equal(t, "queued", recorded[0].HitEmail)
				assert.Empty(t, recorded[0].RiskHash)

				ordinary := store("cyber-ordinary", "cyber-2", ModerationAuditBlock, "enforce", account.Id, now-3)
				result, err = ApplyContentModerationIncident(ctx, &ordinary, policy)
				require.NoError(t, err)
				assert.False(t, result.Disabled, "excluded historical upstream refusals do not count toward this local hit")

				next := event
				next.EventKey, next.RequestID, next.CreatedAt, next.ID = "cyber-next", "cyber-3", now-2, 0
				require.NoError(t, StoreContentModerationAudit(ctx, &next))
				policy.ExcludeCyberPolicy = false
				result, err = ApplyContentModerationIncident(ctx, &next, policy)
				require.NoError(t, err)
				assert.True(t, result.Disabled, "including upstream hits makes the same rules eligible to suspend")
				assert.Equal(t, new(int64(3)), next.ViolationCount)
			})

			expired := store("expired", "expired-request", ModerationAuditPass, "enforce", user.Id, now-86401)
			category, hit, err := ContentModerationHistory(ctx, "fixture-hash", now)
			require.NoError(t, err)
			assert.True(t, hit)
			assert.Equal(t, "violence", category)
			cleanup, err := CleanupExpiredContentModeration(ctx, time.Unix(now, 0), 50)
			require.NoError(t, err)
			assert.EqualValues(t, 1, cleanup.DeletedNonHit)
			assert.Zero(t, cleanup.DeletedHit)
			rows, more, err := ListContentModerationAudits(ctx, ContentModerationAuditFilter{UserID: user.Id, Decision: ModerationAuditBlock, Limit: 1})
			require.NoError(t, err)
			require.Len(t, rows, 1)
			assert.True(t, more)
			assert.Equal(t, next.ID, rows[0].ID)
			rows, more, err = ListContentModerationAudits(ctx, ContentModerationAuditFilter{UserID: user.Id, BeforeID: rows[0].ID, Decision: ModerationAuditBlock, Limit: 10})
			require.NoError(t, err)
			require.Len(t, rows, 1)
			assert.False(t, more)
			assert.Equal(t, second.ID, rows[0].ID)
			require.ErrorIs(t, db.First(&ContentModerationAudit{}, expired.ID).Error, gorm.ErrRecordNotFound)

			other := ContentModerationAudit{EventKey: "other-instance", RequestID: "other-request", UserID: user.Id, InstanceID: "other",
				Mode: "enforce", Stage: "ingress", Engine: "openai", Decision: ModerationAuditBlock, RiskHash: "other-fingerprint", CreatedAt: now, ExpiresAt: now + 86400}
			require.NoError(t, StoreContentModerationAudit(ctx, &other))
			cleared, err := DeleteContentModerationRiskHash(ctx, first.ID)
			require.NoError(t, err)
			assert.Greater(t, cleared.UpdatedAudits, int64(1), "one hash can be shared by several audit records")
			assert.EqualValues(t, 1, cleared.RemovedHashes)
			_, hit, err = ContentModerationHistory(ctx, "fixture-hash", now)
			require.NoError(t, err)
			assert.False(t, hit)
			var audit ContentModerationAudit
			require.NoError(t, db.First(&audit, second.ID).Error)
			assert.Equal(t, second.RequestID, audit.RequestID)
			assert.Equal(t, second.Decision, audit.Decision)
			assert.True(t, audit.AutoDisabled)
			assert.Positive(t, audit.ReleasedAt)

			newHit := store("new-hit", "new-request", ModerationAuditBlock, "enforce", user.Id, now)
			_, hit, err = ContentModerationHistory(ctx, "fixture-hash", now)
			require.NoError(t, err)
			assert.True(t, hit, "a later hit may add the same risk hash")
			_, err = ClearContentModerationRiskHashes(ctx, "")
			require.Error(t, err, "bulk removal must name an instance")
			cleared, err = ClearContentModerationRiskHashes(ctx, "fixture")
			require.NoError(t, err)
			assert.Equal(t, ModerationRiskHashRemoval{UpdatedAudits: 1, RemovedHashes: 1}, cleared)
			_, hit, err = ContentModerationHistory(ctx, "fixture-hash", now)
			require.NoError(t, err)
			assert.False(t, hit)
			_, hit, err = ContentModerationHistory(ctx, other.RiskHash, now)
			require.NoError(t, err)
			assert.True(t, hit, "another instance's risk hash must not change")
			var afterClear ContentModerationAudit
			require.NoError(t, db.First(&afterClear, newHit.ID).Error)
			assert.Equal(t, newHit.Decision, afterClear.Decision)
			t.Run("risk_history_survives_expiry_and_event_deletion", func(t *testing.T) {
				const instanceID = "history-retention-fixture"
				for _, decision := range []string{ModerationAuditBlock, ModerationAuditHit, ModerationAuditHistory, ModerationAuditFailure} {
					event := ContentModerationAudit{EventKey: "retention-" + decision, RequestID: decision, InstanceID: instanceID, Mode: "enforce", Stage: "ingress", Engine: "typesafe",
						Decision: decision, Category: "hate", RiskHash: "retention-" + decision, CreatedAt: now - 40, ExpiresAt: now + 50}
					if decision == ModerationAuditBlock {
						event.ExpiresAt = now + 1
					}
					require.NoError(t, StoreContentModerationAudit(ctx, &event))
					if decision != ModerationAuditBlock {
						deleted, err := DeleteContentModerationAuditIDs(ctx, []int{event.ID})
						require.NoError(t, err)
						assert.EqualValues(t, 1, deleted.DeletedEvents)
					}
				}
				_, err := CleanupExpiredContentModeration(ctx, time.Unix(now+1, 0), 50)
				require.NoError(t, err)
				rows, _, err := ListContentModerationAudits(ctx, ContentModerationAuditFilter{InstanceID: instanceID, Limit: 8})
				require.NoError(t, err)
				assert.Empty(t, rows)
				for _, decision := range []string{ModerationAuditBlock, ModerationAuditHit, ModerationAuditHistory, ModerationAuditFailure} {
					category, hit, err := ContentModerationHistory(ctx, "retention-"+decision, now+51)
					require.NoError(t, err)
					if decision == ModerationAuditBlock || decision == ModerationAuditHit {
						assert.True(t, hit, decision)
						assert.Equal(t, "hate", category)
					} else {
						assert.False(t, hit, decision)
					}
				}
				cleared, err := ClearContentModerationRiskHashes(ctx, instanceID)
				require.NoError(t, err)
				assert.Equal(t, ModerationRiskHashRemoval{RemovedHashes: 2}, cleared)
				for _, decision := range []string{ModerationAuditBlock, ModerationAuditHit} {
					_, hit, err := ContentModerationHistory(ctx, "retention-"+decision, now+51)
					require.NoError(t, err)
					assert.False(t, hit)
				}
			})
			t.Run("existing_logs_use_current_instance_retention", func(t *testing.T) {
				previous, err := common.Marshal(request_plugin_setting.GetInstances())
				require.NoError(t, err)
				previousOptions, previousRevision, previousPolicy := common.OptionMap, requestPluginActiveRevision.Load(), requestPolicySnapshot.Load()
				common.OptionMap = make(map[string]string)
				t.Cleanup(func() {
					require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{request_plugin_setting.InstancesOption: string(previous)}))
					common.OptionMap = previousOptions
					requestPluginActiveRevision.Store(previousRevision)
					requestPolicySnapshot.Store(previousPolicy)
				})
				const instanceID = "current-retention-fixture"
				const day = 86400
				draft := `[{"id":"` + instanceID + `","name":"Retention fixture","plugin":"content-moderation","enabled":false,"config":{"auditHitRetentionDays":10,"auditNonHitRetentionDays":1}}]`
				version, err := ReadRequestPluginConfigVersion(ctx)
				require.NoError(t, err)
				_, err = SaveRequestPluginConfig(ctx, version, draft)
				require.NoError(t, err)
				keep := ContentModerationAudit{EventKey: "extend-retention-hit", RequestID: "extend-retention-hit", InstanceID: instanceID,
					Engine: "typesafe", Stage: "ingress", Decision: ModerationAuditHit, CreatedAt: now - 4*day, ExpiresAt: now - day,
					ContentModerationAuditMetadata: ContentModerationAuditMetadata{GroupName: "fixture"}}
				remove := ContentModerationAudit{EventKey: "shorten-retention-pass", RequestID: "shorten-retention-pass", InstanceID: instanceID,
					Engine: "openai", Stage: "ingress", Decision: ModerationAuditPass, CreatedAt: now - 2*day, ExpiresAt: now + day,
					ContentModerationAuditMetadata: ContentModerationAuditMetadata{GroupName: "fixture"}}
				require.NoError(t, StoreContentModerationAudit(ctx, &keep))
				require.NoError(t, StoreContentModerationAudit(ctx, &remove))
				protected := keep
				protected.ID, protected.EventKey, protected.RequestID = 0, "active-retention-suspension", "active-retention-suspension"
				protected.CreatedAt, protected.ExpiresAt = now-12*day, now-2*day
				protected.Decision, protected.AutoDisabled = ModerationAuditBlock, true
				require.NoError(t, StoreContentModerationAudit(ctx, &protected))
				oldHit := keep
				oldHit.ID, oldHit.EventKey, oldHit.RequestID = 0, "old-retention-hit", "old-retention-hit"
				oldHit.CreatedAt, oldHit.ExpiresAt, oldHit.RiskHash = now-20*day, now+day, "retention-history-fixture"
				require.NoError(t, StoreContentModerationAudit(ctx, &oldHit))
				rows, _, err := ListContentModerationAudits(ctx, ContentModerationAuditFilter{InstanceID: instanceID, Limit: 10})
				require.NoError(t, err)
				require.Len(t, rows, 2)
				assert.Equal(t, protected.ID, rows[0].ID, "an actionable suspension is still visible after its log expires")
				assert.Equal(t, keep.ID, rows[1].ID)
				assert.EqualValues(t, now+6*day, rows[1].ExpiresAt)
				assert.Equal(t, "fixture", rows[1].GroupName)
				rows, _, err = ListContentModerationAudits(ctx, ContentModerationAuditFilter{RequestID: remove.RequestID, Limit: 10})
				require.NoError(t, err)
				assert.Empty(t, rows, "a protected suspension cannot bypass other audit filters")

				cleanup, err := CleanupExpiredContentModeration(ctx, time.Unix(now, 0), 50)
				require.NoError(t, err)
				assert.EqualValues(t, 1, cleanup.DeletedHit)
				assert.EqualValues(t, 1, cleanup.DeletedNonHit)
				for _, id := range []int{remove.ID, oldHit.ID} {
					assert.ErrorIs(t, db.First(&ContentModerationAudit{}, id).Error, gorm.ErrRecordNotFound)
					assert.ErrorIs(t, db.First(&ContentModerationAuditDetail{}, id).Error, gorm.ErrRecordNotFound)
				}
				require.NoError(t, DeleteExpiredContentModerationAuditDetails(ctx, now, 50))
				for _, id := range []int{keep.ID, protected.ID} {
					require.NoError(t, db.First(&ContentModerationAudit{}, id).Error)
					require.NoError(t, db.First(&ContentModerationAuditDetail{}, id).Error)
				}
				category, matched, err := ContentModerationHistory(ctx, oldHit.RiskHash, now)
				require.NoError(t, err)
				assert.True(t, matched, "deleting a log does not clear its independent risk history")
				assert.Equal(t, oldHit.Category, category)
				again, err := CleanupExpiredContentModeration(ctx, time.Unix(now, 0), 50)
				require.NoError(t, err)
				assert.Zero(t, again.DeletedHit)
				assert.Zero(t, again.DeletedNonHit)
			})
			t.Run("upgrade_released_audit_table", func(t *testing.T) {
				require.NoError(t, db.Migrator().DropTable(&ContentModerationRiskEntry{}, &ContentModerationAuditDetail{}, &ContentModerationAudit{}))
				table := db.NamingStrategy.TableName("ContentModerationAudit")
				require.NoError(t, db.Table(table).AutoMigrate(&releasedContentModerationAudit{}))
				fixture := releasedContentModerationAudit{EventKey: "released-event", RequestID: "released-request", UserID: user.Id,
					InstanceID: "released", InstanceName: "Released", Engine: "openai", Stage: "ingress", Mode: "enforce", Decision: ModerationAuditBlock,
					Category: "violence", Scores: `{"harassment":0.97,"violence":0.96}`, InputExcerpt: "saved excerpt", RiskHash: "released-hash", CreatedAt: now, ExpiresAt: now + 86400}
				require.NoError(t, db.Table(table).Create(&fixture).Error)
				var oldReader releasedContentModerationAudit
				require.NoError(t, db.Table(table).First(&oldReader, fixture.ID).Error)
				for range 2 {
					require.NoError(t, db.AutoMigrate(&ContentModerationAudit{}, &ContentModerationAuditDetail{}, &ContentModerationRiskEntry{}))
				}
				oldReader = releasedContentModerationAudit{}
				require.NoError(t, db.Table(table).First(&oldReader, fixture.ID).Error, "the existing reader stays compatible across migration")
				assert.Equal(t, fixture.EventKey, oldReader.EventKey)
				assert.False(t, db.Migrator().HasColumn(&ContentModerationAudit{}, "actual_engine_model"))
				var existing ContentModerationAudit
				require.NoError(t, db.First(&existing, fixture.ID).Error)
				assert.Equal(t, fixture.EventKey, existing.EventKey)
				assert.Equal(t, fixture.InputExcerpt, existing.InputExcerpt)
				assert.Equal(t, fixture.RiskHash, existing.RiskHash)
				category, hit, err := ContentModerationHistory(ctx, fixture.RiskHash, now)
				require.NoError(t, err)
				assert.True(t, hit, "upgrade can still use an existing unexpired legacy logged hit")
				assert.Equal(t, fixture.Category, category)
				assert.Nil(t, existing.UpstreamLatencyMS)
				assert.Nil(t, existing.QueueDelayMS)
				releasedRows, _, err := ListContentModerationAudits(ctx, ContentModerationAuditFilter{RequestID: fixture.RequestID, Limit: 1})
				require.NoError(t, err)
				require.Len(t, releasedRows, 1)
				assert.Equal(t, "harassment", releasedRows[0].HighestCategory)
				assert.Equal(t, fixture.Category, releasedRows[0].Category)
				assert.Empty(t, releasedRows[0].MatchedCategories, "upgrade does not invent previously unrecorded hits")
				for _, index := range []string{"EventKey", "idx_content_audit_user_created", "idx_content_audit_hash_expires"} {
					assert.True(t, db.Migrator().HasIndex(&ContentModerationAudit{}, index), index)
				}
				fixture.ID = 0
				require.Error(t, db.Table(table).Create(&fixture).Error, "the released event key must still be unique")
				fixture.ID, fixture.EventKey = 0, "old-writer-after-upgrade"
				require.NoError(t, db.Table(table).Create(&fixture).Error, "an old writer can omit the new columns")

				observed := ContentModerationAudit{EventKey: "observability-event", RequestID: "observability-request", UserID: user.Id,
					InstanceID: "fixture", InstanceName: "Fixture", Engine: "typesafe", EngineModel: "jev-latest",
					Stage: "ingress", Mode: "observe", Decision: ModerationAuditHit, Category: "violence", CreatedAt: now, ExpiresAt: now + 86400,
					ContentModerationAuditMetadata: ContentModerationAuditMetadata{ActualEngineModel: "jev-fixture", RulesVersion: "content-audit-13-zh-v1", SkippedImages: new(0), APIKeyID: 42, APIKeyName: "Reviewer",
						GroupName: "pro", Endpoint: "/v1/responses", Provider: "Anthropic", UpstreamLatencyMS: new(int64(12)), QueueDelayMS: new(int64(0))}}
				require.NoError(t, StoreContentModerationAudit(ctx, &observed))
				filter := ContentModerationAuditFilter{APIKeyID: 42, GroupName: "pro", Endpoint: "/v1/responses", Limit: 10}
				rows, _, err := ListContentModerationAudits(ctx, filter)
				require.NoError(t, err)
				require.Len(t, rows, 1)
				assert.Equal(t, observed.ActualEngineModel, rows[0].ActualEngineModel)
				assert.Equal(t, observed.RulesVersion, rows[0].RulesVersion)
				assert.Equal(t, new(0), rows[0].SkippedImages)
				assert.Equal(t, observed.APIKeyName, rows[0].APIKeyName)
				assert.Equal(t, "Anthropic", rows[0].Provider)
				assert.Equal(t, observed.UpstreamLatencyMS, rows[0].UpstreamLatencyMS)
				assert.Equal(t, observed.QueueDelayMS, rows[0].QueueDelayMS)
				for _, mismatch := range []ContentModerationAuditFilter{
					{APIKeyID: 41, Limit: 10}, {GroupName: "other", Limit: 10}, {Endpoint: "/v1/chat/completions", Limit: 10},
				} {
					rows, _, err := ListContentModerationAudits(ctx, mismatch)
					require.NoError(t, err)
					assert.Empty(t, rows)
				}
				duplicate := observed
				duplicate.ID, duplicate.ActualEngineModel = 0, "duplicate-must-not-overwrite"
				duplicate.Provider = "Gemini"
				require.NoError(t, StoreContentModerationAudit(ctx, &duplicate))
				var detail ContentModerationAuditDetail
				require.NoError(t, db.First(&detail, observed.ID).Error)
				assert.Equal(t, observed.ActualEngineModel, detail.ActualEngineModel)
				assert.Equal(t, "Anthropic", detail.Provider)
				expiredDetail := observed
				expiredDetail.ID, expiredDetail.EventKey, expiredDetail.ExpiresAt = 0, "expired-observability-event", now-1
				expiredDetail.Engine = ModerationAuditPromptGuard
				expiredDetail.FullPromptCiphertext = []byte("\x00expired-encrypted-fixture")
				require.NoError(t, StoreContentModerationAudit(ctx, &expiredDetail))
				assert.True(t, expiredDetail.HasFullPrompt)
				linked := PromptGuardJob{EventKey: expiredDetail.EventKey, InstanceID: expiredDetail.InstanceID, State: PromptGuardJobDone, AuditID: expiredDetail.ID, RetainUntil: now + 3600}
				require.NoError(t, db.Create(&linked).Error)
				payloads, err := CleanupExpiredPromptGuardAudits(ctx, time.Unix(now, 0), 50)
				require.NoError(t, err)
				assert.Equal(t, []PromptGuardJobRef{linked.Ref()}, payloads)
				assert.ErrorIs(t, db.First(&PromptGuardJob{}, linked.ID).Error, gorm.ErrRecordNotFound)
				require.NoError(t, DeleteExpiredContentModerationAuditDetails(ctx, now, 50))
				require.ErrorIs(t, db.First(&ContentModerationAuditDetail{}, expiredDetail.ID).Error, gorm.ErrRecordNotFound)
			})
			t.Run("upgrade_incident_and_detail_metadata", func(t *testing.T) {
				require.NoError(t, db.Migrator().DropTable(&ContentModerationIncident{}, &ContentModerationAuditDetail{}, &PromptGuardJob{}, &PromptGuardQueueGate{}))
				incidentTable := db.NamingStrategy.TableName("ContentModerationIncident")
				require.NoError(t, db.Table(incidentTable).AutoMigrate(&releasedContentModerationIncident{}))
				legacy := releasedContentModerationIncident{Key: "old-incident", UserID: user.Id, CreatedAt: now}
				require.NoError(t, db.Table(incidentTable).Create(&legacy).Error)
				var previousDetail struct {
					AuditID                    int    `gorm:"primaryKey;autoIncrement:false"`
					ExpiresAt                  int64  `gorm:"index;not null"`
					ActualEngineModel          string `gorm:"size:128"`
					APIKeyID                   int    `gorm:"index"`
					APIKeyName                 string `gorm:"size:128"`
					GroupName                  string `gorm:"size:64;index"`
					Endpoint                   string `gorm:"size:192;index"`
					MatchedKeyword             string `gorm:"size:240"`
					UpstreamLatencyMS          *int64
					QueueDelayMS               *int64
					UpstreamStatus             int
					CoverageIncomplete         bool
					MatchedCategoriesJSON      string `gorm:"column:matched_categories;type:text"`
					GuardAction                string `gorm:"size:16"`
					PromptGuardRequestMetadata `gorm:"embedded"`
				}
				detailTable := db.NamingStrategy.TableName("ContentModerationAuditDetail")
				require.NoError(t, db.Table(detailTable).AutoMigrate(&previousDetail))
				previousDetail.AuditID, previousDetail.ExpiresAt, previousDetail.APIKeyName = first.ID, now+86400, "Preserved name"
				previousDetail.GuardAction = "block"
				previousDetail.CoverageIncomplete, previousDetail.MatchedCategoriesJSON = true, `["violence"]`
				previousDetail.PromptGuardRequestMetadata = PromptGuardRequestMetadata{GuardProtocol: "openai_responses", GuardTransport: "http", GuardPromptLength: 321, GuardMessageCount: 2}
				require.NoError(t, db.Table(detailTable).Create(&previousDetail).Error)
				for range 2 {
					require.NoError(t, db.AutoMigrate(&ContentModerationIncident{}, &ContentModerationAuditDetail{}, &PromptGuardJob{}, &PromptGuardQueueGate{}))
				}
				var incident ContentModerationIncident
				require.NoError(t, db.First(&incident, legacy.ID).Error)
				assert.Equal(t, legacy.Key, incident.Key)
				assert.Equal(t, legacy.UserID, incident.UserID)
				assert.Empty(t, incident.Kind)
				var detail ContentModerationAuditDetail
				require.NoError(t, db.Session(&gorm.Session{QueryFields: true}).First(&detail, first.ID).Error)
				assert.Equal(t, previousDetail.APIKeyName, detail.APIKeyName)
				assert.Zero(t, detail.UpstreamStatus)
				assert.Empty(t, detail.UpstreamEvidence, "upgrading does not fabricate evidence for old responses")
				assert.Empty(t, detail.RulesVersion)
				assert.Nil(t, detail.SkippedImages, "old writers did not report image coverage")
				assert.Empty(t, detail.UserEmail, "upgrading never fabricates a historical email snapshot")
				assert.Empty(t, detail.Provider, "upgrading never invents a selected target")
				assert.False(t, detail.HasFullPrompt)
				assert.Empty(t, detail.FullPromptCiphertext)
				assert.Empty(t, detail.GuardCategoryFacts)
				assert.Equal(t, previousDetail.CoverageIncomplete, detail.CoverageIncomplete)
				assert.Equal(t, previousDetail.MatchedCategoriesJSON, detail.MatchedCategoriesJSON)
				assert.Nil(t, detail.ViolationCount)
				assert.Equal(t, previousDetail.GuardAction, detail.GuardAction)
				assert.Equal(t, previousDetail.PromptGuardRequestMetadata, detail.PromptGuardRequestMetadata)
				jobs, _, err := ListPromptGuardJobs(t.Context(), PromptGuardJobFilter{Limit: 2})
				require.NoError(t, err)
				assert.Empty(t, jobs, "adding durable jobs does not enqueue historical audit events")
				legacy.ID = 0
				require.Error(t, db.Table(incidentTable).Create(&legacy).Error)
				legacy.Key = "old-writer-incident"
				require.NoError(t, db.Table(incidentTable).Create(&legacy).Error)
			})
			t.Run("upgrade_existing_guard_job_without_inventing_a_snapshot", func(t *testing.T) {
				require.NoError(t, db.Migrator().DropTable(&PromptGuardJob{}))
				var previousJob struct {
					ID               int64               `gorm:"primaryKey"`
					EventKey         string              `gorm:"size:64;uniqueIndex;not null"`
					InstanceID       string              `gorm:"size:128;not null;index:idx_guard_due,priority:1"`
					RequestID        string              `gorm:"size:128;index"`
					State            PromptGuardJobState `gorm:"size:16;not null;index;index:idx_guard_due,priority:2"`
					Attempts         int
					ClaimVersion     int64
					NextAttemptAt    int64 `gorm:"index:idx_guard_due,priority:3"`
					PayloadExpiresAt int64 `gorm:"index"`
					CreatedAt        int64 `gorm:"autoCreateTime:false"`
				}
				jobTable := db.NamingStrategy.TableName("PromptGuardJob")
				require.NoError(t, db.Table(jobTable).AutoMigrate(&previousJob))
				previousJob.EventKey, previousJob.InstanceID, previousJob.RequestID = "legacy-event-key", "legacy-instance", "legacy-request"
				previousJob.State, previousJob.Attempts, previousJob.ClaimVersion = PromptGuardJobRetry, 1, 1
				previousJob.CreatedAt, previousJob.NextAttemptAt, previousJob.PayloadExpiresAt = now-3, now+12, now+1800
				require.NoError(t, db.Table(jobTable).Create(&previousJob).Error)
				for range 2 {
					require.NoError(t, db.AutoMigrate(&PromptGuardJob{}))
				}
				assert.True(t, db.Migrator().HasIndex(&PromptGuardJob{}, "idx_guard_due"))
				jobs, _, err := ListPromptGuardJobs(t.Context(), PromptGuardJobFilter{RequestID: previousJob.RequestID, Limit: 2})
				require.NoError(t, err)
				require.Len(t, jobs, 1)
				assert.Equal(t, previousJob.ID, jobs[0].ID)
				assert.Equal(t, previousJob.State, jobs[0].State)
				assert.Equal(t, previousJob.Attempts, jobs[0].Attempts)
				assert.Equal(t, previousJob.ClaimVersion, jobs[0].ClaimVersion)
				assert.Equal(t, previousJob.NextAttemptAt, jobs[0].NextAttemptAt)
				assert.Equal(t, previousJob.PayloadExpiresAt, jobs[0].PayloadExpiresAt)
				assert.Zero(t, jobs[0].PromptGuardRequestMetadata)
				previousJob.ID = 0
				require.Error(t, db.Table(jobTable).Create(&previousJob).Error, "the unique event key survives the upgrade")
				claimAt := time.Unix(previousJob.NextAttemptAt, 0)
				claim, err := ClaimPromptGuardJob(t.Context(), previousJob.InstanceID, claimAt, time.Minute)
				require.NoError(t, err)
				require.NotNil(t, claim)
				assert.Nil(t, claim.QueueDelayMS, "a migrated job without a publish timestamp has no known queue delay")
				require.NoError(t, FinishPromptGuardJob(t.Context(), claim, "", nil, claimAt))
			})
			t.Run("clearing_an_origin_removes_its_shared_references_but_keeps_the_records", func(t *testing.T) {
				const origin = "shared-risk-origin"
				const reader = "shared-risk-reader"
				const shared = "shared-fingerprint-fixture"
				const unrelated = "independent-fingerprint-fixture"
				const legacy = "old-instance-fingerprint-fixture"
				var events []ContentModerationAudit
				for _, fixture := range []struct {
					name, instance, hash, decision string
					legacy                         bool
				}{
					{"source-shared-risk", origin, shared, ModerationAuditBlock, false},
					{"reader-shared-risk", reader, shared, ModerationAuditHistory, false},
					{"independent-risk", reader, unrelated, ModerationAuditBlock, false},
					{"legacy-risk-source", origin, legacy, ModerationAuditHit, true},
				} {
					row := ContentModerationAudit{EventKey: fixture.name, RequestID: fixture.name, InstanceID: fixture.instance,
						Engine: "openai", Stage: "ingress", Mode: "enforce", Decision: fixture.decision, RiskHash: fixture.hash, CreatedAt: now, ExpiresAt: now + 100}
					if fixture.legacy {
						require.NoError(t, db.Create(&row).Error)
					} else {
						require.NoError(t, StoreContentModerationAudit(ctx, &row))
					}
					events = append(events, row)
				}
				removed, err := ClearContentModerationRiskHashes(ctx, reader)
				require.NoError(t, err)
				assert.Equal(t, ModerationRiskHashRemoval{UpdatedAudits: 1, RemovedHashes: 1}, removed)
				var observed ContentModerationAudit
				require.NoError(t, db.First(&observed, events[1].ID).Error)
				assert.Equal(t, shared, observed.RiskHash, "a matching instance does not own the shared entry")
				removed, err = ClearContentModerationRiskHashes(ctx, origin)
				require.NoError(t, err)
				assert.Equal(t, ModerationRiskHashRemoval{UpdatedAudits: 3, RemovedHashes: 1}, removed)
				for _, event := range events {
					var saved ContentModerationAudit
					require.NoError(t, db.First(&saved, event.ID).Error)
					assert.Equal(t, event.Decision, saved.Decision)
					assert.Empty(t, saved.RiskHash)
					_, matched, err := ContentModerationHistory(ctx, event.RiskHash, now)
					require.NoError(t, err)
					assert.False(t, matched)
				}
			})
			t.Run("risk_hash_count_and_removal_cover_durable_and_legacy_history", func(t *testing.T) {
				baseline, err := CountContentModerationRiskHashes(ctx, now)
				require.NoError(t, err)
				durable, orphan, legacy := strings.Repeat("a1", 32), strings.Repeat("b2", 32), strings.Repeat("c3", 32)
				for _, entry := range []ContentModerationRiskEntry{
					{Fingerprint: durable, InstanceID: "hash-scope-a", Category: "violence"},
					{Fingerprint: orphan, InstanceID: "deleted-instance", Category: "hate"},
				} {
					require.NoError(t, db.Create(&entry).Error)
				}
				var logged []ContentModerationAudit
				for _, fixture := range []struct {
					name, fingerprint, mode, stage, decision string
					expiry                                   int64
				}{
					{"durable-duplicate", durable, "enforce", "ingress", ModerationAuditBlock, now + 100},
					{"legacy-first", legacy, "enforce", "ingress", ModerationAuditHit, now + 100},
					{"legacy-second", legacy, "observe", "ingress", ModerationAuditHit, now + 101},
					{"legacy-expired", strings.Repeat("d4", 32), "enforce", "ingress", ModerationAuditBlock, now},
					{"legacy-log-only", strings.Repeat("e5", 32), "only_record", "ingress", ModerationAuditHit, now + 100},
					{"legacy-reply", strings.Repeat("f6", 32), "enforce", "reply", ModerationAuditBlock, now + 100},
					{"legacy-repeat", strings.Repeat("a7", 32), "enforce", "ingress", ModerationAuditHistory, now + 100},
				} {
					row := ContentModerationAudit{EventKey: fixture.name, RequestID: fixture.name, InstanceID: "hash-scope-a",
						Engine: "typesafe", Stage: fixture.stage, Mode: fixture.mode, Decision: fixture.decision, RiskHash: fixture.fingerprint,
						CreatedAt: now - 200, ExpiresAt: fixture.expiry}
					require.NoError(t, db.Create(&row).Error, fixture.name)
					logged = append(logged, row)
				}
				count, err := CountContentModerationRiskHashes(ctx, now)
				require.NoError(t, err)
				assert.Equal(t, baseline+3, count, "only distinct reusable entries should be counted")
				_, err = DeleteContentModerationRiskFingerprint(ctx, "invalid")
				require.Error(t, err)
				removed, err := DeleteContentModerationRiskFingerprint(ctx, " "+strings.ToUpper(legacy)+" ")
				require.NoError(t, err)
				assert.Equal(t, ModerationRiskHashRemoval{UpdatedAudits: 2}, removed)
				_, hit, err := ContentModerationHistory(ctx, legacy, now)
				require.NoError(t, err)
				assert.False(t, hit)
				count, err = CountContentModerationRiskHashes(ctx, now)
				require.NoError(t, err)
				assert.Equal(t, baseline+2, count)
				_, err = ClearAllContentModerationRiskHashes(ctx)
				require.NoError(t, err)
				count, err = CountContentModerationRiskHashes(ctx, now)
				require.NoError(t, err)
				assert.Zero(t, count)
				for _, original := range logged {
					var saved ContentModerationAudit
					require.NoError(t, db.First(&saved, original.ID).Error)
					assert.Equal(t, original.Decision, saved.Decision)
					assert.Empty(t, saved.RiskHash)
				}
			})
		})
	}
}
