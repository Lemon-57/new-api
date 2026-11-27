package model

import (
	"context"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	gormlogger "gorm.io/gorm/logger"
)

const (
	ModerationAuditBlock       = "blocked"
	ModerationAuditHit         = "observed_hit"
	ModerationAuditHistory     = "hash_block"
	ModerationAuditPass        = "allowed"
	ModerationAuditFailure     = "error"
	ModerationAuditSkipped     = "skipped"
	ModerationAuditCyberPolicy = "cyber_policy"
	ModerationAuditFlag        = "flagged"
	ModerationAuditPromptGuard = "prompt_guard"
	moderationAuditFilterHit   = "hit"
	moderationAuditFilterBlock = "local_block"
	moderationAuditFilterError = "audit_error"
)

type ContentModerationAudit struct {
	ID                             int      `json:"id" gorm:"primaryKey"`
	EventKey                       string   `json:"-" gorm:"size:64;uniqueIndex;not null"`
	RequestID                      string   `json:"request_id" gorm:"size:128;index;not null"`
	UserID                         int      `json:"user_id" gorm:"index:idx_content_audit_user_created,priority:1;not null"`
	InstanceID                     string   `json:"instance_id" gorm:"size:128;index;not null"`
	InstanceName                   string   `json:"instance_name" gorm:"size:128;not null"`
	Model                          string   `json:"model" gorm:"size:128"`
	Engine                         string   `json:"engine" gorm:"size:16;not null"`
	EngineModel                    string   `json:"engine_model" gorm:"size:128"`
	Stage                          string   `json:"stage" gorm:"size:16;not null"`
	Mode                           string   `json:"mode" gorm:"size:16;not null"`
	Decision                       string   `json:"decision" gorm:"size:24;index;not null"`
	Category                       string   `json:"category,omitempty" gorm:"size:128"`
	Scores                         string   `json:"scores,omitempty" gorm:"type:text"`
	Thresholds                     string   `json:"thresholds,omitempty" gorm:"type:text"`
	InputExcerpt                   string   `json:"input_excerpt,omitempty" gorm:"type:text"`
	FailureClass                   string   `json:"failure_class,omitempty" gorm:"size:32"`
	HitEmail                       string   `json:"hit_email,omitempty" gorm:"size:16"`
	BanEmail                       string   `json:"ban_email,omitempty" gorm:"size:16"`
	AutoDisabled                   bool     `json:"auto_disabled"`
	ReleasedAt                     int64    `json:"released_at,omitempty"`
	RiskHash                       string   `json:"-" gorm:"size:64;index:idx_content_audit_hash_expires,priority:1"`
	CreatedAt                      int64    `json:"created_at" gorm:"index:idx_content_audit_user_created,priority:2;not null"`
	OccurredAtNS                   int64    `json:"-" gorm:"-"`
	ExpiresAt                      int64    `json:"expires_at" gorm:"index;index:idx_content_audit_hash_expires,priority:2;not null"`
	FullPromptCiphertext           []byte   `json:"-" gorm:"-"`
	HighestCategory                string   `json:"highest_category,omitempty" gorm:"-"`
	HighestScore                   *float64 `json:"highest_score,omitempty" gorm:"-"`
	MatchedCategories              []string `json:"matched_categories,omitempty" gorm:"-"`
	ViolationCount                 *int64   `json:"violation_count,omitempty" gorm:"-"`
	ContentModerationAuditMetadata `gorm:"-"`
}

type ContentModerationAuditMetadata struct {
	ActualEngineModel          string `json:"actual_engine_model,omitempty" gorm:"size:128"`
	UserEmail                  string `json:"user_email,omitempty" gorm:"size:254"`
	RulesVersion               string `json:"rules_version,omitempty" gorm:"size:64"`
	SkippedImages              *int   `json:"skipped_images,omitempty"`
	APIKeyID                   int    `json:"api_key_id,omitempty" gorm:"index"`
	APIKeyName                 string `json:"api_key_name,omitempty" gorm:"size:128"`
	GroupName                  string `json:"group_name,omitempty" gorm:"size:64;index"`
	Endpoint                   string `json:"endpoint,omitempty" gorm:"size:192;index"`
	Provider                   string `json:"provider,omitempty" gorm:"size:64"`
	MatchedKeyword             string `json:"matched_keyword,omitempty" gorm:"size:240"`
	UpstreamLatencyMS          *int64 `json:"upstream_latency_ms,omitempty"`
	QueueDelayMS               *int64 `json:"queue_delay_ms,omitempty"`
	UpstreamStatus             int    `json:"upstream_status,omitempty"`
	UpstreamEvidence           string `json:"upstream_evidence,omitempty" gorm:"type:text"`
	CoverageIncomplete         bool   `json:"coverage_incomplete,omitempty"`
	PromptHash                 string `json:"prompt_hash,omitempty" gorm:"size:64;index"`
	GuardSafety                string `json:"guard_safety,omitempty" gorm:"size:16"`
	GuardRiskLevel             string `json:"guard_risk_level,omitempty" gorm:"size:16;index"`
	GuardEndpoint              string `json:"guard_endpoint,omitempty" gorm:"size:64"`
	GuardChunkCount            int    `json:"guard_chunk_count,omitempty"`
	GuardConfigVersion         int64  `json:"guard_config_version,omitempty"`
	GuardJobID                 int64  `json:"guard_job_id,omitempty"`
	GuardScanner               string `json:"guard_scanner,omitempty" gorm:"size:64"`
	GuardPolicy                string `json:"guard_policy,omitempty" gorm:"size:64"`
	GuardAction                string `json:"guard_action,omitempty" gorm:"size:16"`
	GuardCategoryFacts         string `json:"-" gorm:"type:text"`
	HasFullPrompt              bool   `json:"has_full_prompt,omitempty"`
	PromptGuardRequestMetadata `gorm:"embedded"`
}

type PromptGuardRequestMetadata struct {
	GuardProtocol     string `json:"guard_protocol,omitempty" gorm:"size:48"`
	GuardTransport    string `json:"guard_transport,omitempty" gorm:"size:16"`
	GuardProvider     string `json:"guard_provider,omitempty" gorm:"size:64"`
	GuardUsername     string `json:"guard_username,omitempty" gorm:"size:128"`
	GuardUserEmail    string `json:"guard_user_email,omitempty" gorm:"size:254"`
	GuardPromptLength int    `json:"guard_prompt_length,omitempty"`
	GuardMessageCount int    `json:"guard_message_count,omitempty"`
}

type ContentModerationAuditDetail struct {
	AuditID                        int    `gorm:"primaryKey;autoIncrement:false"`
	ExpiresAt                      int64  `gorm:"index;not null"`
	FullPromptCiphertext           []byte `json:"-"`
	MatchedCategoriesJSON          string `json:"-" gorm:"column:matched_categories;type:text"`
	ViolationCount                 *int64 `json:"-"`
	ContentModerationAuditMetadata `gorm:"embedded"`
}

type ContentModerationAuditFilter struct {
	auditID    int
	RequestID  string
	InstanceID string
	Stage      string
	Decision   string
	Engine     string
	Model      string
	Category   string
	PromptHash string
	RiskLevel  string
	Keyword    string
	Search     string `json:",omitempty"`
	UserID     int
	APIKeyID   int
	GroupName  string
	Endpoint   string
	BeforeID   int
	Start      int64
	End        int64
	Limit      int
}

type ContentModerationAuditPage struct {
	Page     int
	PageSize int
	Total    int64
}

func moderationAuditDB(ctx context.Context) *gorm.DB {
	return DB.WithContext(ctx).Session(&gorm.Session{Logger: gormlogger.Default.LogMode(gormlogger.Silent)})
}

var moderationScoreOrder = [...]string{
	"harassment", "harassment/threatening", "hate", "hate/threatening", "illicit", "illicit/violent",
	"self-harm", "self-harm/intent", "self-harm/instructions", "sexual", "sexual/minors", "violence", "violence/graphic",
}

func HighestModerationScore(scores map[string]float64) (string, float64) {
	var category string
	var highest float64
	for _, name := range moderationScoreOrder {
		if score, exists := scores[name]; exists && score >= 0 && score <= 1 && (category == "" || score > highest) {
			category, highest = name, score
		}
	}
	return category, highest
}

func (event *ContentModerationAudit) HighestRisk() (string, *float64) {
	if (event.Engine != "openai" && event.Engine != "typesafe") || event.Scores == "" ||
		event.Decision == ModerationAuditFailure || event.Decision == ModerationAuditSkipped {
		return "", nil
	}
	var scores map[string]float64
	if err := common.UnmarshalJsonStr(event.Scores, &scores); err != nil {
		return "", nil
	}
	if event.Decision == ModerationAuditHistory {
		if scores["hash"] == 1 {
			return "hash", new(1.0)
		}
		return "", nil
	}
	if event.Category == "keyword" || event.Decision == ModerationAuditCyberPolicy {
		if score, exists := scores[event.Category]; exists && score >= 0 && score <= 1 {
			return event.Category, new(score)
		}
	}
	category, score := HighestModerationScore(scores)
	if category == "" {
		return "", nil
	}
	return category, new(score)
}

func StoreContentModerationAudit(ctx context.Context, event *ContentModerationAudit) error {
	if event.ContentModerationAuditMetadata == (ContentModerationAuditMetadata{}) && len(event.MatchedCategories) == 0 && len(event.FullPromptCiphertext) == 0 && !event.seedsRiskHistory() {
		return storeContentModerationAudit(moderationAuditDB(ctx), event)
	}
	return moderationAuditDB(ctx).Transaction(func(tx *gorm.DB) error { return storeContentModerationAudit(tx, event) })
}

func storeContentModerationAudit(database *gorm.DB, event *ContentModerationAudit) error {
	event.HasFullPrompt = event.Engine == ModerationAuditPromptGuard && len(event.FullPromptCiphertext) > 0
	conflict := clause.OnConflict{Columns: []clause.Column{{Name: "event_key"}}, DoNothing: true}
	result := database.Clauses(conflict).Create(event)
	if result.Error != nil || result.RowsAffected == 0 || event.ID <= 0 {
		return result.Error
	}
	if event.seedsRiskHistory() {
		entry := ContentModerationRiskEntry{Fingerprint: event.RiskHash, InstanceID: event.InstanceID, Category: event.Category}
		if err := database.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "fingerprint"}}, DoUpdates: clause.AssignmentColumns([]string{"category"})}).Create(&entry).Error; err != nil {
			return err
		}
	}
	if event.ContentModerationAuditMetadata == (ContentModerationAuditMetadata{}) && len(event.MatchedCategories) == 0 {
		return nil
	}
	detail := ContentModerationAuditDetail{AuditID: event.ID, ExpiresAt: event.ExpiresAt, ContentModerationAuditMetadata: event.ContentModerationAuditMetadata}
	if len(event.MatchedCategories) != 0 {
		encoded, err := common.Marshal(event.MatchedCategories)
		if err != nil {
			return err
		}
		detail.MatchedCategoriesJSON = string(encoded)
	}
	if event.HasFullPrompt {
		detail.FullPromptCiphertext = event.FullPromptCiphertext
	}
	return database.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "audit_id"}}, DoNothing: true}).Create(&detail).Error
}

func ReadPromptGuardAuditInput(ctx context.Context, auditID int, now int64) (string, []byte, error) {
	database := moderationAuditDB(ctx)
	var event ContentModerationAudit
	if err := database.Select("event_key").Where("id = ? AND engine = ? AND expires_at > ?", auditID, ModerationAuditPromptGuard, now).Take(&event).Error; err != nil {
		return "", nil, err
	}
	var detail ContentModerationAuditDetail
	if err := database.Select("full_prompt_ciphertext").Where("audit_id = ? AND expires_at > ? AND has_full_prompt = ?", auditID, now, true).Take(&detail).Error; err != nil {
		return "", nil, err
	}
	return event.EventKey, detail.FullPromptCiphertext, nil
}

func ListContentModerationAudits(ctx context.Context, filter ContentModerationAuditFilter) ([]ContentModerationAudit, bool, error) {
	return listContentModerationAudits(ctx, filter, nil)
}

func GetContentModerationAudit(ctx context.Context, auditID int) (ContentModerationAudit, error) {
	if auditID <= 0 {
		return ContentModerationAudit{}, gorm.ErrRecordNotFound
	}
	rows, _, err := ListContentModerationAudits(ctx, ContentModerationAuditFilter{auditID: auditID, Limit: 1})
	if err != nil {
		return ContentModerationAudit{}, err
	}
	if len(rows) == 0 {
		return ContentModerationAudit{}, gorm.ErrRecordNotFound
	}
	return rows[0], nil
}

func ListContentModerationAuditPage(ctx context.Context, filter ContentModerationAuditFilter, number, size int) ([]ContentModerationAudit, ContentModerationAuditPage, error) {
	if size == 0 {
		size = 20
	}
	page := ContentModerationAuditPage{Page: max(1, number), PageSize: min(100, max(1, size))}
	filter.BeforeID = 0
	rows, _, err := listContentModerationAudits(ctx, filter, &page)
	return rows, page, err
}

func listContentModerationAudits(ctx context.Context, filter ContentModerationAuditFilter, page *ContentModerationAuditPage) ([]ContentModerationAudit, bool, error) {
	database := moderationAuditDB(ctx)
	policies, err := readModerationRetentionPolicies(database)
	if err != nil {
		return nil, false, err
	}
	now := time.Now().Unix()
	visible := policies.expiryScope(database.Session(&gorm.Session{NewDB: true}), now, false).
		Or("(auto_disabled = ? AND (released_at IS NULL OR released_at <= 0))", true)
	query := contentModerationAuditQuery(database, filter).Where(visible)
	limit := max(1, min(filter.Limit, 100))
	order := "id DESC"
	if page != nil {
		if err := query.Session(&gorm.Session{}).Count(&page.Total).Error; err != nil {
			return nil, false, err
		}
		limit = page.PageSize
		lastPage := 1 + max(0, (page.Total-1)/int64(limit))
		page.Page = int(min(int64(page.Page), lastPage))
		query = query.Offset((page.Page - 1) * limit)
		order = "created_at DESC, id DESC"
	}
	rows := make([]ContentModerationAudit, 0, limit+1)
	if err := query.Order(order).Limit(limit + 1).Find(&rows).Error; err != nil {
		return nil, false, err
	}
	more := len(rows) > limit
	if more {
		rows = rows[:limit]
	}
	if len(rows) > 0 {
		ids := make([]int, len(rows))
		rowIndex := make(map[int]int, len(rows))
		for index := range rows {
			row := &rows[index]
			ids[index], rowIndex[row.ID] = row.ID, index
			row.HighestCategory, row.HighestScore = row.HighestRisk()
			if policy, ok := policies.days[row.InstanceID]; ok && (row.Engine == "openai" || row.Engine == "typesafe") {
				row.ExpiresAt = policy.Expiry(row.CreatedAt, row.Decision)
			}
		}
		var details []ContentModerationAuditDetail
		if err := database.Session(&gorm.Session{QueryFields: true}).Omit("FullPromptCiphertext").Where("audit_id IN (?)", ids).Find(&details).Error; err != nil {
			return nil, false, err
		}
		for _, detail := range details {
			row := &rows[rowIndex[detail.AuditID]]
			row.ContentModerationAuditMetadata = detail.ContentModerationAuditMetadata
			row.ViolationCount = detail.ViolationCount
			if detail.MatchedCategoriesJSON != "" {
				var matches []string
				if common.UnmarshalJsonStr(detail.MatchedCategoriesJSON, &matches) == nil {
					row.MatchedCategories = matches
				}
			}
		}
	}
	return rows, more, nil
}

var moderationAuditLikeEscapes = strings.NewReplacer("!", "!!", "%", "!%", "_", "!_")

func contentModerationAuditQuery(database *gorm.DB, filter ContentModerationAuditFilter) *gorm.DB {
	query := database.Model(&ContentModerationAudit{})
	if filter.auditID > 0 {
		query = query.Where("id = ?", filter.auditID)
	}
	if filter.RequestID != "" {
		query = query.Where("request_id = ?", filter.RequestID)
	}
	if filter.InstanceID != "" {
		query = query.Where("instance_id = ?", filter.InstanceID)
	}
	if filter.Stage != "" {
		query = query.Where("stage = ?", filter.Stage)
	}
	switch filter.Decision {
	case "":
	case moderationAuditFilterHit:
		query = query.Where("decision IN ? AND (failure_class IS NULL OR failure_class = '')", moderationHitDecisions)
	case moderationAuditFilterBlock:
		query = query.Where("decision IN ? AND (failure_class IS NULL OR failure_class = '') AND (mode IS NULL OR mode <> ?)",
			[]string{ModerationAuditBlock, ModerationAuditHistory}, "only_record")
	case moderationAuditFilterError:
		query = query.Where("(decision IN ? OR (decision = ? AND failure_class IS NOT NULL AND failure_class <> ''))",
			[]string{ModerationAuditFailure, ModerationAuditCyberPolicy}, ModerationAuditBlock)
	default:
		query = query.Where("decision = ?", filter.Decision)
	}
	if filter.Engine != "" {
		query = query.Where("engine = ?", filter.Engine)
	}
	if filter.Model != "" {
		query = query.Where("model = ?", filter.Model)
	}
	if filter.Category != "" {
		query = query.Where("category = ?", filter.Category)
	}
	if filter.UserID > 0 {
		query = query.Where("user_id = ?", filter.UserID)
	}
	if filter.APIKeyID > 0 || filter.GroupName != "" || filter.Endpoint != "" || filter.PromptHash != "" || filter.RiskLevel != "" {
		matching := database.Model(&ContentModerationAuditDetail{}).Select("audit_id")
		if filter.APIKeyID > 0 {
			matching = matching.Where("api_key_id = ?", filter.APIKeyID)
		}
		if filter.GroupName != "" {
			matching = matching.Where("group_name = ?", filter.GroupName)
		}
		if filter.Endpoint != "" {
			matching = matching.Where("endpoint = ?", filter.Endpoint)
		}
		if filter.PromptHash != "" {
			matching = matching.Where("prompt_hash = ?", filter.PromptHash)
		}
		if filter.RiskLevel != "" {
			matching = matching.Where("guard_risk_level = ?", filter.RiskLevel)
		}
		query = query.Where("id IN (?)", matching)
	}
	if filter.Keyword != "" {
		query = query.Where("LOWER(input_excerpt) LIKE LOWER(?) ESCAPE '!'", "%"+moderationAuditLikeEscapes.Replace(filter.Keyword)+"%")
	}
	if filter.Search != "" {
		pattern := "%" + moderationAuditLikeEscapes.Replace(filter.Search) + "%"
		details := database.Model(&ContentModerationAuditDetail{}).Select("audit_id").Where(
			`LOWER(api_key_name) LIKE LOWER(?) ESCAPE '!'
			OR LOWER(user_email) LIKE LOWER(?) ESCAPE '!'
			OR LOWER(guard_user_email) LIKE LOWER(?) ESCAPE '!'
			OR LOWER(guard_username) LIKE LOWER(?) ESCAPE '!'
			OR LOWER(prompt_hash) LIKE LOWER(?) ESCAPE '!'`,
			pattern, pattern, pattern, pattern, pattern)
		query = query.Where("(LOWER(request_id) LIKE LOWER(?) ESCAPE '!' OR LOWER(model) LIKE LOWER(?) ESCAPE '!' OR LOWER(input_excerpt) LIKE LOWER(?) ESCAPE '!' OR id IN (?))",
			pattern, pattern, pattern, details)
	}
	if filter.BeforeID > 0 {
		query = query.Where("id < ?", filter.BeforeID)
	}
	if filter.Start > 0 {
		query = query.Where("created_at >= ?", filter.Start)
	}
	if filter.End > 0 {
		query = query.Where("created_at <= ?", filter.End)
	}
	return query
}

func ContentModerationSuspensionAudit(ctx context.Context, auditID int) (ContentModerationAudit, error) {
	var event ContentModerationAudit
	err := moderationAuditDB(ctx).Select("id", "user_id", "auto_disabled", "released_at").First(&event, auditID).Error
	return event, err
}

func ContentModerationAccountStatuses(ctx context.Context, events []ContentModerationAudit) (map[int]string, error) {
	userIDs := make([]int, 0, len(events))
	seen := make(map[int]bool, len(events))
	for _, event := range events {
		if event.UserID > 0 && !seen[event.UserID] {
			userIDs = append(userIDs, event.UserID)
			seen[event.UserID] = true
		}
	}
	if len(userIDs) == 0 {
		return nil, nil
	}
	var users []struct{ Id, Status int }
	if err := moderationAuditDB(ctx).Model(&User{}).Select("id", "status").Where("id IN ?", userIDs).Find(&users).Error; err != nil {
		return nil, err
	}
	statuses := make(map[int]string, len(users))
	for _, user := range users {
		switch user.Status {
		case common.UserStatusEnabled:
			statuses[user.Id] = "enabled"
		case common.UserStatusDisabled:
			statuses[user.Id] = "disabled"
		}
	}
	return statuses, nil
}

func DeleteExpiredContentModerationAuditDetails(ctx context.Context, now int64, batch int) error {
	database := moderationAuditDB(ctx)
	var ids []int
	events := database.Model(&ContentModerationAudit{}).Select("id")
	if err := database.Model(&ContentModerationAuditDetail{}).Where("expires_at <= ? AND audit_id NOT IN (?)", now, events).
		Order("expires_at ASC").Limit(max(1, min(batch, 1000))).Pluck("audit_id", &ids).Error; err != nil || len(ids) == 0 {
		return err
	}
	return database.Where("audit_id IN ? AND expires_at <= ? AND audit_id NOT IN (?)", ids, now, events).Delete(&ContentModerationAuditDetail{}).Error
}

func ValidContentModerationDecisionFilter(decision string) bool {
	switch strings.TrimSpace(decision) {
	case "", moderationAuditFilterHit, moderationAuditFilterBlock, moderationAuditFilterError, ModerationAuditBlock, ModerationAuditHit,
		ModerationAuditHistory, ModerationAuditPass, ModerationAuditFailure, ModerationAuditSkipped, ModerationAuditCyberPolicy, ModerationAuditFlag:
		return true
	default:
		return false
	}
}
