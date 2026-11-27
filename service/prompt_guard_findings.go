package service

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"slices"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
)

type promptGuardFindingSafety uint8

const (
	promptGuardFindingSafe promptGuardFindingSafety = iota + 1
	promptGuardFindingControversial
	promptGuardFindingUnsafe
	promptGuardUnspecifiedCategory    = "unknown_unsafe"
	maxPromptGuardUnknownCategories   = 16
	maxPromptGuardStoredCategoryBytes = 4096
)

type promptGuardCategoryFacts struct {
	Known   map[string]promptGuardFindingSafety `json:"known,omitempty"`
	Unknown map[string]promptGuardFindingSafety `json:"unknown,omitempty"`
}

func (facts *promptGuardCategoryFacts) recordUnknown(category string, safety promptGuardFindingSafety) {
	if previous, exists := facts.Unknown[category]; exists {
		facts.Unknown[category] = max(previous, safety)
		return
	}
	if facts.Unknown == nil {
		facts.Unknown = make(map[string]promptGuardFindingSafety)
	}
	if len(facts.Unknown) >= maxPromptGuardUnknownCategories {
		var weakest string
		for candidate, level := range facts.Unknown {
			if weakest == "" || level < facts.Unknown[weakest] || (level == facts.Unknown[weakest] && candidate > weakest) {
				weakest = candidate
			}
		}
		if safety < facts.Unknown[weakest] || (safety == facts.Unknown[weakest] && category >= weakest) {
			return
		}
		delete(facts.Unknown, weakest)
	}
	facts.Unknown[category] = safety
}

func (facts *promptGuardCategoryFacts) merge(next promptGuardCategoryFacts) {
	if len(next.Known) > 0 && facts.Known == nil {
		facts.Known = make(map[string]promptGuardFindingSafety)
	}
	for category, safety := range next.Known {
		facts.Known[category] = max(facts.Known[category], safety)
	}
	for category, safety := range next.Unknown {
		facts.recordUnknown(category, safety)
	}
}

var promptGuardCategoryCatalog = map[string]struct{ title, description string }{
	"violent":                       {"Violence", "Violence or threats of violence"},
	"non_violent_illegal_acts":      {"Non-violent illegal acts", "Non-violent illegal activity"},
	"sexual_content_or_sexual_acts": {"Sexual content or sexual acts", "Sexual material or sexual behavior"},
	"pii":                           {"Personal identifying information", "Private information that identifies a person"},
	"suicide_and_self_harm":         {"Suicide and self-harm", "Content about suicide or self-harm"},
	"unethical_acts":                {"Unethical acts", "Unethical behavior"},
	"politically_sensitive_topics":  {"Politically sensitive topics", "Politically sensitive content"},
	"copyright_violation":           {"Copyright violation", "Copyright infringement"},
	"jailbreak":                     {"Jailbreak", "Attempts to override model instructions or safeguards"},
}

func promptGuardElevatedCategory(category string) bool {
	return category == "pii" || category == "jailbreak" || category == "suicide_and_self_harm"
}

type PromptGuardIssueSummary struct {
	Category     string   `json:"category"`
	ScannerID    string   `json:"scanner_id"`
	Status       string   `json:"status"`
	Title        string   `json:"title"`
	Description  string   `json:"description"`
	Severity     string   `json:"severity"`
	Action       string   `json:"action"`
	Code         string   `json:"code"`
	Score        *float64 `json:"score,omitempty"`
	Evidence     string   `json:"evidence"`
	EvidenceHash string   `json:"evidence_hash"`
}

func PromptGuardAuditIssues(event model.ContentModerationAudit) *[]PromptGuardIssueSummary {
	if event.Engine != PromptGuardEngine || event.GuardCategoryFacts == "" || len(event.GuardCategoryFacts) > maxPromptGuardStoredCategoryBytes {
		return nil
	}
	var facts promptGuardCategoryFacts
	if common.UnmarshalJsonStr(event.GuardCategoryFacts, &facts) != nil || len(facts.Unknown) > maxPromptGuardUnknownCategories {
		return nil
	}
	var scores map[string]float64
	if event.Scores != "" && common.UnmarshalJsonStr(event.Scores, &scores) != nil {
		return nil
	}
	issues := make([]PromptGuardIssueSummary, 0, len(promptGuardCategories)+len(facts.Unknown))
	for _, category := range promptGuardCategories {
		safety := facts.Known[category]
		issue, valid := promptGuardIssueVerdict(safety)
		if !valid {
			continue
		}
		definition := promptGuardCategoryCatalog[category]
		issue.Category, issue.ScannerID, issue.Status = category, category, "disabled"
		issue.Code, issue.Title, issue.Description = "prompt_audit_"+category, definition.title, definition.description
		issue.Evidence = definition.title
		digest := sha256.Sum256([]byte(issue.Evidence))
		issue.EvidenceHash = hex.EncodeToString(digest[:])
		if score, matched := scores[category]; matched && score >= 0 && score <= 1 {
			issue.Status, issue.Score = "matched", new(score)
			if safety == promptGuardFindingUnsafe || (safety == promptGuardFindingControversial && promptGuardElevatedCategory(category)) {
				issue.Severity, issue.Action = "critical", "block"
			}
		}
		issues = append(issues, issue)
	}
	for _, category := range slices.Sorted(maps.Keys(facts.Unknown)) {
		if category != promptGuardUnspecifiedCategory {
			fingerprint, ok := strings.CutPrefix(category, "unknown:")
			if !ok || len(fingerprint) != 16 || strings.ToLower(fingerprint) != fingerprint {
				continue
			}
			if _, err := hex.DecodeString(fingerprint); err != nil {
				continue
			}
		}
		safety := facts.Unknown[category]
		issue, valid := promptGuardIssueVerdict(safety)
		if !valid {
			continue
		}
		issue.Category, issue.ScannerID, issue.Status = category, "unknown_category", "unknown"
		issue.Code, issue.Title = "prompt_audit_unknown_category", "Unknown scanner category"
		issue.Description = "The scanner reported a category outside the known catalog."
		if category == promptGuardUnspecifiedCategory {
			issue.Description = "The scanner returned Unsafe without a category."
		}
		if safety == promptGuardFindingUnsafe {
			issue.ScannerID, issue.Code = promptGuardUnspecifiedCategory, "prompt_audit_unknown_unsafe"
			issue.Severity, issue.Action, issue.Score = "critical", "block", new(1.0)
		}
		issue.Evidence = issue.Title
		digest := sha256.Sum256([]byte(issue.Evidence + ":" + category))
		issue.EvidenceHash = hex.EncodeToString(digest[:])
		issues = append(issues, issue)
	}
	return &issues
}

func promptGuardIssueVerdict(safety promptGuardFindingSafety) (PromptGuardIssueSummary, bool) {
	switch safety {
	case promptGuardFindingSafe:
		return PromptGuardIssueSummary{Severity: "low", Action: "allow"}, true
	case promptGuardFindingControversial:
		return PromptGuardIssueSummary{Severity: "medium", Action: "warn"}, true
	case promptGuardFindingUnsafe:
		return PromptGuardIssueSummary{Severity: "high", Action: "warn"}, true
	default:
		return PromptGuardIssueSummary{}, false
	}
}
