package service

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/i18n"
	"github.com/QuantumNous/new-api/model"
	"github.com/tidwall/gjson"
	xhtml "golang.org/x/net/html"
)

var errModerationMailSize = errors.New("Email templates need a subject and HTML body within the limits.")
var errModerationMailVariable = errors.New("Use only the listed template variables.")
var errModerationMailHTML = errors.New("Use safe email HTML without scripts or remote resources.")
var moderationMailPlaceholder = regexp.MustCompile(`\{\{\s*([a-zA-Z][a-zA-Z0-9_]*)\s*\}\}`)
var moderationMailCSS = regexp.MustCompile(`^[a-zA-Z0-9\s:;#%,.\-_/!]+$`)
var moderationMailDimension = regexp.MustCompile(`^[0-9]{1,4}%?$`)

const maxModerationMailOutputBytes = 128 << 10

func ModerationMailPlaceholders(event string) []string {
	variables := []string{"site_name", "recipient_name", "recipient_email", "request_id", "triggered_at", "model", "group_name",
		"moderation_category", "moderation_score", "matched_categories", "violation_count", "ban_threshold"}
	if event == model.ModerationMailCyber {
		variables = append(variables, "upstream_message")
	}
	return variables
}

func moderationMailEvent(event *model.ContentModerationAudit, suspension bool) string {
	if suspension {
		return model.ModerationMailSuspension
	}
	if event.Decision == model.ModerationAuditCyberPolicy {
		return model.ModerationMailCyber
	}
	return model.ModerationMailHit
}

func moderationMailTranslationKeys(event string) (string, string) {
	switch event {
	case model.ModerationMailSuspension:
		return i18n.MsgModerationBanSubject, i18n.MsgModerationBanBody
	case model.ModerationMailCyber:
		return i18n.MsgModerationCyberSubject, i18n.MsgModerationCyberBody
	default:
		return i18n.MsgModerationHitSubject, i18n.MsgModerationHitBody
	}
}

func DefaultModerationMailTemplate(event, locale string) model.ModerationMailTemplate {
	variables := make(map[string]string)
	for _, name := range ModerationMailPlaceholders(event) {
		variables[name] = "{{" + name + "}}"
	}
	subject, body := defaultModerationMailText(event, locale, variables, true, true)
	return model.ModerationMailTemplate{Subject: subject, HTML: moderationPlainTextHTML(body)}
}

func defaultModerationMailText(event, locale string, variables map[string]string, hasScore, hasViolationCount bool) (string, string) {
	subjectKey, bodyKey := moderationMailTranslationKeys(event)
	name, group := variables["recipient_name"], variables["group_name"]
	if name == "" {
		name = variables["recipient_email"]
	}
	if group == "" {
		group = "-"
	}
	threshold := variables["ban_threshold"]
	args := map[string]any{
		"SiteName": variables["site_name"], "RecipientName": name, "RequestID": variables["request_id"],
		"Model": variables["model"], "GroupName": group, "TriggeredAt": variables["triggered_at"], "UpstreamMessage": variables["upstream_message"],
		"HasScore": hasScore, "HighestCategory": variables["moderation_category"], "HighestScore": variables["moderation_score"],
		"MatchedCategories": variables["matched_categories"], "HasViolationCount": hasViolationCount, "ViolationCount": variables["violation_count"],
		"HasThreshold": threshold != "" && threshold != "0", "BanThreshold": threshold,
	}
	subject := singleLineModerationMailSubject(i18n.Translate(locale, subjectKey, args), model.MaxModerationMailSubject)
	return subject, i18n.Translate(locale, bodyKey, args)
}

func moderationMailVariables(kind string, event *model.ContentModerationAudit, threshold int, recipient, email string) (map[string]string, bool) {
	common.OptionMapRWMutex.RLock()
	site := common.SystemName
	common.OptionMapRWMutex.RUnlock()
	category, score := event.HighestRisk()
	if category == "" {
		category = event.Category
	}
	if score == nil {
		if value := gjson.Parse(event.Scores).Map()[category]; value.Type == gjson.Number && value.Num >= 0 && value.Num <= 1 {
			score = new(value.Num)
		}
	}
	formatted := "0.000"
	if score != nil {
		formatted = strconv.FormatFloat(*score, 'f', 3, 64)
	}
	matches := strings.Join(event.MatchedCategories, ", ")
	if matches == "" {
		matches = event.Category
	}
	violations := "0"
	if event.ViolationCount != nil {
		violations = strconv.FormatInt(*event.ViolationCount, 10)
	}
	triggeredAt := ""
	if event.CreatedAt > 0 {
		triggeredAt = time.Unix(event.CreatedAt, 0).UTC().Format(time.RFC3339)
	}
	variables := map[string]string{"site_name": auditClip(site, 128), "recipient_name": auditClip(recipient, 128), "recipient_email": auditClip(email, 254),
		"request_id": event.RequestID, "triggered_at": triggeredAt, "model": event.Model, "group_name": event.GroupName,
		"moderation_category": category, "moderation_score": formatted, "matched_categories": matches, "violation_count": violations, "ban_threshold": strconv.Itoa(threshold)}
	if kind == model.ModerationMailCyber {
		variables["upstream_message"] = redactAuditExcerpt(event.InputExcerpt)
	}
	return variables, score != nil
}

func moderationMailPreviewVariables(event string) map[string]string {
	fixture := &model.ContentModerationAudit{RequestID: "preview-20260101", CreatedAt: 1767225600, Model: "gpt-example", Engine: "openai", Category: "violence",
		MatchedCategories: []string{"violence"}, Scores: `{"violence":0.95}`, ViolationCount: new(int64(2)),
		ContentModerationAuditMetadata: model.ContentModerationAuditMetadata{GroupName: "Demo group"}}
	if event == model.ModerationMailCyber {
		fixture.Decision, fixture.Category = model.ModerationAuditCyberPolicy, model.ModerationAuditCyberPolicy
		fixture.MatchedCategories, fixture.Scores = []string{"cyber_policy"}, `{"cyber_policy":1}`
		fixture.InputExcerpt = "Example refusal from the upstream provider."
	}
	variables, _ := moderationMailVariables(event, fixture, 10, "Reviewer", "reviewer@example.test")
	return variables
}

func PreviewModerationMailTemplate(event string, template model.ModerationMailTemplate, overrides map[string]string) (model.ModerationMailTemplate, error) {
	variables := moderationMailPreviewVariables(event)
	for key, value := range overrides {
		if _, valid := variables[key]; !valid || len(value) > 1024 || !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
			return model.ModerationMailTemplate{}, errModerationMailVariable
		}
		variables[key] = value
	}
	return renderModerationMailTemplate(template, variables)
}

func substituteModerationMailVariables(text string, variables map[string]string) (string, error) {
	var rendered strings.Builder
	end := 0
	for _, positions := range moderationMailPlaceholder.FindAllStringSubmatchIndex(text, -1) {
		if strings.Contains(text[end:positions[0]], "{{") {
			return "", errModerationMailVariable
		}
		value, exists := variables[text[positions[2]:positions[3]]]
		if !exists {
			return "", errModerationMailVariable
		}
		if rendered.Len()+positions[0]-end+len(value) > maxModerationMailOutputBytes {
			return "", errModerationMailSize
		}
		rendered.WriteString(text[end:positions[0]])
		rendered.WriteString(value)
		end = positions[1]
	}
	if strings.Contains(text[end:], "{{") {
		return "", errModerationMailVariable
	}
	if rendered.Len()+len(text)-end > maxModerationMailOutputBytes {
		return "", errModerationMailSize
	}
	rendered.WriteString(text[end:])
	return rendered.String(), nil
}

func singleLineModerationMailSubject(text string, limit int) string {
	return auditClip(strings.Join(strings.FieldsFunc(text, func(character rune) bool { return unicode.IsSpace(character) || unicode.IsControl(character) }), " "), limit)
}

func renderModerationMailTemplate(template model.ModerationMailTemplate, variables map[string]string) (model.ModerationMailTemplate, error) {
	if !template.Valid() {
		return model.ModerationMailTemplate{}, errModerationMailSize
	}
	subject, err := substituteModerationMailVariables(template.Subject, variables)
	if err != nil {
		return model.ModerationMailTemplate{}, err
	}
	subject = singleLineModerationMailSubject(subject, model.MaxModerationMailSubject)
	if subject == "" {
		return model.ModerationMailTemplate{}, errModerationMailSize
	}
	var rendered strings.Builder
	var openTags []string
	tokens := xhtml.NewTokenizer(strings.NewReader(template.HTML))
	for {
		switch tokens.Next() {
		case xhtml.ErrorToken:
			if tokens.Err() != io.EOF || len(openTags) != 0 {
				return model.ModerationMailTemplate{}, errModerationMailHTML
			}
			return model.ModerationMailTemplate{Subject: subject, HTML: rendered.String()}, nil
		case xhtml.TextToken:
			token := tokens.Token()
			token.Data, err = substituteModerationMailVariables(token.Data, variables)
			if err != nil {
				return model.ModerationMailTemplate{}, err
			}
			rendered.WriteString(token.String())
		case xhtml.StartTagToken, xhtml.SelfClosingTagToken:
			token := tokens.Token()
			emptyTag := token.Data == "br" || token.Data == "hr"
			if !validModerationMailTag(token) || (token.Type == xhtml.SelfClosingTagToken && !emptyTag) || len(openTags) >= 32 {
				return model.ModerationMailTemplate{}, errModerationMailHTML
			}
			if !emptyTag {
				openTags = append(openTags, token.Data)
			}
			rendered.WriteString(token.String())
		case xhtml.EndTagToken:
			token := tokens.Token()
			if len(openTags) == 0 || openTags[len(openTags)-1] != token.Data || len(token.Attr) != 0 {
				return model.ModerationMailTemplate{}, errModerationMailHTML
			}
			openTags = openTags[:len(openTags)-1]
			rendered.WriteString(token.String())
		default:
			return model.ModerationMailTemplate{}, errModerationMailHTML
		}
		if rendered.Len() > maxModerationMailOutputBytes {
			return model.ModerationMailTemplate{}, errModerationMailSize
		}
	}
}

func validModerationMailTag(token xhtml.Token) bool {
	switch token.Data {
	case "a", "b", "blockquote", "br", "code", "div", "em", "h1", "h2", "h3", "h4", "h5", "h6", "hr", "i", "li", "ol", "p", "pre", "s", "small", "span",
		"strong", "table", "tbody", "td", "tfoot", "th", "thead", "tr", "u", "ul":
	default:
		return false
	}
	for index, attribute := range token.Attr {
		if attribute.Namespace != "" || strings.Contains(attribute.Val, "{{") || slices.ContainsFunc(token.Attr[:index], func(other xhtml.Attribute) bool { return other.Key == attribute.Key }) {
			return false
		}
		switch attribute.Key {
		case "style":
			if !moderationMailCSS.MatchString(attribute.Val) {
				return false
			}
		case "width", "height", "border", "cellpadding", "cellspacing", "colspan", "rowspan":
			if !moderationMailDimension.MatchString(attribute.Val) {
				return false
			}
		case "align":
			if !slices.Contains([]string{"left", "center", "right"}, attribute.Val) {
				return false
			}
		case "role":
			if attribute.Val != "presentation" {
				return false
			}
		case "href":
			address, err := url.Parse(attribute.Val)
			if token.Data != "a" || err != nil || address.Scheme != "https" || address.User != nil || address.Hostname() == "" || strings.ContainsAny(attribute.Val, "\\\r\n\t") {
				return false
			}
		default:
			return false
		}
	}
	return true
}

type ModerationMailTemplateUpdate struct {
	ExpectedVersion int64                         `json:"expected_config_version"`
	Event           string                        `json:"event"`
	Locale          string                        `json:"locale"`
	Template        *model.ModerationMailTemplate `json:"template"`
}

type moderationMailTemplateIntent struct {
	ExpectedVersion int64  `json:"expected_config_version"`
	Event           string `json:"event"`
	Locale          string `json:"locale"`
	Digest          string `json:"template_digest"`
}

func (intent moderationMailTemplateIntent) valid() bool {
	if _, valid := model.ModerationMailTemplateKey(intent.Event, intent.Locale); !valid || intent.ExpectedVersion < 1 || intent.ExpectedVersion > 1<<53-1 {
		return false
	}
	if intent.Digest == "" {
		return true
	}
	_, err := hex.DecodeString(intent.Digest)
	return len(intent.Digest) == 64 && err == nil && intent.Digest == strings.ToLower(intent.Digest)
}

func (update ModerationMailTemplateUpdate) Verification() (VerificationOperation, error) {
	intent := moderationMailTemplateIntent{ExpectedVersion: update.ExpectedVersion, Event: update.Event, Locale: update.Locale}
	if !intent.valid() {
		return VerificationOperation{}, ErrVerificationContextInvalid
	}
	if update.Template != nil {
		if _, err := PreviewModerationMailTemplate(update.Event, *update.Template, nil); err != nil {
			return VerificationOperation{}, err
		}
		digest := sha256.Sum256([]byte(update.Template.Subject + "\x00" + update.Template.HTML))
		intent.Digest = hex.EncodeToString(digest[:])
	}
	encoded, err := common.Marshal(intent)
	return VerificationOperation{Scope: VerificationScopeModerationMailTemplates, Context: encoded}, err
}
