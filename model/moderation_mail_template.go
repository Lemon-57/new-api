package model

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/QuantumNous/new-api/common"
)

const ModerationMailTemplatesOption = "request_plugin_setting.moderation_mail_templates"
const ModerationMailHit = "content_moderation.violation_notice"
const ModerationMailSuspension = "content_moderation.account_disabled"
const ModerationMailCyber = "content_moderation.cyber_policy_notice"
const MaxModerationMailSubject = 200
const MaxModerationMailHTML = 30000

const maxModerationMailCatalogBytes = 2 << 20

var ErrInvalidModerationMailTemplates = errors.New("invalid moderation mail templates")

type ModerationMailTemplate struct {
	Subject string `json:"subject"`
	HTML    string `json:"html"`
}

type ModerationMailCatalog map[string]ModerationMailTemplate

func ModerationMailTemplateKey(event, locale string) (string, bool) {
	switch event {
	case ModerationMailHit, ModerationMailSuspension, ModerationMailCyber:
	default:
		return "", false
	}
	switch locale {
	case "en", "zh-CN", "zh-TW":
		return event + ":" + locale, true
	default:
		return "", false
	}
}

func (template ModerationMailTemplate) Valid() bool {
	return utf8.ValidString(template.Subject) && utf8.ValidString(template.HTML) &&
		!strings.ContainsRune(template.Subject, 0) && !strings.ContainsRune(template.HTML, 0) &&
		strings.TrimSpace(template.Subject) != "" && utf8.RuneCountInString(template.Subject) <= MaxModerationMailSubject &&
		strings.TrimSpace(template.HTML) != "" && len(template.HTML) <= MaxModerationMailHTML
}

func (catalog ModerationMailCatalog) valid() bool {
	if catalog == nil || len(catalog) > 9 {
		return false
	}
	for key, template := range catalog {
		event, locale, found := strings.Cut(key, ":")
		if _, valid := ModerationMailTemplateKey(event, locale); !found || !valid || !template.Valid() {
			return false
		}
	}
	return true
}

func ActiveModerationMailTemplate(event, locale string) (ModerationMailTemplate, bool) {
	if active := requestPluginActiveRevision.Load(); active != nil {
		template, found := active.mailTemplates[event+":"+locale]
		return template, found
	}
	return ModerationMailTemplate{}, false
}

func SaveModerationMailTemplates(ctx context.Context, expected int64, catalog ModerationMailCatalog) (int64, error) {
	if !catalog.valid() {
		return 0, ErrInvalidModerationMailTemplates
	}
	encoded, err := common.Marshal(catalog)
	if err != nil {
		return 0, err
	}
	return saveRequestPluginOption(ctx, expected, Option{Key: ModerationMailTemplatesOption, Value: string(encoded)})
}
