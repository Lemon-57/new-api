package service

import (
	"context"
	"errors"
	"html"
	"net/mail"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/i18n"
	"github.com/QuantumNous/new-api/logger"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
)

type moderationMailTemplate struct {
	Subject string `json:"subject"`
	Body    string `json:"body"`
}

type moderationNotice struct {
	subject string
	body    string
}

func applyContentModerationActions(ctx context.Context, event *model.ContentModerationAudit, options moderationAuditOptions, settingsHash [32]byte, riskControl context.Context, upstreamMessage string) {
	cyberPolicy := event.Decision == model.ModerationAuditCyberPolicy
	if !event.CountsAsIncident() || !moderationActionsCurrent(event.InstanceID, event.UserID, cyberPolicy, settingsHash, riskControl) {
		return
	}
	notifyHit := options.NotifyHit
	if cyberPolicy {
		notifyHit = options.CyberPolicyEmail == nil || *options.CyberPolicyEmail
	}
	suspension := options.moderationSuspensionConfig.resolved()
	actions, err := model.ApplyContentModerationIncident(ctx, event, model.ModerationIncidentPolicy{
		HitNotice: notifyHit, BanNotice: options.NotifyBan, BanHits: suspension.effectiveHits(), WindowHours: suspension.WindowHours, ExcludeCyberPolicy: options.ExcludeCyberPolicy,
	})
	if err != nil {
		logger.LogWarn(ctx, common.LogText("failed to apply a content moderation action"))
		return
	}
	if actions.Disabled {
		if err := RefreshAfterModerationStatusChange(event.UserID, "content_moderation_disabled"); err != nil {
			logger.LogWarn(ctx, common.LogText("failed to publish a content moderation account status"))
		}
	}
	if !actions.NotifyHit && !actions.NotifyBan {
		return
	}
	auditID, instanceID, userID := event.ID, event.InstanceID, event.UserID
	var hitNotice, banNotice moderationNotice
	if actions.NotifyHit {
		template := options.HitEmail
		noticeEvent := *event
		if cyberPolicy {
			template = options.CyberEmail
			noticeEvent.InputExcerpt = upstreamMessage
		}
		hitNotice = moderationNoticeForDelivery(template, &noticeEvent, suspension.Threshold, actions, false)
	}
	if actions.NotifyBan {
		banNotice = moderationNoticeForDelivery(options.BanEmail, event, suspension.Threshold, actions, true)
	}
	queuedBytes := len(hitNotice.subject) + len(hitNotice.body) + len(banNotice.subject) + len(banNotice.body) + 1024
	if !moderationNotifications.enqueue(moderationJob{instance: instanceID, workers: 2, bytes: queuedBytes, run: func(ctx context.Context) {
		allowed := func() bool {
			return moderationActionsCurrent(instanceID, userID, cyberPolicy, settingsHash, riskControl)
		}
		failed := false
		if actions.NotifyHit {
			failed = !deliverModerationNotice(ctx, auditID, actions.Email, hitNotice, false, allowed())
		}
		if actions.NotifyBan {
			failed = !deliverModerationNotice(ctx, auditID, actions.Email, banNotice, true, allowed()) || failed
		}
		if failed {
			moderationNotifications.recordError()
		}
	}}, 256) {
		if actions.NotifyHit {
			_ = model.SetContentModerationMailStatus(ctx, auditID, false, "not_sent")
		}
		if actions.NotifyBan {
			_ = model.SetContentModerationMailStatus(ctx, auditID, true, "not_sent")
		}
	}
}

func moderationActionsCurrent(instanceID string, userID int, cyberPolicy bool, settingsHash [32]byte, riskControl context.Context) bool {
	if (riskControl != nil && riskControl.Err() != nil) || model.ModerationLogOnlyUser(userID) {
		return false
	}
	if cyberPolicy {
		return cyberPolicySettingsCurrent(instanceID, settingsHash)
	}
	return moderationSettingsCurrent(instanceID, settingsHash)
}

func cyberPolicyExecutionFingerprint(instance request_plugin_setting.Instance) [32]byte {
	instance.Enabled = false
	return instance.ExecutionFingerprint()
}

func cyberPolicySettingsCurrent(instanceID string, settingsHash [32]byte) bool {
	for _, instance := range request_plugin_setting.GetInstances() {
		if instance.Plugin != "content-moderation" {
			continue
		}
		if instanceID == "" {
			return false
		}
		if instance.ID == instanceID {
			return cyberPolicyExecutionFingerprint(instance) == settingsHash
		}
	}
	return instanceID == ""
}

func moderationSettingsCurrent(instanceID string, settingsHash [32]byte) bool {
	instance := activeModerationInstance(instanceID)
	return instance != nil && instance.ExecutionFingerprint() == settingsHash
}

func moderationPlainTextHTML(body string) string {
	body = strings.ReplaceAll(body, "\r\n", "\n")
	body = strings.ReplaceAll(body, "\r", "\n")
	return "<p>" + strings.ReplaceAll(html.EscapeString(body), "\n", "<br>") + "</p>"
}

func moderationNoticeForDelivery(legacy moderationMailTemplate, event *model.ContentModerationAudit, threshold int, recipient model.ModerationActionResult, suspension bool) moderationNotice {
	kind := moderationMailEvent(event, suspension)
	locale := i18n.ResolveLanguage(recipient.Language)
	variables, hasScore := moderationMailVariables(kind, event, threshold, recipient.Recipient, recipient.Email)
	if template, saved := model.ActiveModerationMailTemplate(kind, locale); saved {
		if rendered, err := renderModerationMailTemplate(template, variables); err == nil {
			return moderationNotice{subject: rendered.Subject, body: rendered.HTML}
		}
	}
	subject, body := defaultModerationMailText(kind, locale, variables, hasScore, event.ViolationCount != nil)
	if strings.TrimSpace(legacy.Subject) != "" || strings.TrimSpace(legacy.Body) != "" {
		keys := []string{"request_id", "model", "group_name", "moderation_category", "moderation_score", "matched_categories", "violation_count", "ban_threshold", "triggered_at"}
		if kind == model.ModerationMailCyber {
			keys = append(keys, "upstream_message")
		}
		pairs := make([]string, 0, len(keys)*2)
		for _, key := range keys {
			pairs = append(pairs, "{{"+key+"}}", variables[key])
		}
		placeholders := strings.NewReplacer(pairs...)
		if override := strings.TrimSpace(legacy.Subject); override != "" {
			if text := singleLineModerationMailSubject(placeholders.Replace(override), 160); text != "" {
				subject = text
			}
		}
		if override := strings.TrimSpace(legacy.Body); override != "" {
			body = auditClip(placeholders.Replace(override), 8192)
		}
	}
	return moderationNotice{subject: subject, body: moderationPlainTextHTML(body)}
}

func deliverModerationNotice(ctx context.Context, auditID int, email string, notice moderationNotice, suspension, allowed bool) bool {
	if !allowed {
		return model.SetContentModerationMailStatus(ctx, auditID, suspension, "not_sent") == nil
	}
	outcome := "not_sent"
	recipient := strings.TrimSpace(email)
	address, err := mail.ParseAddress(recipient)
	if err == nil && address.Address == recipient && !strings.ContainsAny(recipient, "\r\n;") {
		send, cancel := context.WithTimeout(ctx, 15*time.Second)
		err := common.SendEmailContext(send, notice.subject, recipient, notice.body)
		cancel()
		outcome = "accepted"
		if err != nil {
			outcome = "failed"
		}
	}
	if err := model.SetContentModerationMailStatus(ctx, auditID, suspension, outcome); err != nil {
		logger.LogWarn(ctx, common.LogText("failed to store content moderation email status"))
		return false
	}
	return outcome != "failed"
}

func RefreshAfterModerationStatusChange(userID int, reason string) error {
	cacheErr := model.PublishUserAuthCache(userID)
	tokenErr := model.InvalidateUserTokensCache(userID)
	_, sessionErr := model.RevokeAllUserSessions(userID, reason)
	return errors.Join(cacheErr, tokenErr, sessionErr)
}
