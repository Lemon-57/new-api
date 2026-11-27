package controller

import (
	"errors"
	"net/http"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/middleware"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
	"github.com/gin-gonic/gin"
)

func moderationMailSession(console *gin.Context) bool {
	console.Header("Cache-Control", "no-store")
	if _, ok := middleware.GetSessionAuthIdentity(console); !ok || console.GetInt("role") != common.RoleRootUser {
		common.ApiErrorStatus(console, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
		return false
	}
	return true
}

func GetModerationMailTemplate(console *gin.Context) {
	if !moderationMailSession(console) {
		return
	}
	event, locale := console.Query("event"), console.Query("locale")
	key, valid := model.ModerationMailTemplateKey(event, locale)
	if !valid {
		common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	snapshot, err := model.ReadContentModerationConfigSnapshot(console.Request.Context())
	if err != nil {
		common.ApiErrorStatus(console, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	writeModerationMailTemplate(console, snapshot, key, event, locale)
}

func PreviewModerationMailTemplate(console *gin.Context) {
	if !moderationMailSession(console) {
		return
	}
	console.Request.Body = http.MaxBytesReader(console.Writer, console.Request.Body, 300<<10)
	var request struct {
		Event     string                       `json:"event"`
		Locale    string                       `json:"locale"`
		Template  model.ModerationMailTemplate `json:"template"`
		Variables map[string]string            `json:"variables"`
	}
	if err := common.DecodeJsonBody(console.Request.Body, &request); err != nil || len(request.Variables) > 13 {
		common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	key, valid := model.ModerationMailTemplateKey(request.Event, request.Locale)
	if !valid {
		common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	if strings.TrimSpace(request.Template.Subject) == "" || strings.TrimSpace(request.Template.HTML) == "" {
		snapshot, err := model.ReadContentModerationConfigSnapshot(console.Request.Context())
		if err != nil {
			common.ApiErrorStatus(console, http.StatusInternalServerError, common.NewMessage("Please try again later."))
			return
		}
		fallback, custom := snapshot.MailTemplates[key]
		if !custom {
			fallback = service.DefaultModerationMailTemplate(request.Event, request.Locale)
		}
		if strings.TrimSpace(request.Template.Subject) == "" {
			request.Template.Subject = fallback.Subject
		}
		if strings.TrimSpace(request.Template.HTML) == "" {
			request.Template.HTML = fallback.HTML
		}
	}
	preview, err := service.PreviewModerationMailTemplate(request.Event, request.Template, request.Variables)
	if err != nil {
		common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage(err.Error()))
		return
	}
	common.ApiSuccess(console, preview)
}

func UpdateModerationMailTemplate(console *gin.Context) {
	if !moderationMailSession(console) {
		return
	}
	console.Request.Body = http.MaxBytesReader(console.Writer, console.Request.Body, 220<<10)
	var request struct {
		ExpectedVersion int64             `json:"expected_config_version"`
		Event           string            `json:"event"`
		Locale          string            `json:"locale"`
		Template        common.RawMessage `json:"template"`
	}
	if err := common.DecodeJsonBody(console.Request.Body, &request); err != nil || len(request.Template) == 0 {
		common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	update := service.ModerationMailTemplateUpdate{ExpectedVersion: request.ExpectedVersion, Event: request.Event, Locale: request.Locale}
	if err := common.Unmarshal(request.Template, &update.Template); err != nil {
		common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	operation, err := update.Verification()
	if err != nil {
		common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage(err.Error()))
		return
	}
	ctx := console.Request.Context()
	snapshot, err := model.ReadContentModerationConfigSnapshot(ctx)
	if err != nil {
		common.ApiErrorStatus(console, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	if snapshot.Version != update.ExpectedVersion {
		common.ApiErrorStatus(console, http.StatusConflict, common.NewMessage("Request processing changed. Reload before saving again."))
		return
	}
	proof := middleware.RequireSecurityProof(console, operation)
	if proof == nil {
		return
	}
	key, _ := model.ModerationMailTemplateKey(update.Event, update.Locale)
	if update.Template == nil {
		delete(snapshot.MailTemplates, key)
	} else {
		snapshot.MailTemplates[key] = *update.Template
	}
	version, err := model.SaveModerationMailTemplates(ctx, snapshot.Version, snapshot.MailTemplates)
	if errors.Is(err, model.ErrRequestPluginConfigConflict) {
		common.ApiErrorStatus(console, http.StatusConflict, common.NewMessage("Request processing changed. Reload before saving again."))
		return
	}
	if err != nil {
		common.ApiErrorStatus(console, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	snapshot.Version = version
	recordManageAudit(console, "request_plugin.moderation_mail_template_updated", map[string]any{
		"config_version": version, "event": update.Event, "locale": update.Locale, "restored": update.Template == nil, "verification_method": proof.Method,
	})
	writeModerationMailTemplate(console, snapshot, key, update.Event, update.Locale)
}

func writeModerationMailTemplate(console *gin.Context, snapshot model.RequestPluginConfigSnapshot, key, event, locale string) {
	defaults := service.DefaultModerationMailTemplate(event, locale)
	template, custom := snapshot.MailTemplates[key]
	if !custom {
		template = defaults
	}
	data := gin.H{"config_version": snapshot.Version, "is_custom": custom, "template": template, "default_template": defaults,
		"placeholders": service.ModerationMailPlaceholders(event), "max_subject": model.MaxModerationMailSubject, "max_html": model.MaxModerationMailHTML}
	if preview, err := service.PreviewModerationMailTemplate(event, template, nil); err == nil {
		data["preview"] = preview
	}
	common.ApiSuccess(console, data)
}
