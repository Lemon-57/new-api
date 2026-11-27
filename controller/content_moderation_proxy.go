package controller

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/middleware"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

type moderationProxyView struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	InUse bool   `json:"in_use"`
}

func moderationProxyViews(snapshot model.RequestPluginConfigSnapshot) []moderationProxyView {
	used := make(map[string]bool)
	for _, instance := range snapshot.Instances {
		if instance.Plugin == "content-moderation" {
			for _, id := range service.ModerationProxyReferences(instance.Config) {
				used[id] = true
			}
		}
	}
	views := make([]moderationProxyView, 0, len(snapshot.Proxies))
	for _, proxy := range snapshot.Proxies {
		views = append(views, moderationProxyView{ID: proxy.ID, Name: proxy.Name, InUse: used[proxy.ID]})
	}
	return views
}

func writeModerationProxyCatalog(console *gin.Context, snapshot model.RequestPluginConfigSnapshot) {
	common.ApiSuccess(console, gin.H{"proxies": moderationProxyViews(snapshot), "config_version": snapshot.Version})
}

func ListModerationProxies(console *gin.Context) {
	console.Header("Cache-Control", "no-store")
	if _, ok := middleware.GetSessionAuthIdentity(console); !ok || console.GetInt("role") != common.RoleRootUser {
		common.ApiErrorStatus(console, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
		return
	}
	ctx, cancel := context.WithTimeout(console.Request.Context(), 3*time.Second)
	defer cancel()
	snapshot, err := model.ReadContentModerationConfigSnapshot(ctx)
	if err != nil {
		common.ApiErrorStatus(console, http.StatusServiceUnavailable, common.NewMessage("Please try again later."))
		return
	}
	writeModerationProxyCatalog(console, snapshot)
}

func SaveModerationProxies(console *gin.Context) {
	console.Header("Cache-Control", "no-store")
	if _, ok := middleware.GetSessionAuthIdentity(console); !ok || console.GetInt("role") != common.RoleRootUser {
		common.ApiErrorStatus(console, http.StatusForbidden, common.NewMessage("Unauthorized, insufficient privileges"))
		return
	}
	console.Request.Body = http.MaxBytesReader(console.Writer, console.Request.Body, 256<<10)
	var request struct {
		Version int64 `json:"expected_config_version" binding:"required,min=1"`
		Proxies []struct {
			ID   string `json:"id" binding:"omitempty,uuid"`
			Name string `json:"name" binding:"required,max=64"`
			URL  string `json:"url" binding:"max=2048"`
		} `json:"proxies" binding:"required,max=64,dive"`
	}
	if err := console.ShouldBindJSON(&request); err != nil {
		common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	ctx, cancel := context.WithTimeout(console.Request.Context(), 5*time.Second)
	defer cancel()
	snapshot, err := model.ReadContentModerationConfigSnapshot(ctx)
	if err != nil {
		common.ApiErrorStatus(console, http.StatusServiceUnavailable, common.NewMessage("Please try again later."))
		return
	}
	if snapshot.Version != request.Version {
		common.ApiErrorStatus(console, http.StatusConflict, common.NewMessage("Configuration not synchronized"))
		return
	}
	previous := make(map[string]model.ModerationProxy, len(snapshot.Proxies))
	for _, proxy := range snapshot.Proxies {
		previous[proxy.ID] = proxy
	}
	next := make([]model.ModerationProxy, 0, len(request.Proxies))
	ids := make(map[string]bool, len(request.Proxies))
	names := make(map[string]bool, len(request.Proxies))
	replaced := 0
	for _, draft := range request.Proxies {
		name := strings.TrimSpace(draft.Name)
		folded := strings.ToLower(name)
		if name == "" || strings.ContainsFunc(name, unicode.IsControl) || names[folded] || (draft.ID != "" && ids[draft.ID]) {
			common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Use unique proxy names"))
			return
		}
		proxy := model.ModerationProxy{Name: name}
		if draft.ID != "" {
			saved, exists := previous[draft.ID]
			if !exists {
				common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
				return
			}
			proxy.ID, proxy.SealedURL, proxy.ExpiresAt = saved.ID, saved.SealedURL, saved.ExpiresAt
		} else {
			proxy.ID = uuid.NewString()
		}
		if address := strings.TrimSpace(draft.URL); draft.ID == "" || address != "" {
			proxy.SealedURL, err = service.SealModerationProxyURL(proxy.ID, address)
			if err != nil {
				common.ApiErrorStatus(console, http.StatusBadRequest, common.NewMessage("Invalid proxy URL"))
				return
			}
			if draft.ID != "" {
				replaced++
			}
		}
		ids[proxy.ID], names[folded] = true, true
		next = append(next, proxy)
	}
	if slices.ContainsFunc(moderationProxyViews(snapshot), func(proxy moderationProxyView) bool { return proxy.InUse && !ids[proxy.ID] }) {
		common.ApiErrorStatus(console, http.StatusConflict, common.NewMessage("Disconnect this proxy from all audit engines before deleting it"))
		return
	}
	version, err := model.SaveModerationProxyCatalog(ctx, request.Version, next)
	if errors.Is(err, model.ErrRequestPluginConfigConflict) {
		common.ApiErrorStatus(console, http.StatusConflict, common.NewMessage("Configuration not synchronized"))
		return
	}
	if err != nil {
		common.ApiErrorStatus(console, http.StatusServiceUnavailable, common.NewMessage("Please try again later."))
		return
	}
	recordManageAudit(console, "request_plugin.moderation_proxies_updated", map[string]any{"config_version": version, "proxy_count": len(next), "replaced_proxy_count": replaced})
	snapshot.Proxies, snapshot.Version = next, version
	writeModerationProxyCatalog(console, snapshot)
}
