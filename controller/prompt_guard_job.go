package controller

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/gin-gonic/gin"
)

func ListPromptGuardJobs(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var filter struct {
		State      model.PromptGuardJobState `form:"state" binding:"max=16"`
		RequestID  string                    `form:"request_id" binding:"max=128"`
		InstanceID string                    `form:"instance_id" binding:"max=128"`
		BeforeID   int64                     `form:"before_id" binding:"min=0"`
		Limit      int                       `form:"limit" binding:"omitempty,min=1,max=100"`
	}
	if err := c.ShouldBindQuery(&filter); err != nil || !model.ValidPromptGuardJobState(filter.State) {
		common.ApiErrorStatus(c, http.StatusBadRequest, common.NewMessage("Invalid parameters"))
		return
	}
	if filter.Limit == 0 {
		filter.Limit = 25
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 3*time.Second)
	defer cancel()
	jobs, more, err := model.ListPromptGuardJobs(ctx, model.PromptGuardJobFilter{State: filter.State, RequestID: strings.TrimSpace(filter.RequestID),
		InstanceID: strings.TrimSpace(filter.InstanceID), BeforeID: filter.BeforeID, Limit: filter.Limit})
	if err != nil {
		common.ApiErrorStatus(c, http.StatusInternalServerError, common.NewMessage("Please try again later."))
		return
	}
	next := int64(0)
	if more {
		next = jobs[len(jobs)-1].ID
	}
	common.ApiSuccess(c, gin.H{"items": jobs, "next_before_id": next})
}
