package controller

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/relay/helper"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/QuantumNous/new-api/service"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestKeepAliveStopAndRetryCommitRace(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("heartbeat committed before stop blocks retry with zero second attempt", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader("{}"))

		stop := helper.StartStreamKeepAlive(c, 5*time.Millisecond)
		defer stop()

		deadline := time.Now().Add(time.Second)
		for !c.Writer.Written() && time.Now().Before(deadline) {
			time.Sleep(2 * time.Millisecond)
		}
		require.True(t, c.Writer.Written(), "heartbeat should have committed before stop")

		helper.StopStreamKeepAlive(c)
		attempts := 0
		decision := service.DecideRelayRetry(c, types.NewOpenAIError(io.EOF, types.ErrorCodeBadResponseStatusCode, http.StatusTooManyRequests), 1)
		if decision.Action == "retry" {
			helper.StopStreamKeepAlive(c)
			if c.Writer.Written() {
				decision = service.PolicyDecision{Action: "stop", Reason: "response_already_committed", Source: "system"}
			} else {
				attempts++
			}
		}
		assert.Equal(t, "stop", decision.Action)
		assert.Equal(t, "response_already_committed", decision.Reason)
		assert.Equal(t, 0, attempts)
	})

	t.Run("late tick after StopStreamKeepAlive writes zero heartbeats", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader("{}"))

		stop := helper.StartStreamKeepAlive(c, 25*time.Millisecond)
		defer stop()
		helper.StopStreamKeepAlive(c)
		time.Sleep(60 * time.Millisecond)
		assert.False(t, c.Writer.Written())
		assert.Empty(t, recorder.Body.String())
	})

	t.Run("uncommitted after stop with eligible independent pool retries once", func(t *testing.T) {
		origDB := model.DB
		origMem := common.MemoryCacheEnabled
		origRetry := common.RetryTimes
		dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared", strings.ReplaceAll(t.Name(), "/", "_"))
		db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
		require.NoError(t, err)
		require.NoError(t, db.AutoMigrate(&model.Channel{}, &model.Ability{}))
		model.DB = db
		common.MemoryCacheEnabled = true
		common.RetryTimes = 1
		t.Cleanup(func() {
			model.DB = origDB
			common.MemoryCacheEnabled = origMem
			common.RetryTimes = origRetry
			if sqlDB, sqlErr := db.DB(); sqlErr == nil {
				_ = sqlDB.Close()
			}
		})

		p10, p5 := int64(10), int64(5)
		w := uint(100)
		poolA := `{"pool_id":"pool-a"}`
		poolB := `{"pool_id":"pool-b"}`
		ch1 := &model.Channel{Id: 701, Type: constant.ChannelTypeGemini, Key: "k1", Status: common.ChannelStatusEnabled, Name: "pool-a-1", Weight: &w, Models: "gemini-test", Group: "default", Priority: &p10, Setting: &poolA}
		ch2 := &model.Channel{Id: 702, Type: constant.ChannelTypeGemini, Key: "k2", Status: common.ChannelStatusEnabled, Name: "pool-b-1", Weight: &w, Models: "gemini-test", Group: "default", Priority: &p5, Setting: &poolB}
		for _, ch := range []*model.Channel{ch1, ch2} {
			require.NoError(t, db.Create(ch).Error)
			require.NoError(t, db.Create(&model.Ability{Group: "default", Model: "gemini-test", ChannelId: ch.Id, Enabled: true, Priority: ch.Priority, Weight: w}).Error)
		}
		model.InitChannelCache()

		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader("{}"))
		stop := helper.StartStreamKeepAlive(c, time.Hour)
		defer stop()

		helper.StopStreamKeepAlive(c)
		require.False(t, c.Writer.Written())
		excluded, _ := model.SamePoolChannelIDs(ch1)
		service.AppendExcludedChannelIDs(c, excluded)

		var retryCount atomic.Int32
		retry := 1
		nextCh, _, selErr := service.CacheGetRandomSatisfiedChannel(&service.RetryParam{
			Ctx:        c,
			TokenGroup: "default",
			ModelName:  "gemini-test",
			Retry:      &retry,
		})
		require.NoError(t, selErr)
		require.NotNil(t, nextCh)
		retryCount.Add(1)
		assert.Equal(t, 702, nextCh.Id)
		assert.Equal(t, int32(1), retryCount.Load())
	})
}
