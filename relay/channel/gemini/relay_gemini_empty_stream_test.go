package gemini

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/QuantumNous/new-api/constant"
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGeminiNativeEmptyAbnormalStreamReturnsErrorForRefund(t *testing.T) {
	gin.SetMode(gin.TestMode)
	oldTimeout := constant.StreamingTimeout
	constant.StreamingTimeout = 30
	t.Cleanup(func() { constant.StreamingTimeout = oldTimeout })

	t.Run("empty EOF without finishReason fails and leaves response uncommitted", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1beta/models/gemini-4-neon:streamGenerateContent?alt=sse", nil)
		info := &relaycommon.RelayInfo{
			RelayFormat:     types.RelayFormatGemini,
			OriginModelName: "gemini-4-neon",
			ChannelMeta:     &relaycommon.ChannelMeta{UpstreamModelName: "gemini-4-neon"},
		}
		resp := &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("")),
		}
		_, apiErr := GeminiTextGenerationStreamHandler(c, info, resp)
		require.NotNil(t, apiErr)
		assert.Equal(t, http.StatusBadGateway, apiErr.StatusCode)
		assert.Equal(t, types.ErrorCodeEmptyResponse, apiErr.GetErrorCode())
		assert.False(t, c.Writer.Written(), "empty abnormal stream must not commit headers before returning error")
	})

	t.Run("in-stream error frame before any output fails without forwarding error payload", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1beta/models/gemini-4-neon:streamGenerateContent?alt=sse", nil)
		info := &relaycommon.RelayInfo{
			RelayFormat:     types.RelayFormatGemini,
			OriginModelName: "gemini-4-neon",
			ChannelMeta:     &relaycommon.ChannelMeta{UpstreamModelName: "gemini-4-neon"},
		}
		stream := "data: {\"error\":{\"code\":429,\"message\":\"Resource has been exhausted\",\"status\":\"RESOURCE_EXHAUSTED\"}}\n\n"
		resp := &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(stream)),
		}
		_, apiErr := GeminiTextGenerationStreamHandler(c, info, resp)
		require.NotNil(t, apiErr)
		assert.Equal(t, http.StatusTooManyRequests, apiErr.StatusCode)
		assert.False(t, c.Writer.Written())
	})

	t.Run("partial delivery followed by in-stream error emits one Gemini error frame and settles normally", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1beta/models/gemini-4-neon:streamGenerateContent?alt=sse", nil)
		info := &relaycommon.RelayInfo{
			RelayFormat:     types.RelayFormatGemini,
			OriginModelName: "gemini-4-neon",
			ChannelMeta:     &relaycommon.ChannelMeta{UpstreamModelName: "gemini-4-neon"},
		}
		stream := strings.Join([]string{
			`data: {"candidates":[{"content":{"role":"model","parts":[{"text":"partial answer"}]}}],"usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":5,"totalTokenCount":15}}`,
			``,
			`data: {"error":{"code":500,"message":"mid-stream failure","status":"INTERNAL"}}`,
			``,
		}, "\n")
		resp := &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(stream)),
		}
		usage, apiErr := GeminiTextGenerationStreamHandler(c, info, resp)
		require.Nil(t, apiErr, "partial delivery must settle normally instead of full refund")
		require.NotNil(t, usage)
		assert.Equal(t, 15, usage.TotalTokens)
		assert.Contains(t, recorder.Body.String(), "partial answer")
		assert.Contains(t, recorder.Body.String(), `"mid-stream failure"`)
	})

	t.Run("tool call only stream counts as deliverable output", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1beta/models/gemini-4-neon:streamGenerateContent?alt=sse", nil)
		info := &relaycommon.RelayInfo{
			RelayFormat:     types.RelayFormatGemini,
			OriginModelName: "gemini-4-neon",
			ChannelMeta:     &relaycommon.ChannelMeta{UpstreamModelName: "gemini-4-neon"},
		}
		stream := `data: {"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"name":"get_weather","args":{"city":"Shanghai"}}}]},"finishReason":"STOP"}]}` + "\n\n"
		resp := &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(stream)),
		}
		_, apiErr := GeminiTextGenerationStreamHandler(c, info, resp)
		require.Nil(t, apiErr)
		assert.Contains(t, recorder.Body.String(), "get_weather")
	})

	t.Run("client cancellation is not misclassified as empty upstream error", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		reqCtx, cancel := context.WithCancel(context.Background())
		cancel()
		c.Request = httptest.NewRequest(http.MethodPost, "/v1beta/models/gemini-4-neon:streamGenerateContent?alt=sse", nil).WithContext(reqCtx)
		info := &relaycommon.RelayInfo{
			RelayFormat:     types.RelayFormatGemini,
			OriginModelName: "gemini-4-neon",
			ChannelMeta:     &relaycommon.ChannelMeta{UpstreamModelName: "gemini-4-neon"},
		}
		resp := &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("")),
		}
		_, apiErr := GeminiTextGenerationStreamHandler(c, info, resp)
		require.Nil(t, apiErr)
	})
}
