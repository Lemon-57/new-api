package helper

import (
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	"github.com/QuantumNous/new-api/relaykit/dto"
	"github.com/gin-gonic/gin"
)

func ModelMappedHelper(c *gin.Context, info *relaycommon.RelayInfo, request dto.Request) error {
	if info.ChannelMeta == nil {
		info.ChannelMeta = &relaycommon.ChannelMeta{}
	}

	// map model name
	modelMapping := c.GetString("model_mapping")
	if modelMapping != "" && modelMapping != "{}" {
		mapped, identity, err := relaycommon.ResolveChannelModelMapping(info.OriginModelName, modelMapping)
		if err != nil {
			return err
		}
		if identity {
			info.IsModelMapped = false
			return nil
		}
		if mapped != info.OriginModelName {
			info.IsModelMapped = true
		}
		if info.IsModelMapped {
			info.UpstreamModelName = mapped
		}
	}

	if request != nil {
		request.SetModelName(info.UpstreamModelName)
	}
	return nil
}
