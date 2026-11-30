package requestplugin

import (
	"crypto/sha256"
	"slices"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/pkg/jsplugin"
	relaycommon "github.com/QuantumNous/new-api/relay/common"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

type ConvertedTaskModerationInput struct {
	Prompt         string   `json:"prompt,omitempty"`
	NegativePrompt string   `json:"negative_prompt,omitempty"`
	Images         []string `json:"images,omitempty"`
	UncheckedMedia bool     `json:"-"`
}

type convertedTaskReview struct {
	digest         [sha256.Size]byte
	group          string
	model          string
	converted      bool
	uncheckedMedia bool
}

func SupportsConvertedTaskModeration(plugin *jsplugin.LoadedPlugin) bool {
	if plugin == nil {
		return false
	}
	switch plugin.Meta.Key {
	case "alibaba", "doubao", "google", "hailuo", "jimeng", "kling", "sora", "sunoapi", "vertex-ai", "vidu", "xai":
		return jsplugin.DefaultRegistry.MatchesFactorySource(plugin)
	default:
		return false
	}
}

func (plan *Plan) usesConvertedTaskModeration(console *gin.Context) bool {
	if slices.ContainsFunc(plan.instances, func(instance request_plugin_setting.Instance) bool { return instance.Plugin == moderationPluginKey }) &&
		!jsplugin.DefaultRegistry.MatchesFactorySource(plan.plugins[moderationPluginKey]) {
		return false
	}
	if value, exists := console.Get(jsplugin.ContextKeyPinnedEndpoint); exists {
		pin, valid := value.(jsplugin.PinnedEndpoint)
		if valid && (SupportsConvertedTaskModeration(pin.Plugin) || slices.ContainsFunc(pin.Candidates, func(binding jsplugin.ProtocolBinding) bool {
			return SupportsConvertedTaskModeration(binding.Plugin)
		})) {
			return true
		}
	}
	if value, exists := console.Get(jsplugin.ContextKeyPinnedRoute); exists {
		pin, valid := value.(jsplugin.PinnedRoute)
		if valid && (SupportsConvertedTaskModeration(pin.Plugin) || slices.ContainsFunc(pin.Candidates, func(binding jsplugin.RouteBinding) bool {
			return SupportsConvertedTaskModeration(binding.Plugin)
		})) {
			return true
		}
	}
	value, _ := console.Get(jsplugin.ContextKeyPinnedPlugin)
	pin, valid := value.(jsplugin.PinnedPlugin)
	return valid && SupportsConvertedTaskModeration(pin.Plugin)
}

func (plan *Plan) taskModerationInstances(call Call) []*request_plugin_setting.Instance {
	if call.Path == "/v1/moderations" {
		return nil
	}
	siteGuardConfigured := model.ActiveSitePromptGuardActivation().Configured
	return slices.DeleteFunc(plan.scope(StageIngress, call.Group, call.Model, call.channelType(), call.Bound), func(instance *request_plugin_setting.Instance) bool {
		if instance.Plugin != moderationPluginKey {
			return true
		}
		guardMode := gjson.GetBytes(instance.Config, "promptGuardMode").Str
		return !moderationAuditInScope(instance.Config, StageIngress, call.Path, call.Model) &&
			(siteGuardConfigured || (guardMode != "blocking" && guardMode != "async_audit"))
	})
}

func CheckConvertedTaskModeration(console *gin.Context, info *relaycommon.RelayInfo, prepare func() (*ConvertedTaskModerationInput, error)) (*types.NewAPIError, error) {
	plan := planOf(console)
	if plan == nil || plan.submission == nil || !plan.submission.convertedModeration {
		return nil, nil
	}
	if plan.internalAudit {
		return checkHTTPCyberSession(console, true), nil
	}
	call := attemptCall(console, info)
	call.Stage, call.selectedAudit, call.beforeDispatch = StageIngress, true, info.Billing == nil
	if !plan.siteGuardApplies(call.Group) && len(plan.taskModerationInstances(call)) == 0 {
		return checkHTTPCyberSession(console, true), nil
	}
	var input *ConvertedTaskModerationInput
	var err error
	if prepare != nil {
		input, err = prepare()
		if err != nil {
			return nil, err
		}
	}
	var inputBytes []byte
	if input == nil {
		read := readStageBody(console)
		inputBytes, call.Body, call.form = read.raw, read.body, read.form
	} else {
		call.Body, err = common.Marshal(input)
		if err != nil {
			return nil, err
		}
		inputBytes = call.Body
		call.convertedAudit, call.unreviewedTaskMedia = true, input.UncheckedMedia
		switch {
		case call.Format == string(types.RelayFormatOpenAIResponses):
			text := strings.TrimSpace(input.Prompt + "\n" + input.NegativePrompt)
			call.guardBody, err = common.Marshal(map[string]string{"input": text})
		case len(input.Images) != 0:
			call.guardBody, err = common.Marshal(ConvertedTaskModerationInput{Prompt: input.Prompt, NegativePrompt: input.NegativePrompt})
		}
		if err != nil {
			return nil, err
		}
	}
	review := convertedTaskReview{digest: sha256.Sum256(inputBytes), group: call.Group, model: call.Model, converted: call.convertedAudit, uncheckedMedia: call.unreviewedTaskMedia}
	if review != plan.submission.convertedReview {
		for _, instance := range plan.instances {
			if instance.Plugin == moderationPluginKey {
				delete(plan.ingressRan, instance.ID)
			}
		}
		plan.reviewedGuard, plan.guardGate = nil, nil
		plan.submission.convertedReview = review
	}
	outcome := plan.Run(console.Request.Context(), call)
	info.RequestPluginSteps = append(info.RequestPluginSteps, auditSteps(outcome)...)
	info.RequestPluginRecord = append(info.RequestPluginRecord, outcome.Record...)
	if apiErr := settle(console, outcome); apiErr != nil {
		return apiErr, nil
	}
	return checkHTTPCyberSession(console, true), nil
}
