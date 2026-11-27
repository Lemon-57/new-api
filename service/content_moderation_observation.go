package service

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"slices"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/pkg/jsplugin"
	"github.com/QuantumNous/new-api/relaykit/relayconvert/reasoning"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

type moderationObservationAdmission struct {
	plugin         *jsplugin.LoadedPlugin
	config         json.RawMessage
	destination    [sha256.Size]byte
	group          string
	model          string
	channelID      int
	prepared       bool
	preparedImages bool
	selectionFixed bool
}

const maxModerationObservationScopeBytes = 4096
const moderationObservationSettingsChanged = "settings_changed"

func activeModerationInstance(instanceID string) *request_plugin_setting.Instance {
	instances := request_plugin_setting.GetInstances()
	for index := range instances {
		if instance := &instances[index]; instance.ID == instanceID && instance.Enabled && instance.Plugin == "content-moderation" {
			return instance
		}
	}
	return nil
}

func moderationInstanceIncludes(ctx context.Context, instance *request_plugin_setting.Instance, group, requestModel string, channelID int) bool {
	if len(instance.Models) != 0 && !slices.Contains(instance.Models, requestModel) && !slices.Contains(instance.Models, reasoning.ParseModelModifiers(requestModel).Base) {
		return false
	}
	if instance.Global || (group != "" && slices.Contains(instance.Groups, group)) {
		return true
	}
	if channelID <= 0 || model.DB == nil {
		return false
	}
	query, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	var channel model.Channel
	if model.DB.WithContext(query).Select("setting").Where("id = ?", channelID).Take(&channel).Error != nil || channel.Setting == nil {
		return false
	}
	var settings struct {
		RequestPlugins []string `json:"request_plugins"`
	}
	return common.UnmarshalJsonStr(*channel.Setting, &settings) == nil && slices.Contains(settings.RequestPlugins, instance.ID)
}

func (admission moderationObservationAdmission) defersHistory(stage string, logOnly, hashPrecheck bool) bool {
	return !admission.prepared && stage == "ingress" && logOnly && hashPrecheck
}

func (admission moderationObservationAdmission) usesModerationInput() bool {
	return slices.Contains(admission.plugin.Meta.RequiredCapabilities, jsplugin.CapabilityModerationInput)
}

func moderationObservationDestination(set *moderationKeySet, config json.RawMessage) [sha256.Size]byte {
	if set == nil || !set.proxyCurrent() {
		return [sha256.Size]byte{}
	}
	field := "model"
	if set.engine == "typesafe" {
		field = "typeSafeModel"
	}
	digest := sha256.New()
	_, _ = digest.Write(set.routeID[:])
	_, _ = io.WriteString(digest, set.proxyRevision+"\x00"+gjson.GetBytes(config, field).Str)
	var result [sha256.Size]byte
	digest.Sum(result[:0])
	return result
}

func (audit *ModerationAudit) activateObservation(ctx context.Context, destination [sha256.Size]byte) *request_plugin_setting.Instance {
	admission := audit.observation
	instance := activeModerationInstance(audit.event.InstanceID)
	if admission == nil || instance == nil || !moderationInstanceIncludes(ctx, instance, admission.group, admission.model, admission.channelID) {
		return nil
	}
	plugin, available := jsplugin.DefaultRegistry.GetIgnoringMasterSwitch(instance.Plugin)
	if !available || plugin != admission.plugin {
		return nil
	}
	current := gjson.ParseBytes(instance.Config)
	if current.Get("auditMode").Str == "off" || (audit.stage == jsplugin.ReplyHook && !current.Get("replies").Bool()) ||
		!jsplugin.ModerationModelInScope(current.Get("auditModelFilter").Str, current.Get("auditModelNames").Str, admission.model) {
		return nil
	}
	activeHash := instance.ExecutionFingerprint()
	modern := admission.usesModerationInput()
	if !modern && audit.settingsHash != activeHash {
		return nil
	}
	keys := moderationKeysForPlugin(plugin, instance.Config)
	if candidate := moderationObservationDestination(keys, instance.Config); candidate != destination || candidate == ([sha256.Size]byte{}) && audit.settingsHash != activeHash {
		return nil
	}
	var options moderationAuditOptions
	if len(instance.Config) != 0 && common.Unmarshal(instance.Config, &options) != nil {
		return nil
	}
	logOnly := audit.LogOnly() || model.ModerationLogOnlyUser(audit.event.UserID) || slices.ContainsFunc(options.OnlyRecord, func(user struct {
		UserID int `json:"userId"`
	}) bool {
		return user.UserID == audit.event.UserID
	})
	if modern && (keys == nil || destination == ([sha256.Size]byte{}) || len(keys.keys) == 0) && !admission.defersHistory(audit.stage, logOnly, options.HashPrecheck) {
		return nil
	}
	effective := *instance
	if audit.stage == "ingress" && modern {
		original := gjson.ParseBytes(admission.config)
		oldAll, currentAll := original.Get("scope").Str == "all_user", current.Get("scope").Str == "all_user"
		oldImages, currentImages := original.Get("images").Type != gjson.False, current.Get("images").Type != gjson.False
		if ((admission.prepared || admission.selectionFixed) && oldAll && !currentAll) || (admission.preparedImages && !currentImages) {
			return nil
		}
		var err error
		if !oldAll && currentAll {
			effective.Config, err = sjson.SetBytes(effective.Config, "scope", "last_user")
		}
		if err == nil && !oldImages && currentImages {
			effective.Config, err = sjson.SetBytes(effective.Config, "images", false)
		}
		if err == nil && current.Get("auditMode").Str != "observe" {
			effective.Config, err = sjson.SetBytes(effective.Config, "auditMode", "observe")
		}
		if err != nil {
			return nil
		}
	}
	if ctx.Err() != nil || audit.paused() || !moderationSettingsCurrent(instance.ID, activeHash) {
		return nil
	}
	options.Sample = audit.options.Sample
	if logOnly {
		audit.event.Mode, audit.event.RiskHash = "only_record", ""
	}
	if !options.KeepExcerpt {
		audit.event.InputExcerpt = ""
	}
	audit.options, audit.settingsHash, audit.config = options, activeHash, effective.Config
	audit.event.InstanceName = auditClip(instance.Name, 128)
	audit.categories, audit.legacyPolicyKey = nil, ""
	audit.ConfigureCapture(plugin, &effective)
	if keys != nil {
		audit.observationAddress = keys.address
		audit.observationFetcher = keys.wrapWithAdmission(requestPluginFetchTransport(plugin, effective.Config, keys.proxy), audit.observationMayDispatch)
	} else {
		audit.observationFetcher = RequestPluginFetcher(plugin, effective.Config)
	}
	return &effective
}

func (audit *ModerationAudit) observationMayDispatch(ctx context.Context) bool {
	admission := audit.observation
	instance := activeModerationInstance(audit.event.InstanceID)
	if instance == nil || instance.ExecutionFingerprint() != audit.settingsHash ||
		!moderationInstanceIncludes(ctx, instance, admission.group, admission.model, admission.channelID) {
		return false
	}
	plugin, available := jsplugin.DefaultRegistry.GetIgnoringMasterSwitch(instance.Plugin)
	current := activeModerationInstance(instance.ID)
	return ctx.Err() == nil && !audit.paused() && available && plugin == admission.plugin &&
		(current == instance || (current != nil && current.ExecutionFingerprint() == audit.settingsHash))
}
