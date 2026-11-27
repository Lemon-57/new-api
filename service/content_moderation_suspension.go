package service

import (
	"encoding/json"
	"errors"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const defaultModerationBanThreshold = 10

type moderationSuspensionConfig struct {
	AutoBanEnabled *bool `json:"auditAutoBanEnabled"`
	BanThreshold   int   `json:"auditBanThreshold"`
	BanHits        int   `json:"auditBanHits"`
	BanHours       int   `json:"auditBanWindowHours"`
}

type ModerationSuspensionSettings struct {
	Enabled     bool `json:"enabled"`
	Threshold   int  `json:"threshold"`
	WindowHours int  `json:"window_hours"`
}

func (config moderationSuspensionConfig) resolved() ModerationSuspensionSettings {
	enabled := config.BanHits > 0
	threshold := config.BanThreshold
	if config.AutoBanEnabled == nil {
		if enabled {
			threshold = config.BanHits
		}
	} else {
		enabled = *config.AutoBanEnabled
		if threshold <= 0 {
			threshold = config.BanHits
		}
	}
	if threshold <= 0 {
		threshold = defaultModerationBanThreshold
	}
	return ModerationSuspensionSettings{Enabled: enabled, Threshold: min(threshold, 1000), WindowHours: request_plugin_setting.ModerationBanWindowHours(config.BanHours)}
}

func (settings ModerationSuspensionSettings) effectiveHits() int {
	if !settings.Enabled {
		return 0
	}
	return settings.Threshold
}

func ReadModerationSuspensionSettings(raw json.RawMessage) ModerationSuspensionSettings {
	var config moderationSuspensionConfig
	if common.Unmarshal(raw, &config) != nil {
		return (moderationSuspensionConfig{}).resolved()
	}
	return config.resolved()
}

func FillModerationSuspensionSettings(draft, saved json.RawMessage, creating bool) (json.RawMessage, error) {
	if !creating && len(saved) == 0 {
		return draft, nil
	}
	view := gjson.ParseBytes(draft)
	if !view.IsObject() || view.Get("auditBanHits").Exists() {
		return draft, nil
	}
	defaults := ReadModerationSuspensionSettings(saved)
	if creating {
		defaults.Enabled = true
	}
	var err error
	if !view.Get("auditAutoBanEnabled").Exists() {
		draft, err = sjson.SetBytes(draft, "auditAutoBanEnabled", defaults.Enabled)
		if err != nil {
			return nil, err
		}
	}
	if !view.Get("auditBanThreshold").Exists() {
		return sjson.SetBytes(draft, "auditBanThreshold", defaults.Threshold)
	}
	return draft, nil
}

func NormalizeModerationSuspensionConfig(raw json.RawMessage) (json.RawMessage, error) {
	var config moderationSuspensionConfig
	var fields map[string]any
	if common.Unmarshal(raw, &config) != nil || common.Unmarshal(raw, &fields) != nil || fields == nil {
		return nil, errors.New("invalid content moderation suspension settings")
	}
	settings := config.resolved()
	fields["auditAutoBanEnabled"], fields["auditBanThreshold"], fields["auditBanHits"] = settings.Enabled, settings.Threshold, settings.effectiveHits()
	return common.Marshal(fields)
}
