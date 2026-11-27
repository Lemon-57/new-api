package model

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
)

const SitePromptGuardOption = "request_plugin_setting.site_prompt_guard"
const SitePromptGuardInstanceID = "site-prompt-guard"
const MaxSitePromptGuardBytes = 128 << 10

var ErrInvalidSitePromptGuard = request_plugin_setting.ErrInvalidSitePromptGuard

type SitePromptGuardPolicy struct {
	AllGroups bool            `json:"all_groups"`
	Groups    []string        `json:"groups"`
	Config    json.RawMessage `json:"config"`
}

type sitePromptGuardScope struct {
	allGroups bool
	groups    []string
}

type sitePromptGuardIntent struct {
	present bool
	mode    string
	scope   *sitePromptGuardScope
	digest  [sha256.Size]byte
}

type SitePromptGuardActivation struct {
	Instance      *request_plugin_setting.Instance
	RiskControl   context.Context
	GuardControl  context.Context
	ConfigVersion int64
	Configured    bool
	Degraded      bool
	scope         *sitePromptGuardScope
}

func (activation SitePromptGuardActivation) DegradedFor(group string) bool {
	return activation.Degraded && activation.scope != nil &&
		(activation.scope.allGroups || (group != "" && slices.Contains(activation.scope.groups, group)))
}

func sitePromptGuardMode(config json.RawMessage) string {
	var settings struct {
		Mode string `json:"promptGuardMode"`
	}
	if len(config) > MaxSitePromptGuardBytes || common.Unmarshal(config, &settings) != nil {
		return ""
	}
	switch settings.Mode {
	case "off", "async_audit", "blocking":
		return settings.Mode
	default:
		return ""
	}
}

func validSitePromptGuardGroups(groups []string) bool {
	if len(groups) > 200 {
		return false
	}
	for _, group := range groups {
		if !utf8.ValidString(group) || group == "" || strings.TrimSpace(group) != group || len(group) > 128 || strings.ContainsFunc(group, unicode.IsControl) {
			return false
		}
	}
	return true
}

func (policy SitePromptGuardPolicy) Instance() (request_plugin_setting.Instance, error) {
	mode := sitePromptGuardMode(policy.Config)
	if mode == "" || !validSitePromptGuardGroups(policy.Groups) || (!policy.AllGroups && mode != "off" && len(policy.Groups) == 0) {
		return request_plugin_setting.Instance{}, ErrInvalidSitePromptGuard
	}
	return request_plugin_setting.Instance{ID: SitePromptGuardInstanceID, Name: "Prompt Guard", Plugin: "content-moderation", Enabled: mode != "off",
		Global: policy.AllGroups, Groups: slices.Clone(policy.Groups), Config: policy.Config}, nil
}

func parseStoredSitePromptGuard(raw string) (*SitePromptGuardPolicy, sitePromptGuardIntent, error) {
	intent := sitePromptGuardIntent{present: true}
	if len(raw) > MaxSitePromptGuardBytes {
		return nil, intent, ErrInvalidSitePromptGuard
	}
	intent.digest = sha256.Sum256([]byte(raw))
	var fields struct {
		AllGroups json.RawMessage `json:"all_groups"`
		Groups    json.RawMessage `json:"groups"`
		Config    json.RawMessage `json:"config"`
	}
	if common.UnmarshalJsonStr(raw, &fields) != nil {
		return nil, intent, ErrInvalidSitePromptGuard
	}
	intent.mode = sitePromptGuardMode(fields.Config)
	policy := SitePromptGuardPolicy{Config: fields.Config}
	if (len(fields.AllGroups) > 0 && common.Unmarshal(fields.AllGroups, &policy.AllGroups) != nil) ||
		(len(fields.Groups) > 0 && common.Unmarshal(fields.Groups, &policy.Groups) != nil) || !validSitePromptGuardGroups(policy.Groups) {
		return nil, intent, ErrInvalidSitePromptGuard
	}
	intent.scope = &sitePromptGuardScope{allGroups: policy.AllGroups, groups: policy.Groups}
	if _, err := policy.Instance(); err != nil {
		return nil, intent, err
	}
	var settings request_plugin_setting.PromptGuardConfig
	if common.Unmarshal(policy.Config, &settings) != nil || settings.NormalizeSite() != nil {
		return nil, intent, ErrInvalidSitePromptGuard
	}
	return &policy, intent, nil
}

func ActiveSitePromptGuard() (request_plugin_setting.Instance, bool) {
	if active := requestPluginActiveRevision.Load(); active != nil && active.sitePromptGuard != nil {
		return *active.sitePromptGuard, true
	}
	return request_plugin_setting.Instance{}, false
}

func ActiveSitePromptGuardActivation() SitePromptGuardActivation {
	active := requestPluginActiveRevision.Load()
	if active == nil {
		return SitePromptGuardActivation{RiskControl: context.Background(), GuardControl: context.Background()}
	}
	riskControl := active.riskControl
	if riskControl == nil {
		riskControl = context.Background()
	}
	configured := active.sitePromptGuard != nil || active.guardIntent.present
	guardControl, version := riskControl, active.Version
	if configured {
		guardControl, version = active.siteGuardControl, active.siteGuardVersion
		if guardControl == nil {
			guardControl = pausedModerationRiskControl
		}
	}
	return SitePromptGuardActivation{Instance: active.sitePromptGuard, RiskControl: riskControl, GuardControl: guardControl, ConfigVersion: version,
		Configured: configured, Degraded: active.BlockingActivationDegraded, scope: active.guardIntent.scope}
}

func (snapshot RequestPluginConfigSnapshot) SitePromptGuardConfigured() bool {
	return snapshot.siteGuardIntent.present || snapshot.SitePromptGuard != nil
}

func (snapshot RequestPluginConfigSnapshot) sitePromptGuardIndependentlyUsable() bool {
	return snapshot.SitePromptGuard != nil && (snapshot.riskControlKnown || snapshot.siteGuardIntent.mode == "off")
}

func (current *RequestPluginActiveRevision) observeSitePromptGuardIntent(intent sitePromptGuardIntent) {
	if intent.present {
		if intent.mode == "" {
			intent.mode = current.guardIntent.mode
		}
		if intent.scope == nil && current.guardIntent.mode == "blocking" {
			intent.scope = current.guardIntent.scope
		}
	}
	current.guardIntent = intent
	current.BlockingActivationDegraded = current.expectedRiskControl && intent.mode == "blocking" &&
		(current.siteGuardControl == nil || current.siteGuardControl.Err() != nil || current.sitePromptGuard == nil || !current.sitePromptGuard.Enabled || current.activeGuardDigest != intent.digest)
}

func (current *RequestPluginActiveRevision) installSitePromptGuard(snapshot RequestPluginConfigSnapshot) {
	current.sitePromptGuard, current.siteGuardVersion = nil, 0
	current.activeGuardDigest = snapshot.siteGuardIntent.digest
	if snapshot.SitePromptGuard != nil {
		instance, _ := snapshot.SitePromptGuard.Instance()
		current.sitePromptGuard, current.siteGuardVersion = &instance, snapshot.Version
	}
	current.setSitePromptGuardGate(snapshot.RiskControlEnabled && current.sitePromptGuard != nil && current.sitePromptGuard.Enabled)
}

func (current *RequestPluginActiveRevision) setSitePromptGuardGate(enabled bool) {
	if enabled {
		if current.siteGuardControl == nil || current.siteGuardControl.Err() != nil {
			current.siteGuardControl, current.pauseSiteGuard = context.WithCancel(context.Background())
		}
		return
	}
	if current.pauseSiteGuard != nil {
		current.pauseSiteGuard()
	}
	current.siteGuardControl, current.pauseSiteGuard = pausedModerationRiskControl, nil
}

func ReadSitePromptGuardConfigSnapshot(ctx context.Context) (RequestPluginConfigSnapshot, error) {
	snapshot, err := readRequestPluginConfigOptions(DB.WithContext(ctx), []any{
		RequestPluginConfigVersionOption, SitePromptGuardOption, ModerationRiskControlOption, request_plugin_setting.InstancesOption,
	})
	if err == nil || snapshot.Version < 1 || !snapshot.riskControlKnown {
		return snapshot, err
	}
	if snapshot.SitePromptGuardConfigured() && snapshot.SitePromptGuard == nil {
		return snapshot, ErrInvalidSitePromptGuard
	}
	return snapshot, nil
}

func SaveSitePromptGuard(ctx context.Context, expected int64, policy SitePromptGuardPolicy) (int64, error) {
	if _, err := policy.Instance(); err != nil {
		return 0, err
	}
	encoded, err := common.Marshal(policy)
	if err != nil || len(encoded) > MaxSitePromptGuardBytes {
		return 0, ErrInvalidSitePromptGuard
	}
	return saveRequestPluginOption(ctx, expected, Option{Key: SitePromptGuardOption, Value: string(encoded)})
}
