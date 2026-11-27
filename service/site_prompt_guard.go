package service

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
	"github.com/tidwall/gjson"
)

var ErrSitePromptGuardInsecureEndpoint = request_plugin_setting.ErrSitePromptGuardInsecureEndpoint

func promptGuardRuntimeInstances(activation model.SitePromptGuardActivation, legacy []request_plugin_setting.Instance) []request_plugin_setting.Instance {
	if activation.Configured {
		if activation.Degraded || activation.Instance == nil {
			return nil
		}
		return []request_plugin_setting.Instance{*activation.Instance}
	}
	return legacy
}

func promptGuardSettingsCurrent(id string, fingerprint [sha256.Size]byte) bool {
	activation := model.ActiveSitePromptGuardActivation()
	if activation.GuardControl.Err() != nil || activation.Degraded {
		return false
	}
	if activation.Configured {
		site := activation.Instance
		return site != nil && id == site.ID && site.Enabled && site.ExecutionFingerprint() == fingerprint
	}
	return id != model.SitePromptGuardInstanceID && moderationSettingsCurrent(id, fingerprint)
}

func NormalizeSitePromptGuard(policy model.SitePromptGuardPolicy, snapshot model.RequestPluginConfigSnapshot) (model.SitePromptGuardPolicy, error) {
	var config promptGuardConfig
	if _, err := policy.Instance(); err != nil || common.Unmarshal(policy.Config, &config) != nil {
		return model.SitePromptGuardPolicy{}, model.ErrInvalidSitePromptGuard
	}
	if err := config.NormalizeSite(); err != nil {
		return model.SitePromptGuardPolicy{}, err
	}
	var saved json.RawMessage
	if snapshot.SitePromptGuard != nil {
		saved = snapshot.SitePromptGuard.Config
	}
	if !gjson.GetBytes(policy.Config, "auditStoreExcerpt").Exists() {
		config.KeepExcerpt = !snapshot.SitePromptGuardConfigured() || gjson.GetBytes(saved, "auditStoreExcerpt").Type == gjson.True
	}
	for index := range config.Endpoints {
		node := &config.Endpoints[index]
		node.Key = strings.TrimSpace(node.Key)
		if len(node.Key) > 1024 {
			return model.SitePromptGuardPolicy{}, model.ErrInvalidSitePromptGuard
		}
		if node.ClearKey {
			node.Key, node.ClearKey = "", false
		}
		if node.Key != promptGuardStoredKey && (strings.HasPrefix(node.Key, promptGuardCipherPrefix) || !validPromptGuardBearer(node.Key)) {
			return model.SitePromptGuardPolicy{}, model.ErrInvalidSitePromptGuard
		}
	}
	groups := append([]string{}, policy.Groups...)
	slices.Sort(groups)
	policy.Groups = slices.Compact(groups)
	encoded, err := common.Marshal(config)
	if err != nil {
		return model.SitePromptGuardPolicy{}, err
	}
	policy.Config, err = ProtectPromptGuardKeys(encoded, saved, model.SitePromptGuardInstanceID, true)
	return policy, err
}

type SitePromptGuardUpdate struct {
	ExpectedVersion int64  `json:"expected_config_version"`
	PolicyJSON      string `json:"policy_json"`
}

type sitePromptGuardIntent struct {
	ExpectedVersion int64  `json:"expected_config_version"`
	Digest          string `json:"policy_digest"`
}

func (intent sitePromptGuardIntent) valid() bool {
	_, err := hex.DecodeString(intent.Digest)
	return intent.ExpectedVersion > 0 && intent.ExpectedVersion <= 1<<53-1 && len(intent.Digest) == 64 && intent.Digest == strings.ToLower(intent.Digest) && err == nil
}

func (update SitePromptGuardUpdate) Verification() (VerificationOperation, error) {
	if len(update.PolicyJSON) == 0 || len(update.PolicyJSON) > model.MaxSitePromptGuardBytes || update.ExpectedVersion < 1 || update.ExpectedVersion > 1<<53-1 {
		return VerificationOperation{}, ErrVerificationContextInvalid
	}
	digest := sha256.Sum256([]byte(update.PolicyJSON))
	intent, err := common.Marshal(sitePromptGuardIntent{ExpectedVersion: update.ExpectedVersion, Digest: hex.EncodeToString(digest[:])})
	return VerificationOperation{Scope: VerificationScopeSitePromptGuard, Context: intent}, err
}
