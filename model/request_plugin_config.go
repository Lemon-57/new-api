package model

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	gormlogger "gorm.io/gorm/logger"
)

const RequestPluginConfigVersionOption = "RequestPluginConfigVersion"
const RequestPluginConfigInvalidationChannel = "new-api:request-plugin-config:revision"
const ModerationProxyCatalogOption = "RequestPluginModerationProxySecret"
const ModerationRiskControlOption = "request_plugin_setting.risk_control_enabled"
const ModerationCyberSessionOption = "request_plugin_setting.cyber_session_block"
const ModerationLogOnlyUsersOption = "request_plugin_setting.risk_control_log_only_user_ids"
const MaxModerationLogOnlyUsersBytes = 16 << 10
const DefaultCyberSessionTTLSeconds = 3600
const MaxCyberSessionTTLSeconds = int64((1<<63 - 1) / time.Second)

var ErrRequestPluginConfigConflict = errors.New("request processing configuration has changed")
var requestPluginConfigMutex sync.Mutex
var requestPluginActiveRevision atomic.Pointer[RequestPluginActiveRevision]
var pausedModerationRiskControl = func() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}()

type RequestPluginActiveRevision struct {
	Version                    int64  `json:"version"`
	ExpectedVersion            int64  `json:"expected_version"`
	LoadedAt                   int64  `json:"loaded_at"`
	LoadError                  string `json:"load_error,omitempty"`
	RiskControlEnabled         bool   `json:"risk_control_enabled"`
	BlockingActivationDegraded bool   `json:"blocking_activation_degraded"`
	contentConfigLoaded        bool
	configs                    map[string][sha256.Size]byte
	proxies                    map[string]ModerationProxy
	logOnlyUsers               map[int]struct{}
	cyberSession               *CyberSessionPolicy
	mailTemplates              ModerationMailCatalog
	sitePromptGuard            *request_plugin_setting.Instance
	activeGuardDigest          [sha256.Size]byte
	siteGuardVersion           int64
	siteGuardControl           context.Context
	pauseSiteGuard             context.CancelFunc
	guardIntent                sitePromptGuardIntent
	expectedRiskControl        bool
	riskControl                context.Context
	pauseRiskControl           context.CancelFunc
}

type ModerationProxy struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	SealedURL string `json:"sealed_url"`
	ExpiresAt int64  `json:"expires_at,omitempty"`
}

const MaxModerationProxyExpiry = 253402300799

type RequestPluginConfigSnapshot struct {
	Instances          []request_plugin_setting.Instance
	Proxies            []ModerationProxy
	Version            int64
	RiskControlEnabled bool
	LogOnlyUserIDs     []int
	CyberSession       *CyberSessionPolicy
	MailTemplates      ModerationMailCatalog
	SitePromptGuard    *SitePromptGuardPolicy
	instancesOption    string
	riskControlSet     bool
	riskControlKnown   bool
	siteGuardIntent    sitePromptGuardIntent
}

type CyberSessionPolicy struct {
	Enabled    bool  `json:"enabled"`
	TTLSeconds int64 `json:"ttl_seconds"`
}

func (policy CyberSessionPolicy) Valid() bool {
	return policy.TTLSeconds >= 1 && policy.TTLSeconds <= MaxCyberSessionTTLSeconds
}

func IsRequestPluginConfigOption(key string) bool {
	return key == request_plugin_setting.InstancesOption || key == RequestPluginConfigVersionOption || key == ModerationProxyCatalogOption ||
		key == ModerationRiskControlOption || key == ModerationLogOnlyUsersOption || key == ModerationCyberSessionOption || key == ModerationMailTemplatesOption || key == SitePromptGuardOption
}

func ActiveRequestPluginConfigRevision() RequestPluginActiveRevision {
	if active := requestPluginActiveRevision.Load(); active != nil {
		return RequestPluginActiveRevision{Version: active.Version, ExpectedVersion: active.ExpectedVersion, LoadedAt: active.LoadedAt,
			LoadError: active.LoadError, RiskControlEnabled: active.RiskControlEnabled, BlockingActivationDegraded: active.BlockingActivationDegraded,
			contentConfigLoaded: active.contentConfigLoaded}
	}
	return RequestPluginActiveRevision{}
}

func (revision RequestPluginActiveRevision) ContentConfigSynchronized(expected int64) bool {
	return expected > 0 && revision.Version == expected && revision.contentConfigLoaded
}

func ActiveModerationRiskControl() context.Context {
	if active := requestPluginActiveRevision.Load(); active != nil && active.riskControl != nil {
		return active.riskControl
	}
	return context.Background()
}

func ModerationLogOnlyUser(userID int) bool {
	if active := requestPluginActiveRevision.Load(); active != nil {
		_, listed := active.logOnlyUsers[userID]
		return listed
	}
	return false
}

func ActiveCyberSessionPolicy() (CyberSessionPolicy, bool) {
	if active := requestPluginActiveRevision.Load(); active != nil && active.cyberSession != nil {
		return *active.cyberSession, true
	}
	return CyberSessionPolicy{TTLSeconds: DefaultCyberSessionTTLSeconds}, false
}

func markRequestPluginConfigLoaded(snapshot RequestPluginConfigSnapshot, guardErr error) {
	instances := request_plugin_setting.GetInstances()
	configs := make(map[string][sha256.Size]byte, len(instances))
	for _, instance := range instances {
		configs[instance.ID] = instance.ExecutionFingerprint()
	}
	catalog := make(map[string]ModerationProxy, len(snapshot.Proxies))
	for _, proxy := range snapshot.Proxies {
		catalog[proxy.ID] = proxy
	}
	logOnlyUsers := make(map[int]struct{}, len(snapshot.LogOnlyUserIDs))
	for _, userID := range snapshot.LogOnlyUserIDs {
		logOnlyUsers[userID] = struct{}{}
	}
	previous := requestPluginActiveRevision.Load()
	next := RequestPluginActiveRevision{}
	if previous != nil {
		next = *previous
	}
	next.Version, next.ExpectedVersion, next.LoadedAt = snapshot.Version, snapshot.Version, time.Now().Unix()
	next.contentConfigLoaded = true
	next.configs, next.proxies, next.logOnlyUsers = configs, catalog, logOnlyUsers
	next.cyberSession, next.mailTemplates = snapshot.CyberSession, snapshot.MailTemplates
	next.expectedRiskControl = snapshot.RiskControlEnabled
	next.setModerationRiskControl(snapshot.RiskControlEnabled)
	next.LoadError = ""
	if guardErr == nil {
		next.installSitePromptGuard(snapshot)
	} else {
		next.LoadError = requestPluginConfigErrorCode(guardErr)
		if !snapshot.RiskControlEnabled {
			next.setSitePromptGuardGate(false)
		}
	}
	next.observeSitePromptGuardIntent(snapshot.siteGuardIntent)
	publishRequestPluginConfigRevision(previous, &next)
}

func (revision *RequestPluginActiveRevision) setModerationRiskControl(enabled bool) {
	revision.RiskControlEnabled = enabled
	if enabled {
		if revision.riskControl == nil || revision.riskControl.Err() != nil {
			revision.riskControl, revision.pauseRiskControl = context.WithCancel(context.Background())
		}
		return
	}
	if revision.pauseRiskControl != nil {
		revision.pauseRiskControl()
	}
	revision.riskControl, revision.pauseRiskControl = pausedModerationRiskControl, nil
}

func ActiveModerationProxy(id string) (ModerationProxy, bool) {
	if active := requestPluginActiveRevision.Load(); active != nil {
		proxy, ok := active.proxies[id]
		return proxy, ok
	}
	return ModerationProxy{}, false
}

func logRequestPluginConfigReloadFailure(code string, stored *RequestPluginConfigSnapshot) {
	previous := requestPluginActiveRevision.Load()
	next := RequestPluginActiveRevision{riskControl: pausedModerationRiskControl}
	if previous != nil {
		next = *previous
	}
	if stored != nil {
		if stored.Version > 0 && stored.Version >= max(next.Version, next.ExpectedVersion) && stored.sitePromptGuardIndependentlyUsable() {
			next.installSitePromptGuard(*stored)
		}
		if stored.Version > 0 {
			next.ExpectedVersion = stored.Version
		}
		if stored.riskControlKnown {
			next.expectedRiskControl = stored.RiskControlEnabled
			if !stored.RiskControlEnabled {
				next.setModerationRiskControl(false)
				next.setSitePromptGuardGate(false)
			}
		}
		next.observeSitePromptGuardIntent(stored.siteGuardIntent)
	}
	next.LoadError = code
	next.contentConfigLoaded = false
	publishRequestPluginConfigRevision(previous, &next)
}

func publishRequestPluginConfigRevision(previous, next *RequestPluginActiveRevision) {
	requestPluginActiveRevision.Store(next)
	if previous != nil && previous.Version == next.Version && previous.LoadError == next.LoadError &&
		previous.ExpectedVersion == next.ExpectedVersion && previous.BlockingActivationDegraded == next.BlockingActivationDegraded {
		return
	}
	if next.LoadError != "" {
		common.SysError(common.LogText(`prompt_guard.config_reload_degraded {"config_version":%d,"expected_config_version":%d,"blocking_activation_degraded":%t,"status":"degraded","error_code":%q}`,
			next.Version, next.ExpectedVersion, next.BlockingActivationDegraded, next.LoadError))
	} else {
		common.SysLog(common.LogText(`prompt_guard.config_loaded {"config_version":%d,"status":"loaded"}`, next.Version))
	}
}

func requestPluginConfigErrorCode(err error) string {
	switch {
	case errors.Is(err, errInvalidRequestPluginVersion):
		return "invalid_config_version"
	case errors.Is(err, errInvalidModerationProxyCatalog):
		return "invalid_proxy_catalog"
	case errors.Is(err, ErrInvalidCyberSessionPolicy):
		return "invalid_cyber_session_policy"
	case errors.Is(err, ErrInvalidModerationMailTemplates):
		return "invalid_moderation_mail_templates"
	case errors.Is(err, ErrInvalidSitePromptGuard):
		return "invalid_site_prompt_guard"
	default:
		return "invalid_config"
	}
}

func RequestPluginInstanceConfigVersion(instance request_plugin_setting.Instance) int64 {
	active := requestPluginActiveRevision.Load()
	if active == nil {
		return 0
	}
	fingerprint := instance.ExecutionFingerprint()
	if instance.ID == SitePromptGuardInstanceID {
		if active.sitePromptGuard != nil && !active.BlockingActivationDegraded && active.sitePromptGuard.ExecutionFingerprint() == fingerprint {
			return active.siteGuardVersion
		}
		return 0
	}
	if active.configs[instance.ID] == fingerprint {
		return active.Version
	}
	return 0
}

func ReadRequestPluginConfig(ctx context.Context) ([]request_plugin_setting.Instance, int64, error) {
	snapshot, err := ReadContentModerationConfigSnapshot(ctx)
	return snapshot.Instances, snapshot.Version, err
}

func ReadContentModerationConfigSnapshot(ctx context.Context) (RequestPluginConfigSnapshot, error) {
	snapshot, err := ReadRequestPluginConfigSnapshot(ctx)
	if errors.Is(err, ErrInvalidSitePromptGuard) {
		return snapshot, nil
	}
	return snapshot, err
}

func ReadRequestPluginConfigSnapshot(ctx context.Context) (RequestPluginConfigSnapshot, error) {
	return readRequestPluginConfigSnapshot(DB.WithContext(ctx))
}

func readRequestPluginConfigSnapshot(database *gorm.DB) (RequestPluginConfigSnapshot, error) {
	return readRequestPluginConfigOptions(database, []any{
		request_plugin_setting.InstancesOption, RequestPluginConfigVersionOption, ModerationProxyCatalogOption, ModerationRiskControlOption, ModerationLogOnlyUsersOption,
		ModerationCyberSessionOption, ModerationMailTemplatesOption, SitePromptGuardOption,
	})
}

func readRequestPluginConfigOptions(database *gorm.DB, keys []any) (RequestPluginConfigSnapshot, error) {
	var options []*Option
	if err := database.Where(clause.IN{Column: clause.Column{Name: "key"}, Values: keys}).Find(&options).Error; err != nil {
		return RequestPluginConfigSnapshot{}, err
	}
	return parseRequestPluginConfigSnapshot(options)
}

func parseRequestPluginConfigSnapshot(options []*Option) (RequestPluginConfigSnapshot, error) {
	snapshot := RequestPluginConfigSnapshot{Instances: []request_plugin_setting.Instance{}, Proxies: []ModerationProxy{}, LogOnlyUserIDs: []int{}, MailTemplates: ModerationMailCatalog{}, Version: 1, riskControlKnown: true}
	var parseErr, siteErr error
	instancesValid := true
	for _, option := range options {
		var optionErr error
		switch option.Key {
		case RequestPluginConfigVersionOption:
			snapshot.Version, optionErr = parseRequestPluginConfigVersion(option.Value)
		case request_plugin_setting.InstancesOption:
			if err := common.UnmarshalJsonStr(option.Value, &snapshot.Instances); err != nil {
				optionErr = errors.New("invalid saved request processing configuration")
			} else if slices.ContainsFunc(snapshot.Instances, func(instance request_plugin_setting.Instance) bool { return instance.ID == SitePromptGuardInstanceID }) {
				optionErr = errors.New("invalid reserved request processing instance")
			}
			instancesValid = optionErr == nil
			snapshot.instancesOption = option.Value
		case ModerationRiskControlOption:
			snapshot.riskControlSet = true
			if option.Value != "true" && option.Value != "false" {
				snapshot.riskControlKnown = false
				optionErr = errors.New("invalid saved moderation risk control setting")
			}
			snapshot.RiskControlEnabled = option.Value == "true"
		case ModerationCyberSessionOption:
			var value struct {
				Enabled    *bool `json:"enabled"`
				TTLSeconds int64 `json:"ttl_seconds"`
			}
			if len(option.Value) > 1024 || common.UnmarshalJsonStr(option.Value, &value) != nil || value.Enabled == nil {
				optionErr = ErrInvalidCyberSessionPolicy
				break
			}
			policy := CyberSessionPolicy{Enabled: *value.Enabled, TTLSeconds: value.TTLSeconds}
			if !policy.Valid() {
				optionErr = ErrInvalidCyberSessionPolicy
				break
			}
			snapshot.CyberSession = &policy
		case ModerationLogOnlyUsersOption:
			var ids []int
			if len(option.Value) > MaxModerationLogOnlyUsersBytes || common.UnmarshalJsonStr(option.Value, &ids) != nil {
				optionErr = ErrInvalidModerationLogOnlyUsers
				break
			}
			snapshot.LogOnlyUserIDs, optionErr = NormalizeModerationLogOnlyUsers(ids)
		case ModerationMailTemplatesOption:
			if len(option.Value) > maxModerationMailCatalogBytes || common.UnmarshalJsonStr(option.Value, &snapshot.MailTemplates) != nil || !snapshot.MailTemplates.valid() {
				optionErr = ErrInvalidModerationMailTemplates
			}
		case SitePromptGuardOption:
			snapshot.SitePromptGuard, snapshot.siteGuardIntent, siteErr = parseStoredSitePromptGuard(option.Value)
		case ModerationProxyCatalogOption:
			if err := common.UnmarshalJsonStr(option.Value, &snapshot.Proxies); err != nil || len(snapshot.Proxies) > MaxModerationProxies {
				optionErr = errInvalidModerationProxyCatalog
				break
			}
			ids := make(map[string]struct{}, len(snapshot.Proxies))
			for _, proxy := range snapshot.Proxies {
				if _, exists := ids[proxy.ID]; exists || proxy.ID == "" || proxy.Name == "" || proxy.SealedURL == "" || proxy.ExpiresAt < 0 || proxy.ExpiresAt > MaxModerationProxyExpiry {
					optionErr = errInvalidModerationProxyCatalog
					break
				}
				ids[proxy.ID] = struct{}{}
			}
		}
		parseErr = cmp.Or(parseErr, optionErr)
	}
	if !snapshot.riskControlSet {
		snapshot.riskControlKnown = instancesValid
		snapshot.RiskControlEnabled = instancesValid && slices.ContainsFunc(snapshot.Instances, func(instance request_plugin_setting.Instance) bool {
			return instance.Plugin == "content-moderation" && instance.Enabled
		})
	}
	return snapshot, cmp.Or(parseErr, siteErr)
}

const MaxModerationProxies = 64

var errInvalidModerationProxyCatalog = errors.New("invalid moderation proxy catalog")
var errInvalidRequestPluginVersion = errors.New("invalid request processing configuration version")
var ErrInvalidModerationLogOnlyUsers = errors.New("invalid risk control log-only users")
var ErrInvalidCyberSessionPolicy = errors.New("invalid cyber session blocking settings")

func NormalizeModerationLogOnlyUsers(ids []int) ([]int, error) {
	if ids == nil || len(ids) > MaxModerationLogOnlyUsersBytes/2 {
		return nil, ErrInvalidModerationLogOnlyUsers
	}
	normalized := slices.Clone(ids)
	slices.Sort(normalized)
	normalized = slices.Compact(normalized)
	bytes := 2
	for index, userID := range normalized {
		if userID <= 0 || int64(userID) > 1<<53-1 {
			return nil, ErrInvalidModerationLogOnlyUsers
		}
		bytes += len(strconv.Itoa(userID))
		if index > 0 {
			bytes++
		}
	}
	if bytes > MaxModerationLogOnlyUsersBytes {
		return nil, ErrInvalidModerationLogOnlyUsers
	}
	return normalized, nil
}

func applyRequestPluginConfigSnapshot(snapshot RequestPluginConfigSnapshot, validationErr error) error {
	if validationErr != nil && !errors.Is(validationErr, ErrInvalidSitePromptGuard) {
		logRequestPluginConfigReloadFailure(requestPluginConfigErrorCode(validationErr), &snapshot)
		return nil
	}
	if snapshot.instancesOption != "" {
		if err := updateOptionMap(request_plugin_setting.InstancesOption, snapshot.instancesOption); err != nil {
			logRequestPluginConfigReloadFailure("invalid_config", &snapshot)
			return err
		}
	}
	markRequestPluginConfigLoaded(snapshot, validationErr)
	return nil
}

func ReadRequestPluginConfigVersion(ctx context.Context) (int64, error) {
	var option Option
	result := DB.WithContext(ctx).Select("value").Where(clause.Eq{Column: clause.Column{Name: "key"}, Value: RequestPluginConfigVersionOption}).Limit(1).Find(&option)
	if result.Error != nil {
		return 0, result.Error
	}
	if result.RowsAffected == 0 {
		return 1, nil
	}
	return parseRequestPluginConfigVersion(option.Value)
}

func RefreshRequestPluginConfig(ctx context.Context, expectedVersion int64) error {
	requestPluginConfigMutex.Lock()
	defer requestPluginConfigMutex.Unlock()
	active := ActiveRequestPluginConfigRevision()
	if active.Version > 0 && active.LoadError == "" {
		if expectedVersion > 0 && expectedVersion <= active.Version {
			return nil
		}
		if expectedVersion == 0 {
			version, err := ReadRequestPluginConfigVersion(ctx)
			if err != nil {
				code := "options_unavailable"
				if errors.Is(err, errInvalidRequestPluginVersion) {
					code = requestPluginConfigErrorCode(err)
				}
				logRequestPluginConfigReloadFailure(code, nil)
				return err
			}
			if version == active.Version {
				return nil
			}
		}
	}
	snapshot, err := ReadRequestPluginConfigSnapshot(ctx)
	if snapshot.Version > 0 && snapshot.Version < max(active.Version, active.ExpectedVersion, expectedVersion) {
		return ErrRequestPluginConfigConflict
	}
	if err != nil && snapshot.Version == 0 && !errors.Is(err, errInvalidRequestPluginVersion) {
		logRequestPluginConfigReloadFailure("options_unavailable", nil)
		return err
	}
	return cmp.Or(applyRequestPluginConfigSnapshot(snapshot, err), err)
}

func SaveRequestPluginConfig(ctx context.Context, expected int64, encoded string) (int64, error) {
	return saveRequestPluginOption(ctx, expected, Option{Key: request_plugin_setting.InstancesOption, Value: encoded})
}

func SaveModerationRiskControl(ctx context.Context, expected int64, enabled bool) (int64, error) {
	return saveRequestPluginOption(ctx, expected, Option{Key: ModerationRiskControlOption, Value: strconv.FormatBool(enabled)})
}

func SaveCyberSessionPolicy(ctx context.Context, expected int64, policy CyberSessionPolicy) (int64, error) {
	if !policy.Valid() {
		return 0, ErrInvalidCyberSessionPolicy
	}
	encoded, err := common.Marshal(policy)
	if err != nil {
		return 0, err
	}
	return saveRequestPluginOption(ctx, expected, Option{Key: ModerationCyberSessionOption, Value: string(encoded)})
}

func SaveModerationLogOnlyUsers(ctx context.Context, expected int64, ids []int) (int64, error) {
	normalized, err := NormalizeModerationLogOnlyUsers(ids)
	if err != nil {
		return 0, err
	}
	encoded, err := common.Marshal(normalized)
	if err != nil {
		return 0, err
	}
	return saveRequestPluginOption(ctx, expected, Option{Key: ModerationLogOnlyUsersOption, Value: string(encoded)})
}

func SaveModerationProxyCatalog(ctx context.Context, expected int64, proxies []ModerationProxy) (int64, error) {
	encoded, err := common.Marshal(proxies)
	if err != nil {
		return 0, err
	}
	return saveRequestPluginOption(ctx, expected, Option{Key: ModerationProxyCatalogOption, Value: string(encoded)})
}

func lockRequestPluginConfigVersion(tx *gorm.DB) (int64, error) {
	initial := Option{Key: RequestPluginConfigVersionOption, Value: "1"}
	if err := tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "key"}}, DoNothing: true}).Create(&initial).Error; err != nil {
		return 0, err
	}
	var current Option
	if err := lockForUpdate(tx).Where(&Option{Key: RequestPluginConfigVersionOption}).Take(&current).Error; err != nil {
		return 0, err
	}
	return parseRequestPluginConfigVersion(current.Value)
}

func saveRequestPluginOption(ctx context.Context, expected int64, option Option) (int64, error) {
	requestPluginConfigMutex.Lock()
	var committedVersion int64
	defer func() {
		requestPluginConfigMutex.Unlock()
		if client := common.ModerationRedisClient(); committedVersion > 0 && client != nil {
			publish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 200*time.Millisecond)
			defer cancel()
			if err := client.Publish(publish, RequestPluginConfigInvalidationChannel, strconv.FormatInt(committedVersion, 10)).Err(); err != nil {
				common.SysError(common.LogText("failed to publish request plugin configuration revision %d", committedVersion))
			}
		}
	}()
	var snapshot RequestPluginConfigSnapshot
	var loadErr error
	database := DB.WithContext(ctx).Session(&gorm.Session{Logger: gormlogger.Default.LogMode(gormlogger.Silent)})
	err := database.Transaction(func(tx *gorm.DB) error {
		actual, err := lockRequestPluginConfigVersion(tx)
		if err != nil {
			return err
		}
		if expected != actual {
			return ErrRequestPluginConfigConflict
		}
		if actual == 1<<53-1 {
			return errors.New("request processing configuration version is exhausted")
		}
		if option.Key == request_plugin_setting.InstancesOption {
			current, err := readRequestPluginConfigSnapshot(tx)
			if err != nil && !errors.Is(err, ErrInvalidSitePromptGuard) {
				return err
			}
			if !current.riskControlSet {
				initial := Option{Key: ModerationRiskControlOption, Value: strconv.FormatBool(current.RiskControlEnabled)}
				if err := tx.Create(&initial).Error; err != nil {
					return err
				}
			}
		}
		if err := tx.Model(&Option{Key: RequestPluginConfigVersionOption}).Update("value", strconv.FormatInt(actual+1, 10)).Error; err != nil {
			return err
		}
		if err := tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "key"}}, DoUpdates: clause.AssignmentColumns([]string{"value"})}).Create(&option).Error; err != nil {
			return err
		}
		snapshot, loadErr = readRequestPluginConfigSnapshot(tx)
		if snapshot.Version == actual+1 {
			switch option.Key {
			case ModerationRiskControlOption:
				if option.Value == "false" && snapshot.riskControlKnown && !snapshot.RiskControlEnabled {
					return nil
				}
			case SitePromptGuardOption:
				if snapshot.sitePromptGuardIndependentlyUsable() {
					return nil
				}
			default:
				if errors.Is(loadErr, ErrInvalidSitePromptGuard) {
					return nil
				}
			}
		}
		return loadErr
	})
	if err != nil {
		return 0, err
	}
	committedVersion = snapshot.Version
	if err := applyRequestPluginConfigSnapshot(snapshot, loadErr); err != nil {
		BumpSyncTopic(SyncTopicOptions)
		return 0, err
	}
	common.SysLog(common.LogText(`prompt_audit.config_updated {"config_version":%d,"status":"saved"}`, snapshot.Version))
	BumpSyncTopic(SyncTopicOptions)
	return snapshot.Version, nil
}

func parseRequestPluginConfigVersion(raw string) (int64, error) {
	version, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || version < 1 || version > 1<<53-1 {
		return 0, errInvalidRequestPluginVersion
	}
	return version, nil
}
