package service

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const moderationProviderKeyBoxes = "moderationProviderKeyBoxes"
const maxModerationProviderKeys = 100
const maxModerationProviderKeyBytes = 1024

var moderationKeyEngines = [...]string{"openai", "typesafe"}
var ErrModerationKeyDestinationChanged = errors.New("clear saved moderation keys before changing their destination")
var ErrModerationKeysManagedSeparately = errors.New("saved moderation keys must be changed through key management")
var ErrModerationKeySelectionChanged = errors.New("saved moderation key selection has changed")
var errModerationKeyStorage = errors.New("cannot read saved moderation credentials")

type moderationKeyFields struct {
	primary, backups, override, base, proxy, proxyID, path, anonymous string
}

func moderationFields(engine string) moderationKeyFields {
	if engine == "typesafe" {
		return moderationKeyFields{"typeSafeApiKey", "typeSafeApiKeys", "typeSafeUrl", "typeSafeBaseUrl", "typeSafeProxy", "typeSafeProxyId", moderationTypeSafePath, "typeSafeAllowAnonymous"}
	}
	return moderationKeyFields{"apiKey", "apiKeys", "url", "baseUrl", "openAIProxy", "openAIProxyId", moderationOpenAIPath, "openAIAllowAnonymous"}
}

func PreserveModerationAnonymousEndpoint(draft, saved json.RawMessage, supported gjson.Result) (json.RawMessage, error) {
	next, previous := gjson.ParseBytes(draft), gjson.ParseBytes(saved)
	if !next.IsObject() {
		return draft, nil
	}
	for _, engine := range moderationKeyEngines {
		fields := moderationFields(engine)
		if supported.Get(fields.anonymous+".type").Str != "boolean" || next.Get(fields.anonymous).Exists() {
			continue
		}
		before := previous.Get(fields.anonymous)
		compatible := previous.Get(fields.override).Str != "" && moderationKeyScope(next, engine) == moderationKeyScope(previous, engine)
		allowed := compatible && (before.Type == gjson.True || !before.Exists() && len(legacyModerationKeys(previous, fields)) == 0 &&
			!previous.Get(moderationProviderKeyBoxes+"."+engine).Exists())
		var err error
		draft, err = sjson.SetBytes(draft, fields.anonymous, allowed)
		if err != nil {
			return nil, err
		}
	}
	return draft, nil
}

func moderationKeyScope(config gjson.Result, engine string) string {
	fields := moderationFields(engine)
	_, endpoint := moderationDestination(config.Get(fields.override).Str, config.Get(fields.base).Str, fields.path)
	if endpoint == "" {
		return ""
	}
	return engine + "\x00" + endpoint + "\x00" + strings.TrimSpace(config.Get(fields.proxyID).Str) + "\x00" + strings.TrimSpace(config.Get(fields.proxy).Str)
}

func legacyModerationKeys(config gjson.Result, fields moderationKeyFields) []string {
	keys := []string{}
	if key := strings.TrimSpace(config.Get(fields.primary).Str); key != "" {
		keys = append(keys, key)
	}
	for _, row := range config.Get(fields.backups).Array() {
		if key := strings.TrimSpace(row.Get("key").Str); key != "" && !slices.Contains(keys, key) {
			keys = append(keys, key)
		}
	}
	return keys
}

func readModerationProviderKeys(config gjson.Result, engine string) ([]string, error) {
	box := config.Get(moderationProviderKeyBoxes + "." + engine)
	if !box.Exists() {
		return legacyModerationKeys(config, moderationFields(engine)), nil
	}
	if box.Type == gjson.String && box.Str == "" {
		return []string{}, nil
	}
	scope := moderationKeyScope(config, engine)
	credentialCipher, err := promptGuardCipher("moderation-provider-keys")
	if err != nil || scope == "" || box.Type != gjson.String {
		return nil, errModerationKeyStorage
	}
	sealed, err := base64.RawStdEncoding.DecodeString(box.Str)
	if err != nil {
		return nil, errModerationKeyStorage
	}
	opened, err := credentialCipher.Open(nil, nil, sealed, []byte(scope))
	if err != nil {
		return nil, errModerationKeyStorage
	}
	var keys []string
	if common.Unmarshal(opened, &keys) != nil || len(keys) > maxModerationProviderKeys {
		return nil, errModerationKeyStorage
	}
	return keys, nil
}

func writeModerationProviderKeys(config json.RawMessage, engine string, keys []string) (json.RawMessage, error) {
	var root map[string]json.RawMessage
	if common.Unmarshal(config, &root) != nil || root == nil {
		return nil, errModerationKeyStorage
	}
	boxes := map[string]string{}
	if raw := root[moderationProviderKeyBoxes]; len(raw) > 0 && (common.Unmarshal(raw, &boxes) != nil || boxes == nil) {
		return nil, errModerationKeyStorage
	}
	fields := moderationFields(engine)
	delete(root, fields.primary)
	delete(root, fields.backups)
	boxes[engine] = ""
	if len(keys) != 0 {
		scope := moderationKeyScope(gjson.ParseBytes(config), engine)
		credentialCipher, err := promptGuardCipher("moderation-provider-keys")
		if scope == "" || err != nil {
			return nil, errModerationKeyStorage
		}
		plain, err := common.Marshal(keys)
		if err != nil {
			return nil, errModerationKeyStorage
		}
		boxes[engine] = base64.RawStdEncoding.EncodeToString(credentialCipher.Seal(nil, nil, plain, []byte(scope)))
	}
	value, err := common.Marshal(boxes)
	if err != nil {
		return nil, errModerationKeyStorage
	}
	root[moderationProviderKeyBoxes] = value
	return common.Marshal(root)
}

func ModerationConfigWithoutProviderKeys(config json.RawMessage) (json.RawMessage, error) {
	data := bytes.TrimSpace(config)
	if len(data) == 0 || bytes.Equal(data, []byte("null")) {
		return json.RawMessage(`{}`), nil
	}
	var root map[string]json.RawMessage
	if common.Unmarshal(config, &root) != nil || root == nil {
		return nil, errModerationKeyStorage
	}
	for _, engine := range moderationKeyEngines {
		fields := moderationFields(engine)
		delete(root, fields.primary)
		delete(root, fields.backups)
	}
	delete(root, moderationProviderKeyBoxes)
	return common.Marshal(root)
}

func HasManagedModerationKeys(config json.RawMessage) bool {
	return gjson.GetBytes(config, moderationProviderKeyBoxes).Exists()
}

func HasDraftModerationKeys(config json.RawMessage) bool {
	parsed := gjson.ParseBytes(config)
	return slices.ContainsFunc(moderationKeyEngines[:], func(engine string) bool {
		return len(legacyModerationKeys(parsed, moderationFields(engine))) != 0
	})
}

func PreserveModerationProviderKeys(draft, saved json.RawMessage, dryRun bool) (json.RawMessage, error) {
	if HasManagedModerationKeys(draft) {
		return nil, ErrModerationKeysManagedSeparately
	}
	next := gjson.ParseBytes(draft)
	if len(saved) == 0 {
		if dryRun {
			return draft, nil
		}
		for _, engine := range moderationKeyEngines {
			keys := legacyModerationKeys(next, moderationFields(engine))
			if len(keys) != 0 {
				if len(keys) > maxModerationProviderKeys || slices.ContainsFunc(keys, func(key string) bool { return !validNewModerationProviderKey(key) }) {
					return nil, errModerationKeyStorage
				}
				var err error
				draft, err = writeModerationProviderKeys(draft, engine, keys)
				if err != nil {
					return nil, err
				}
			}
		}
		return draft, nil
	}
	if !dryRun && HasDraftModerationKeys(draft) {
		return nil, ErrModerationKeysManagedSeparately
	}
	var root, current map[string]json.RawMessage
	if common.Unmarshal(draft, &root) != nil || root == nil || common.Unmarshal(saved, &current) != nil || current == nil {
		return nil, errModerationKeyStorage
	}
	old := gjson.ParseBytes(saved)
	boxes := make(map[string]string, len(moderationKeyEngines))
	for _, engine := range moderationKeyEngines {
		fields := moderationFields(engine)
		if dryRun && len(legacyModerationKeys(next, fields)) != 0 {
			continue
		}
		box := old.Get(moderationProviderKeyBoxes + "." + engine)
		if box.Type == gjson.String && box.Str == "" {
			boxes[engine] = ""
			continue
		}
		if !box.Exists() && len(legacyModerationKeys(old, fields)) == 0 {
			continue
		}
		if moderationKeyScope(next, engine) != moderationKeyScope(old, engine) {
			if dryRun {
				continue
			}
			return nil, ErrModerationKeyDestinationChanged
		}
		if box.Exists() {
			if box.Type != gjson.String {
				return nil, errModerationKeyStorage
			}
			boxes[engine] = box.Str
		} else {
			for _, field := range []string{fields.primary, fields.backups} {
				if value, exists := current[field]; exists {
					root[field] = value
				}
			}
		}
	}
	if len(boxes) > 0 {
		value, err := common.Marshal(boxes)
		if err != nil {
			return nil, errModerationKeyStorage
		}
		root[moderationProviderKeyBoxes] = value
	}
	return common.Marshal(root)
}

func validNewModerationProviderKey(key string) bool {
	return len(key) <= maxModerationProviderKeyBytes && !strings.ContainsFunc(key, func(value rune) bool { return value < 33 || value > 126 })
}

type ModerationProviderKeyView struct {
	Fingerprint string `json:"fingerprint"`
	Masked      string `json:"masked"`
}

type ModerationProviderKeyList struct {
	Keys   []ModerationProviderKeyView `json:"keys"`
	Locked bool                        `json:"locked"`
}

func moderationProviderKeyFingerprint(instanceID, engine, key string) string {
	return common.GenerateHMAC("moderation/provider-key-id/v1\x00" + instanceID + "\x00" + engine + "\x00" + key)
}

func ModerationProviderKeyDirectory(config json.RawMessage, instanceID string) map[string]ModerationProviderKeyList {
	parsed := gjson.ParseBytes(config)
	result := make(map[string]ModerationProviderKeyList, len(moderationKeyEngines))
	for _, engine := range moderationKeyEngines {
		keys, err := readModerationProviderKeys(parsed, engine)
		view := ModerationProviderKeyList{Keys: make([]ModerationProviderKeyView, 0, len(keys)), Locked: err != nil || len(common.CryptoSecret) < 16}
		if !view.Locked {
			for _, key := range keys {
				masked := "••••"
				characters := []rune(key)
				if len(characters) > 8 {
					masked += string(characters[len(characters)-4:])
				}
				view.Keys = append(view.Keys, ModerationProviderKeyView{Fingerprint: moderationProviderKeyFingerprint(instanceID, engine, key), Masked: masked})
			}
		}
		result[engine] = view
	}
	return result
}

type ModerationProviderKeyUpdate struct {
	ExpectedVersion int64    `json:"expected_config_version"`
	InstanceID      string   `json:"instance_id"`
	Engine          string   `json:"engine"`
	Mode            string   `json:"mode"`
	Keys            []string `json:"keys"`
	DeleteHashes    []string `json:"delete_hashes"`
}

type moderationProviderKeyIntent struct {
	ExpectedVersion int64    `json:"expected_config_version"`
	InstanceID      string   `json:"instance_id"`
	Engine          string   `json:"engine"`
	Mode            string   `json:"mode"`
	Digest          string   `json:"key_digest"`
	DeleteHashes    []string `json:"delete_hashes"`
}

func (intent *moderationProviderKeyIntent) normalize() bool {
	if intent.ExpectedVersion < 1 || intent.ExpectedVersion > 1<<53-1 || intent.InstanceID == "" || len(intent.InstanceID) > 128 ||
		!slices.Contains(moderationKeyEngines[:], intent.Engine) || len(intent.Digest) != 64 || len(intent.DeleteHashes) > maxModerationProviderKeys {
		return false
	}
	if _, err := hex.DecodeString(intent.Digest); err != nil || intent.Digest != strings.ToLower(intent.Digest) {
		return false
	}
	for index, value := range intent.DeleteHashes {
		fingerprint := strings.ToLower(strings.TrimSpace(value))
		if _, err := hex.DecodeString(fingerprint); len(fingerprint) != 64 || err != nil {
			return false
		}
		intent.DeleteHashes[index] = fingerprint
	}
	if intent.DeleteHashes == nil {
		intent.DeleteHashes = []string{}
	}
	slices.Sort(intent.DeleteHashes)
	intent.DeleteHashes = slices.Compact(intent.DeleteHashes)
	empty := sha256.Sum256(nil)
	hasKeys := intent.Digest != hex.EncodeToString(empty[:])
	switch intent.Mode {
	case "append":
		return hasKeys || len(intent.DeleteHashes) > 0
	case "replace":
		return hasKeys && len(intent.DeleteHashes) == 0
	case "clear":
		return !hasKeys && len(intent.DeleteHashes) == 0
	default:
		return false
	}
}

func (update *ModerationProviderKeyUpdate) Verification() (VerificationOperation, error) {
	if len(update.Keys) > maxModerationProviderKeys {
		return VerificationOperation{}, ErrVerificationContextInvalid
	}
	keys := make([]string, 0, len(update.Keys))
	for _, item := range update.Keys {
		key := strings.TrimSpace(item)
		if key == "" {
			continue
		}
		if !validNewModerationProviderKey(key) {
			return VerificationOperation{}, ErrVerificationContextInvalid
		}
		if !slices.Contains(keys, key) {
			keys = append(keys, key)
		}
	}
	if update.Mode == "" {
		update.Mode = "append"
	}
	digest := sha256.Sum256([]byte(strings.Join(keys, "\x00")))
	intent := moderationProviderKeyIntent{ExpectedVersion: update.ExpectedVersion, InstanceID: update.InstanceID, Engine: update.Engine,
		Mode: update.Mode, Digest: hex.EncodeToString(digest[:]), DeleteHashes: update.DeleteHashes}
	if !intent.normalize() {
		return VerificationOperation{}, ErrVerificationContextInvalid
	}
	update.Keys, update.DeleteHashes = keys, intent.DeleteHashes
	context, err := common.Marshal(intent)
	return VerificationOperation{Scope: VerificationScopeModerationProviderKeys, Context: context}, err
}

func UpdateModerationProviderKeyConfig(config json.RawMessage, update ModerationProviderKeyUpdate) (json.RawMessage, error) {
	if update.Mode == "clear" || update.Mode == "replace" {
		return writeModerationProviderKeys(config, update.Engine, update.Keys)
	}
	keys, err := readModerationProviderKeys(gjson.ParseBytes(config), update.Engine)
	if err != nil {
		return nil, err
	}
	deleted := make(map[string]bool, len(update.DeleteHashes))
	for _, fingerprint := range update.DeleteHashes {
		deleted[fingerprint] = false
	}
	retained := make([]string, 0, len(keys)+len(update.Keys))
	for _, key := range keys {
		fingerprint := moderationProviderKeyFingerprint(update.InstanceID, update.Engine, key)
		if _, remove := deleted[fingerprint]; remove {
			deleted[fingerprint] = true
		} else {
			retained = append(retained, key)
		}
	}
	for _, matched := range deleted {
		if !matched {
			return nil, ErrModerationKeySelectionChanged
		}
	}
	for _, key := range update.Keys {
		if !slices.Contains(retained, key) {
			retained = append(retained, key)
		}
	}
	if len(retained) > maxModerationProviderKeys {
		return nil, ErrVerificationContextInvalid
	}
	return writeModerationProviderKeys(config, update.Engine, retained)
}
