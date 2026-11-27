package service

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/tidwall/gjson"
)

const promptGuardStoredKey = "[stored key]"
const promptGuardCipherPrefix = "guard-key:v1:"

func promptGuardKeyScope(instanceID string, endpoint promptGuardEndpoint) []byte {
	return []byte(instanceID + "\x00" + strings.TrimSpace(endpoint.Name) + "\x00" + endpoint.CredentialAddress())
}

func ProtectPromptGuardKeys(config, previous json.RawMessage, instanceID string, encrypt bool) (json.RawMessage, error) {
	if !gjson.GetBytes(config, "promptGuardEndpoints.0").Exists() {
		return config, nil
	}
	var root map[string]json.RawMessage
	var endpoints []promptGuardEndpoint
	if err := common.Unmarshal(config, &root); err != nil {
		return nil, err
	}
	if err := common.Unmarshal(root["promptGuardEndpoints"], &endpoints); err != nil {
		return nil, err
	}
	var old promptGuardConfig
	if previous != nil && common.Unmarshal(previous, &old) != nil {
		return nil, errors.New("cannot read saved Prompt Guard endpoints")
	}
	for index := range endpoints {
		endpoint := &endpoints[index]
		endpoint.Name, endpoint.URL = strings.TrimSpace(endpoint.Name), strings.TrimSpace(endpoint.URL)
		endpoint.Key = strings.TrimSpace(endpoint.Key)
		if endpoint.ClearKey {
			endpoint.Key = ""
			endpoint.ClearKey = false
		}
		if endpoint.Key == promptGuardStoredKey {
			endpoint.Key = ""
			for _, prior := range old.Endpoints {
				if strings.TrimSpace(prior.Name) == endpoint.Name && prior.CredentialAddress() == endpoint.CredentialAddress() {
					endpoint.Key = prior.Key
					break
				}
			}
			if endpoint.Key == "" {
				return nil, errors.New("re-enter the Prompt Guard key after changing its endpoint")
			}
			if strings.HasPrefix(endpoint.Key, promptGuardCipherPrefix) {
				continue
			}
		} else if strings.HasPrefix(endpoint.Key, promptGuardCipherPrefix) {
			return nil, errors.New("invalid Prompt Guard endpoint key")
		}
		if encrypt && endpoint.Key != "" {
			secret, err := promptGuardCipher("endpoint-keys")
			if err != nil {
				return nil, err
			}
			ciphertext := secret.Seal(nil, nil, []byte(endpoint.Key), promptGuardKeyScope(instanceID, *endpoint))
			endpoint.Key = promptGuardCipherPrefix + base64.RawStdEncoding.EncodeToString(ciphertext)
		}
	}
	raw, err := common.Marshal(endpoints)
	if err != nil {
		return nil, err
	}
	root["promptGuardEndpoints"] = raw
	return common.Marshal(root)
}

func PromptGuardConfigForConsole(config json.RawMessage) (json.RawMessage, error) {
	if !gjson.GetBytes(config, "promptGuardEndpoints.0").Exists() {
		return config, nil
	}
	var root map[string]json.RawMessage
	if err := common.Unmarshal(config, &root); err != nil {
		return nil, err
	}
	var endpoints []promptGuardEndpoint
	if err := common.Unmarshal(root["promptGuardEndpoints"], &endpoints); err != nil {
		return nil, err
	}
	for index := range endpoints {
		if endpoints[index].Key != "" {
			endpoints[index].Key = promptGuardStoredKey
		}
	}
	raw, err := common.Marshal(endpoints)
	if err != nil {
		return nil, err
	}
	root["promptGuardEndpoints"] = raw
	return common.Marshal(root)
}

func openPromptGuardKey(instanceID string, endpoint promptGuardEndpoint) (string, error) {
	encoded, encrypted := strings.CutPrefix(endpoint.Key, promptGuardCipherPrefix)
	if !encrypted {
		return strings.TrimSpace(endpoint.Key), nil
	}
	secret, err := promptGuardCipher("endpoint-keys")
	if err != nil {
		return "", err
	}
	boxed, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	key, err := secret.Open(nil, nil, boxed, promptGuardKeyScope(instanceID, endpoint))
	return string(key), err
}
