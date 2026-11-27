package service

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/tidwall/gjson"
)

const savedModerationProxyMarker = "http://moderation-proxy.invalid:0"

var ErrModerationProxyUnavailable = errors.New("saved moderation proxy unavailable")

var moderationProxyFields = [...]struct{ Ref, URL string }{
	{"openAIProxyId", "openAIProxy"},
	{"typeSafeProxyId", "typeSafeProxy"},
}

func ModerationProxyReferences(config json.RawMessage) [2]string {
	return [2]string{gjson.GetBytes(config, moderationProxyFields[0].Ref).Str, gjson.GetBytes(config, moderationProxyFields[1].Ref).Str}
}

func BindSavedModerationProxies(config json.RawMessage, catalog []model.ModerationProxy) (json.RawMessage, error) {
	references := ModerationProxyReferences(config)
	if references == ([2]string{}) {
		return config, nil
	}
	var fields map[string]json.RawMessage
	if err := common.Unmarshal(config, &fields); err != nil {
		return nil, ErrModerationProxyUnavailable
	}
	for index, reference := range references {
		if reference == "" {
			continue
		}
		if !slices.ContainsFunc(catalog, func(proxy model.ModerationProxy) bool { return proxy.ID == reference }) {
			return nil, ErrModerationProxyUnavailable
		}
		fields[moderationProxyFields[index].URL] = json.RawMessage(`"` + savedModerationProxyMarker + `"`)
	}
	return common.Marshal(fields)
}

func SealModerationProxyURL(id, raw string) (string, error) {
	address, err := common.ParseProxyURLStrict(raw)
	if err != nil || address == nil || len(address.String()) > 2048 {
		return "", ErrModerationProxyUnavailable
	}
	secret, err := promptGuardCipher("moderation-proxy-urls")
	if err != nil {
		return "", ErrModerationProxyUnavailable
	}
	return base64.RawStdEncoding.EncodeToString(secret.Seal(nil, nil, []byte(address.String()), []byte(id))), nil
}

func resolveSavedModerationProxy(id string) (string, string) {
	proxy, found := model.ActiveModerationProxy(id)
	if !found {
		return "", ""
	}
	address := openModerationProxyURL(proxy)
	if address == "" {
		return "", ""
	}
	return address, proxy.SealedURL
}

func openModerationProxyURL(proxy model.ModerationProxy) string {
	if len(proxy.SealedURL) > 4096 {
		return ""
	}
	secret, err := promptGuardCipher("moderation-proxy-urls")
	if err != nil {
		return ""
	}
	sealed, err := base64.RawStdEncoding.DecodeString(proxy.SealedURL)
	if err != nil {
		return ""
	}
	plaintext, err := secret.Open(nil, nil, sealed, []byte(proxy.ID))
	if err != nil {
		return ""
	}
	address, err := common.ParseProxyURLStrict(string(plaintext))
	if err != nil || address == nil {
		return ""
	}
	return address.String()
}
