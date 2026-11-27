package service

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/pkg/jsplugin"
)

const moderationProbeBatchSize = 8
const moderationProbeWorkers = 4

var moderationProbeSlot = make(chan struct{}, 1)
var ErrModerationProbeBusy = errors.New("moderation key probe already in progress")

type ModerationKeyProbeBatch struct {
	Engine        string                `json:"engine"`
	Keys          []ModerationKeyStatus `json:"keys"`
	NextAfterSlot int                   `json:"next_after_slot"`
}

func savedModerationProbeProfile(plugin *jsplugin.LoadedPlugin, raw json.RawMessage, engine string) (json.RawMessage, *moderationKeySet, error) {
	if plugin == nil || plugin.Meta.Key != "content-moderation" || !slices.Contains(plugin.Meta.RequiredCapabilities, jsplugin.CapabilityModerationAudit) ||
		(engine != "" && engine != "openai" && engine != "typesafe") {
		return nil, nil, errors.New("invalid saved moderation probe")
	}
	withoutKeys, err := ModerationConfigWithoutProviderKeys(raw)
	if err != nil {
		return nil, nil, errors.New("invalid saved moderation settings")
	}
	var profile map[string]json.RawMessage
	if err := common.Unmarshal(withoutKeys, &profile); err != nil || profile == nil {
		return nil, nil, errors.New("invalid saved moderation settings")
	}
	if engine != "" {
		profile["engine"] = json.RawMessage(`"` + engine + `"`)
	}
	effective, err := common.Marshal(profile)
	if err != nil {
		return nil, nil, errors.New("invalid saved moderation settings")
	}
	effective, err = plugin.ValidateConfig(effective)
	if err != nil {
		return nil, nil, errors.New("invalid saved moderation settings")
	}
	effective, err = PreserveModerationProviderKeys(effective, raw, false)
	if err != nil {
		return nil, nil, errors.New("invalid saved moderation settings")
	}
	set := moderationKeysForPlugin(plugin, effective)
	if set == nil {
		return nil, nil, errors.New("invalid saved moderation endpoint")
	}
	return effective, set, nil
}

func acquireSavedModerationProbe() (func(), error) {
	select {
	case moderationProbeSlot <- struct{}{}:
		return func() { <-moderationProbeSlot }, nil
	default:
		return nil, ErrModerationProbeBusy
	}
}

func prepareModerationProbe(ctx context.Context, plugin *jsplugin.LoadedPlugin, effective json.RawMessage, set *moderationKeySet, prompt string) (jsplugin.FetchRequest, error) {
	var profile map[string]json.RawMessage
	if err := common.Unmarshal(effective, &profile); err != nil {
		return jsplugin.FetchRequest{}, errors.New("invalid saved moderation settings")
	}
	for _, name := range []string{"apiKey", "apiKeys", "typeSafeApiKey", "typeSafeApiKeys", moderationProviderKeyBoxes, "promptGuardEndpoints"} {
		delete(profile, name)
	}
	profile["auditMode"], profile["auditErrorPolicy"] = json.RawMessage(`"enforce"`), json.RawMessage(`"skip"`)
	profile["auditKeywordMode"], profile["auditModelFilter"] = json.RawMessage(`"api_only"`), json.RawMessage(`"all"`)
	profile["auditSampleRate"] = json.RawMessage(`100`)
	probeConfig, err := common.Marshal(profile)
	if err != nil {
		return jsplugin.FetchRequest{}, errors.New("invalid saved moderation settings")
	}
	input, err := common.Marshal(map[string]any{"messages": []map[string]string{{"role": "user", "content": prompt}}})
	if err != nil {
		return jsplugin.FetchRequest{}, errors.New("unable to prepare a moderation probe")
	}
	var prepared jsplugin.FetchRequest
	var captured int
	capture := jsplugin.WithFetcher(ctx, func(_ context.Context, request jsplugin.FetchRequest) (jsplugin.FetchResponse, error) {
		captured++
		if set.matchesRequest(request) && request.BodyStream == nil && request.Body != "" {
			prepared = request
		}
		return jsplugin.FetchResponse{}, errors.New("moderation probe input prepared")
	})
	_, err = plugin.CallTransform(capture, jsplugin.TransformContext{Stage: "ingress", Format: "openai", Path: "/v1/chat/completions", Config: probeConfig},
		jsplugin.TransformRequest{Body: input})
	if err != nil || captured != 1 || prepared.Body == "" {
		return jsplugin.FetchRequest{}, errors.New("unable to prepare a moderation probe")
	}
	return prepared, nil
}

func ProbeSavedModerationKeys(ctx context.Context, plugin *jsplugin.LoadedPlugin, raw json.RawMessage, engine string, afterSlot int) (ModerationKeyProbeBatch, error) {
	if afterSlot < 0 {
		return ModerationKeyProbeBatch{}, errors.New("invalid saved moderation probe cursor")
	}
	effective, set, err := savedModerationProbeProfile(plugin, raw, engine)
	if err != nil {
		return ModerationKeyProbeBatch{}, err
	}
	result := ModerationKeyProbeBatch{Engine: set.engine, Keys: []ModerationKeyStatus{}}
	if afterSlot >= len(set.keys) || set.keys[0] == "" {
		return result, nil
	}
	release, err := acquireSavedModerationProbe()
	if err != nil {
		return ModerationKeyProbeBatch{}, err
	}
	defer release()
	prepared, err := prepareModerationProbe(ctx, plugin, effective, set, "hello")
	if err != nil {
		return ModerationKeyProbeBatch{}, err
	}
	send := requestPluginFetchTransport(plugin, effective, set.proxy)
	end := min(afterSlot+moderationProbeBatchSize, len(set.keys))
	result.Keys = make([]ModerationKeyStatus, end-afterSlot)
	for start := afterSlot; start < end; start += moderationProbeWorkers {
		var workers sync.WaitGroup
		for index := start; index < min(start+moderationProbeWorkers, end); index++ {
			workers.Go(func() {
				if ctx.Err() != nil {
					return
				}
				started := time.Now()
				response, outcome := set.attempt(ctx, send, prepared, index, started)
				if ctx.Err() == nil {
					result.Keys[index-afterSlot] = liveModerationKeyPools.record(set, nil, index, started, response.Status, outcome, moderationAttemptProbe)
				}
			})
		}
		workers.Wait()
		if err := ctx.Err(); err != nil {
			return ModerationKeyProbeBatch{}, err
		}
	}
	if end < len(set.keys) {
		result.NextAfterSlot = end
	}
	return result, nil
}
