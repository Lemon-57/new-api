package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/pkg/jsplugin"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
	"github.com/tidwall/gjson"
)

const moderationSampleImageBytes = 8 << 20
const moderationSampleImageURLBytes = 12 << 20
const MaxModerationSampleBodyBytes = moderationSampleImageURLBytes + (256 << 10)

var ErrModerationSampleInput = errors.New("invalid moderation sample input")

type ModerationSample struct {
	Prompt string   `json:"prompt"`
	Images []string `json:"images"`
}

type ModerationSampleAudit struct {
	Flagged           bool               `json:"flagged"`
	ActualEngineModel string             `json:"actual_engine_model,omitempty"`
	HighestCategory   string             `json:"highest_category,omitempty"`
	HighestScore      float64            `json:"highest_score"`
	CompositeScore    float64            `json:"composite_score"`
	CategoryScores    map[string]float64 `json:"category_scores"`
	Thresholds        map[string]float64 `json:"thresholds"`
	MatchedCategories []string           `json:"matched_categories"`
}

type ModerationSampleResult struct {
	Engine         string                 `json:"engine"`
	RulesVersion   string                 `json:"rules_version,omitempty"`
	Status         string                 `json:"status"`
	Key            *ModerationKeyStatus   `json:"key,omitempty"`
	Keys           []ModerationKeyStatus  `json:"keys,omitempty"`
	Audit          *ModerationSampleAudit `json:"audit_result,omitempty"`
	ImageCount     int                    `json:"image_count"`
	SkippedImages  int                    `json:"skipped_images"`
	InputTruncated bool                   `json:"input_truncated"`
}

type moderationSampleKeySource uint8

const (
	moderationSampleSaved moderationSampleKeySource = iota
	moderationSampleDraft
	moderationSampleTemporaryKeys
)

func RunSavedModerationSample(ctx context.Context, plugin *jsplugin.LoadedPlugin, raw json.RawMessage, engine string, sample ModerationSample) (ModerationSampleResult, error) {
	effective, set, err := savedModerationProbeProfile(plugin, raw, engine)
	if err != nil {
		return ModerationSampleResult{}, err
	}
	return runModerationSample(ctx, plugin, effective, set, moderationSampleSaved, sample)
}

func RunDraftModerationSample(ctx context.Context, plugin *jsplugin.LoadedPlugin, draft, saved json.RawMessage, engine string, sample ModerationSample) (ModerationSampleResult, error) {
	if plugin == nil || plugin.Meta.Key != "content-moderation" || !slices.Contains(plugin.Meta.RequiredCapabilities, jsplugin.CapabilityModerationInput) {
		return ModerationSampleResult{}, errors.New("moderation sample verdicts unavailable")
	}
	if HasManagedModerationKeys(draft) {
		return ModerationSampleResult{}, ErrModerationSampleInput
	}
	effective, err := plugin.ValidateConfig(draft)
	if err != nil {
		return ModerationSampleResult{}, ErrModerationSampleInput
	}
	parsed := gjson.ParseBytes(effective)
	if engine == "" {
		engine = parsed.Get("engine").Str
	} else if engine != parsed.Get("engine").Str {
		return ModerationSampleResult{}, ErrModerationSampleInput
	}
	source := moderationSampleDraft
	if keys := legacyModerationKeys(parsed, moderationFields(engine)); len(keys) != 0 {
		if len(keys) > maxModerationProviderKeys || slices.ContainsFunc(keys, func(key string) bool { return !validNewModerationProviderKey(key) }) {
			return ModerationSampleResult{}, ErrModerationSampleInput
		}
		source = moderationSampleTemporaryKeys
	}
	proxies := make([]model.ModerationProxy, 0, 2)
	for _, reference := range ModerationProxyReferences(effective) {
		if proxy, found := model.ActiveModerationProxy(reference); found {
			proxies = append(proxies, proxy)
		}
	}
	effective, err = BindSavedModerationProxies(effective, proxies)
	if err != nil {
		return ModerationSampleResult{}, ErrModerationSampleInput
	}
	effective, err = PreserveModerationProviderKeys(effective, saved, true)
	if err != nil {
		return ModerationSampleResult{}, ErrModerationSampleInput
	}
	set := moderationKeysForPlugin(plugin, effective)
	if set == nil {
		return ModerationSampleResult{}, ErrModerationSampleInput
	}
	if set.legacyAnonymous {
		set.keys = nil
	}
	return runModerationSample(ctx, plugin, effective, set, source, sample)
}

func runModerationSample(ctx context.Context, plugin *jsplugin.LoadedPlugin, effective json.RawMessage, set *moderationKeySet, source moderationSampleKeySource, sample ModerationSample) (ModerationSampleResult, error) {
	if !slices.Contains(plugin.Meta.RequiredCapabilities, jsplugin.CapabilityModerationInput) {
		return ModerationSampleResult{}, errors.New("moderation sample verdicts unavailable")
	}
	var image string
	for _, candidate := range sample.Images {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}
		if image != "" || !validModerationSampleImage(candidate) {
			return ModerationSampleResult{}, ErrModerationSampleInput
		}
		image = candidate
	}
	prompt := strings.Join(strings.Fields(sample.Prompt), " ")
	checkImage := image != "" && set.engine == "openai"
	result := ModerationSampleResult{Engine: set.engine, Status: "no_usable_key", InputTruncated: utf8.RuneCountInString(prompt) > moderationAuditTextLimit}
	if image != "" {
		result.ImageCount = 1
		if !checkImage {
			result.SkippedImages = 1
		}
	}
	if prompt == "" && !checkImage {
		if set.engine == "typesafe" && result.SkippedImages > 0 {
			result.Status = typeSafeNoAuditableText
			return result, nil
		}
		return ModerationSampleResult{}, ErrModerationSampleInput
	}
	if len(set.keys) == 0 || set.keys[0] == "" {
		return result, nil
	}
	release, err := acquireSavedModerationProbe()
	if err != nil {
		return ModerationSampleResult{}, err
	}
	defer release()
	if result.InputTruncated {
		prompt = auditClip(prompt, moderationAuditTextLimit)
	}
	templatePrompt := prompt
	if templatePrompt == "" {
		templatePrompt = "hello"
	}
	prepared, err := prepareModerationProbe(ctx, plugin, effective, set, templatePrompt)
	if err != nil {
		return ModerationSampleResult{}, err
	}
	if checkImage {
		var payload map[string]json.RawMessage
		if err := common.UnmarshalJsonStr(prepared.Body, &payload); err != nil || payload == nil {
			return ModerationSampleResult{}, errors.New("invalid moderation sample template")
		}
		input := make([]map[string]any, 0, 2)
		if prompt != "" {
			input = append(input, map[string]any{"type": "text", "text": prompt})
		}
		input = append(input, map[string]any{"type": "image_url", "image_url": map[string]string{"url": image}})
		payload["input"], err = common.Marshal(input)
		if err != nil {
			return ModerationSampleResult{}, errors.New("unable to encode moderation sample input")
		}
		body, err := common.Marshal(payload)
		if err != nil {
			return ModerationSampleResult{}, errors.New("unable to encode moderation sample request")
		}
		prepared.Body = string(body)
	}
	if err := ctx.Err(); err != nil {
		return ModerationSampleResult{}, err
	}
	var slots []int
	now := time.Now()
	switch source {
	case moderationSampleSaved:
		index, pool := liveModerationKeyPools.beginAttempt(set, now, moderationAttemptProbe)
		if pool == nil {
			result.Keys = liveModerationKeyPools.keyStatuses(set, false)
			return result, nil
		}
		slots = []int{index}
	case moderationSampleDraft:
		keys := liveModerationKeyPools.keyStatuses(set, false)
		index := slices.IndexFunc(keys, func(key ModerationKeyStatus) bool { return !key.RetryAt.After(now) })
		if index < 0 {
			result.Keys = keys
			return result, nil
		}
		slots = []int{index}
	case moderationSampleTemporaryKeys:
		slots = make([]int, len(set.keys))
		for index := range slots {
			slots[index] = index
		}
	}
	if set.engine == "typesafe" {
		result.RulesVersion = typeSafeRulesVersionOf(gjson.Get(prepared.Body, "questions"))
	}
	send := requestPluginFetchTransport(plugin, effective, set.proxy)
	probeCtx := ctx
	if source != moderationSampleSaved {
		budget, cancel := context.WithTimeout(ctx, set.budget)
		defer cancel()
		probeCtx = budget
	}
	for _, index := range slots {
		key := ModerationKeyStatus{Slot: index + 1, Result: "not_checked"}
		if probeCtx.Err() == nil {
			started := time.Now()
			response, outcome := set.attempt(probeCtx, send, prepared, index, started)
			var audit *ModerationSampleAudit
			if outcome == "ok" && ctx.Err() == nil {
				audit, err = moderationSampleVerdict(ctx, plugin, effective, set, response.Body)
				if err != nil {
					outcome = "invalid_response"
				}
			}
			if err := ctx.Err(); err != nil {
				return ModerationSampleResult{}, err
			}
			if source == moderationSampleSaved {
				key = liveModerationKeyPools.record(set, nil, index, started, response.Status, outcome, moderationAttemptProbe)
			} else {
				key.Result, key.StatusCode = outcome, response.Status
				key.CheckedAt = time.Now()
				key.LatencyMS = new(key.CheckedAt.Sub(started).Milliseconds())
			}
			if result.Key == nil || (result.Audit == nil && audit != nil) {
				result.Key, result.Status, result.Audit = &key, outcome, audit
			}
		}
		if len(slots) > 1 {
			result.Keys = append(result.Keys, key)
		}
	}
	if err := ctx.Err(); err != nil {
		return ModerationSampleResult{}, err
	}
	return result, nil
}

func validModerationSampleImage(image string) bool {
	if len(image) > moderationSampleImageURLBytes {
		return false
	}
	header, payload, found := strings.Cut(image, ",")
	if !found || !strings.HasPrefix(header, "data:image/") || !strings.HasSuffix(header, ";base64") {
		return false
	}
	decoded := base64.NewDecoder(base64.StdEncoding, strings.NewReader(payload))
	size, err := io.Copy(io.Discard, io.LimitReader(decoded, moderationSampleImageBytes+1))
	return err == nil && size > 0 && size <= moderationSampleImageBytes
}

func moderationSampleVerdict(ctx context.Context, plugin *jsplugin.LoadedPlugin, effective json.RawMessage, set *moderationKeySet, body []byte) (*ModerationSampleAudit, error) {
	decision, err := plugin.JudgeModeration(ctx, effective, body)
	if err != nil || (decision.Action != "continue" && decision.Code != "moderation.flagged") {
		return nil, errors.New("unable to judge moderation sample response")
	}
	audit := ModerationAudit{event: model.ContentModerationAudit{Engine: set.engine}, sampleByText: true,
		options: moderationAuditOptions{OpenAIScorePolicy: gjson.GetBytes(effective, "openAIScorePolicy").Str}}
	audit.ConfigureCapture(plugin, &request_plugin_setting.Instance{Config: effective})
	audit.captureScores(body)
	actualModel := gjson.GetBytes(body, "model").Str
	for _, key := range set.keys {
		if key != "" && strings.Contains(actualModel, key) {
			actualModel = "[redacted]"
			break
		}
	}
	result := &ModerationSampleAudit{Flagged: decision.Action == "reject", ActualEngineModel: redactAuditLabel(actualModel, 128),
		CategoryScores: audit.scores, Thresholds: audit.thresholds, MatchedCategories: []string{}}
	result.MatchedCategories = append(result.MatchedCategories, matchedModerationCategories(audit.categories, decision.Findings)...)
	result.HighestCategory, result.HighestScore = model.HighestModerationScore(result.CategoryScores)
	result.CompositeScore = result.HighestScore
	return result, nil
}
