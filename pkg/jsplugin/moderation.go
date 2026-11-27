package jsplugin

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"

	"github.com/MoeForge/moego/ojson"
	"github.com/MoeForge/moejs"
	"github.com/QuantumNous/new-api/common"
	"github.com/tidwall/gjson"
)

const (
	ModerationTextLimit       = 12000
	moderationJudgeHook       = "moderationJudge"
	maxModerationSampleImages = 1024
	maxModerationSampleBytes  = 32 << 20
)

const (
	moderationKeywordConfigLimit = 10000
	moderationModelConfigLimit   = 1000
	moderationListEntryRunes     = 200
)

func normalizeModerationInputConfig(fields map[string]any) {
	if keywords, ok := fields["auditKeywords"].(string); ok {
		fields["auditKeywords"] = normalizeModerationList(keywords, moderationKeywordConfigLimit)
	}
	if models, ok := fields["auditModelNames"].(string); ok {
		if fields["auditModelFilter"] == "all" {
			fields["auditModelNames"] = ""
		} else {
			fields["auditModelNames"] = normalizeModerationList(models, moderationModelConfigLimit)
		}
	}
}

func normalizeModerationList(lines string, limit int) string {
	entries := make([]string, 0, min(limit, 16))
	seen := make(map[string]struct{})
	for entry := range strings.SplitSeq(lines, "\n") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if len(entry) > moderationListEntryRunes {
			count := 0
			for offset := range entry {
				if count == moderationListEntryRunes {
					entry = entry[:offset]
					break
				}
				count++
			}
		}
		folded := strings.ToLower(entry)
		if _, duplicate := seen[folded]; duplicate {
			continue
		}
		seen[folded] = struct{}{}
		entries = append(entries, entry)
		if len(entries) >= limit {
			break
		}
	}
	clear(seen)
	canonical := entries[:0]
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		folded := strings.ToLower(entry)
		if _, duplicate := seen[folded]; duplicate {
			continue
		}
		seen[folded] = struct{}{}
		canonical = append(canonical, entry)
	}
	return strings.Join(canonical, "\n")
}

func ModerationModelInScope(mode, names, model string) bool {
	if mode != "include" && mode != "exclude" {
		return true
	}
	model = strings.ToLower(strings.TrimSpace(model))
	if model != "" {
		for name := range strings.SplitSeq(names, "\n") {
			if model == strings.ToLower(strings.TrimSpace(name)) {
				return mode == "include"
			}
		}
	}
	return mode == "exclude"
}

func (call *runtimeCall) moderationModelInScope(realm *moejs.Realm) (moejs.Value, error) {
	if call.engine.key != "content-moderation" || !call.engine.moderationInput || call.transform == nil || (call.hook != "ingress" && call.hook != ReplyHook) {
		return moejs.Undefined(), realm.TypeError("utils.moderationModelInScope is available only in content moderation ingress and reply")
	}
	scope := gjson.GetManyBytes(call.transform.Config, "auditModelFilter", "auditModelNames")
	return moejs.Bool(ModerationModelInScope(scope[0].Str, scope[1].Str, call.transform.Model)), nil
}

func systemOneModerationEnvelope(request *TransformRequest) ojson.Result {
	envelope := ojson.GetBytesNoCopy(request.Body, "@this")
	if request.Form {
		field := envelope.Get("request")
		if field.Type != ojson.String || !ojson.Valid(field.Str) {
			return ojson.Result{}
		}
		return ojson.Parse(field.Str)
	}
	return envelope
}

func systemOneModerationValues(ctx context.Context, envelope ojson.Result) iter.Seq[string] {
	return func(yield func(string) bool) {
		if !envelope.IsObject() {
			return
		}
		keepGoing := true
		visit := func(value ojson.Result) bool {
			keepGoing = appendSystemOneModerationValue(ctx, value, yield)
			return keepGoing
		}
		questions := envelope.Get("questions")
		if questions.IsObject() {
			questions.ForEach(func(id, question ojson.Result) bool {
				if !visit(id) {
					return false
				}
				if !question.IsObject() {
					return visit(question)
				}
				question.ForEach(func(field, value ojson.Result) bool {
					switch field.Str {
					case "type":
						return true
					case "instructions", "criteria":
						return visit(value)
					default:
						return visit(field) && visit(value)
					}
				})
				return keepGoing
			})
		} else {
			visit(questions)
		}
		if !keepGoing {
			return
		}
		envelope.ForEach(func(field, value ojson.Result) bool {
			switch field.Str {
			case "model", "stream", "questions", "state":
				return true
			default:
				return visit(field) && visit(value)
			}
		})
		if keepGoing {
			visit(envelope.Get("state"))
		}
	}
}

func systemOneModerationText(ctx context.Context, request *TransformRequest) (string, error) {
	var text strings.Builder
	for part := range systemOneModerationValues(ctx, systemOneModerationEnvelope(request)) {
		if text.Len() != 0 {
			text.WriteByte(' ')
		}
		text.WriteString(part)
	}
	return text.String(), ctx.Err()
}

func appendSystemOneModerationValue(ctx context.Context, value ojson.Result, yield func(string) bool) bool {
	if ctx.Err() != nil {
		return false
	}
	if value.Type == ojson.String && value.Str != "" {
		return yield(value.Str)
	} else if value.IsObject() || value.IsArray() {
		keepGoing := true
		value.ForEach(func(key, child ojson.Result) bool {
			keepGoing = appendSystemOneModerationValue(ctx, key, yield) && appendSystemOneModerationValue(ctx, child, yield)
			return keepGoing
		})
		return keepGoing
	}
	return true
}

type ModerationTextFingerprint struct {
	Prefix string
	Digest [sha256.Size]byte
}

func (c *runtimeCall) prepareModerationText(r *moejs.Realm, argument moejs.Value) (moejs.Value, error) {
	if c.engine.key != "content-moderation" || !c.engine.moderationInput || c.hook != "ingress" || c.transform == nil {
		return moejs.Undefined(), r.TypeError("utils.prepareModerationText is available only in content moderation ingress")
	}
	if !argument.IsString() {
		return moejs.Undefined(), r.TypeError("utils.prepareModerationText requires text")
	}
	if err := c.ctx.Err(); err != nil {
		return moejs.Undefined(), err
	}
	c.moderationTextFingerprint = nil
	text := argument.AsString().GoString()
	prefix := text
	if len(text) > ModerationTextLimit {
		count := 0
		for offset := range text {
			if count == ModerationTextLimit {
				prefix = strings.Clone(text[:offset])
				break
			}
			count++
		}
	}
	truncated := len(prefix) < len(text)
	if truncated {
		config := gjson.ParseBytes(c.transform.Config)
		if sample := config.Get("auditSampleRate"); !sample.Exists() || sample.Int() > 0 || config.Get("auditHashPrecheck").Bool() {
			digest, complete, err := c.transform.moderationRequest.moderationSemanticDigest(c.ctx, text)
			if err != nil {
				return moejs.Undefined(), err
			}
			if complete {
				c.moderationTextFingerprint = &ModerationTextFingerprint{Prefix: prefix, Digest: digest}
			}
		}
	}
	return r.FromGo(map[string]any{"text": prefix, "truncated": truncated})
}

type moderationMediaSource interface {
	ModerationImageDigest(ref string, limit int64) ([32]byte, int64, bool)
	FetchModerationBody(body string) (io.Reader, int64, error)
}

func (c *runtimeCall) moderationImageCandidates(images []string, complete, selectsImage bool) ([]string, [][32]byte) {
	if c.transform == nil || len(images) == 0 || len(images) > maxModerationSampleImages {
		return nil, nil
	}
	config := gjson.ParseBytes(c.transform.Config)
	rate := int64(100)
	if configured := config.Get("auditSampleRate"); configured.Exists() {
		rate = configured.Int()
	}
	needsSampling := rate > 0 && rate < 100
	needsHistory := complete && (rate > 0 || config.Get("auditHashPrecheck").Bool())
	if !needsSampling && !needsHistory && !selectsImage {
		return nil, nil
	}
	source, _ := c.mediaSource().(moderationMediaSource)
	digests := make([][32]byte, 0, len(images))
	seen := make(map[[32]byte]struct{}, len(images))
	var distinct []string
	if selectsImage {
		distinct = make([]string, 0, len(images))
	}
	remaining := int64(maxModerationSampleBytes)
	for _, image := range images {
		if c.ctx.Err() != nil {
			return nil, nil
		}
		var digest [32]byte
		var size int64
		switch {
		case strings.HasPrefix(image, "https://") || strings.HasPrefix(image, "http://"):
			size = int64(len(image))
			if size > remaining {
				return nil, nil
			}
			digest = sha256.Sum256([]byte(image))
		case source != nil:
			var ok bool
			digest, size, ok = source.ModerationImageDigest(image, remaining)
			if !ok {
				return nil, nil
			}
		default:
			return nil, nil
		}
		remaining -= size
		if _, exists := seen[digest]; !exists {
			digests = append(digests, digest)
			seen[digest] = struct{}{}
			if selectsImage {
				distinct = append(distinct, image)
			}
		}
	}
	if !needsSampling && !needsHistory {
		digests = nil
	}
	return distinct, digests
}

func (c *runtimeCall) prepareModerationImages(request *FetchRequest) {
	selected := gjson.Get(request.Body, `input.#(type="image_url").image_url.url`)
	selectsImage := len(request.moderationImages) > 1 && selected.Type == gjson.String && selected.Index > 0 &&
		slices.Contains(request.moderationImages, selected.Str)
	complete := !request.ModerationIncomplete || request.ModerationTextFingerprint != nil
	distinct, digests := c.moderationImageCandidates(request.moderationImages, complete, selectsImage)
	request.ModerationImageHashes = digests
	if len(distinct) == 0 || len(distinct) == len(request.moderationImages) {
		return
	}
	encoded, err := common.Marshal(distinct[rand.IntN(len(distinct))])
	if err != nil {
		return
	}
	if len(request.Body)-len(selected.Raw)+len(encoded) <= MaxFetchBodyBytes {
		request.Body = request.Body[:selected.Index] + string(encoded) + request.Body[selected.Index+len(selected.Raw):]
	}
}

func (c *runtimeCall) moderationImageHistory(r *moejs.Realm, argument moejs.Value) (moejs.Value, error) {
	if c.engine.key != "content-moderation" || !c.engine.moderationInput || c.hook != "ingress" || c.transform == nil {
		return moejs.Undefined(), fmt.Errorf("utils.moderationImageHistory is available only in content moderation ingress")
	}
	lookup := c.transform.ModerationImageHistory
	if lookup == nil || c.moderationHistoryRead || !gjson.GetBytes(c.transform.Config, "auditHashPrecheck").Bool() {
		return moejs.Bool(false), nil
	}
	if !argument.IsObject() || argument.AsObject().ClassName() != "Array" {
		return moejs.Undefined(), r.TypeError("utils.moderationImageHistory requires an array of strings")
	}
	array := argument.AsObject()
	count, err := r.LengthOfArrayLike(array)
	if err != nil {
		return moejs.Undefined(), err
	}
	if count == 0 || count > maxModerationSampleImages {
		return moejs.Bool(false), nil
	}
	images := make([]string, int(count))
	for index := range images {
		value, err := array.GetProp(r, r.KeyFromGoString(strconv.Itoa(index)))
		if err != nil {
			return moejs.Undefined(), err
		}
		if !value.IsString() {
			return moejs.Undefined(), r.TypeError("utils.moderationImageHistory requires an array of strings")
		}
		images[index] = value.AsString().GoString()
	}
	c.moderationHistoryRead = true
	var matched bool
	if err := c.offSlot(r, "utils.moderationImageHistory", func() {
		if _, hashes := c.moderationImageCandidates(images, true, false); len(hashes) > 0 {
			matched = lookup(c.ctx, hashes)
		}
	}); err != nil {
		return moejs.Undefined(), err
	}
	return moejs.Bool(matched), nil
}

func (p *LoadedPlugin) JudgeModeration(ctx context.Context, config json.RawMessage, body []byte) (TransformResult, error) {
	if !p.Engine.moderationInput {
		return TransformResult{}, fmt.Errorf("%s is not available", moderationJudgeHook)
	}
	result, effects, err := p.Engine.CallPathWithMemberJSON(WithFetcher(ctx, nil), 0, "effects", moderationJudgeHook, nil, RawJSON(config), RawJSON(body))
	if err != nil {
		return TransformResult{}, err
	}
	decision, invalid := decodeTransformResult(result, effects)
	if invalid != "" || len(decision.Effects) > 0 {
		return TransformResult{}, fmt.Errorf("invalid %s result", moderationJudgeHook)
	}
	return decision, nil
}
