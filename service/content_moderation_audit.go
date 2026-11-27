package service

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/logger"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/pkg/jsplugin"
	"github.com/QuantumNous/new-api/setting/request_plugin_setting"
	"github.com/tidwall/gjson"
)

const ModerationObservationMaxBytes = 256 << 10
const ModerationObservationMaxRetainedBytes = maxModerationLargePayloadBytes

const (
	moderationAuditCategoryLimit = 13
	moderationAuditTextLimit     = jsplugin.ModerationTextLimit
)

type moderationAuditOptions struct {
	Engine             string `json:"engine"`
	Model              string `json:"model"`
	TypeSafeModel      string `json:"typeSafeModel"`
	OpenAIScorePolicy  string `json:"openAIScorePolicy"`
	Mode               string `json:"auditMode"`
	KeywordMode        string `json:"auditKeywordMode"`
	Sample             *int   `json:"auditSampleRate"`
	Workers            int    `json:"auditWorkers"`
	QueueLimit         int    `json:"auditQueueLimit"`
	RecordPass         bool   `json:"auditRecordNonHits"`
	KeepExcerpt        bool   `json:"auditStoreExcerpt"`
	HashPrecheck       bool   `json:"auditHashPrecheck"`
	CyberPolicy        *bool  `json:"auditCyberPolicy"`
	CyberPolicyEmail   *bool  `json:"auditCyberPolicyEmail"`
	ExcludeCyberPolicy bool   `json:"auditCyberPolicyExcludeFromBanCount"`
	HitDays            int    `json:"auditHitRetentionDays"`
	NonHitDays         int    `json:"auditNonHitRetentionDays"`
	OnlyRecord         []struct {
		UserID int `json:"userId"`
	} `json:"auditOnlyRecordUsers"`
	NotifyHit  bool                   `json:"auditEmailOnHit"`
	NotifyBan  bool                   `json:"auditEmailOnBan"`
	HitEmail   moderationMailTemplate `json:"auditHitEmailTemplate"`
	BanEmail   moderationMailTemplate `json:"auditBanEmailTemplate"`
	CyberEmail moderationMailTemplate `json:"auditCyberPolicyEmailTemplate"`
	moderationSuspensionConfig
}

func (options moderationAuditOptions) retainedBytes() int {
	return len(options.Engine) + len(options.Model) + len(options.TypeSafeModel) + len(options.Mode) + len(options.KeywordMode) + len(options.OpenAIScorePolicy) +
		len(options.OnlyRecord)*(strconv.IntSize/8) + len(options.HitEmail.Subject) + len(options.HitEmail.Body) +
		len(options.BanEmail.Subject) + len(options.BanEmail.Body) + len(options.CyberEmail.Subject) + len(options.CyberEmail.Body)
}

type ModerationAudit struct {
	options                moderationAuditOptions
	event                  model.ContentModerationAudit
	categories             map[string]bool
	thresholds             map[string]float64
	scores                 map[string]float64
	legacyPolicyKey        string
	keywordExcerpt         string
	keywordOnlyMiss        bool
	upstreamMessage        string
	observed               bool
	sampled                bool
	sampleByText           bool
	firstOpenAIResult      bool
	sampleSkipped          bool
	stage                  string
	fetchCount             int
	historyInputHash       string
	truncatedPrefixHistory bool
	settingsHash           [32]byte
	riskControl            context.Context
	eventScope             string
	judge                  *jsplugin.LoadedPlugin
	config                 json.RawMessage
	observation            *moderationObservationAdmission
	observationFetcher     jsplugin.Fetcher
	observationAddress     string
	observationWorker      bool
	observationHandled     bool
	fetchFailure           ModerationFailureSample
	guardAdmission         *promptGuardAdmission
}

type ModerationAuditRequest struct {
	Stage                  string
	Model                  string
	UserID                 int
	UserEmail              string
	Token                  *jsplugin.TransformToken
	Group                  string
	ChannelID              int
	Endpoint               string
	Provider               string
	siteLogOnlyAtAdmission *bool
}

type moderationEventScopeKey struct{}
type moderationRiskControlKey struct{}

func WithModerationEventScope(ctx context.Context, scope string) context.Context {
	return context.WithValue(ctx, moderationEventScopeKey{}, scope)
}

func WithModerationRiskControl(ctx, riskControl context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(context.WithValue(ctx, moderationRiskControlKey{}, riskControl))
	if riskControl.Err() != nil {
		cancel()
	}
	stop := context.AfterFunc(riskControl, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

func moderationRiskControlFor(ctx context.Context) context.Context {
	if riskControl, ok := ctx.Value(moderationRiskControlKey{}).(context.Context); ok {
		return riskControl
	}
	return model.ActiveModerationRiskControl()
}

func moderationCheckPaused(ctx context.Context) bool {
	riskControl, ok := ctx.Value(moderationRiskControlKey{}).(context.Context)
	return ok && riskControl.Err() != nil
}

func (request ModerationAuditRequest) CaptureSiteLogOnly() ModerationAuditRequest {
	if request.siteLogOnlyAtAdmission == nil {
		request.siteLogOnlyAtAdmission = new(model.ModerationLogOnlyUser(request.UserID))
	}
	return request
}

func (request ModerationAuditRequest) SiteLogOnly() bool {
	if request.siteLogOnlyAtAdmission != nil {
		return *request.siteLogOnlyAtAdmission
	}
	return model.ModerationLogOnlyUser(request.UserID)
}

func NewModerationAudit(ctx context.Context, plugin *jsplugin.LoadedPlugin, instance *request_plugin_setting.Instance, request ModerationAuditRequest) *ModerationAudit {
	return newModerationAudit(ctx, plugin, instance, request, request.SiteLogOnly())
}

func newModerationAudit(ctx context.Context, plugin *jsplugin.LoadedPlugin, instance *request_plugin_setting.Instance, request ModerationAuditRequest, siteLogOnly bool) *ModerationAudit {
	stage := request.Stage
	if (stage != "ingress" && stage != jsplugin.ReplyHook) || instance.Plugin != "content-moderation" ||
		!slices.Contains(plugin.Meta.RequiredCapabilities, jsplugin.CapabilityModerationAudit) {
		return nil
	}
	audit := newModerationAuditEvent(ctx, instance, request, siteLogOnly)
	if audit == nil {
		return nil
	}
	sample := 100
	if audit.options.Sample != nil {
		sample = min(100, max(0, *audit.options.Sample))
	}
	requestID, _ := ctx.Value(common.RequestIdKey).(string)
	candidate := sha256.Sum256([]byte(requestID + "\x00" + instance.ID))
	audit.sampled = uint64(sample) > binary.BigEndian.Uint64(candidate[:8])%100
	audit.sampleByText = stage == "ingress" && slices.Contains(plugin.Meta.ConfigSchema.KeywordFields(), "auditKeywords")
	if stage == "ingress" && slices.Contains(plugin.Meta.RequiredCapabilities, jsplugin.CapabilityModerationInput) {
		audit.judge = plugin
		audit.config = instance.Config
		audit.sampleByText = true
	}
	audit.event.Engine, audit.event.EngineModel = "openai", auditClip(audit.options.Model, 128)
	if audit.options.Engine == "typesafe" {
		audit.event.Engine, audit.event.EngineModel = "typesafe", auditClip(audit.options.TypeSafeModel, 128)
	}
	if audit.observed && len(request.Group)+len(request.Model) <= maxModerationObservationScopeBytes {
		audit.observation = &moderationObservationAdmission{plugin: plugin, config: instance.Config, group: strings.Clone(request.Group),
			model: strings.Clone(request.Model), channelID: request.ChannelID}
	}
	return audit
}

func newModerationAuditEvent(ctx context.Context, instance *request_plugin_setting.Instance, request ModerationAuditRequest, siteLogOnly bool) *ModerationAudit {
	if request.UserID <= 0 || ctx.Value(isolatedModerationPoolsKey{}) != nil {
		return nil
	}
	riskControl := moderationRiskControlFor(ctx)
	requestID, _ := ctx.Value(common.RequestIdKey).(string)
	if requestID == "" || riskControl.Err() != nil {
		return nil
	}
	audit := &ModerationAudit{
		event: model.ContentModerationAudit{RequestID: auditClip(requestID, 128), UserID: request.UserID, InstanceID: auditClip(instance.ID, 128),
			InstanceName: auditClip(instance.Name, 128), Model: auditClip(request.Model, 128), Stage: request.Stage, Mode: "enforce", CreatedAt: time.Now().Unix(),
			ContentModerationAuditMetadata: model.ContentModerationAuditMetadata{GroupName: auditClip(request.Group, 64), Endpoint: auditClip(request.Endpoint, 192), Provider: redactAuditLabel(request.Provider, 64)}},
		stage: request.Stage, riskControl: riskControl,
	}
	if email := strings.TrimSpace(request.UserEmail); len(email) <= 254 && !strings.ContainsFunc(email, unicode.IsControl) {
		audit.event.UserEmail = strings.Clone(email)
	}
	if request.Token != nil && request.Token.ID > 0 {
		audit.event.APIKeyID = request.Token.ID
		audit.event.APIKeyName = redactAuditLabel(request.Token.Name, 128)
	}
	if len(instance.Config) > 0 && common.Unmarshal(instance.Config, &audit.options) != nil {
		return nil
	}
	if request.Stage == ModerationUpstreamStage {
		audit.settingsHash = cyberPolicyExecutionFingerprint(*instance)
	} else {
		audit.settingsHash = instance.ExecutionFingerprint()
	}
	audit.eventScope, _ = ctx.Value(moderationEventScopeKey{}).(string)
	audit.observed = audit.options.Mode == "observe"
	if audit.observed {
		audit.event.Mode = "observe"
	}
	if siteLogOnly {
		audit.event.Mode = "only_record"
	}
	for _, user := range audit.options.OnlyRecord {
		if user.UserID == request.UserID {
			audit.observed = true
			audit.event.Mode = "only_record"
			break
		}
	}
	return audit
}

func (audit *ModerationAudit) CaptureKeyword(keyword, text string) {
	if keyword == "" {
		audit.keywordOnlyMiss = audit.options.KeywordMode == "keyword_only"
		return
	}
	if audit.event.MatchedKeyword == "" {
		audit.event.MatchedKeyword = redactAuditExcerpt(keyword)
		if audit.options.KeepExcerpt {
			audit.keywordExcerpt = redactAuditExcerpt(auditClip(text, moderationAuditTextLimit))
		}
	}
}

func (audit *ModerationAudit) Sampled() bool { return audit.sampleByText || audit.sampled }

func (audit *ModerationAudit) SamplingSkipped() bool { return audit.sampleSkipped }

func (audit *ModerationAudit) Observes() bool { return audit.observed }

func (audit *ModerationAudit) LogOnly() bool { return audit.event.Mode == "only_record" }

func (audit *ModerationAudit) PreparesObservation() bool {
	return audit.observed && audit.judge != nil && !audit.observationWorker
}

func (audit *ModerationAudit) UseObservationWorker() { audit.observationWorker = true }

func (audit *ModerationAudit) EnqueueSelectedDocumentInput(size int, prepare func() func(context.Context, *request_plugin_setting.Instance)) bool {
	if audit.observation != nil {
		admission := *audit.observation
		admission.selectionFixed = true
		audit.observation = &admission
	}
	audit.UseObservationWorker()
	return audit.EnqueueRetainedInput(size, prepare)
}

func (audit *ModerationAudit) paused() bool {
	return audit.riskControl != nil && audit.riskControl.Err() != nil
}

func (audit *ModerationAudit) HistoryMatch() (category, inputHash string) {
	return audit.event.Category, audit.historyInputHash
}

func (audit *ModerationAudit) Enqueue(size int, run func(context.Context, *request_plugin_setting.Instance)) bool {
	if size > ModerationObservationMaxBytes {
		audit.Skip("oversize")
		return false
	}
	return audit.EnqueueRetainedInput(size, func() func(context.Context, *request_plugin_setting.Instance) { return run })
}

func (audit *ModerationAudit) EnqueueRetainedInput(size int, prepare func() func(context.Context, *request_plugin_setting.Instance)) bool {
	if audit.paused() {
		return false
	}
	if audit.observation == nil || size < 0 || size > maxModerationLargePayloadBytes {
		audit.Skip("oversize")
		return false
	}
	admission := *audit.observation
	if !admission.prepared {
		if sample := audit.options.Sample; sample != nil && *sample <= 0 && admission.usesModerationInput() &&
			!admission.defersHistory(audit.stage, audit.LogOnly(), audit.options.HashPrecheck) {
			return false
		}
		if !audit.admitObservation(&admission, moderationKeys(admission.config)) {
			return false
		}
		audit.observation = &admission
	}
	queueBytes := size
	var release func()
	defer func() {
		if release != nil {
			release()
		}
	}()
	if size > ModerationObservationMaxBytes {
		budget := moderationLargePayloadBudget
		if !budget.TryAcquire(int64(size)) {
			moderationObservations.recordDrop()
			audit.Skip("queue_full")
			return false
		}
		release = func() { budget.Release(int64(size)) }
		queueBytes = 0
	}
	run := prepare()
	if run == nil {
		return false
	}
	ownedRelease := release
	release = nil
	return audit.enqueueObservation(queueBytes, ownedRelease, run)
}

func (audit *ModerationAudit) enqueueObservation(size int, release func(), run func(context.Context, *request_plugin_setting.Instance)) bool {
	admission := audit.observation
	retainedBytes := size + len(admission.group) + len(admission.model) + audit.options.retainedBytes()
	accepted := enqueueContentModerationWork(audit.event.InstanceID, audit.options, retainedBytes, func(ctx context.Context, queueDelayMS int64) {
		if release != nil {
			defer release()
		}
		if audit.paused() {
			return
		}
		audit.event.QueueDelayMS = new(queueDelayMS)
		if audit.riskControl != nil {
			var stop func()
			ctx, stop = WithModerationRiskControl(ctx, audit.riskControl)
			defer stop()
		}
		if ctx.Err() != nil {
			return
		}
		instance := audit.activateObservation(ctx, admission.destination)
		if instance == nil {
			audit.event.InputExcerpt = ""
			audit.skip(ctx, moderationObservationSettingsChanged)
			return
		}
		run(ctx, instance)
	})
	if !accepted {
		if release != nil {
			release()
		}
		audit.Skip("queue_full")
	}
	return accepted
}

func (audit *ModerationAudit) Skip(reason string) {
	audit.skip(context.Background(), reason)
}

func (audit *ModerationAudit) skip(ctx context.Context, reason string) {
	if audit.event.Engine != PromptGuardEngine && reason == "oversize" && audit.observed {
		moderationObservations.recordDrop()
	}
	audit.event.Decision, audit.event.FailureClass = model.ModerationAuditSkipped, reason
	audit.event.RiskHash = ""
	audit.store(ctx)
}

func (audit *ModerationAudit) admitObservation(admission *moderationObservationAdmission, keys *moderationKeySet) bool {
	admission.destination = moderationObservationDestination(keys, admission.config)
	if !admission.usesModerationInput() || admission.defersHistory(audit.stage, audit.LogOnly(), audit.options.HashPrecheck) {
		return true
	}
	class := ""
	switch {
	case admission.destination == ([sha256.Size]byte{}):
		class = "configuration_error"
	case len(keys.keys) == 0:
		class = "no_usable_key"
	}
	if class == "" {
		return true
	}
	if !audit.paused() {
		recordModerationFailure(ModerationFailureSample{InstanceID: audit.event.InstanceID, Stage: audit.stage, Engine: audit.event.Engine, Class: class})
		audit.event.InputExcerpt = ""
		audit.Skip(class)
	}
	return false
}

func (audit *ModerationAudit) ConfigureCapture(plugin *jsplugin.LoadedPlugin, instance *request_plugin_setting.Instance) {
	if audit.categories != nil {
		return
	}
	config := gjson.ParseBytes(instance.Config)
	schema := gjson.ParseBytes(plugin.Meta.ConfigSchemaJSON())
	audit.firstOpenAIResult = moderationUsesFirstOpenAIResult(plugin, config.Get("openAIScorePolicy").Str)
	audit.categories = make(map[string]bool, moderationAuditCategoryLimit)
	audit.thresholds = make(map[string]float64, moderationAuditCategoryLimit)
	audit.scores = make(map[string]float64, moderationAuditCategoryLimit)
	selectedField, thresholdField, modelField := "categories", "openAIThresholds", "model"
	addressField, baseField, path, proxyRefField := "url", "baseUrl", moderationOpenAIPath, "openAIProxyId"
	if audit.event.Engine == "typesafe" {
		selectedField, thresholdField, modelField = "typeSafeCategories", "typeSafeThresholds", "typeSafeModel"
		addressField, baseField, path, proxyRefField = "typeSafeUrl", "typeSafeBaseUrl", moderationTypeSafePath, "typeSafeProxyId"
	}
	for _, category := range schema.Get("properties." + selectedField + ".items.enum").Array() {
		audit.categories[category.Str] = true
	}
	var selected []string
	for _, category := range config.Get(selectedField).Array() {
		selected = append(selected, category.Str)
	}
	if audit.event.Engine == "typesafe" || config.Get("openAIScorePolicy").Str != "provider_flags" {
		for _, row := range schema.Get("properties." + thresholdField + ".examples.0").Array() {
			category := row.Get("category").Str
			if len(selected) == 0 || slices.Contains(selected, category) {
				audit.thresholds[category] = row.Get("threshold").Float()
			}
		}
	}
	for _, row := range config.Get(thresholdField).Array() {
		category := row.Get("category").Str
		if audit.categories[category] && (len(selected) == 0 || slices.Contains(selected, category)) {
			audit.thresholds[category] = row.Get("threshold").Float()
		}
	}
	if audit.stage == "ingress" && audit.options.HashPrecheck {
		_, endpoint := moderationDestination(config.Get(addressField).Str, config.Get(baseField).Str, path)
		parts := []any{instance.ID, audit.event.Engine, plugin.Meta.Version, endpoint,
			config.Get(modelField).Str, config.Get("scope").Str, config.Get("images").Raw, audit.options.OpenAIScorePolicy,
			config.Get("auditHashGeneration").Int(), selected, audit.thresholds}
		if reference := config.Get(proxyRefField).Str; reference != "" {
			proxy, _ := model.ActiveModerationProxy(reference)
			parts = append(parts, reference, proxy.SealedURL)
		}
		material, _ := common.Marshal(parts)
		audit.legacyPolicyKey = string(material)
	}
}

func (audit *ModerationAudit) Fetcher(fetch jsplugin.Fetcher) jsplugin.Fetcher {
	if audit.observationFetcher != nil {
		fetch = audit.observationFetcher
	}
	return func(ctx context.Context, req jsplugin.FetchRequest) (jsplugin.FetchResponse, error) {
		if audit.paused() {
			return jsplugin.FetchResponse{}, context.Canceled
		}
		if audit.observationHandled {
			return jsplugin.FetchResponse{}, errors.New("moderation dispatched in background")
		}
		payload := gjson.Parse(req.Body)
		input := payload.Get("input")
		if audit.event.Engine == "typesafe" {
			input = payload.Get("state")
		}
		textParts, textOnly := moderationText(input)
		text := strings.Join(textParts, "\n")
		audit.event.InputExcerpt = ""
		audit.event.RiskHash = ""
		alreadyIncomplete := audit.event.CoverageIncomplete
		audit.event.CoverageIncomplete = audit.event.CoverageIncomplete || req.ModerationIncomplete
		fullText := textOnly && !req.ModerationHasImages && len(textParts) > 0 && req.BodyStream == nil
		fullImageSet := audit.judge != nil && req.ModerationHasImages && len(req.ModerationImageHashes) > 0 && (!textOnly || text != "")
		var legacyFullTextDigest *[sha256.Size]byte
		if proof := req.ModerationTextFingerprint; !alreadyIncomplete && audit.judge != nil && proof != nil && req.ModerationIncomplete && len(textParts) == 1 && proof.Prefix == text && (fullText || fullImageSet) {
			legacyFullTextDigest = &proof.Digest
		}
		audit.truncatedPrefixHistory = legacyFullTextDigest != nil
		if audit.stage == "ingress" && (!audit.LogOnly() || audit.options.HashPrecheck) && (!audit.event.CoverageIncomplete || audit.truncatedPrefixHistory) && (fullText || fullImageSet) &&
			(!audit.sampleByText || audit.judge != nil || utf8.RuneCountInString(text) < moderationAuditTextLimit) &&
			audit.checkRiskHistory(ctx, input.Raw, text, req.ModerationImageHashes, legacyFullTextDigest, true) {
			return jsplugin.FetchResponse{}, errors.New("known moderation match")
		}
		if audit.sampleByText && audit.options.Sample != nil && *audit.options.Sample < 100 {
			sampled := audit.sampled
			if audit.judge != nil {
				sampled = sampleModerationInput(*audit.options.Sample, text, req)
			} else if textOnly && req.BodyStream == nil {
				sampleKey := sha256.Sum256([]byte("text:" + text))
				sampled = int(binary.BigEndian.Uint16(sampleKey[:2])%100) < *audit.options.Sample
			}
			if !sampled {
				audit.sampleSkipped = true
				return jsplugin.FetchResponse{}, errors.New("moderation not sampled")
			}
		}
		if audit.event.Engine == "typesafe" {
			audit.event.RulesVersion = typeSafeRulesVersionOf(payload.Get("questions"))
			if req.ModerationHasImages {
				audit.event.SkippedImages = new(1)
			} else if audit.stage == jsplugin.ReplyHook || audit.judge != nil {
				audit.event.SkippedImages = new(0)
			}
		}
		audit.fetchCount++
		if audit.options.KeepExcerpt && text != "" {
			audit.event.InputExcerpt = redactAuditExcerpt(text)
		}
		if audit.PreparesObservation() {
			snapshot := *audit
			snapshot.observationWorker = true
			audit.observationHandled = true
			snapshot.enqueuePreparedInput(ctx, req)
			return jsplugin.FetchResponse{}, errors.New("moderation dispatched in background")
		}
		return audit.fetchAndCapture(ctx, req, fetch)
	}
}

func (audit *ModerationAudit) LimitInputCoverage() {
	audit.event.CoverageIncomplete = true
}

func (audit *ModerationAudit) CheckImageHistory(ctx context.Context, images [][32]byte) bool {
	if audit.stage != "ingress" || audit.judge == nil || !audit.options.HashPrecheck || audit.event.CoverageIncomplete || audit.paused() || len(images) == 0 {
		return false
	}
	return audit.checkRiskHistory(ctx, "", "", images, nil, false)
}

func (audit *ModerationAudit) checkRiskHistory(ctx context.Context, rawInput, text string, images [][32]byte, legacyFullTextDigest *[sha256.Size]byte, canSeed bool) bool {
	reviewedText := text
	if audit.judge == nil {
		reviewedText = strings.Join(strings.Fields(text), " ")
	}
	if reviewedText == "" && len(images) == 0 {
		return false
	}
	digest := moderationInputDigest(reviewedText, images)
	fingerprint := common.GenerateHMAC("content-moderation/risk-history/v2\x00" + string(digest[:]))
	logOnly := audit.LogOnly()
	if canSeed && !logOnly {
		audit.event.RiskHash = fingerprint
	}
	if !audit.options.HashPrecheck || (audit.observed && !audit.PreparesObservation() && !logOnly) || model.DB == nil {
		return false
	}
	lookup, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel()
	category, hit, err := model.ContentModerationHistory(lookup, fingerprint, audit.event.CreatedAt)
	if err == nil && !hit {
		var previousFingerprint string
		switch {
		case legacyFullTextDigest != nil:
			hash := sha256.New()
			_, _ = hash.Write(legacyFullTextDigest[:])
			for _, image := range images {
				_, _ = hash.Write(image[:])
			}
			previousFingerprint = common.GenerateHMAC("content-moderation/risk-history/full-text/v1\x00" + string(hash.Sum(nil)))
		case audit.legacyPolicyKey != "":
			hash := hmac.New(sha256.New, []byte(common.CryptoSecret))
			_, _ = io.WriteString(hash, audit.legacyPolicyKey+"\x00")
			if len(images) > 0 {
				legacyDigest := digest
				if text != reviewedText {
					legacyDigest = moderationInputDigest(text, images)
				}
				_, _ = io.WriteString(hash, "image\x00")
				_, _ = hash.Write(legacyDigest[:])
			} else {
				_, _ = io.WriteString(hash, rawInput)
			}
			previousFingerprint = hex.EncodeToString(hash.Sum(nil))
		}
		if previousFingerprint != "" {
			fingerprint = previousFingerprint
			category, hit, err = model.ContentModerationHistory(lookup, fingerprint, audit.event.CreatedAt)
		}
	}
	if err != nil || !hit {
		return false
	}
	audit.historyInputHash, audit.event.Category = hex.EncodeToString(digest[:]), category
	if !logOnly {
		audit.event.RiskHash = fingerprint
	}
	if audit.options.KeepExcerpt {
		audit.event.InputExcerpt = redactAuditExcerpt(text)
	}
	return true
}

func sampleModerationInput(rate int, text string, request jsplugin.FetchRequest) bool {
	if rate <= 0 {
		return false
	}
	if request.ModerationHasImages && len(request.ModerationImageHashes) == 0 {
		return true
	}
	digest := moderationInputDigest(text, request.ModerationImageHashes)
	return int(binary.BigEndian.Uint16(digest[:2])%100) < rate
}

func moderationInputDigest(text string, images [][32]byte) [32]byte {
	hash := sha256.New()
	_, _ = io.WriteString(hash, "text:")
	_, _ = io.WriteString(hash, text)
	var imageHex [sha256.Size * 2]byte
	for _, image := range images {
		_, _ = io.WriteString(hash, "\nimage:")
		hex.Encode(imageHex[:], image[:])
		_, _ = hash.Write(imageHex[:])
	}
	var digest [sha256.Size]byte
	hash.Sum(digest[:0])
	return digest
}

func (audit *ModerationAudit) fetchAndCapture(ctx context.Context, req jsplugin.FetchRequest, fetch jsplugin.Fetcher) (jsplugin.FetchResponse, error) {
	kind := moderationAttemptOther
	switch {
	case audit.stage == jsplugin.ReplyHook:
		kind = moderationAttemptReply
	case audit.observed:
		kind = moderationAttemptBackground
	case audit.stage == "ingress":
		kind = moderationAttemptIngress
		moderationSynchronous.active.Add(1)
		defer moderationSynchronous.active.Add(-1)
	}
	started := time.Now()
	response, err := fetch(context.WithValue(ctx, moderationAttemptKindKey{}, kind), req)
	audit.event.UpstreamLatencyMS = new(time.Since(started).Milliseconds())
	audit.fetchFailure = ModerationFailureSample{}
	var failure *moderationFetchFailure
	switch {
	case errors.As(err, &failure):
		audit.fetchFailure.Class, audit.fetchFailure.HTTPStatus = failure.class, failure.status
	case errors.Is(err, context.DeadlineExceeded):
		audit.fetchFailure.Class = "timeout"
	case err != nil:
		audit.fetchFailure.Class = "transport_error"
	case response.Status < 200 || response.Status >= 300:
		audit.fetchFailure.Class, audit.fetchFailure.HTTPStatus = "http_error", response.Status
	case len(response.Body) > jsplugin.MaxFetchBodyBytes:
		audit.fetchFailure.Class, audit.fetchFailure.HTTPStatus = "invalid_response", response.Status
	default:
		audit.captureScores(response.Body)
	}
	return response, err
}

func (audit *ModerationAudit) enqueuePreparedInput(ctx context.Context, request jsplugin.FetchRequest) {
	if audit.observation == nil {
		audit.Skip("oversize")
		return
	}
	queueBytes := len(request.Body)
	if queueBytes > ModerationObservationMaxBytes {
		audit.Skip("oversize")
		return
	}
	size := request.BodySize
	if request.BodyStream != nil {
		if size <= 0 || size > maxModerationLargePayloadBytes {
			audit.Skip("oversize")
			return
		}
		queueBytes += int(size)
	}
	admission := *audit.observation
	keys := moderationKeys(admission.config)
	if keys != nil && !keys.matchesRequest(request) {
		audit.Skip("configuration_error")
		return
	}
	admission.prepared = true
	if !audit.admitObservation(&admission, keys) {
		return
	}
	admission.preparedImages = request.BodyStream != nil || slices.ContainsFunc(gjson.Get(request.Body, "input").Array(), func(part gjson.Result) bool {
		return part.Get("type").Str == "image_url"
	})
	audit.observation = &admission
	audit.EnqueueRetainedInput(queueBytes, func() func(context.Context, *request_plugin_setting.Instance) {
		request.ReplayBody = nil
		request.ModerationImageHashes = nil
		request.ModerationTextFingerprint = nil
		if request.BodyStream != nil {
			body := make([]byte, int(size))
			if _, err := io.ReadFull(request.BodyStream, body); err != nil {
				audit.Record(ctx, "continue", "", "", true, nil, nil)
				return nil
			}
			var trailing [1]byte
			if _, err := io.ReadFull(request.BodyStream, trailing[:]); err != io.EOF {
				audit.Record(ctx, "continue", "", "", true, nil, nil)
				return nil
			}
			request.BodyStream = bytes.NewReader(body)
			request.ReplayBody = func() (io.Reader, int64, error) { return bytes.NewReader(body), size, nil }
		}
		return func(ctx context.Context, _ *request_plugin_setting.Instance) {
			request.URL = audit.observationAddress
			response, err := audit.fetchAndCapture(ctx, request, audit.observationFetcher)
			if err != nil || response.Status < 200 || response.Status >= 300 || len(response.Body) > jsplugin.MaxFetchBodyBytes {
				audit.Record(ctx, "continue", "", "", true, nil, nil)
				return
			}
			result, judgeErr := audit.judge.JudgeModeration(ctx, audit.config, response.Body)
			audit.Record(ctx, result.Action, result.Code, result.RuleID, judgeErr != nil, result.Notice, result.Findings)
		}
	})
}

func moderationText(input gjson.Result) ([]string, bool) {
	if input.Type == gjson.String {
		return []string{input.Str}, true
	}
	if !input.IsArray() {
		return nil, false
	}
	var parts []string
	textOnly := true
	for _, part := range input.Array() {
		if part.Type == gjson.String {
			parts = append(parts, part.Str)
		} else if part.Get("type").Str == "text" && part.Get("text").Type == gjson.String {
			parts = append(parts, part.Get("text").Str)
		} else {
			textOnly = false
		}
	}
	return parts, textOnly
}

func (audit *ModerationAudit) captureScores(raw []byte) {
	response := gjson.ParseBytes(raw)
	if actual := response.Get("model"); actual.Type == gjson.String {
		audit.event.ActualEngineModel = redactAuditLabel(actual.Str, 128)
	}
	if audit.event.Engine == "typesafe" {
		for name, answer := range response.Get("answers").Map() {
			if audit.categories[name] {
				audit.addScore(name, answer.Get("noul"))
			}
		}
		return
	}
	if audit.event.Engine == "openai" {
		results := response.Get("results").Array()
		if audit.firstOpenAIResult && len(results) > 1 {
			results = results[:1]
		}
		for _, result := range results {
			for name, score := range result.Get("category_scores").Map() {
				if audit.categories[name] {
					audit.addScore(name, score)
				}
			}
		}
	}
}

func (audit *ModerationAudit) addScore(name string, score gjson.Result) {
	if score.Type == gjson.Number && score.Num >= 0 && score.Num <= 1 {
		audit.scores[name] = max(score.Num, audit.scores[name])
	}
}

func matchedModerationCategories(categories map[string]bool, findings []jsplugin.TransformFinding) []string {
	var matches []string
	for _, finding := range findings {
		category := finding.Category
		if (categories[category] || category == "flagged") && !slices.Contains(matches, category) {
			matches = append(matches, category)
		}
	}
	return matches
}

func (audit *ModerationAudit) FailureClass() string {
	if audit.event.Decision != model.ModerationAuditFailure {
		return ""
	}
	return audit.event.FailureClass
}

func (audit *ModerationAudit) observeSynchronousDecision(decision string) {
	if audit.stage != "ingress" || audit.observed {
		return
	}
	if latency := audit.event.UpstreamLatencyMS; latency != nil {
		moderationSynchronous.latencyMS.Add(uint64(max(0, *latency)))
	}
	switch decision {
	case model.ModerationAuditHistory, model.ModerationAuditBlock:
		if audit.LogOnly() {
			moderationSynchronous.allowed.Add(1)
		} else {
			moderationSynchronous.blocked.Add(1)
		}
	case model.ModerationAuditFailure:
		moderationSynchronous.errors.Add(1)
	default:
		moderationSynchronous.allowed.Add(1)
	}
	moderationSynchronous.checked.Add(1)
}

func (audit *ModerationAudit) Record(ctx context.Context, action, code, category string, errored bool, notice jsplugin.LocalizedText, findings []jsplugin.TransformFinding) {
	if audit.observationHandled || audit.paused() {
		return
	}
	if audit.fetchFailure.Class == moderationObservationSettingsChanged {
		audit.event.InputExcerpt = ""
		audit.event.UpstreamLatencyMS = nil
		audit.skip(ctx, moderationObservationSettingsChanged)
		return
	}
	if code != "moderation.keyword" {
		audit.event.MatchedKeyword = ""
	}
	truncated := slices.ContainsFunc(findings, func(finding jsplugin.TransformFinding) bool {
		return finding.Rule == "moderation.input_truncated"
	})
	audit.event.CoverageIncomplete = audit.event.CoverageIncomplete || truncated
	switch {
	case audit.historyInputHash != "":
		audit.event.Decision = model.ModerationAuditHistory
		audit.event.MatchedCategories = []string{"hash"}
		audit.scores = map[string]float64{"hash": 1}
	case audit.sampleSkipped:
		audit.observeSynchronousDecision(model.ModerationAuditPass)
		return
	case audit.event.Engine == "typesafe" && audit.stage == "ingress" && audit.fetchCount == 0 && action == "continue" && !errored &&
		slices.ContainsFunc(findings, func(finding jsplugin.TransformFinding) bool {
			return finding.Rule == "moderation."+typeSafeNoAuditableText && finding.Count == 1
		}):
		audit.event.Decision, audit.event.FailureClass = model.ModerationAuditSkipped, typeSafeNoAuditableText
		audit.event.CoverageIncomplete, audit.event.SkippedImages = true, new(1)
	case errored || (len(notice) > 0 && !truncated):
		failure := audit.fetchFailure
		if failure.Class == "" {
			failure.Class = "audit_failed"
		}
		failure.InstanceID, failure.Stage, failure.Engine = audit.event.InstanceID, audit.event.Stage, audit.event.Engine
		audit.event.Decision, audit.event.FailureClass = model.ModerationAuditFailure, failure.Class
		audit.event.UpstreamStatus = failure.HTTPStatus
		recordModerationFailure(failure)
	case action == "reject" || action == "stop":
		if code == "moderation.keyword" {
			category = "keyword"
			audit.event.InputExcerpt = audit.keywordExcerpt
			audit.event.MatchedCategories = []string{category}
			if audit.scores == nil {
				audit.scores = make(map[string]float64, 1)
			}
			audit.scores[category] = 1
		} else if !audit.categories[category] && category != "flagged" {
			category = ""
		}
		if code == "moderation.flagged" {
			audit.event.MatchedCategories = matchedModerationCategories(audit.categories, findings)
			if len(audit.event.MatchedCategories) == 0 && category != "" {
				audit.event.MatchedCategories = []string{category}
			}
		}
		audit.event.Category = category
		audit.event.Decision = model.ModerationAuditBlock
		if audit.observed || audit.LogOnly() {
			audit.event.Decision = model.ModerationAuditHit
		}
		if code == "moderation.too_long" {
			audit.event.FailureClass = "input_too_long"
		}
	default:
		if audit.fetchCount == 0 {
			if action == "continue" && audit.keywordOnlyMiss {
				audit.observeSynchronousDecision(model.ModerationAuditPass)
			}
			return
		}
		audit.event.Decision = model.ModerationAuditPass
	}
	if audit.observed && audit.event.QueueDelayMS != nil && audit.event.Decision == model.ModerationAuditFailure {
		moderationObservations.recordError()
	}
	audit.observeSynchronousDecision(audit.event.Decision)
	if (audit.event.CoverageIncomplete && !audit.truncatedPrefixHistory) || (audit.event.Decision != model.ModerationAuditHistory &&
		(code != "moderation.flagged" || (audit.event.Decision != model.ModerationAuditBlock && audit.event.Decision != model.ModerationAuditHit))) {
		audit.event.RiskHash = ""
	}
	if len(audit.scores) > 0 {
		encoded, _ := common.Marshal(audit.scores)
		audit.event.Scores = string(encoded)
	}
	if len(audit.thresholds) > 0 {
		encoded, _ := common.Marshal(audit.thresholds)
		audit.event.Thresholds = string(encoded)
	}
	audit.store(ctx)
}

func (audit *ModerationAudit) store(ctx context.Context) {
	if model.DB == nil || audit.paused() {
		return
	}
	if audit.event.Engine != PromptGuardEngine && !audit.options.RecordPass {
		switch audit.event.Decision {
		case model.ModerationAuditPass, model.ModerationAuditFailure, model.ModerationAuditSkipped:
			return
		}
	}
	event := audit.storageEvent()
	if event.CountsAsIncident() {
		event.OccurredAtNS = time.Now().UnixNano()
	}
	options, settingsHash, riskControl := audit.options, audit.settingsHash, audit.riskControl
	upstreamMessage := audit.upstreamMessage
	matchedBytes := 0
	for _, category := range event.MatchedCategories {
		matchedBytes += len(category) + 16
	}
	retainedBytes := 1024 + matchedBytes + options.retainedBytes() + len(event.RequestID) + len(event.InstanceID) + len(event.InstanceName) +
		len(event.Model) + len(event.EngineModel) + len(event.InputExcerpt) + len(upstreamMessage) + len(event.UpstreamEvidence) +
		len(event.Scores) + len(event.Thresholds) + len(event.MatchedKeyword) + len(event.APIKeyName) + len(event.GroupName) + len(event.Endpoint) + len(event.Provider) + len(event.UserEmail)
	queue := moderationObservations
	if event.Engine == PromptGuardEngine || event.Stage == ModerationUpstreamStage ||
		(audit.observed && event.Decision == model.ModerationAuditSkipped && event.QueueDelayMS == nil) {
		queue = moderationRecords
	}
	persist := func(ctx context.Context) {
		if event.Engine != PromptGuardEngine {
			if riskControl != nil && riskControl.Err() != nil {
				event.RiskHash = ""
			}
			if model.ModerationLogOnlyUser(event.UserID) {
				event.RiskHash = ""
				if event.Decision == model.ModerationAuditHit || event.Decision == model.ModerationAuditCyberPolicy {
					event.Mode = "only_record"
				}
			}
		}
		if err := model.StoreContentModerationAudit(ctx, &event); err != nil {
			queue.recordError()
			logger.LogWarn(ctx, common.LogText("failed to store a content moderation audit"))
			return
		}
		applyContentModerationActions(ctx, &event, options, settingsHash, riskControl, upstreamMessage)
	}
	if queue == moderationRecords {
		queue.enqueue(moderationJob{instance: event.InstanceID, workers: 2, bytes: retainedBytes, run: persist}, 512)
	} else if event.QueueDelayMS != nil {
		persist(ctx)
	} else {
		enqueueContentModerationWork(event.InstanceID, options, retainedBytes, func(ctx context.Context, queueDelayMS int64) {
			event.QueueDelayMS = new(queueDelayMS)
			persist(ctx)
		})
	}
}

func (audit *ModerationAudit) storageEvent() model.ContentModerationAudit {
	event := audit.event
	decision := event.Decision
	if event.Engine == PromptGuardEngine {
		decision = PromptGuardEngine
	}
	parts := []string{event.RequestID, strconv.Itoa(event.UserID), event.InstanceID, event.Stage, decision, audit.eventScope}
	material, _ := common.Marshal(parts)
	key := sha256.Sum256(material)
	event.EventKey = hex.EncodeToString(key[:])
	retention := model.ModerationRetentionDays{HitDays: audit.options.HitDays, NonHitDays: audit.options.NonHitDays}
	event.ExpiresAt = retention.Expiry(event.CreatedAt, event.Decision)
	return event
}

const moderationQuotedCredential = `"(?:[^"\\\r\n]|\\.)*"|'(?:[^'\\\r\n]|\\.)*'`
const moderationBareCredential = `[^\s,;"'，。；、]+`

var moderationCredentialPattern = regexp.MustCompile(
	`(?i)-----BEGIN [^-\r\n]*PRIVATE KEY-----[\s\S]*` +
		`|\b(?:https?|wss?)://[^\s"'<>，。；、]+` +
		`|\b(?:proxy[-_ ]?)?authorization\b["']?\s*[:=]\s*(?:` + moderationQuotedCredential + `|(?:bearer|basic|token)\s+` + moderationBareCredential + `|[^\r\n]+)` +
		`|\b(?:set[-_ ]?)?cookie\b["']?\s*[:=]\s*(?:` + moderationQuotedCredential + `|[^\r\n]+)` +
		`|\b(?:api[-_ ]?key|(?:access|refresh|id|session)[-_ ]?token|token|session|password|passwd|pwd|(?:client[-_ ]?)?secret|private[-_ ]?key)\b["']?\s*[:=]\s*(?:` + moderationQuotedCredential + `|` + moderationBareCredential + `)` +
		`|\bbearer\s+` + moderationBareCredential +
		`|\beyJ[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}` +
		`|\b(?:sk[-_]|gh[pousr]_|github_pat_)[a-z0-9_-]{8,}|\b(?:sess|rk|pk|ak|api|key|token|secret)[-_][a-z0-9._~+/=-]{12,}`)

var moderationOpaquePattern = regexp.MustCompile(`(?i)\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b|\b[0-9a-f]{32,}\b|[a-z0-9_+/-]{48,}={0,2}`)

func redactAuditExcerpt(text string) string {
	return redactAuditText(text, 240, true, moderationCredentialPattern)
}

func redactAuditLabel(text string, limit int) string {
	return redactAuditText(text, limit, false, moderationCredentialPattern)
}

func redactAuditText(text string, limit int, hideOpaque bool, privatePattern *regexp.Regexp) string {
	text = privatePattern.ReplaceAllString(text, "[redacted]")
	if hideOpaque {
		text = moderationOpaquePattern.ReplaceAllString(text, "[redacted]")
	}
	text = common.MaskSensitiveInfo(text)
	return auditClip(strings.Join(strings.FieldsFunc(text, func(value rune) bool { return unicode.IsSpace(value) || unicode.IsControl(value) }), " "), limit)
}

func auditClip(text string, limit int) string {
	count := 0
	for offset := range text {
		if count == limit {
			return strings.Clone(text[:offset])
		}
		count++
	}
	return strings.Clone(text)
}
