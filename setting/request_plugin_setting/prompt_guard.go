package request_plugin_setting

import (
	"errors"
	"net"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

var ErrInvalidSitePromptGuard = errors.New("invalid site Prompt Guard settings")
var ErrSitePromptGuardInsecureEndpoint = errors.New("Use HTTPS for Prompt Guard endpoints outside the local host.")

const (
	DefaultModerationWorkers   = 4
	MaxModerationWorkers       = 32
	DefaultModerationQueueSize = 32768
	MaxModerationQueueSize     = 100000
)

var promptGuardCategories = []string{"violent", "non_violent_illegal_acts", "sexual_content_or_sexual_acts", "pii", "suicide_and_self_harm", "unethical_acts", "politically_sensitive_topics", "copyright_violation", "jailbreak"}

func PromptGuardCategories() []string {
	return slices.Clone(promptGuardCategories)
}

type PromptGuardEndpoint struct {
	Name       string `json:"name"`
	URL        string `json:"url"`
	URLMode    string `json:"urlMode,omitempty"`
	Model      string `json:"model"`
	Key        string `json:"key"`
	TimeoutMS  int    `json:"timeoutMs"`
	InputLimit int    `json:"inputLimit"`
	Enabled    *bool  `json:"enabled"`
	ClearKey   bool   `json:"clearKey,omitempty"`
}

type PromptGuardConfig struct {
	InstanceID     string                `json:"-"`
	Mode           string                `json:"promptGuardMode"`
	LatestTurnOnly bool                  `json:"promptGuardLatestTurnOnly"`
	Endpoints      []PromptGuardEndpoint `json:"promptGuardEndpoints"`
	Categories     []string              `json:"promptGuardCategories"`
	RecordPass     bool                  `json:"promptGuardRecordPass"`
	Workers        int                   `json:"promptGuardWorkers"`
	QueueLimit     int                   `json:"promptGuardQueueLimit"`
	KeepExcerpt    bool                  `json:"auditStoreExcerpt"`
}

func (endpoint PromptGuardEndpoint) CompletionTarget() *url.URL {
	raw := strings.TrimSpace(endpoint.URL)
	target, err := url.Parse(raw)
	if err != nil || target.Hostname() == "" || target.User != nil || strings.ContainsAny(raw, "?#") || (target.Scheme != "https" && target.Scheme != "http") {
		return nil
	}
	switch endpoint.URLMode {
	case "", "endpoint":
		return target
	case "base":
		basePath := strings.TrimRight(target.EscapedPath(), "/")
		if strings.EqualFold(basePath, "/v1") {
			basePath = ""
		}
		target.RawPath = basePath + "/v1/chat/completions"
		target.Path, err = url.PathUnescape(target.RawPath)
		if err == nil {
			return target
		}
	}
	return nil
}

func SecureSitePromptGuardTarget(target *url.URL) bool {
	return target != nil && (target.Scheme == "https" || net.ParseIP(target.Hostname()).IsLoopback())
}

func (endpoint PromptGuardEndpoint) CredentialAddress() string {
	address := strings.TrimSpace(endpoint.URL)
	if endpoint.URLMode != "" && endpoint.URLMode != "endpoint" {
		address += "\x00" + endpoint.URLMode
	}
	return address
}

func (endpoint *PromptGuardEndpoint) SetDefaults() {
	if endpoint.Model == "" {
		endpoint.Model = "sileader/qwen3guard:0.6b"
	}
	if endpoint.TimeoutMS == 0 {
		endpoint.TimeoutMS = 3000
	}
	if endpoint.InputLimit == 0 {
		endpoint.InputLimit = 4000
	}
}

func (config *PromptGuardConfig) NormalizeSite() error {
	switch config.Mode {
	case "off", "async_audit", "blocking":
	default:
		return ErrInvalidSitePromptGuard
	}
	if len(config.Endpoints) > 16 || len(config.Categories) > len(promptGuardCategories) {
		return ErrInvalidSitePromptGuard
	}
	if config.Workers == 0 {
		config.Workers = DefaultModerationWorkers
	}
	if config.QueueLimit == 0 {
		config.QueueLimit = DefaultModerationQueueSize
	}
	if config.Workers < 1 || config.Workers > MaxModerationWorkers || config.QueueLimit < 1 || config.QueueLimit > MaxModerationQueueSize {
		return ErrInvalidSitePromptGuard
	}
	for index, category := range config.Categories {
		if !slices.Contains(promptGuardCategories, category) || slices.Contains(config.Categories[:index], category) {
			return ErrInvalidSitePromptGuard
		}
	}
	names := make(map[string]bool, len(config.Endpoints))
	enabled := false
	for index := range config.Endpoints {
		node := &config.Endpoints[index]
		node.Name, node.URL, node.Model = strings.TrimSpace(node.Name), strings.TrimSpace(node.URL), strings.TrimSpace(node.Model)
		target := node.CompletionTarget()
		if node.Name == "" || utf8.RuneCountInString(node.Name) > 64 || strings.ContainsFunc(node.Name, unicode.IsControl) || names[node.Name] ||
			len(node.URL) > 2048 || target == nil || utf8.RuneCountInString(node.Model) > 128 || strings.ContainsFunc(node.Model, unicode.IsControl) {
			return ErrInvalidSitePromptGuard
		}
		if !SecureSitePromptGuardTarget(target) {
			return ErrSitePromptGuardInsecureEndpoint
		}
		names[node.Name] = true
		node.SetDefaults()
		if node.TimeoutMS < 100 || node.TimeoutMS > 30000 || node.InputLimit < 128 || node.InputLimit > 100000 {
			return ErrInvalidSitePromptGuard
		}
		if node.Enabled == nil {
			node.Enabled = new(true)
		}
		enabled = enabled || *node.Enabled
	}
	if config.Mode != "off" && !enabled {
		return ErrInvalidSitePromptGuard
	}
	if config.Categories == nil {
		config.Categories = []string{}
	}
	if config.Endpoints == nil {
		config.Endpoints = []PromptGuardEndpoint{}
	}
	return nil
}
