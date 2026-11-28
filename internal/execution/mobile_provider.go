package execution

import (
	"encoding/json"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// ConfigurationError exposes only static field paths, never input values.
type ConfigurationError struct{ Code, Field string }

func (e *ConfigurationError) Error() string { return e.Code + ": " + e.Field }
func UnsupportedField(field string) error {
	return &ConfigurationError{"unsupported_provider_configuration", field}
}
func InvalidField(field string) error {
	return &ConfigurationError{"invalid_provider_configuration", field}
}

type MobileProvider struct {
	ID          string                              `json:"id"`
	Type        string                              `json:"type"`
	BaseURL     string                              `json:"baseUrl"`
	ModelID     string                              `json:"modelId"`
	KeyID       string                              `json:"keyId"`
	Auth        struct{ Method, Key, Value string } `json:"auth"`
	Config      json.RawMessage                     `json:"config"`
	ModelConfig json.RawMessage                     `json:"modelConfig"`
}

type mobileConfig struct {
	SupportStream                                   *bool
	ResponsesAPI                                    bool
	MaxTokens                                       *int64
	ModelIDs                                        *[]string
	ModelConfigs                                    map[string]json.RawMessage
	Headers, CustomEndpoints, HTTPProxy, SOCKSProxy map[string]string
	MultipleAPIKeys                                 bool
	APIKeys                                         []struct{ ID, Label, Value string }
	OAuthAccounts                                   []json.RawMessage
	AnthropicPromptCache                            json.RawMessage
}
type mobileModel struct {
	Temperature      *float64 `json:"temperature"`
	TopP             *float64 `json:"top_p"`
	TopK             *int     `json:"top_k"`
	SupportStream    *bool
	ModelType        string
	SupportsVision   bool
	SupportsThinking *bool
	ReasoningEffort  *string                    `json:"reasoning_effort"`
	ReasoningEfforts []string                   `json:"reasoning_efforts"`
	ThinkingPassback *string                    `json:"thinking_passback"`
	LegacyPassback   *bool                      `json:"send_thinking_content"`
	EnabledTools     []string                   `json:"enabled_model_tools"`
	ModelJSON        map[string]json.RawMessage `json:"model_json"`
}

func mobileObject(raw json.RawMessage) (map[string]json.RawMessage, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return map[string]json.RawMessage{}, nil
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(raw, &result); err != nil || result == nil {
		return nil, InvalidField("provider.modelConfig")
	}
	return result, nil
}

func ResolveMobileProvider(v MobileProvider) (State, error) {
	var c mobileConfig
	if len(v.Config) > 0 && json.Unmarshal(v.Config, &c) != nil {
		return State{}, InvalidField("provider.config")
	}
	platform := map[string]string{"openai": "openai-chat", "openai_responses": "openai-responses", "anthropic": "anthropic", "google": "gemini"}[v.Type]
	if platform == "" {
		return State{}, &ConfigurationError{"unsupported_provider_adapter", "provider.type"}
	}
	if c.ResponsesAPI {
		if platform != "openai-chat" && platform != "openai-responses" {
			return State{}, UnsupportedField("provider.config.responsesApi")
		}
		platform = "openai-responses"
	}
	if c.ModelIDs != nil && !slices.Contains(*c.ModelIDs, v.ModelID) {
		return State{}, InvalidField("provider.modelId")
	}
	// Apply selected-model override over the provider's saved model config.
	fields, err := mobileObject(c.ModelConfigs[v.ModelID])
	if err != nil {
		return State{}, err
	}
	overrides, err := mobileObject(v.ModelConfig)
	if err != nil {
		return State{}, err
	}
	for k, raw := range overrides {
		fields[k] = raw
	}
	raw, _ := json.Marshal(fields)
	var m mobileModel
	if json.Unmarshal(raw, &m) != nil {
		return State{}, InvalidField("provider.modelConfig")
	}
	if m.ModelType != "" && m.ModelType != "TEXT_GENERATION" {
		return State{}, UnsupportedField("provider.modelConfig.modelType")
	}
	if len(m.EnabledTools) > 0 {
		return State{}, UnsupportedField("provider.modelConfig.enabled_model_tools")
	}
	if m.ThinkingPassback != nil && strings.EqualFold(*m.ThinkingPassback, "on") && platform != "openai-chat" {
		return State{}, UnsupportedField("provider.modelConfig.thinking_passback")
	}
	if m.LegacyPassback != nil && *m.LegacyPassback && m.ThinkingPassback == nil && platform != "openai-chat" {
		return State{}, UnsupportedField("provider.modelConfig.send_thinking_content")
	}
	if m.TopK != nil && (platform == "openai-chat" || platform == "openai-responses") {
		return State{}, UnsupportedField("provider.modelConfig.top_k")
	}
	// Model JSON is discovery metadata for these four Android adapters, not a body override.
	stream := true
	if c.SupportStream != nil {
		stream = *c.SupportStream
	}
	if m.SupportStream != nil {
		stream = *m.SupportStream
	}

	max := int64(4000)
	if c.MaxTokens != nil {
		max = *c.MaxTokens
	}
	method, key, secret := v.Auth.Method, strings.TrimSpace(v.Auth.Key), strings.TrimSpace(v.Auth.Value)
	if method == "" {
		method = "platform_default"
	}
	if (method == "platform_default" || method == "other") && secret == "" {
		secret = key
	}
	if c.MultipleAPIKeys {
		if v.KeyID != "" {
			found := false
			for _, k := range c.APIKeys {
				if k.ID == v.KeyID {
					secret = k.Value
					found = true
					break
				}
			}
			if !found {
				return State{}, InvalidField("provider.keyId")
			}
		} else if len(c.APIKeys) > 0 || secret == "" {
			return State{}, &ConfigurationError{"auth_required", "provider.keyId"}
		}
	} else if v.KeyID != "" {
		return State{}, InvalidField("provider.keyId")
	}
	switch method {
	case "oauth":
		if secret == "" {
			return State{}, &ConfigurationError{"auth_required", "provider.auth.method"}
		}
	case "platform_default", "other":
		method = "platform_default"
		if secret == "" {
			method = "none"
		}
	case "none":
		secret = ""
	case "bearer_token", "custom_header":
		if key == "" {
			key = "Authorization"
		}
		if secret == "" {
			method = "none"
		} else if strings.EqualFold(key, "Authorization") {
			method = "bearer_token"
			if len(secret) >= 7 && strings.EqualFold(secret[:7], "Bearer ") {
				secret = strings.TrimSpace(secret[7:])
			}
		} else {
			method = "custom_header"
		}
	case "query_param":
		if key == "" {
			key = "key"
		}
		if secret == "" {
			method = "none"
		}
	default:
		return State{}, UnsupportedField("provider.auth.method")
	}
	if (method == "custom_header" || method == "query_param") && !ValidAuthKey(method, key) {
		return State{}, InvalidField("provider.auth.key")
	}
	for k, v := range c.Headers {
		if !ValidAuthKey("custom_header", k) || !validProviderHeaderValue(v) {
			return State{}, InvalidField("provider.config.headers")
		}
	}
	if !validProviderHeaderValue(secret) {
		return State{}, InvalidField("provider.auth.value")
	}

	apiKey := secret
	if method != "platform_default" && method != "bearer_token" {
		apiKey = "unused"
	}
	if apiKey == "" {
		apiKey = "unused"
	}
	endpointKey := map[string]string{"openai-chat": "chat", "openai-responses": "responses", "anthropic": "messages", "gemini": "generate"}[platform]
	endpoint := strings.TrimSpace(c.CustomEndpoints[endpointKey])
	if platform == "openai-responses" && v.Type == "openai" && endpoint == "" {
		endpoint = strings.TrimSpace(c.CustomEndpoints["chat"])
	}
	base := strings.TrimRight(strings.TrimSpace(v.BaseURL), "/")
	baseQuery := ""
	if base != "" {
		u, e := url.Parse(base)
		if e != nil || u.User != nil || u.Fragment != "" {
			return State{}, InvalidField("provider.baseUrl")
		}
		baseQuery = u.RawQuery
		u.RawQuery, u.ForceQuery = "", false
		base = strings.TrimRight(u.String(), "/")
	}
	if platform == "openai-chat" || platform == "openai-responses" {
		for _, suffix := range []string{"/chat/completions", "/responses", "/models"} {
			base = strings.TrimSuffix(base, suffix)
		}
	}
	if platform == "anthropic" && base != "" {
		base = strings.TrimSuffix(strings.TrimSuffix(base, "/messages"), "/models")
		if endpoint == "" {
			endpoint = base + "/messages"
		}
		base = strings.TrimSuffix(base, "/v1")
	}
	apiVersion := ""
	if platform == "gemini" && base != "" {
		base = strings.TrimSuffix(base, "/models")
		for _, version := range []string{"v1beta", "v1alpha", "v1"} {
			if strings.HasSuffix(base, "/"+version) {
				apiVersion = version
				base = strings.TrimSuffix(base, "/"+version)
				break
			}
		}
		if apiVersion == "" && endpoint == "" {
			endpoint = base + "/models/{model}:{method}"
		}
	}
	if endpoint != "" {
		if err := validateRemoteEndpoint(strings.ReplaceAll(strings.ReplaceAll(endpoint, "{model}", "model"), "{method}", "generateContent")); err != nil {
			return State{}, InvalidField("provider.config.customEndpoints")
		}
	}
	if err := validateRemoteEndpoint(base); err != nil {
		return State{}, InvalidField("provider.baseUrl")
	}
	proxy, err := providerProxy(c.HTTPProxy, c.SOCKSProxy)
	if err != nil {
		return State{}, err
	}
	effort := ""
	if m.ReasoningEffort != nil {
		effort = strings.ToLower(strings.TrimSpace(*m.ReasoningEffort))
	}
	if effort == "off" {
		effort = "none"
	}
	if effort == "active" && (platform == "openai-chat" || platform == "openai-responses") {
		effort = ""
	}
	if effort != "" && !slices.Contains([]string{"none", "active", "minimal", "low", "medium", "high", "xhigh", "max"}, effort) {
		return State{}, InvalidField("provider.modelConfig.reasoning_effort")
	}
	var cache *anthropicCache
	var thinking map[string]any
	if platform == "anthropic" {
		cache = &anthropicCache{Enabled: true, TTL: "FIVE_MINUTES", CacheSystem: true, CacheConversation: true, CacheTools: true}
		if len(c.AnthropicPromptCache) > 0 && json.Unmarshal(c.AnthropicPromptCache, cache) != nil {
			return State{}, InvalidField("provider.config.anthropicPromptCache")
		}
		if cache.TTL != "FIVE_MINUTES" && cache.TTL != "ONE_HOUR" {
			return State{}, InvalidField("provider.config.anthropicPromptCache.ttl")
		}
		if m.SupportsThinking == nil || *m.SupportsThinking {
			thinking = claudeThinking(v.ModelID, effort, max)
		}
		if claudeAdaptive(v.ModelID) || (thinking != nil && effort != "none") {
			// Android suppresses sampling on adaptive/manual-thinking requests.
			m.Temperature, m.TopP, m.TopK = nil, nil, nil
		}
	}
	passback := m.ThinkingPassback != nil && strings.EqualFold(*m.ThinkingPassback, "on") || m.ThinkingPassback == nil && m.LegacyPassback != nil && *m.LegacyPassback
	return State{Provider: Provider{ID: v.ID, Platform: platform, APIKey: apiKey, Model: v.ModelID, SupportsVision: m.SupportsVision, BaseURL: base, MaxTokens: max, Temperature: m.Temperature, TopP: m.TopP, TopK: m.TopK, ReasoningEffort: effort, NonStreaming: !stream, APIVersion: apiVersion}, WireAuthMethod: method, WireAuthKey: key, WireAuthValue: secret, Headers: c.Headers, Endpoint: endpoint, BaseQuery: baseQuery, Proxy: proxy, ThinkingPassback: passback, AnthropicCache: cache, AnthropicThinking: thinking}, nil
}

func providerProxy(httpProxy, socksProxy map[string]string) (*url.URL, error) {
	if len(httpProxy) == 0 && len(socksProxy) == 0 {
		return nil, nil
	}
	if len(httpProxy) > 0 && len(socksProxy) > 0 {
		return nil, UnsupportedField("provider.config.socksProxy")
	}
	p, scheme, field := httpProxy, "http", "provider.config.httpProxy"
	if len(socksProxy) > 0 {
		p, scheme, field = socksProxy, "socks5", "provider.config.socksProxy"
	}
	for k := range p {
		switch k {
		case "url", "host", "port", "username", "password":
		default:
			return nil, UnsupportedField(field)
		}
	}
	raw := p["url"]
	if raw == "" {
		if p["host"] == "" || p["port"] == "" {
			return nil, InvalidField(field)
		}
		raw = scheme + "://" + net.JoinHostPort(strings.Trim(p["host"], "[]"), p["port"])
	} else if p["host"] != "" || p["port"] != "" {
		return nil, InvalidField(field)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.Port() == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, InvalidField(field)
	}
	port, e := strconv.Atoi(u.Port())
	if e != nil || port < 1 || port > 65535 {
		return nil, InvalidField(field)
	}
	if (scheme == "http" && u.Scheme != "http" && u.Scheme != "https") || (scheme == "socks5" && u.Scheme != "socks5" && u.Scheme != "socks5h") {
		return nil, InvalidField(field)
	}
	if p["username"] != "" || p["password"] != "" {
		if u.User != nil {
			return nil, InvalidField(field)
		}
		u.User = url.UserPassword(p["username"], p["password"])
	}
	return u, nil
}
