package execution

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	anthropic "github.com/anthropics/anthropic-sdk-go/v2"
	anthropicoption "github.com/anthropics/anthropic-sdk-go/v2/option"
	openai "github.com/openai/openai-go/v3"
	openaioption "github.com/openai/openai-go/v3/option"
	"github.com/openai/openai-go/v3/responses"
	"google.golang.org/genai"
)

// Configuration is supplied by the paired Android client during handoff.
// Never write this structure to a file, environment variable, or log.
type State struct {
	HTTPClient        *http.Client      `json:"-"`
	WireAuthMethod    string            `json:"-"`
	WireAuthKey       string            `json:"-"`
	WireAuthValue     string            `json:"-"`
	Headers           map[string]string `json:"-"`
	Endpoint          string            `json:"-"`
	BaseQuery         string            `json:"-"`
	AnthropicCache    *anthropicCache   `json:"-"`
	AnthropicThinking map[string]any    `json:"-"`
	Proxy             *url.URL          `json:"-"`
	ThinkingPassback  bool              `json:"-"`
	Provider          Provider          `json:"provider"`
	Conversation      []Message         `json:"conversation"`
	MCP               []MCPServer       `json:"mcp,omitempty"`
	SelectedSkillIDs  []string          `json:"selected_skill_ids,omitempty"`
}
type Provider struct {
	ID              string   `json:"id,omitempty"`
	Platform        string   `json:"platform"`
	APIKey          string   `json:"api_key"`
	Model           string   `json:"model"`
	BaseURL         string   `json:"base_url,omitempty"`
	MaxTokens       int64    `json:"max_tokens,omitempty"`
	Temperature     *float64 `json:"temperature,omitempty"`
	TopP            *float64 `json:"top_p,omitempty"`
	TopK            *int     `json:"top_k,omitempty"`
	ReasoningEffort string   `json:"-"`
	SupportsVision  bool     `json:"-"`
	NonStreaming    bool     `json:"-"`
	APIVersion      string   `json:"-"`
}
type Message struct {
	Role        string       `json:"role"`
	Content     string       `json:"content"`
	Reasoning   string       `json:"-"`
	Attachments []Attachment `json:"-"`
}
type MCPServer struct {
	Protocol string            `json:"protocol,omitempty"`
	ID       string            `json:"id"`
	URL      string            `json:"url"`
	Headers  map[string]string `json:"headers,omitempty"`
}

func validateRemoteEndpoint(value string) error {
	if value == "" {
		return nil
	}
	u, err := url.Parse(value)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("invalid endpoint URL")
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme != "http" {
		return errors.New("endpoint must use HTTPS")
	}
	// Plain HTTP is allowed only for services explicitly bound to localhost.
	// DNS aliases are not trusted: resolve no hostnames for this exception.
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("public endpoints require HTTPS")
	}
	return nil
}

func (r State) ValidateModel() error {
	p := r.Provider
	switch p.Platform {
	case "openai-responses", "openai-chat", "anthropic", "gemini":
	default:
		return errors.New("unsupported model platform")
	}
	if p.APIKey == "" || len(p.APIKey) > 16*1024 {
		return InvalidField("provider.auth.value")
	}
	if strings.TrimSpace(p.Model) == "" || len(p.Model) > 256 {
		return InvalidField("provider.modelId")
	}
	if p.Temperature != nil && (*p.Temperature < 0 || *p.Temperature > 2) {
		return InvalidField("provider.modelConfig.temperature")
	}
	if p.TopP != nil && (*p.TopP < 0 || *p.TopP > 1) {
		return InvalidField("provider.modelConfig.top_p")
	}
	if p.TopK != nil && (*p.TopK < 1 || int64(*p.TopK) > 2147483647) {
		return InvalidField("provider.modelConfig.top_k")
	}
	if p.MaxTokens < 0 || p.MaxTokens > 2147483647 {
		return InvalidField("provider.config.maxTokens")
	}
	if err := validateRemoteEndpoint(p.BaseURL); err != nil {
		return err
	}
	if len(r.Conversation) == 0 || len(r.Conversation) > 256 {
		return errors.New("conversation must contain 1-256 messages")
	}
	for _, m := range r.Conversation {
		switch m.Role {
		case "system", "developer", "user", "assistant":
		default:
			return errors.New("invalid conversation role")
		}
		if len(m.Content) > 512*1024 {
			return errors.New("message too large")
		}
	}
	return nil
}

// Unauthorized reports a typed upstream HTTP 401 without exposing provider errors.
func Unauthorized(err error) bool {
	var openaiErr *openai.Error
	if errors.As(err, &openaiErr) && openaiErr.StatusCode == http.StatusUnauthorized {
		return true
	}
	var anthropicErr *anthropic.Error
	if errors.As(err, &anthropicErr) && anthropicErr.StatusCode == http.StatusUnauthorized {
		return true
	}
	var googleErr genai.APIError
	if errors.As(err, &googleErr) && googleErr.Code == http.StatusUnauthorized {
		return true
	}
	var googlePtr *genai.APIError
	return errors.As(err, &googlePtr) && googlePtr.Code == http.StatusUnauthorized
}

func Stream(ctx context.Context, state State, onDelta func(string)) error {
	return StreamOutput(ctx, state, func(event OutputEvent) {
		if event.Kind == OutputText {
			onDelta(event.Text)
		}
	})
}

func StreamOutput(ctx context.Context, state State, emit func(OutputEvent)) error {
	if err := state.ValidateModel(); err != nil {
		return err
	}
	switch state.Provider.Platform {
	case "openai-responses":
		return streamOpenAIResponses(ctx, state, emit)
	case "openai-chat":
		return streamOpenAIChat(ctx, state, emit)
	case "anthropic":
		return streamAnthropic(ctx, state, emit)
	case "gemini":
		return streamGemini(ctx, state, emit)
	}
	return errors.New("unsupported provider")
}

// openAIOptions keeps authentication and transport configuration consistent
// across the Responses and Chat Completions adapters.
func openAIOptions(s State) []openaioption.RequestOption {
	options := []openaioption.RequestOption{openaioption.WithAPIKey(s.Provider.APIKey)}
	if s.HTTPClient != nil {
		options = append(options, openaioption.WithHTTPClient(s.HTTPClient), openaioption.WithMaxRetries(0))
	}
	if s.Provider.BaseURL != "" {
		options = append(options, openaioption.WithBaseURL(s.Provider.BaseURL))
	}
	return options
}

func streamOpenAIResponses(ctx context.Context, s State, emit func(OutputEvent)) error {
	client := openai.NewClient(openAIOptions(s)...)
	input := make(responses.ResponseInputParam, 0, len(s.Conversation))
	for _, m := range s.Conversation {
		role := responses.EasyInputMessageRole(m.Role)
		if len(m.Attachments) == 0 {
			input = append(input, responses.ResponseInputItemParamOfMessage(m.Content, role))
			continue
		}
		parts := make(responses.ResponseInputMessageContentListParam, 0, len(m.Attachments)+1)
		if m.Content != "" {
			parts = append(parts, responses.ResponseInputContentParamOfInputText(m.Content))
		}
		for _, a := range m.Attachments {
			if mediaType := a.imageType(); mediaType != "" {
				part := responses.ResponseInputContentParamOfInputImage("auto")
				part.OfInputImage.ImageURL = openai.String(a.dataURL(mediaType))
				parts = append(parts, part)
			} else {
				parts = append(parts, responses.ResponseInputContentParamOfInputText(a.text()))
			}
		}
		input = append(input, responses.ResponseInputItemParamOfMessage(parts, role))
	}
	params := responses.ResponseNewParams{
		Model: openai.ChatModel(s.Provider.Model),
		Input: responses.ResponseNewParamsInputUnion{OfInputItemList: input},
	}
	if s.Provider.MaxTokens > 0 {
		params.MaxOutputTokens = openai.Int(s.Provider.MaxTokens)
	}
	if s.Provider.Temperature != nil {
		params.Temperature = openai.Float(*s.Provider.Temperature)
	}
	if s.Provider.TopP != nil {
		params.TopP = openai.Float(*s.Provider.TopP)
	}
	var opts []openaioption.RequestOption
	if s.Provider.ReasoningEffort != "" {
		opts = append(opts, openaioption.WithJSONSet("reasoning.effort", s.Provider.ReasoningEffort))
	}
	if s.Provider.NonStreaming {
		result, err := client.Responses.New(ctx, params, opts...)
		if err != nil {
			return err
		}
		emitText(emit, OutputText, result.OutputText())
		return nil
	}
	stream := client.Responses.NewStreaming(ctx, params, opts...)
	defer stream.Close()
	for stream.Next() {
		event := stream.Current()
		emitResponsesOutput(event, emit)
		if event.Type == "response.failed" {
			return errors.New("model response failed")
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	if err := stream.Err(); err != nil {
		return fmt.Errorf("OpenAI Responses stream failed: %w", err)
	}
	return nil
}

func streamOpenAIChat(ctx context.Context, s State, emit func(OutputEvent)) error {
	client := openai.NewClient(openAIOptions(s)...)
	messages := make([]openai.ChatCompletionMessageParamUnion, 0, len(s.Conversation))
	for _, m := range s.Conversation {
		switch m.Role {
		case "system":
			messages = append(messages, openai.SystemMessage(m.Content))
		case "developer":
			messages = append(messages, openai.DeveloperMessage(m.Content))
		case "assistant":
			msg := openai.AssistantMessage(m.Content)
			if s.ThinkingPassback && m.Reasoning != "" {
				msg.OfAssistant.SetExtraFields(map[string]any{"reasoning_content": m.Reasoning})
			}
			messages = append(messages, msg)
		case "user":
			if len(m.Attachments) == 0 {
				messages = append(messages, openai.UserMessage(m.Content))
				continue
			}
			parts := make([]openai.ChatCompletionContentPartUnionParam, 0, len(m.Attachments)+1)
			if m.Content != "" {
				parts = append(parts, openai.TextContentPart(m.Content))
			}
			for _, a := range m.Attachments {
				if mediaType := a.imageType(); mediaType != "" {
					parts = append(parts, openai.ImageContentPart(openai.ChatCompletionContentPartImageImageURLParam{URL: a.dataURL(mediaType)}))
				} else {
					parts = append(parts, openai.TextContentPart(a.text()))
				}
			}
			messages = append(messages, openai.UserMessage(parts))
		}
	}
	params := openai.ChatCompletionNewParams{Model: openai.ChatModel(s.Provider.Model), Messages: messages}
	if s.Provider.MaxTokens > 0 {
		params.MaxCompletionTokens = openai.Int(s.Provider.MaxTokens)
	}
	if s.Provider.Temperature != nil {
		params.Temperature = openai.Float(*s.Provider.Temperature)
	}
	if s.Provider.TopP != nil {
		params.TopP = openai.Float(*s.Provider.TopP)
	}
	var opts []openaioption.RequestOption
	if s.Provider.ReasoningEffort != "" {
		opts = append(opts, openaioption.WithJSONSet("reasoning_effort", s.Provider.ReasoningEffort))
	}
	if s.Provider.NonStreaming {
		result, err := client.Chat.Completions.New(ctx, params, opts...)
		if err != nil {
			return err
		}
		for _, choice := range result.Choices {
			var extras struct {
				ReasoningContent string `json:"reasoning_content"`
				Reasoning        string `json:"reasoning"`
			}
			_ = json.Unmarshal([]byte(choice.Message.RawJSON()), &extras)
			if extras.ReasoningContent == "" {
				extras.ReasoningContent = extras.Reasoning
			}
			emitText(emit, OutputReasoning, extras.ReasoningContent)
			emitText(emit, OutputText, choice.Message.Content)
		}
		return nil
	}
	stream := client.Chat.Completions.NewStreaming(ctx, params, opts...)
	defer stream.Close()
	for stream.Next() {
		for _, choice := range stream.Current().Choices {
			emitChatOutput(choice, emit)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	if err := stream.Err(); err != nil {
		return fmt.Errorf("OpenAI Chat stream failed: %w", err)
	}
	return nil
}

func streamAnthropic(ctx context.Context, s State, emit func(OutputEvent)) error {
	options := []anthropicoption.RequestOption{anthropicoption.WithAPIKey(s.Provider.APIKey)}
	if s.HTTPClient != nil {
		options = append(options, anthropicoption.WithHTTPClient(s.HTTPClient), anthropicoption.WithMaxRetries(0))
	}
	if s.Provider.BaseURL != "" {
		options = append(options, anthropicoption.WithBaseURL(s.Provider.BaseURL))
	}
	client := anthropic.NewClient(options...)
	messages := make([]anthropic.MessageParam, 0, len(s.Conversation))
	system := make([]anthropic.TextBlockParam, 0, 2)
	for _, m := range s.Conversation {
		switch m.Role {
		case "system", "developer":
			system = append(system, anthropic.TextBlockParam{Text: m.Content})
		case "user":
			parts := make([]anthropic.ContentBlockParamUnion, 0, len(m.Attachments)+1)
			if m.Content != "" || len(m.Attachments) == 0 {
				parts = append(parts, anthropic.NewTextBlock(m.Content))
			}
			for _, a := range m.Attachments {
				if mediaType := a.imageType(); mediaType != "" {
					parts = append(parts, anthropic.NewImageBlockBase64(mediaType, base64.StdEncoding.EncodeToString(a.Data)))
				} else {
					parts = append(parts, anthropic.NewTextBlock(a.text()))
				}
			}
			messages = append(messages, anthropic.NewUserMessage(parts...))
		case "assistant":
			messages = append(messages, anthropic.NewAssistantMessage(anthropic.NewTextBlock(m.Content)))
		}
	}
	if len(messages) == 0 {
		return errors.New("Anthropic requires at least one user/assistant message")
	}
	max := s.Provider.MaxTokens
	if max == 0 {
		max = 4096
	}
	if cache := s.AnthropicCache; cache != nil && cache.Enabled {
		ttl := anthropic.CacheControlEphemeralTTL("5m")
		if cache.TTL == "ONE_HOUR" {
			ttl = "1h"
		}
		point := anthropic.CacheControlEphemeralParam{TTL: ttl}
		if cache.CacheSystem && len(system) > 0 {
			system[len(system)-1].CacheControl = point
		}
		if cache.CacheConversation && len(messages) > 0 {
			lastMessage := messages[len(messages)-1]
			var last []anthropic.ContentBlockParamUnion
			if lastMessage.OfUser != nil {
				last = lastMessage.OfUser.Content
			} else if lastMessage.OfAssistant != nil {
				last = lastMessage.OfAssistant.Content
			}
			if len(last) > 0 && last[len(last)-1].OfText != nil {
				last[len(last)-1].OfText.CacheControl = point
			}
		}
	}
	params := anthropic.MessageNewParams{Model: anthropic.Model(s.Provider.Model), MaxTokens: max, Messages: messages, System: system}
	var opts []anthropicoption.RequestOption
	if s.Provider.Temperature != nil {
		opts = append(opts, anthropicoption.WithJSONSet("temperature", *s.Provider.Temperature))
	}
	if s.Provider.TopP != nil {
		opts = append(opts, anthropicoption.WithJSONSet("top_p", *s.Provider.TopP))
	}
	if s.Provider.TopK != nil {
		opts = append(opts, anthropicoption.WithJSONSet("top_k", *s.Provider.TopK))
	}
	for key, value := range s.AnthropicThinking {
		opts = append(opts, anthropicoption.WithJSONSet(key, value))
	}
	if s.Provider.NonStreaming {
		result, err := client.Messages.New(ctx, params, opts...)
		if err != nil {
			return err
		}
		for _, block := range result.Content {
			switch block.Type {
			case "text":
				emitText(emit, OutputText, block.Text)
			case "thinking":
				emitText(emit, OutputReasoning, block.Thinking)
			}
		}
		return nil
	}
	stream := client.Messages.NewStreaming(ctx, params, opts...)
	defer stream.Close()
	toolKeys := make(map[string]string)
	for stream.Next() {
		emitAnthropicOutput(stream.Current(), toolKeys, emit)
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	if err := stream.Err(); err != nil {
		return fmt.Errorf("Anthropic stream failed: %w", err)
	}
	return nil
}

func streamGemini(ctx context.Context, s State, emit func(OutputEvent)) error {
	cfg := &genai.ClientConfig{Backend: genai.BackendGeminiAPI, APIKey: s.Provider.APIKey, HTTPClient: s.HTTPClient}
	if s.Provider.BaseURL != "" {
		cfg.HTTPOptions.BaseURL = s.Provider.BaseURL
	}
	if s.Provider.APIVersion != "" {
		cfg.HTTPOptions.APIVersion = s.Provider.APIVersion
	}
	if s.HTTPClient != nil {
		attempts := int32(1)
		cfg.HTTPOptions.RetryOptions = &genai.HTTPRetryOptions{Attempts: &attempts}
	}
	client, err := genai.NewClient(ctx, cfg)
	if err != nil {
		return err
	}
	contents := make([]*genai.Content, 0, len(s.Conversation))
	var system []string
	for _, m := range s.Conversation {
		switch m.Role {
		case "system", "developer":
			system = append(system, m.Content)
		case "user":
			parts := make([]*genai.Part, 0, len(m.Attachments)+1)
			if m.Content != "" || len(m.Attachments) == 0 {
				parts = append(parts, genai.NewPartFromText(m.Content))
			}
			for _, a := range m.Attachments {
				if mediaType := a.imageType(); mediaType != "" {
					parts = append(parts, genai.NewPartFromBytes(a.Data, mediaType))
				} else {
					parts = append(parts, genai.NewPartFromText(a.text()))
				}
			}
			contents = append(contents, genai.NewContentFromParts(parts, genai.RoleUser))
		case "assistant":
			contents = append(contents, genai.NewContentFromText(m.Content, genai.RoleModel))
		}
	}
	if len(contents) == 0 {
		return errors.New("Gemini requires at least one user/assistant message")
	}
	config := &genai.GenerateContentConfig{}
	if s.Provider.Temperature != nil {
		v := float32(*s.Provider.Temperature)
		config.Temperature = &v
	}
	if s.Provider.TopP != nil {
		v := float32(*s.Provider.TopP)
		config.TopP = &v
	}
	if s.Provider.TopK != nil {
		v := float32(*s.Provider.TopK)
		config.TopK = &v
	}
	if len(system) > 0 {
		config.SystemInstruction = genai.NewContentFromText(strings.Join(system, "\n"), genai.RoleUser)
	}
	if s.Provider.MaxTokens > 0 {
		config.MaxOutputTokens = int32(s.Provider.MaxTokens)
	}
	if effort := s.Provider.ReasoningEffort; effort != "" {
		config.ThinkingConfig = &genai.ThinkingConfig{IncludeThoughts: effort != "none"}
		if effort == "none" {
			zero := int32(0)
			config.ThinkingConfig.ThinkingBudget = &zero
		} else if effort != "active" {
			config.ThinkingConfig.ThinkingLevel = genai.ThinkingLevel(strings.ToUpper(effort))
		}
	}
	var nextTool int
	if s.Provider.NonStreaming {
		result, err := client.Models.GenerateContent(ctx, s.Provider.Model, contents, config)
		if err != nil {
			return err
		}
		emitGeminiOutput(result, &nextTool, emit)
		return nil
	}
	for result, err := range client.Models.GenerateContentStream(ctx, s.Provider.Model, contents, config) {
		if err != nil {
			return fmt.Errorf("Gemini stream failed: %w", err)
		}
		if result != nil {
			emitGeminiOutput(result, &nextTool, emit)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return nil
}
