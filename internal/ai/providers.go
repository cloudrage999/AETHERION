// Package ai is the AI gateway and the agent control plane. AI is optional: nothing else in
// AETHERION needs a model. The gateway routes chat requests to model endpoints the
// organization registers (OpenAI, Anthropic, Google, vLLM, Ollama or any OpenAI-compatible
// server) with fallback, circuit breaking, quotas, rate limits, redaction, residency and
// classification rules, cost accounting and a trace of every attempt. Agents are non-human
// identities with an owner, a mode, scopes, tools, budgets, egress rules and an expiry; every
// tool call is authorized, recorded and, where the mode or the risk requires it, approved by a
// person.
package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/aetherion/aetherion/pkg/provider/netguard"
)

// Message is one chat message. Untrusted marks content from outside the conversation (logs,
// issues, repositories, web pages, tool output); the gateway fences it and scans it.
type Message struct {
	Role      string `json:"role"` // system | user | assistant
	Content   string `json:"content"`
	Untrusted bool   `json:"untrusted,omitempty"`
	Source    string `json:"source,omitempty"`
}

// chatCall is what an adapter sends.
type chatCall struct {
	BaseURL     string
	APIKey      string
	Model       string
	Messages    []Message
	MaxTokens   int
	Temperature *float64
}

// Completion is what an adapter returns.
type Completion struct {
	Content      string `json:"content"`
	InputTokens  int    `json:"input_tokens"`
	OutputTokens int    `json:"output_tokens"`
	FinishReason string `json:"finish_reason,omitempty"`
}

// upstreamError is a failed provider call; Retryable marks failures that count against the
// endpoint's health (network errors, 429 and 5xx).
type upstreamError struct {
	Status    int
	Msg       string
	Retryable bool
}

func (e *upstreamError) Error() string {
	if e.Status > 0 {
		return fmt.Sprintf("upstream %d: %s", e.Status, e.Msg)
	}
	return "upstream: " + e.Msg
}

// Providers lists the supported endpoint providers.
var Providers = []string{"openai", "anthropic", "google", "vllm", "ollama", "openai_compatible"}

// AllowPrivateURLs lets endpoints use private addresses (customer-hosted models on a private
// network). Off by default; set AETHER_AI_ALLOW_PRIVATE_URLS.
var AllowPrivateURLs = false

func privateIP(ip net.IP) bool {
	return netguard.IsPrivate(ip)
}

// validateURL checks an endpoint base URL.
func validateURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return bad("base_url must be an http(s) URL without credentials, query or fragment")
	}
	if AllowPrivateURLs {
		return nil
	}
	if u.Scheme != "https" {
		return bad("base_url must use https (plain http only with AETHER_AI_ALLOW_PRIVATE_URLS for private networks)")
	}
	ips, err := net.LookupIP(u.Hostname())
	if err != nil {
		return bad("cannot resolve %s", u.Hostname())
	}
	for _, ip := range ips {
		if privateIP(ip) {
			return bad("base_url resolves to a private address; set AETHER_AI_ALLOW_PRIVATE_URLS for customer-hosted models")
		}
	}
	return nil
}

// httpClient refuses, at connect time, addresses validateURL would refuse, so a DNS answer
// that changes after validation cannot reach a private address.
var httpClient = &http.Client{
	Timeout: 60 * time.Second,
	// API keys travel in headers Go does not strip, and prompts in the body.
	CheckRedirect: netguard.SameHostRedirect,
	Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{Timeout: 10 * time.Second, Control: func(network, address string, _ syscall.RawConn) error {
			if AllowPrivateURLs {
				return nil
			}
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			if ip := net.ParseIP(host); ip != nil && privateIP(ip) {
				return errors.New("refusing to connect to a private address")
			}
			return nil
		}}).DialContext,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     90 * time.Second,
	},
}

func post(ctx context.Context, u string, headers map[string]string, body any, out any) error {
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(b))
	if err != nil {
		return &upstreamError{Msg: err.Error()}
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return &upstreamError{Msg: "request failed: " + scrub(err.Error()), Retryable: true}
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(data))
		if len(msg) > 300 {
			msg = strings.ToValidUTF8(msg[:300], "")
		}
		return &upstreamError{Status: resp.StatusCode, Msg: msg, Retryable: resp.StatusCode == 429 || resp.StatusCode >= 500}
	}
	if err := json.Unmarshal(data, out); err != nil {
		return &upstreamError{Status: resp.StatusCode, Msg: "invalid response: " + err.Error(), Retryable: true}
	}
	return nil
}

// scrub removes URL query strings from transport errors (some providers take keys there).
func scrub(s string) string {
	if i := strings.Index(s, "?"); i >= 0 {
		if j := strings.IndexAny(s[i:], "\" "); j > 0 {
			return s[:i] + s[i+j:]
		}
		return s[:i]
	}
	return s
}

func join(base, path string) string { return strings.TrimRight(base, "/") + path }

// splitSystem separates system messages (joined) from the conversation.
func splitSystem(msgs []Message) (string, []Message) {
	var sys []string
	var rest []Message
	for _, m := range msgs {
		if m.Role == "system" {
			sys = append(sys, m.Content)
		} else {
			rest = append(rest, m)
		}
	}
	return strings.Join(sys, "\n\n"), rest
}

// chat dispatches to the provider's wire format.
func chat(ctx context.Context, provider string, c chatCall) (*Completion, error) {
	switch provider {
	case "openai", "vllm", "openai_compatible":
		return chatOpenAI(ctx, c)
	case "anthropic":
		return chatAnthropic(ctx, c)
	case "google":
		return chatGoogle(ctx, c)
	case "ollama":
		return chatOllama(ctx, c)
	}
	return nil, &upstreamError{Msg: "unknown provider " + provider}
}

// OpenAI chat completions (also vLLM and OpenAI-compatible servers).
func chatOpenAI(ctx context.Context, c chatCall) (*Completion, error) {
	msgs := make([]map[string]string, 0, len(c.Messages))
	for _, m := range c.Messages {
		msgs = append(msgs, map[string]string{"role": m.Role, "content": m.Content})
	}
	body := map[string]any{"model": c.Model, "messages": msgs}
	if c.MaxTokens > 0 {
		body["max_tokens"] = c.MaxTokens
	}
	if c.Temperature != nil {
		body["temperature"] = *c.Temperature
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
		Usage struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
	}
	auth := ""
	if c.APIKey != "" {
		auth = "Bearer " + c.APIKey
	}
	if err := post(ctx, join(c.BaseURL, "/v1/chat/completions"), map[string]string{"Authorization": auth}, body, &out); err != nil {
		return nil, err
	}
	if len(out.Choices) == 0 {
		return nil, &upstreamError{Msg: "response has no choices", Retryable: true}
	}
	return &Completion{Content: out.Choices[0].Message.Content, InputTokens: out.Usage.PromptTokens, OutputTokens: out.Usage.CompletionTokens,
		FinishReason: out.Choices[0].FinishReason}, nil
}

// Anthropic Messages API.
func chatAnthropic(ctx context.Context, c chatCall) (*Completion, error) {
	system, rest := splitSystem(c.Messages)
	msgs := make([]map[string]string, 0, len(rest))
	for _, m := range rest {
		msgs = append(msgs, map[string]string{"role": m.Role, "content": m.Content})
	}
	maxTokens := c.MaxTokens
	if maxTokens <= 0 {
		maxTokens = 1024 // required by the API
	}
	body := map[string]any{"model": c.Model, "max_tokens": maxTokens, "messages": msgs}
	if system != "" {
		body["system"] = system
	}
	if c.Temperature != nil {
		body["temperature"] = *c.Temperature
	}
	var out struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		StopReason string `json:"stop_reason"`
		Usage      struct {
			InputTokens  int `json:"input_tokens"`
			OutputTokens int `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := post(ctx, join(c.BaseURL, "/v1/messages"), map[string]string{"x-api-key": c.APIKey, "anthropic-version": "2023-06-01"}, body, &out); err != nil {
		return nil, err
	}
	var text []string
	for _, b := range out.Content {
		if b.Type == "text" {
			text = append(text, b.Text)
		}
	}
	return &Completion{Content: strings.Join(text, ""), InputTokens: out.Usage.InputTokens, OutputTokens: out.Usage.OutputTokens, FinishReason: out.StopReason}, nil
}

// Google Gemini generateContent.
func chatGoogle(ctx context.Context, c chatCall) (*Completion, error) {
	system, rest := splitSystem(c.Messages)
	contents := make([]map[string]any, 0, len(rest))
	for _, m := range rest {
		role := "user"
		if m.Role == "assistant" {
			role = "model"
		}
		contents = append(contents, map[string]any{"role": role, "parts": []map[string]string{{"text": m.Content}}})
	}
	body := map[string]any{"contents": contents}
	if system != "" {
		body["systemInstruction"] = map[string]any{"parts": []map[string]string{{"text": system}}}
	}
	gen := map[string]any{}
	if c.MaxTokens > 0 {
		gen["maxOutputTokens"] = c.MaxTokens
	}
	if c.Temperature != nil {
		gen["temperature"] = *c.Temperature
	}
	if len(gen) > 0 {
		body["generationConfig"] = gen
	}
	var out struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
			FinishReason string `json:"finishReason"`
		} `json:"candidates"`
		UsageMetadata struct {
			PromptTokenCount     int `json:"promptTokenCount"`
			CandidatesTokenCount int `json:"candidatesTokenCount"`
		} `json:"usageMetadata"`
	}
	u := join(c.BaseURL, "/v1beta/models/"+url.PathEscape(c.Model)+":generateContent")
	if err := post(ctx, u, map[string]string{"x-goog-api-key": c.APIKey}, body, &out); err != nil {
		return nil, err
	}
	if len(out.Candidates) == 0 {
		return nil, &upstreamError{Msg: "response has no candidates (possibly blocked by the provider's safety filter)"}
	}
	var text []string
	for _, p := range out.Candidates[0].Content.Parts {
		text = append(text, p.Text)
	}
	return &Completion{Content: strings.Join(text, ""), InputTokens: out.UsageMetadata.PromptTokenCount, OutputTokens: out.UsageMetadata.CandidatesTokenCount,
		FinishReason: out.Candidates[0].FinishReason}, nil
}

// Ollama native chat API.
func chatOllama(ctx context.Context, c chatCall) (*Completion, error) {
	msgs := make([]map[string]string, 0, len(c.Messages))
	for _, m := range c.Messages {
		msgs = append(msgs, map[string]string{"role": m.Role, "content": m.Content})
	}
	opts := map[string]any{}
	if c.MaxTokens > 0 {
		opts["num_predict"] = c.MaxTokens
	}
	if c.Temperature != nil {
		opts["temperature"] = *c.Temperature
	}
	body := map[string]any{"model": c.Model, "messages": msgs, "stream": false}
	if len(opts) > 0 {
		body["options"] = opts
	}
	var out struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		DoneReason      string `json:"done_reason"`
		PromptEvalCount int    `json:"prompt_eval_count"`
		EvalCount       int    `json:"eval_count"`
	}
	auth := ""
	if c.APIKey != "" {
		auth = "Bearer " + c.APIKey
	}
	if err := post(ctx, join(c.BaseURL, "/api/chat"), map[string]string{"Authorization": auth}, body, &out); err != nil {
		return nil, err
	}
	return &Completion{Content: out.Message.Content, InputTokens: out.PromptEvalCount, OutputTokens: out.EvalCount, FinishReason: out.DoneReason}, nil
}

// probe checks that an endpoint answers: it lists models where the provider has a cheap
// listing call.
func probe(ctx context.Context, provider, base, key string) error {
	var u string
	h := map[string]string{}
	switch provider {
	case "openai", "vllm", "openai_compatible":
		u = join(base, "/v1/models")
		if key != "" {
			h["Authorization"] = "Bearer " + key
		}
	case "anthropic":
		u = join(base, "/v1/models")
		h["x-api-key"], h["anthropic-version"] = key, "2023-06-01"
	case "google":
		u = join(base, "/v1beta/models")
		h["x-goog-api-key"] = key
	case "ollama":
		u = join(base, "/api/tags")
	default:
		return &upstreamError{Msg: "unknown provider"}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	for k, v := range h {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return &upstreamError{Msg: scrub(err.Error()), Retryable: true}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return &upstreamError{Status: resp.StatusCode, Msg: http.StatusText(resp.StatusCode), Retryable: resp.StatusCode >= 500 || resp.StatusCode == 429}
	}
	return nil
}
