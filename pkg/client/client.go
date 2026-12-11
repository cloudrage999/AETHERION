// Package client is the Go SDK for the AETHERION API (CAP-KRN-021). Every API operation is a
// method generated from api/openapi.yaml (zz_generated.go) and named after its operationId:
//
//	c := client.New("https://aetherion.example/api/v1", os.Getenv("AETHER_TOKEN"))
//	res, err := c.ListChanges(ctx, "acme", url.Values{"status": {"running"}})
//	var out struct{ Items []map[string]any `json:"items"` }
//	err = res.Decode(&out)
//
// Failures are returned as *Error with the API's error code and request id.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client calls the API.
type Client struct {
	BaseURL   string // including /api/v1
	Token     string // session (aes_…) or API token (aet_…)
	HTTP      *http.Client
	UserAgent string
}

// New returns a client with a 60-second timeout.
func New(baseURL, token string) *Client {
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), Token: token, HTTP: &http.Client{Timeout: 60 * time.Second}, UserAgent: "aetherion-go-sdk"}
}

// Response is a successful answer.
type Response struct {
	Status int
	Header http.Header
	Body   json.RawMessage
}

// Decode unmarshals the body into v.
func (r *Response) Decode(v any) error {
	if len(r.Body) == 0 {
		return nil
	}
	return json.Unmarshal(r.Body, v)
}

// Map returns the body as a JSON object (nil when it is not one).
func (r *Response) Map() map[string]any {
	var m map[string]any
	_ = json.Unmarshal(r.Body, &m)
	return m
}

// Error is a non-2xx answer.
type Error struct {
	Status    int
	Code      string
	Message   string
	RequestID string
	Details   json.RawMessage
}

func (e *Error) Error() string {
	return fmt.Sprintf("aetherion: %s (%d): %s [request %s]", e.Code, e.Status, e.Message, e.RequestID)
}

// Do sends one request. body is JSON-encoded unless it is nil.
func (c *Client) Do(ctx context.Context, method, path string, query url.Values, body any) (*Response, error) {
	u := c.BaseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error struct {
				Code      string          `json:"code"`
				Message   string          `json:"message"`
				RequestID string          `json:"request_id"`
				Details   json.RawMessage `json:"details"`
			} `json:"error"`
		}
		_ = json.Unmarshal(b, &e)
		if e.Error.Code == "" {
			e.Error.Code, e.Error.Message = fmt.Sprintf("http_%d", resp.StatusCode), strings.TrimSpace(string(b))
		}
		return nil, &Error{Status: resp.StatusCode, Code: e.Error.Code, Message: e.Error.Message, RequestID: e.Error.RequestID, Details: e.Error.Details}
	}
	return &Response{Status: resp.StatusCode, Header: resp.Header, Body: b}, nil
}
