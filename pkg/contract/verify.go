package contract

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Check is the verification of one operation against a running provider.
type Check struct {
	Operation  string   `json:"operation"`
	URL        string   `json:"url"`
	Status     int      `json:"status"`
	OK         bool     `json:"ok"`
	Skipped    string   `json:"skipped,omitempty"`
	Violations []string `json:"violations"`
}

// VerifyOptions configure a provider verification.
type VerifyOptions struct {
	BaseURL    string            // API root, e.g. https://git.example.com/api/v1
	Header     map[string]string // e.g. Authorization
	PathValues map[string]string // values for path parameters by name
	Only       []string          // operation keys to verify; empty means every GET
	Client     *http.Client
	MaxOps     int
}

// Verify calls the read operations of spec on a running provider and validates each JSON
// response against the documented schema for its status. Operations with path parameters
// are verified only when a value is supplied. Nothing but GET is ever sent.
func Verify(ctx context.Context, spec *Spec, o VerifyOptions) ([]Check, error) {
	base, err := url.Parse(strings.TrimRight(o.BaseURL, "/"))
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return nil, fmt.Errorf("base URL must be http(s)://host[/prefix]")
	}
	hc := o.Client
	if hc == nil {
		hc = http.DefaultClient
	}
	max := o.MaxOps
	if max <= 0 {
		max = 200
	}
	keys := []string{}
	for k, op := range spec.Operations {
		if op.Method == "GET" && (len(o.Only) == 0 || slices.Contains(o.Only, k)) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	out := []Check{}
	for _, k := range keys {
		if len(out) >= max {
			break
		}
		op := spec.Operations[k]
		c := Check{Operation: k, Violations: []string{}}
		path, missing := op.Path, ""
		for _, p := range op.Params {
			if p.In != "path" {
				continue
			}
			v, ok := o.PathValues[p.Name]
			if !ok {
				missing = p.Name
				break
			}
			path = strings.ReplaceAll(path, "{"+p.Name+"}", url.PathEscape(v))
		}
		if missing == "" {
			for _, p := range op.Params {
				if p.In == "query" && p.Required {
					missing = p.Name
				}
			}
		}
		if missing != "" {
			c.Skipped = "no value for required parameter " + missing
			out = append(out, c)
			continue
		}
		c.URL = base.String() + path
		req, _ := http.NewRequestWithContext(ctx, "GET", c.URL, nil)
		req.Header.Set("Accept", "application/json")
		for h, v := range o.Header {
			req.Header.Set(h, v)
		}
		resp, err := hc.Do(req)
		if err != nil {
			c.Violations = append(c.Violations, "request failed: "+err.Error())
			out = append(out, c)
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		c.Status = resp.StatusCode
		code := strconv.Itoa(resp.StatusCode)
		sch, documented := op.Responses[code]
		if !documented {
			sch, documented = op.Responses["default"]
		}
		switch {
		case !documented:
			c.Violations = append(c.Violations, fmt.Sprintf("status %d is not documented", resp.StatusCode))
		case resp.StatusCode >= 400:
			c.Violations = append(c.Violations, fmt.Sprintf("status %d: the documented read failed", resp.StatusCode))
		case sch != nil:
			var v any
			if err := json.Unmarshal(body, &v); err != nil {
				c.Violations = append(c.Violations, "response is not JSON")
			} else {
				validate(sch, v, "$", &c.Violations, 0)
			}
		}
		c.OK = len(c.Violations) == 0
		out = append(out, c)
	}
	return out, nil
}

func validate(s *Schema, v any, at string, out *[]string, depth int) {
	if s == nil || depth > 12 || len(*out) >= 50 {
		return
	}
	if v == nil {
		if !s.Nullable && s.Type != "" {
			*out = append(*out, at+": null where "+s.Type+" is documented")
		}
		return
	}
	switch s.Type {
	case "object", "":
		m, ok := v.(map[string]any)
		if !ok {
			if s.Type == "object" {
				*out = append(*out, fmt.Sprintf("%s: %T where object is documented", at, v))
			}
			return
		}
		for _, r := range s.Required {
			if _, ok := m[r]; !ok {
				*out = append(*out, at+"."+r+": required property missing")
			}
		}
		for k, ps := range s.Properties {
			// An optional property sent as null is treated as absent: Swagger 2 cannot mark a
			// $ref property nullable, and many servers emit null rather than omitting the key.
			if pv, ok := m[k]; ok && (pv != nil || contains(s.Required, k)) {
				validate(ps, pv, at+"."+k, out, depth+1)
			}
		}
	case "array":
		l, ok := v.([]any)
		if !ok {
			*out = append(*out, fmt.Sprintf("%s: %T where array is documented", at, v))
			return
		}
		for i, e := range l {
			if i >= 20 {
				break
			}
			validate(s.Items, e, fmt.Sprintf("%s[%d]", at, i), out, depth+1)
		}
	case "string":
		str, ok := v.(string)
		if !ok {
			*out = append(*out, fmt.Sprintf("%s: %T where string is documented", at, v))
		} else if len(s.Enum) > 0 && !slices.Contains(s.Enum, str) {
			*out = append(*out, fmt.Sprintf("%s: %q is not one of the documented values", at, str))
		}
	case "integer":
		f, ok := v.(float64)
		if !ok || f != float64(int64(f)) {
			*out = append(*out, fmt.Sprintf("%s: %v where integer is documented", at, v))
		}
	case "number":
		if _, ok := v.(float64); !ok {
			*out = append(*out, fmt.Sprintf("%s: %T where number is documented", at, v))
		}
	case "boolean":
		if _, ok := v.(bool); !ok {
			*out = append(*out, fmt.Sprintf("%s: %T where boolean is documented", at, v))
		}
	}
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}
