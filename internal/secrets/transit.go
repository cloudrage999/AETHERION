package secrets

// Transit is a client for a customer-managed key in a Vault/OpenBao Transit engine
// (CAP-SEC-016). The key never leaves the customer's service: AETHERION only asks it to
// wrap and unwrap the tenant's data key.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider/netguard"
)

// Transit addresses one key.
type Transit struct {
	Addr  string // https://kms.example:8200
	Mount string // transit
	Key   string
	Token string
	HTTP  *http.Client
}

// baoHTTP keeps the store token on the configured host.
var baoHTTP = &http.Client{Timeout: 10 * time.Second, CheckRedirect: netguard.SameHostRedirect}

var transitNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// TransitHTTP is the client for customer key services: it refuses cloud metadata and
// link-local destinations (the address is tenant-supplied) and follows no redirects.
func TransitHTTP() *http.Client {
	p := &netguard.Policy{}
	return &http.Client{Timeout: 15 * time.Second,
		Transport:     &http.Transport{Proxy: http.ProxyFromEnvironment, DialContext: p.DialContext},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// Validate checks the address and names; plain http is accepted only when allowHTTP is set.
func (t *Transit) Validate(allowHTTP bool) error {
	u, err := url.Parse(t.Addr)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return errors.New("addr must be an http(s) URL without credentials or query")
	}
	if u.Scheme == "http" && !allowHTTP {
		return errors.New("the key service must use https (AETHER_KMS_ALLOW_HTTP allows http for testing)")
	}
	if !transitNameRe.MatchString(t.Mount) || !transitNameRe.MatchString(t.Key) {
		return errors.New("mount and key must be simple names")
	}
	if t.Token == "" {
		return errors.New("a token for the key service is required")
	}
	return nil
}

// TransitError is a failure reported by (or reaching) the key service.
type TransitError struct {
	Status int
	Msg    string
}

func (e *TransitError) Error() string {
	if e.Status == 0 {
		return "customer key service unreachable: " + e.Msg
	}
	return fmt.Sprintf("customer key service refused (%d): %s", e.Status, e.Msg)
}

func (t *Transit) call(ctx context.Context, method, path string, in any, out any) error {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(t.Addr, "/")+"/v1/"+t.Mount+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("X-Vault-Token", t.Token)
	req.Header.Set("Content-Type", "application/json")
	hc := t.HTTP
	if hc == nil {
		hc = TransitHTTP()
	}
	resp, err := hc.Do(req)
	if err != nil {
		return &TransitError{0, err.Error()}
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		var e struct {
			Errors []string `json:"errors"`
		}
		_ = json.Unmarshal(data, &e)
		return &TransitError{resp.StatusCode, strings.Join(e.Errors, "; ")}
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(data, &env); err != nil {
		return &TransitError{resp.StatusCode, "unreadable response"}
	}
	return json.Unmarshal(env.Data, out)
}

// KeyVersion parses the key version from a "vault:vN:..." ciphertext.
func KeyVersion(ct string) int {
	parts := strings.SplitN(ct, ":", 3)
	if len(parts) != 3 || parts[0] != "vault" || !strings.HasPrefix(parts[1], "v") {
		return 0
	}
	n, _ := strconv.Atoi(parts[1][1:])
	return n
}

// Wrap encrypts a data key under the customer key.
func (t *Transit) Wrap(ctx context.Context, dek []byte) (string, error) {
	var out struct {
		Ciphertext string `json:"ciphertext"`
	}
	if err := t.call(ctx, "POST", "/encrypt/"+t.Key, map[string]any{"plaintext": base64.StdEncoding.EncodeToString(dek)}, &out); err != nil {
		return "", err
	}
	if KeyVersion(out.Ciphertext) == 0 {
		return "", &TransitError{200, "unexpected ciphertext format"}
	}
	return out.Ciphertext, nil
}

// Unwrap decrypts a wrapped data key.
func (t *Transit) Unwrap(ctx context.Context, wrapped string) ([]byte, error) {
	var out struct {
		Plaintext string `json:"plaintext"`
	}
	if err := t.call(ctx, "POST", "/decrypt/"+t.Key, map[string]any{"ciphertext": wrapped}, &out); err != nil {
		return nil, err
	}
	dek, err := base64.StdEncoding.DecodeString(out.Plaintext)
	if err != nil || len(dek) != 32 {
		return nil, &TransitError{200, "unwrapped key is not 32 bytes"}
	}
	return dek, nil
}

// Rewrap re-encrypts a wrapped key under the customer key's latest version, without the
// plaintext key leaving the key service.
func (t *Transit) Rewrap(ctx context.Context, wrapped string) (string, error) {
	var out struct {
		Ciphertext string `json:"ciphertext"`
	}
	if err := t.call(ctx, "POST", "/rewrap/"+t.Key, map[string]any{"ciphertext": wrapped}, &out); err != nil {
		return "", err
	}
	return out.Ciphertext, nil
}
