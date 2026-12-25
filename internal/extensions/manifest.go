package extensions

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/aetherion/aetherion/pkg/extsdk"
)

// ManifestAPI is the manifest schema version (CAP-EXT-001).
const ManifestAPI = "aetherion.io/extension/v1"

// Manifest describes an extension package. See docs/extensions/manifest.md.
type Manifest struct {
	APIVersion   string            `yaml:"apiVersion" json:"apiVersion"`
	Name         string            `yaml:"name" json:"name"` // namespace/name
	Version      string            `yaml:"version" json:"version"`
	Kind         string            `yaml:"kind" json:"kind"` // function
	Description  string            `yaml:"description" json:"description"`
	License      string            `yaml:"license" json:"license"`
	Homepage     string            `yaml:"homepage,omitempty" json:"homepage,omitempty"`
	Events       []string          `yaml:"events,omitempty" json:"events,omitempty"`
	Webhook      bool              `yaml:"webhook,omitempty" json:"webhook,omitempty"`
	Dependencies map[string]string `yaml:"dependencies,omitempty" json:"dependencies,omitempty"`
	Limits       Limits            `yaml:"limits,omitempty" json:"limits"`
	Config       map[string]Field  `yaml:"config,omitempty" json:"config,omitempty"`
	// UI declares console pages (CAP-EXT-009); rendered by the console, never by the extension.
	UI *UI `yaml:"ui,omitempty" json:"ui,omitempty"`
}

// Limits bound one invocation in the sandbox.
type Limits struct {
	MemoryMB       int `yaml:"memory_mb,omitempty" json:"memory_mb"`
	TimeoutSeconds int `yaml:"timeout_seconds,omitempty" json:"timeout_seconds"`
	OutputKB       int `yaml:"output_kb,omitempty" json:"output_kb"`
}

// Field is one configuration setting an installer provides.
type Field struct {
	Type     string `yaml:"type" json:"type"` // string | number | boolean
	Required bool   `yaml:"required,omitempty" json:"required,omitempty"`
	Secret   bool   `yaml:"secret,omitempty" json:"secret,omitempty"` // value must be a secret reference
}

var (
	segRe      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$`)
	eventRe    = regexp.MustCompile(`^[a-z_]+(\.[a-z_]+)*(\.\*)?$`) // "change.status_changed" or a prefix such as "incident.*"
	reserved   = []string{"aetherion", "official", "core", "system", "admin", "root", "platform"}
	kinds      = []string{"function"}
	confusable = strings.NewReplacer("0", "o", "1", "l", "i", "l", "3", "e", "5", "s", "rn", "m", "vv", "w", "-", "", "_", "", ".", "")
)

// ParseManifest parses and validates a manifest.
func ParseManifest(raw []byte) (*Manifest, error) {
	var m Manifest
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil {
		return nil, bad("manifest: %v", err)
	}
	return &m, m.Validate()
}

// Validate checks the manifest and fills defaults.
func (m *Manifest) Validate() error {
	if m.APIVersion != ManifestAPI {
		return bad("manifest apiVersion must be %s", ManifestAPI)
	}
	ns, name, ok := strings.Cut(m.Name, "/")
	if !ok || !segRe.MatchString(ns) || !segRe.MatchString(name) {
		return bad("manifest name must be namespace/name in lowercase letters, digits and dashes")
	}
	if _, err := ParseVersion(m.Version); err != nil {
		return bad("manifest version: %v", err)
	}
	if m.Kind == "" {
		m.Kind = "function"
	}
	if !slices.Contains(kinds, m.Kind) {
		return bad("manifest kind must be one of %s", strings.Join(kinds, ", "))
	}
	if strings.TrimSpace(m.License) == "" {
		return bad("manifest license is required (an SPDX expression)")
	}
	if len(m.Description) > 500 {
		return bad("manifest description is limited to 500 characters")
	}
	for _, e := range m.Events {
		if !eventRe.MatchString(e) {
			return bad("manifest event %q is not an event type", e)
		}
	}
	for dep, c := range m.Dependencies {
		if dep == m.Name {
			return bad("an extension cannot depend on itself")
		}
		if _, err := ParseConstraint(c); err != nil {
			return bad("dependency %s: %v", dep, err)
		}
	}
	if m.Limits.MemoryMB == 0 {
		m.Limits.MemoryMB = 64
	}
	if m.Limits.TimeoutSeconds == 0 {
		m.Limits.TimeoutSeconds = 10
	}
	if m.Limits.OutputKB == 0 {
		m.Limits.OutputKB = 256
	}
	if m.Limits.MemoryMB < 16 || m.Limits.MemoryMB > 256 || m.Limits.TimeoutSeconds < 1 || m.Limits.TimeoutSeconds > 60 || m.Limits.OutputKB < 1 || m.Limits.OutputKB > 1024 {
		return bad("limits: memory_mb 16-256, timeout_seconds 1-60, output_kb 1-1024")
	}
	if m.UI != nil {
		if err := m.UI.Validate(); err != nil {
			return err
		}
	}
	for k, f := range m.Config {
		if !segRe.MatchString(strings.ReplaceAll(k, "_", "-")) || !slices.Contains([]string{"string", "number", "boolean"}, f.Type) {
			return bad("config %s: type must be string, number or boolean", k)
		}
	}
	return nil
}

// Skeleton folds a name to the form used to detect look-alikes: lowercase, confusable characters
// mapped, separators removed.
func Skeleton(s string) string {
	return confusable.Replace(strings.ToLower(s))
}

func levenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	prev := make([]int, len(rb)+1)
	cur := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(rb)]
}

// LooksLike reports whether candidate imitates existing (same skeleton, or one edit apart for
// names of five or more characters).
func LooksLike(candidate, existing string) bool {
	if candidate == existing {
		return false
	}
	a, b := Skeleton(candidate), Skeleton(existing)
	if a == b {
		return true
	}
	return len(b) >= 5 && levenshtein(a, b) <= 1
}

// Digest is what a publisher signs (see extsdk.Digest).
func Digest(manifest, module, sbom []byte) string { return extsdk.Digest(manifest, module, sbom) }

// Fingerprint identifies a public key.
func Fingerprint(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(s[:])
}

// VerifySignature checks an Ed25519 signature (base64) over the digest.
func VerifySignature(pub ed25519.PublicKey, digest, sig string) error {
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil || len(raw) != ed25519.SignatureSize {
		return bad("signature must be a base64 Ed25519 signature")
	}
	if !ed25519.Verify(pub, []byte(digest), raw) {
		return &Error{422, "signature does not verify against the publisher key"}
	}
	return nil
}

// ParsePublicKey reads a base64 Ed25519 public key.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, bad("public_key must be a base64 Ed25519 public key (32 bytes)")
	}
	return ed25519.PublicKey(raw), nil
}

// Error is a typed failure with an HTTP-like status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error       { return &Error{400, fmt.Sprintf(f, a...)} }
func notFound(what string) error         { return &Error{404, what + " not found"} }
func conflict(f string, a ...any) error  { return &Error{409, fmt.Sprintf(f, a...)} }
func forbidden(f string, a ...any) error { return &Error{403, fmt.Sprintf(f, a...)} }
