// Package offline builds, verifies and applies signed offline update bundles for air-gapped
// and restricted installations (CAP-ADM-006, CAP-DPL-006).
//
// A bundle is one uncompressed tar file:
//
//	manifest.json     what the bundle contains: version, files with SHA-256 and size, images
//	manifest.sig      Ed25519 signature of manifest.json, base64, with the signing key id
//	payload/...       the files: binaries, the Helm chart, image archives (OCI layout tars)
//
// Verification checks the signature against the operator's trusted keys before anything
// else is read, then every payload file against the manifest; unlisted, missing, duplicate or
// unsafe entries reject the bundle. Downgrades are refused unless explicitly allowed. Apply
// installs binaries side by side under <dir>/releases/<version> and switches <dir>/current
// atomically (the previous release stays for rollback), and pushes images to a local
// registry, checking that the registry stores exactly the manifest digest that was signed.
package offline

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Format is the bundle format version.
const Format = 1

// Product is the only product a bundle may carry.
const Product = "aetherion"

// File is one payload file.
type File struct {
	Path   string `json:"path"` // relative to payload/
	Kind   string `json:"kind"` // binary | chart | image | other
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Mode   int64  `json:"mode"`
}

// Image is a container image carried as an OCI layout tar.
type Image struct {
	Ref       string `json:"ref"`        // repository:tag to push it as, without a registry
	Path      string `json:"path"`       // payload file holding the OCI layout tar
	Digest    string `json:"digest"`     // the image manifest digest that will be pushed
	MediaType string `json:"media_type"` // of that manifest
	Platform  string `json:"platform"`
}

// Manifest describes a bundle. It is what the signature covers.
type Manifest struct {
	Format         int       `json:"format"`
	Product        string    `json:"product"`
	Version        string    `json:"version"`
	MinFromVersion string    `json:"min_from_version,omitempty"` // oldest installed version this update may replace
	CreatedAt      time.Time `json:"created_at"`
	Notes          string    `json:"notes,omitempty"`
	Files          []File    `json:"files"`
	Images         []Image   `json:"images,omitempty"`
}

type signature struct {
	KeyID string `json:"key_id"`
	Sig   string `json:"signature"`
}

// Error is a rejected bundle.
type Error struct{ Msg string }

func (e *Error) Error() string { return "bundle rejected: " + e.Msg }

func reject(f string, a ...any) error { return &Error{fmt.Sprintf(f, a...)} }

// KeyID is the short identifier of a public key: the first 16 hex digits of its SHA-256.
func KeyID(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	return hex.EncodeToString(s[:8])
}

// GenerateKey creates a signing key pair as PEM (PKCS#8 private, PKIX public).
func GenerateKey() (privPEM, pubPEM []byte, err error) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, nil, err
	}
	pk, _ := x509.MarshalPKCS8PrivateKey(priv)
	pb, _ := x509.MarshalPKIXPublicKey(pub)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pb}), nil
}

// ParsePrivateKey reads a PKCS#8 Ed25519 private key.
func ParsePrivateKey(b []byte) (ed25519.PrivateKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("not a PEM private key")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("not an Ed25519 key")
	}
	return ek, nil
}

// ParsePublicKeys reads one or more PKIX Ed25519 public keys from PEM.
func ParsePublicKeys(b []byte) ([]ed25519.PublicKey, error) {
	var out []ed25519.PublicKey
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		k, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if err != nil {
			return nil, err
		}
		ek, ok := k.(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("not an Ed25519 public key")
		}
		out = append(out, ek)
	}
	if len(out) == 0 {
		return nil, errors.New("no public keys found")
	}
	return out, nil
}

var (
	versionRe = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$`)
	refRe     = regexp.MustCompile(`^[a-z0-9]+(?:[._/-][a-z0-9]+)*:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	kinds     = map[string]bool{"binary": true, "chart": true, "image": true, "other": true}
)

// CompareVersions compares two semantic versions (a pre-release sorts before its release).
func CompareVersions(a, b string) (int, error) {
	ma, mb := versionRe.FindStringSubmatch(a), versionRe.FindStringSubmatch(b)
	if ma == nil || mb == nil {
		return 0, fmt.Errorf("not a semantic version: %q / %q", a, b)
	}
	for i := 1; i <= 3; i++ {
		x, _ := strconv.Atoi(ma[i])
		y, _ := strconv.Atoi(mb[i])
		if x != y {
			if x < y {
				return -1, nil
			}
			return 1, nil
		}
	}
	switch {
	case ma[4] == mb[4]:
		return 0, nil
	case ma[4] == "":
		return 1, nil
	case mb[4] == "":
		return -1, nil
	case ma[4] < mb[4]:
		return -1, nil
	}
	return 1, nil
}

func safePayloadPath(p string) bool {
	if p == "" || len(p) > 512 || strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\\\x00") {
		return false
	}
	for _, s := range strings.Split(p, "/") {
		if s == "" || s == "." || s == ".." {
			return false
		}
	}
	return path.Clean(p) == p
}

func (m *Manifest) check() error {
	if m.Format != Format || m.Product != Product {
		return reject("format %d of %q is not an %s bundle of format %d", m.Format, m.Product, Product, Format)
	}
	if _, err := CompareVersions(m.Version, m.Version); err != nil {
		return reject("version %q is not a semantic version", m.Version)
	}
	if m.MinFromVersion != "" {
		if _, err := CompareVersions(m.MinFromVersion, m.Version); err != nil {
			return reject("min_from_version %q is not a semantic version", m.MinFromVersion)
		}
	}
	seen := map[string]bool{}
	for _, f := range m.Files {
		if !safePayloadPath(f.Path) || seen[f.Path] || !kinds[f.Kind] || len(f.SHA256) != 64 || f.Size < 0 {
			return reject("file entry %q is invalid or listed twice", f.Path)
		}
		seen[f.Path] = true
	}
	for _, im := range m.Images {
		if !refRe.MatchString(im.Ref) || !seen[im.Path] || !strings.HasPrefix(im.Digest, "sha256:") {
			return reject("image %q is invalid", im.Ref)
		}
	}
	return nil
}

// Policy is what the installation accepts.
type Policy struct {
	Trusted        []ed25519.PublicKey
	Installed      string // the running version; "" for a first installation
	AllowDowngrade bool
}

// Verified is a bundle that passed verification.
type Verified struct {
	Manifest Manifest `json:"manifest"`
	KeyID    string   `json:"key_id"`
}

const (
	maxManifest = 1 << 20
	maxPayload  = 8 << 30
)

// Verify checks a bundle completely: signature first, then every payload file. visit, if
// not nil, sees each verified payload file as it streams (Apply uses it to extract); a
// rejected bundle may already have been partially visited, so visitors write to staging.
func Verify(r io.Reader, pol Policy, visit func(f File, rd io.Reader) error) (*Verified, error) {
	tr := tar.NewReader(r)
	var raw []byte
	var sig signature
	for i := 0; i < 2; i++ {
		h, err := tr.Next()
		if err != nil {
			return nil, reject("truncated before manifest and signature")
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxManifest+1))
		if err != nil || len(b) > maxManifest {
			return nil, reject("%s unreadable or too large", h.Name)
		}
		switch {
		case h.Name == "manifest.json" && i == 0:
			raw = b
		case h.Name == "manifest.sig" && i == 1:
			if err := json.Unmarshal(b, &sig); err != nil {
				return nil, reject("signature unreadable")
			}
		default:
			return nil, reject("expected manifest.json then manifest.sig, found %s", h.Name)
		}
	}
	sigBytes, err := base64.StdEncoding.DecodeString(sig.Sig)
	if err != nil {
		return nil, reject("signature is not base64")
	}
	var key ed25519.PublicKey
	for _, k := range pol.Trusted {
		if KeyID(k) == sig.KeyID {
			key = k
		}
	}
	if key == nil {
		return nil, reject("signed by key %s, which is not trusted here", sig.KeyID)
	}
	if !ed25519.Verify(key, raw, sigBytes) {
		return nil, reject("signature does not verify with key %s", sig.KeyID)
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, reject("manifest unreadable: %v", err)
	}
	if err := m.check(); err != nil {
		return nil, err
	}
	if pol.Installed != "" {
		c, err := CompareVersions(m.Version, pol.Installed)
		if err != nil {
			return nil, reject("installed version %q is not a semantic version", pol.Installed)
		}
		if c < 0 && !pol.AllowDowngrade {
			return nil, reject("%s is older than the installed %s; downgrades need allow_downgrade", m.Version, pol.Installed)
		}
		if c == 0 && !pol.AllowDowngrade {
			return nil, reject("%s is already installed", m.Version)
		}
		if m.MinFromVersion != "" {
			if c, _ := CompareVersions(pol.Installed, m.MinFromVersion); c < 0 {
				return nil, reject("this update needs at least %s installed first (installed: %s)", m.MinFromVersion, pol.Installed)
			}
		}
	}
	want := map[string]File{}
	for _, f := range m.Files {
		want[f.Path] = f
	}
	var total int64
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, reject("archive corrupt: %v", err)
		}
		if h.Typeflag == tar.TypeDir {
			continue
		}
		p, ok := strings.CutPrefix(h.Name, "payload/")
		f, listed := want[p]
		if !ok || !listed || h.Typeflag != tar.TypeReg {
			return nil, reject("unlisted or unexpected entry %s", h.Name)
		}
		delete(want, p)
		if h.Size != f.Size {
			return nil, reject("%s is %d bytes, manifest says %d", p, h.Size, f.Size)
		}
		if total += h.Size; total > maxPayload {
			return nil, reject("payload larger than %d bytes", maxPayload)
		}
		hs := sha256.New()
		var src io.Reader = io.TeeReader(tr, hs)
		if visit != nil {
			if err := visit(f, src); err != nil {
				return nil, err
			}
		}
		if _, err := io.Copy(io.Discard, src); err != nil {
			return nil, reject("reading %s: %v", p, err)
		}
		if got := hex.EncodeToString(hs.Sum(nil)); got != f.SHA256 {
			return nil, reject("%s has SHA-256 %s, manifest says %s", p, got, f.SHA256)
		}
	}
	for p := range want {
		return nil, reject("%s is listed but missing", p)
	}
	return &Verified{Manifest: m, KeyID: sig.KeyID}, nil
}

// VerifyFile verifies a bundle on disk.
func VerifyFile(name string, pol Policy) (*Verified, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Verify(f, pol, nil)
}
