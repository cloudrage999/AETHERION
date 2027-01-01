// Package secrets resolves secret references. Plaintext secrets are never stored in
// connection config, events, logs or evidence. Supported references:
//
//	local:<name>  encrypted (AES-256-GCM) in the platform database, bound to the tenant
//	env:<VAR>     environment variable on the control-plane host
//	vault:<mount>/<path>#<field>  OpenBao / Vault KV v2 (CAP-SEC-014)
//	plugin:<name>:<path>          a secret-store plugin (CAP-SEC-015)
//
// All but local: read installation-wide stores and need a grant (grants.go).
package secrets

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"github.com/aetherion/aetherion/internal/quota"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/pkg/plugin"
	"github.com/aetherion/aetherion/pkg/provider"
)

// Service manages the local secret store.
type Service struct {
	DB    *db.DB
	Key   []byte   // 32 bytes
	Vault *OpenBao // nil when no OpenBao is configured
	// Plugins are operator-installed secret-store plugins by name (CAP-SEC-015); a reference
	// plugin:<name>:<path> resolves through one of them.
	Plugins map[string]*plugin.SecretClient

	// SharedAllowed decides whether an organization may use a shared reference (grants.go); nil
	// asks the grants in the database.
	SharedAllowed func(ctx context.Context, tenantID, ref string) error

	// Customer-managed keys (byok.go).
	KMSHTTP      *http.Client  // nil: TransitHTTP()
	KMSAllowHTTP bool          // accept http:// key services (testing only)
	KeyCacheTTL  time.Duration // how long an unwrapped data key is kept; default 5m, <0 disables
	keys         keyCache
}

var nameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)

func (s *Service) aead() (cipher.AEAD, error) {
	if len(s.Key) != 32 {
		return nil, errors.New("secrets: master key must be 32 bytes")
	}
	b, err := aes.NewCipher(s.Key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// Put stores (or replaces) a local secret and returns its reference.
func (s *Service) Put(ctx context.Context, tx pgx.Tx, tenantID, cellID, name, value string) (string, error) {
	if !nameRe.MatchString(name) {
		return "", errors.New("invalid secret name")
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM secrets WHERE tenant_id=$1 AND name=$2)`, tenantID, name).Scan(&exists); err != nil {
		return "", err
	}
	if !exists {
		if err := quota.Check(ctx, tx, tenantID, "secrets", 1); err != nil {
			return "", err
		}
	}
	nonce, ct, keyID, err := s.sealFor(ctx, tx, tenantID, name, []byte(value))
	if err != nil {
		return "", err
	}
	_, err = tx.Exec(ctx, `INSERT INTO secrets(id,tenant_id,cell_id,name,nonce,ciphertext,key_id) VALUES ($1,$2,$3,$4,$5,$6,$7)
		ON CONFLICT (tenant_id,name) DO UPDATE SET nonce=EXCLUDED.nonce, ciphertext=EXCLUDED.ciphertext, key_id=EXCLUDED.key_id, created_at=now()`,
		ids.New(), tenantID, cellID, name, nonce, ct, keyID)
	return "local:" + name, err
}

var pluginNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// ValidRef reports whether ref is syntactically a supported reference (or empty).
func ValidRef(ref string) bool {
	if ref == "" {
		return true
	}
	kind, rest, ok := strings.Cut(ref, ":")
	if !ok || rest == "" {
		return false
	}
	switch kind {
	case "local":
		return nameRe.MatchString(rest)
	case "env":
		return regexp.MustCompile(`^AETHER_SECRET_[A-Z0-9_]+$`).MatchString(rest)
	case "vault":
		_, _, _, err := ParseVaultRef(rest)
		return err == nil
	case "plugin":
		name, p, ok := strings.Cut(rest, ":")
		if !ok || !pluginNameRe.MatchString(name) {
			return false
		}
		_, err := provider.CleanFilePath(p)
		return err == nil
	}
	return false
}

// Resolve returns the plaintext for a reference. Callers must only hand it to the execution plane
// for a job that needs it, never to browsers or logs.
func (s *Service) Resolve(ctx context.Context, tenantID, ref string) (string, error) {
	if ref == "" {
		return "", nil
	}
	if !ValidRef(ref) {
		return "", fmt.Errorf("invalid secret reference")
	}
	if Shared(ref) {
		if err := s.checkShared(ctx, tenantID, ref); err != nil {
			return "", err
		}
	}
	kind, rest, _ := strings.Cut(ref, ":")
	switch kind {
	case "env":
		v, ok := os.LookupEnv(rest)
		if !ok {
			return "", fmt.Errorf("secret reference %s not set on control plane", ref)
		}
		return v, nil
	case "vault":
		return s.Vault.Read(ctx, rest)
	case "plugin":
		name, p, _ := strings.Cut(rest, ":")
		c := s.Plugins[name]
		if c == nil {
			return "", fmt.Errorf("secret reference %s: no secret-store plugin named %s is installed", ref, name)
		}
		v, err := c.Resolve(ctx, p)
		if err != nil {
			return "", fmt.Errorf("secret reference %s: %w", ref, err)
		}
		return v, nil
	}
	var pt []byte
	err := s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var nonce, ct []byte
		var keyID *string
		if err := tx.QueryRow(ctx, `SELECT nonce,ciphertext,key_id::text FROM secrets WHERE tenant_id=$1 AND name=$2`, tenantID, rest).Scan(&nonce, &ct, &keyID); err != nil {
			return db.NotFound(err)
		}
		var err error
		pt, err = s.openFor(ctx, tx, tenantID, rest, keyID, nonce, ct)
		return err
	})
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

// Seal encrypts platform-owned key material (for example blueprint signing keys) with the
// master key. aad binds the ciphertext to its tenant and purpose so it cannot be swapped.
func (s *Service) Seal(plaintext []byte, aad string) (nonce, ciphertext []byte, err error) {
	g, err := s.aead()
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return nonce, g.Seal(nil, nonce, plaintext, []byte(aad)), nil
}

// Open decrypts material produced by Seal with the same aad.
func (s *Service) Open(nonce, ciphertext []byte, aad string) ([]byte, error) {
	g, err := s.aead()
	if err != nil {
		return nil, err
	}
	pt, err := g.Open(nil, nonce, ciphertext, []byte(aad))
	if err != nil {
		return nil, errors.New("sealed material decryption failed")
	}
	return pt, nil
}
