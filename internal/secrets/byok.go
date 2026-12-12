package secrets

// Customer-managed keys (BYOK, CAP-SEC-016). A tenant can move its local secrets from the
// platform master key to a data key (DEK) that only the customer's key service can unwrap.
// Disabling or deleting the customer key makes those secrets unreadable to AETHERION,
// immediately for new unwraps and within the cache lifetime for the process holding the DEK.

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/ids"
)

// DefaultKeyCacheTTL bounds how long an unwrapped data key stays in memory.
const DefaultKeyCacheTTL = 5 * time.Minute

type cachedKey struct {
	dek     []byte
	expires time.Time
}

type keyCache struct {
	mu sync.Mutex
	m  map[string]cachedKey
}

func (s *Service) cacheTTL() time.Duration {
	if s.KeyCacheTTL != 0 {
		return s.KeyCacheTTL
	}
	return DefaultKeyCacheTTL
}

// FlushKeys drops every cached data key, so the next use asks the key service again.
func (s *Service) FlushKeys() {
	s.keys.mu.Lock()
	s.keys.m = nil
	s.keys.mu.Unlock()
}

// KMSConfig is a tenant's key service settings, as given by an administrator.
type KMSConfig struct {
	Addr  string `json:"addr"`
	Mount string `json:"mount"`
	Key   string `json:"key"`
	Token string `json:"token"` // write-only
}

// KMSStatus is what the API shows: never the token, never key material.
type KMSStatus struct {
	Enabled       bool       `json:"enabled"`
	Kind          string     `json:"kind,omitempty"`
	Addr          string     `json:"addr,omitempty"`
	Mount         string     `json:"mount,omitempty"`
	Key           string     `json:"key,omitempty"`
	KEKVersion    int        `json:"kek_version,omitempty"`
	EnabledBy     string     `json:"enabled_by,omitempty"`
	EnabledAt     *time.Time `json:"enabled_at,omitempty"`
	RotatedAt     *time.Time `json:"rotated_at,omitempty"`
	LastOKAt      *time.Time `json:"last_ok_at,omitempty"`
	LastError     *string    `json:"last_error,omitempty"`
	SecretsByok   int        `json:"secrets_customer_key"`
	SecretsMaster int        `json:"secrets_platform_key"`
}

// KMSError is a refusal with an HTTP-ish status.
type KMSError struct {
	Code int
	Msg  string
}

func (e *KMSError) Error() string { return e.Msg }

func kmsErr(code int, f string, a ...any) error { return &KMSError{code, fmt.Sprintf(f, a...)} }

// ErrKeyUnavailable is returned (wrapped) when a secret's customer key cannot be used.
var ErrKeyUnavailable = errors.New("customer-managed key unavailable")

type kmsRow struct {
	addr, mount, key string
	nonce, ct        []byte
	status           string
	activeKey        *string
}

func (s *Service) transit(tenantID string, r *kmsRow) (*Transit, error) {
	tok, err := s.Open(r.nonce, r.ct, "kms-token:"+tenantID)
	if err != nil {
		return nil, err
	}
	return &Transit{Addr: r.addr, Mount: r.mount, Key: r.key, Token: string(tok), HTTP: s.KMSHTTP}, nil
}

func loadKMS(ctx context.Context, tx pgx.Tx, tenantID string) (*kmsRow, error) {
	var r kmsRow
	err := tx.QueryRow(ctx, `SELECT addr, mount, key_name, token_nonce, token_ct, status, active_key_id::text FROM tenant_kms WHERE tenant_id=$1`, tenantID).
		Scan(&r.addr, &r.mount, &r.key, &r.nonce, &r.ct, &r.status, &r.activeKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &r, err
}

// dataKey returns the plaintext DEK for keyID, unwrapping it with the customer key unless
// it is cached. Failures are recorded on the tenant's KMS status.
func (s *Service) dataKey(ctx context.Context, tx pgx.Tx, tenantID, keyID string) ([]byte, error) {
	now := time.Now()
	s.keys.mu.Lock()
	if c, ok := s.keys.m[keyID]; ok && s.cacheTTL() > 0 && now.Before(c.expires) {
		s.keys.mu.Unlock()
		return c.dek, nil
	}
	s.keys.mu.Unlock()
	r, err := loadKMS(ctx, tx, tenantID)
	if err != nil {
		return nil, err
	}
	if r == nil {
		return nil, fmt.Errorf("%w: no key service configured", ErrKeyUnavailable)
	}
	var wrapped string
	if err := tx.QueryRow(ctx, `SELECT wrapped FROM tenant_data_keys WHERE id=$1 AND tenant_id=$2`, keyID, tenantID).Scan(&wrapped); err != nil {
		return nil, fmt.Errorf("%w: data key not found", ErrKeyUnavailable)
	}
	t, err := s.transit(tenantID, r)
	if err != nil {
		return nil, err
	}
	dek, err := t.Unwrap(ctx, wrapped)
	if err != nil {
		s.noteKMS(tenantID, err)
		return nil, fmt.Errorf("%w: %v", ErrKeyUnavailable, err)
	}
	s.noteKMS(tenantID, nil)
	s.keys.mu.Lock()
	if s.keys.m == nil {
		s.keys.m = map[string]cachedKey{}
	}
	s.keys.m[keyID] = cachedKey{dek: dek, expires: now.Add(s.cacheTTL())}
	s.keys.mu.Unlock()
	return dek, nil
}

// noteKMS records the last key service outcome outside the caller's transaction, so a
// failure is visible even when the caller rolls back.
func (s *Service) noteKMS(tenantID string, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if err != nil {
			_, e := tx.Exec(ctx, `UPDATE tenant_kms SET last_error=$2, last_error_at=now() WHERE tenant_id=$1`, tenantID, err.Error())
			return e
		}
		_, e := tx.Exec(ctx, `UPDATE tenant_kms SET last_ok_at=now(), last_error=NULL WHERE tenant_id=$1 AND (last_ok_at IS NULL OR last_ok_at < now() - interval '30 seconds' OR last_error IS NOT NULL)`, tenantID)
		return e
	})
}

func gcm(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// sealFor encrypts a secret value for a tenant: under its active customer data key when
// BYOK is on, otherwise under the master key. It returns the key id (nil for master).
func (s *Service) sealFor(ctx context.Context, tx pgx.Tx, tenantID, name string, value []byte) (nonce, ct []byte, keyID *string, err error) {
	r, err := loadKMS(ctx, tx, tenantID)
	if err != nil {
		return nil, nil, nil, err
	}
	var g cipher.AEAD
	if r != nil && r.status == "active" && r.activeKey != nil {
		dek, err := s.dataKey(ctx, tx, tenantID, *r.activeKey)
		if err != nil {
			return nil, nil, nil, err
		}
		if g, err = gcm(dek); err != nil {
			return nil, nil, nil, err
		}
		keyID = r.activeKey
	} else if g, err = s.aead(); err != nil {
		return nil, nil, nil, err
	}
	nonce = make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, nil, err
	}
	return nonce, g.Seal(nil, nonce, value, []byte(tenantID+"|"+name)), keyID, nil
}

func (s *Service) openFor(ctx context.Context, tx pgx.Tx, tenantID, name string, keyID *string, nonce, ct []byte) ([]byte, error) {
	var g cipher.AEAD
	var err error
	if keyID != nil {
		dek, err := s.dataKey(ctx, tx, tenantID, *keyID)
		if err != nil {
			return nil, err
		}
		if g, err = gcm(dek); err != nil {
			return nil, err
		}
	} else if g, err = s.aead(); err != nil {
		return nil, err
	}
	pt, err := g.Open(nil, nonce, ct, []byte(tenantID+"|"+name))
	if err != nil {
		return nil, errors.New("secret decryption failed")
	}
	return pt, nil
}

// reencrypt moves every local secret of the tenant to the given key (nil: master key).
func (s *Service) reencrypt(ctx context.Context, tx pgx.Tx, tenantID string, to *string, toAEAD cipher.AEAD) (int, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, name, nonce, ciphertext, key_id::text FROM secrets WHERE tenant_id=$1 FOR UPDATE`, tenantID)
	if err != nil {
		return 0, err
	}
	type sec struct {
		id, name  string
		nonce, ct []byte
		key       *string
	}
	var all []sec
	for rows.Next() {
		var x sec
		if err := rows.Scan(&x.id, &x.name, &x.nonce, &x.ct, &x.key); err != nil {
			rows.Close()
			return 0, err
		}
		all = append(all, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, x := range all {
		pt, err := s.openFor(ctx, tx, tenantID, x.name, x.key, x.nonce, x.ct)
		if err != nil {
			return 0, fmt.Errorf("secret %s: %w", x.name, err)
		}
		nonce := make([]byte, toAEAD.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			return 0, err
		}
		ct := toAEAD.Seal(nil, nonce, pt, []byte(tenantID+"|"+x.name))
		if _, err := tx.Exec(ctx, `UPDATE secrets SET nonce=$2, ciphertext=$3, key_id=$4 WHERE id=$1`, x.id, nonce, ct, to); err != nil {
			return 0, err
		}
	}
	return len(all), nil
}

// EnableKMS turns on (or re-points) BYOK for a tenant: it proves the key service can wrap
// and unwrap, creates a fresh data key wrapped by the customer key, and re-encrypts every
// local secret under it, in one transaction.
func (s *Service) EnableKMS(ctx context.Context, tenantID, cellID, actor string, in KMSConfig) (int, error) {
	t := &Transit{Addr: in.Addr, Mount: in.Mount, Key: in.Key, Token: in.Token, HTTP: s.KMSHTTP}
	if t.Mount == "" {
		t.Mount = "transit"
	}
	if err := t.Validate(s.KMSAllowHTTP); err != nil {
		return 0, kmsErr(400, "%v", err)
	}
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return 0, err
	}
	wrapped, err := t.Wrap(ctx, dek)
	if err != nil {
		return 0, kmsErr(424, "%v", err)
	}
	back, err := t.Unwrap(ctx, wrapped)
	if err != nil || string(back) != string(dek) {
		return 0, kmsErr(424, "the key service could not unwrap what it wrapped: %v", err)
	}
	tn, tct, err := s.Seal([]byte(t.Token), "kms-token:"+tenantID)
	if err != nil {
		return 0, err
	}
	g, err := gcm(dek)
	if err != nil {
		return 0, err
	}
	keyID := ids.New()
	var moved int
	err = s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO tenant_data_keys(id,tenant_id,wrapped,kek_version,status) VALUES ($1,$2,$3,$4,'active')`,
			keyID, tenantID, wrapped, KeyVersion(wrapped)); err != nil {
			return err
		}
		// Secrets still under a previous customer key are read with the old configuration
		// before it is replaced.
		if moved, err = s.reencrypt(ctx, tx, tenantID, &keyID, g); err != nil {
			return kmsErr(424, "re-encrypting secrets: %v", err)
		}
		if _, err := tx.Exec(ctx, `UPDATE tenant_data_keys SET status='retired' WHERE tenant_id=$1 AND id<>$2`, tenantID, keyID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO tenant_kms(tenant_id,cell_id,kind,addr,mount,key_name,token_nonce,token_ct,status,active_key_id,enabled_by,last_ok_at)
			VALUES ($1,$2,'transit',$3,$4,$5,$6,$7,'active',$8,$9,now())
			ON CONFLICT (tenant_id) DO UPDATE SET addr=$3, mount=$4, key_name=$5, token_nonce=$6, token_ct=$7, status='active', active_key_id=$8,
			  enabled_by=$9, enabled_at=now(), disabled_at=NULL, last_ok_at=now(), last_error=NULL`,
			tenantID, cellID, t.Addr, t.Mount, t.Key, tn, tct, keyID, actor)
		return err
	})
	if err != nil {
		return 0, err
	}
	s.keys.mu.Lock()
	if s.keys.m == nil {
		s.keys.m = map[string]cachedKey{}
	}
	s.keys.m[keyID] = cachedKey{dek: dek, expires: time.Now().Add(s.cacheTTL())}
	s.keys.mu.Unlock()
	return moved, nil
}

// RotateKMS rewraps the tenant's data key under the newest version of the customer key
// (after the customer rotated it), so older key versions can be retired at the service.
func (s *Service) RotateKMS(ctx context.Context, tenantID string) (int, error) {
	var version int
	err := s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		r, err := loadKMS(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		if r == nil || r.status != "active" || r.activeKey == nil {
			return kmsErr(409, "customer-managed keys are not enabled")
		}
		var wrapped string
		if err := tx.QueryRow(ctx, `SELECT wrapped FROM tenant_data_keys WHERE id=$1 FOR UPDATE`, *r.activeKey).Scan(&wrapped); err != nil {
			return err
		}
		t, err := s.transit(tenantID, r)
		if err != nil {
			return err
		}
		nw, err := t.Rewrap(ctx, wrapped)
		if err != nil {
			return kmsErr(424, "%v", err)
		}
		version = KeyVersion(nw)
		if _, err := tx.Exec(ctx, `UPDATE tenant_data_keys SET wrapped=$2, kek_version=$3, rewrapped_at=now() WHERE id=$1`, *r.activeKey, nw, version); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE tenant_kms SET rotated_at=now() WHERE tenant_id=$1`, tenantID)
		return err
	})
	return version, err
}

// DisableKMS moves the tenant's secrets back under the platform master key. It needs the
// customer key one last time to read them.
func (s *Service) DisableKMS(ctx context.Context, tenantID string) (int, error) {
	g, err := s.aead()
	if err != nil {
		return 0, err
	}
	var moved int
	err = s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		r, err := loadKMS(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		if r == nil || r.status != "active" {
			return kmsErr(409, "customer-managed keys are not enabled")
		}
		if moved, err = s.reencrypt(ctx, tx, tenantID, nil, g); err != nil {
			return kmsErr(424, "re-encrypting secrets: %v", err)
		}
		if _, err := tx.Exec(ctx, `UPDATE tenant_data_keys SET status='retired' WHERE tenant_id=$1`, tenantID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE tenant_kms SET status='disabled', active_key_id=NULL, disabled_at=now() WHERE tenant_id=$1`, tenantID)
		return err
	})
	if err == nil {
		s.FlushKeys()
	}
	return moved, err
}

// KMS returns the tenant's BYOK status.
func (s *Service) KMS(ctx context.Context, tenantID string) (*KMSStatus, error) {
	st := &KMSStatus{}
	err := s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE key_id IS NOT NULL), count(*) FILTER (WHERE key_id IS NULL) FROM secrets WHERE tenant_id=$1`, tenantID).
			Scan(&st.SecretsByok, &st.SecretsMaster); err != nil {
			return err
		}
		var status string
		var ver *int
		err := tx.QueryRow(ctx, `SELECT k.kind, k.addr, k.mount, k.key_name, k.status, k.enabled_by, k.enabled_at, k.rotated_at, k.last_ok_at, k.last_error, d.kek_version
			FROM tenant_kms k LEFT JOIN tenant_data_keys d ON d.id=k.active_key_id WHERE k.tenant_id=$1`, tenantID).
			Scan(&st.Kind, &st.Addr, &st.Mount, &st.Key, &status, &st.EnabledBy, &st.EnabledAt, &st.RotatedAt, &st.LastOKAt, &st.LastError, &ver)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		st.Enabled = status == "active"
		if ver != nil {
			st.KEKVersion = *ver
		}
		return nil
	})
	return st, err
}
