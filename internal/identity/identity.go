// Package identity manages users, sessions and API tokens (ADR-0014).
package identity

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/pkg/clip"
)

// Token prefixes make leaked tokens recognisable by secret scanners.
const (
	SessionPrefix  = "aes_"
	APITokenPrefix = "aet_"
)

// Principal is an authenticated actor.
type Principal struct {
	UserID        string
	Email         string
	DisplayName   string
	Kind          string // "user" (session) or "api_token" or "worker"
	PlatformAdmin bool
	SessionID     string
	SecondFactor  bool // the session was signed in with a second factor
	// SSOTenantID is the organization whose identity provider signed the session in. Such a
	// session is good for that organization only; see InOrg.
	SSOTenantID string
	Directory   bool // that provider is a directory: a password was checked, nothing more
	// For API tokens: the token is bound to one tenant and a set of scopes.
	TokenTenantID string
	TokenID       string
	Scopes        []string
	Service       bool // a service account acting through a token
}

// Actor returns a stable audit actor string.
func (p *Principal) Actor() string {
	if p.Kind == "worker" {
		return "worker"
	}
	if p.Service {
		return p.DisplayName // "service:<name>"
	}
	return "user:" + p.Email
}

// InOrg reports whether the credential may act in an organization at all. An organization
// chooses its own identity provider, so what that provider says about a person counts only
// inside that organization, never in another one or for the platform.
func (p *Principal) InOrg(orgID string) bool {
	switch p.Kind {
	case "api_token":
		return p.TokenTenantID == orgID
	case "user":
		return p.SSOTenantID == "" || p.SSOTenantID == orgID
	}
	return true
}

// User is a platform user.
type User struct {
	ID            string     `json:"id"`
	Email         string     `json:"email"`
	DisplayName   string     `json:"display_name"`
	PlatformAdmin bool       `json:"platform_admin"`
	CreatedAt     time.Time  `json:"created_at"`
	LastLoginAt   *time.Time `json:"last_login_at,omitempty"`
}

// ErrInvalidCredentials is returned for any failed login (no user enumeration).
var ErrInvalidCredentials = errors.New("invalid credentials")

// Service implements identity operations.
type Service struct {
	DB     *db.DB
	Sealer Sealer // protects authenticator secrets
}

func hashToken(tok string) []byte {
	h := sha256.Sum256([]byte(tok))
	return h[:]
}

// NormalizeEmail lowercases and trims an email address.
func NormalizeEmail(e string) string { return strings.ToLower(strings.TrimSpace(e)) }

// CreateUser inserts a user (inside a system transaction).
func (s *Service) CreateUser(ctx context.Context, tx pgx.Tx, email, name, password string, admin bool) (*User, error) {
	email = NormalizeEmail(email)
	if !strings.Contains(email, "@") || len(email) > 254 {
		return nil, errors.New("invalid email")
	}
	hash, err := HashPassword(password)
	if err != nil {
		return nil, err
	}
	u := &User{ID: ids.New(), Email: email, DisplayName: name, PlatformAdmin: admin}
	err = tx.QueryRow(ctx, `INSERT INTO users(id,email,display_name,password_hash,is_platform_admin)
		VALUES ($1,$2,$3,$4,$5) RETURNING created_at`, u.ID, email, name, hash, admin).Scan(&u.CreatedAt)
	return u, err
}

// FindUserByEmail returns a user ID by email.
func (s *Service) FindUserByEmail(ctx context.Context, tx pgx.Tx, email string) (*User, error) {
	u := &User{}
	err := tx.QueryRow(ctx, `SELECT id,email,display_name,is_platform_admin,created_at,last_login_at FROM users WHERE email=$1`,
		NormalizeEmail(email)).Scan(&u.ID, &u.Email, &u.DisplayName, &u.PlatformAdmin, &u.CreatedAt, &u.LastLoginAt)
	return u, db.NotFound(err)
}

// Login verifies credentials, and the code when a second factor is set up, and creates a session. Returns the plaintext token once.
func (s *Service) Login(ctx context.Context, email, password, code, userAgent, ip string, ttl time.Duration) (string, *User, error) {
	var token string
	u := &User{}
	err := s.DB.System(ctx, func(tx pgx.Tx) error {
		var hash *string
		var disabled bool
		err := tx.QueryRow(ctx, `SELECT id,email,display_name,is_platform_admin,created_at,password_hash,disabled
			FROM users WHERE email=$1 AND kind='human'`, NormalizeEmail(email)).
			Scan(&u.ID, &u.Email, &u.DisplayName, &u.PlatformAdmin, &u.CreatedAt, &hash, &disabled)
		if errors.Is(err, pgx.ErrNoRows) {
			VerifyPassword(dummyHash, password)
			return ErrInvalidCredentials
		}
		if err != nil {
			return err
		}
		if hash == nil || disabled || !VerifyPassword(*hash, password) {
			return ErrInvalidCredentials
		}
		second, err := s.SignInCode(ctx, tx, u.ID, code)
		if err != nil {
			return err
		}
		now := time.Now()
		u.LastLoginAt = &now
		token, err = s.IssueSession(ctx, tx, SessionInput{UserID: u.ID, SecondFactor: second, UserAgent: userAgent, IP: ip, TTL: ttl})
		return err
	})
	return token, u, err
}

func trunc(s string, n int) string {
	if len(s) > n {
		return clip.Text(s, n)
	}
	return s
}

// Resolve authenticates a bearer token (session or API token).
func (s *Service) Resolve(ctx context.Context, token string) (*Principal, error) {
	if !strings.HasPrefix(token, SessionPrefix) && !strings.HasPrefix(token, APITokenPrefix) {
		return nil, ErrInvalidCredentials
	}
	p := &Principal{}
	err := s.DB.System(ctx, func(tx pgx.Tx) error {
		if strings.HasPrefix(token, SessionPrefix) {
			p.Kind = "user"
			if err := tx.QueryRow(ctx, `SELECT u.id,u.email,u.display_name,u.is_platform_admin,s.id,s.second_factor,coalesce(s.sso_tenant_id::text,''),s.directory
				FROM sessions s JOIN users u ON u.id=s.user_id
				WHERE s.token_hash=$1 AND s.revoked_at IS NULL AND s.expires_at > now() AND NOT u.disabled AND u.kind='human'`,
				hashToken(token)).Scan(&p.UserID, &p.Email, &p.DisplayName, &p.PlatformAdmin, &p.SessionID, &p.SecondFactor, &p.SSOTenantID, &p.Directory); err != nil {
				return err
			}
			if p.SSOTenantID != "" {
				p.PlatformAdmin = false // an organization's provider cannot vouch for a platform administrator
			}
			_, err := tx.Exec(ctx, `UPDATE sessions SET last_seen_at=now() WHERE id=$1 AND (last_seen_at IS NULL OR last_seen_at < now() - interval '1 minute')`, p.SessionID)
			return err
		}
		p.Kind = "api_token"
		// A delegated token is valid only while its whole parent chain is.
		if err := tx.QueryRow(ctx, `SELECT u.id,u.email,u.display_name,t.tenant_id,t.scopes,t.id,u.kind='service'
			FROM api_tokens t JOIN users u ON u.id=t.user_id
			WHERE t.token_hash=$1 AND t.revoked_at IS NULL AND t.expires_at > now() AND NOT u.disabled
			  AND NOT EXISTS (
			    WITH RECURSIVE chain AS (
			      SELECT parent_token_id AS id FROM api_tokens WHERE id=t.id
			      UNION ALL SELECT a.parent_token_id FROM api_tokens a JOIN chain c ON a.id=c.id WHERE c.id IS NOT NULL)
			    SELECT 1 FROM chain c JOIN api_tokens a ON a.id=c.id WHERE a.revoked_at IS NOT NULL OR a.expires_at <= now())`,
			hashToken(token)).Scan(&p.UserID, &p.Email, &p.DisplayName, &p.TokenTenantID, &p.Scopes, &p.TokenID, &p.Service); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE api_tokens SET last_used_at=now() WHERE id=$1 AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')`, p.TokenID)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrInvalidCredentials
	}
	return p, err
}

// RevokeSession revokes a session by ID.
func (s *Service) RevokeSession(ctx context.Context, sessionID string) error {
	return s.DB.System(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL`, sessionID)
		return err
	})
}

// APIToken is token metadata (never the secret).
type APIToken struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Scopes     []string   `json:"scopes"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	ParentID   *string    `json:"parent_token_id,omitempty"`
}

// CreateAPIToken creates a tenant-bound token in tx and returns the plaintext once.
func (s *Service) CreateAPIToken(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, name string, scopes []string, ttl time.Duration) (string, *APIToken, error) {
	tok := ids.Token(APITokenPrefix)
	t := &APIToken{ID: ids.New(), Name: name, Scopes: scopes}
	err := tx.QueryRow(ctx, `INSERT INTO api_tokens(id,tenant_id,cell_id,user_id,name,token_hash,scopes,expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING created_at, expires_at`,
		t.ID, tenantID, cellID, userID, name, hashToken(tok), scopes, time.Now().Add(ttl)).Scan(&t.CreatedAt, &t.ExpiresAt)
	return tok, t, err
}

// ListAPITokens lists a user's tokens in a tenant.
func (s *Service) ListAPITokens(ctx context.Context, tx pgx.Tx, userID string) ([]APIToken, error) {
	rows, err := tx.Query(ctx, `SELECT id,name,scopes,created_at,expires_at,revoked_at,last_used_at,parent_token_id::text
		FROM api_tokens WHERE user_id=$1 ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (APIToken, error) {
		var t APIToken
		err := r.Scan(&t.ID, &t.Name, &t.Scopes, &t.CreatedAt, &t.ExpiresAt, &t.RevokedAt, &t.LastUsedAt, &t.ParentID)
		return t, err
	})
}

// RevokeAPIToken revokes one of the user's tokens.
func (s *Service) RevokeAPIToken(ctx context.Context, tx pgx.Tx, userID, tokenID string) error {
	tag, err := tx.Exec(ctx, `UPDATE api_tokens SET revoked_at=now() WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL`, tokenID, userID)
	if err == nil && tag.RowsAffected() == 0 {
		return db.ErrNotFound
	}
	return err
}
