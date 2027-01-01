package identity

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/ids"
)

// ErrDisabled is returned when a disabled user signs in through a federated provider.
var ErrDisabled = errors.New("user is disabled")

// EnsureFederatedUser finds a human user by email or creates one without a password, for
// sign-in through an identity provider or SCIM provisioning (CAP-TEN-008, CAP-TEN-011).
func (s *Service) EnsureFederatedUser(ctx context.Context, tx pgx.Tx, email, name string, create bool) (*User, bool, error) {
	email = NormalizeEmail(email)
	if !strings.Contains(email, "@") || len(email) > 254 {
		return nil, false, errors.New("invalid email")
	}
	u := &User{}
	var disabled bool
	var kind string
	err := tx.QueryRow(ctx, `SELECT id,email,display_name,is_platform_admin,created_at,last_login_at,disabled,kind FROM users WHERE email=$1`, email).
		Scan(&u.ID, &u.Email, &u.DisplayName, &u.PlatformAdmin, &u.CreatedAt, &u.LastLoginAt, &disabled, &kind)
	switch {
	case err == nil:
		if kind != "human" {
			return nil, false, errors.New("email belongs to a service account")
		}
		if disabled {
			return u, false, ErrDisabled
		}
		return u, false, nil
	case !errors.Is(err, pgx.ErrNoRows):
		return nil, false, err
	case !create:
		return nil, false, ErrInvalidCredentials
	}
	if strings.TrimSpace(name) == "" {
		name = email
	}
	u = &User{ID: ids.New(), Email: email, DisplayName: trunc(strings.TrimSpace(name), 200)}
	err = tx.QueryRow(ctx, `INSERT INTO users(id,email,display_name) VALUES ($1,$2,$3) RETURNING created_at`, u.ID, email, u.DisplayName).Scan(&u.CreatedAt)
	return u, true, err
}

// ManagedBy reports whether an account is the organization's to manage: it has no password here,
// is no platform administrator, and no other organization has it as a member or provisions it.
// Accounts are shared by every organization of the installation, so provisioning may change the
// account itself (its name, whether it is disabled) only when this holds. It works in a
// tenant-scoped transaction too.
func (s *Service) ManagedBy(ctx context.Context, tx pgx.Tx, userID, tenantID string) (bool, error) {
	var before string
	if err := tx.QueryRow(ctx, `SELECT coalesce(current_setting('app.system', true),'')`).Scan(&before); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('app.system','on',true)`); err != nil {
		return false, err
	}
	var ok bool
	err := tx.QueryRow(ctx, `SELECT u.password_hash IS NULL AND NOT u.is_platform_admin
		AND NOT EXISTS (SELECT 1 FROM memberships WHERE user_id=u.id AND tenant_id<>$2)
		AND NOT EXISTS (SELECT 1 FROM scim_users WHERE user_id=u.id AND tenant_id<>$2)
		FROM users u WHERE u.id=$1`, userID, tenantID).Scan(&ok)
	if err != nil {
		return false, err // the caller's transaction is over
	}
	_, err = tx.Exec(ctx, `SELECT set_config('app.system',$1,true)`, before)
	return ok, err
}

// EnableUser lifts a disabled account.
func (s *Service) EnableUser(ctx context.Context, tx pgx.Tx, userID string) error {
	_, err := tx.Exec(ctx, `UPDATE users SET disabled=false, disabled_at=NULL WHERE id=$1 AND kind='human'`, userID)
	return err
}

// SessionInput says who signed in and how.
type SessionInput struct {
	UserID        string
	SecondFactor  bool   // a second factor was checked here
	SSOTenantID   string // the organization whose identity provider vouched, if one did
	Directory     bool   // it vouched with a directory password (LDAP)
	UserAgent, IP string
	TTL           time.Duration
}

// IssueSession creates a session for an already authenticated user and returns the token once.
func (s *Service) IssueSession(ctx context.Context, tx pgx.Tx, in SessionInput) (string, error) {
	token := ids.Token(SessionPrefix)
	if _, err := tx.Exec(ctx, `INSERT INTO sessions(id,user_id,token_hash,expires_at,user_agent,ip,second_factor,sso_tenant_id,directory) VALUES ($1,$2,$3,$4,$5,$6,$7,nullif($8,'')::uuid,$9)`,
		ids.New(), in.UserID, hashToken(token), time.Now().Add(in.TTL), trunc(in.UserAgent, 256), in.IP, in.SecondFactor, in.SSOTenantID, in.Directory); err != nil {
		return "", err
	}
	_, err := tx.Exec(ctx, `UPDATE users SET last_login_at=now() WHERE id=$1`, in.UserID)
	return token, err
}
