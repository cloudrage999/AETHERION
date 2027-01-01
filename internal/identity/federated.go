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

// SetUserDisabled enables or disables a user and revokes their sessions when disabling.
func (s *Service) SetUserDisabled(ctx context.Context, tx pgx.Tx, userID string, disabled bool) error {
	if _, err := tx.Exec(ctx, `UPDATE users SET disabled=$2 WHERE id=$1 AND kind='human'`, userID, disabled); err != nil {
		return err
	}
	if disabled {
		_, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at=now(), revoked_by='scim', revoke_reason='deprovisioned' WHERE user_id=$1 AND revoked_at IS NULL`, userID)
		return err
	}
	return nil
}

// SessionInput says who signed in and how.
type SessionInput struct {
	UserID        string
	SecondFactor  bool   // a second factor was checked here
	SSOTenantID   string // the organization whose identity provider vouched, if one did
	UserAgent, IP string
	TTL           time.Duration
}

// IssueSession creates a session for an already authenticated user and returns the token once.
func (s *Service) IssueSession(ctx context.Context, tx pgx.Tx, in SessionInput) (string, error) {
	token := ids.Token(SessionPrefix)
	if _, err := tx.Exec(ctx, `INSERT INTO sessions(id,user_id,token_hash,expires_at,user_agent,ip,second_factor,sso_tenant_id) VALUES ($1,$2,$3,$4,$5,$6,$7,nullif($8,'')::uuid)`,
		ids.New(), in.UserID, hashToken(token), time.Now().Add(in.TTL), trunc(in.UserAgent, 256), in.IP, in.SecondFactor, in.SSOTenantID); err != nil {
		return "", err
	}
	_, err := tx.Exec(ctx, `UPDATE users SET last_login_at=now() WHERE id=$1`, in.UserID)
	return token, err
}
