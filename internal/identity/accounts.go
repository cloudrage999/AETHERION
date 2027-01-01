package identity

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// ServiceAccount is a non-human principal bound to one organisation (CAP-TEN-007). It has
// no password and cannot log in; it acts only through API tokens an administrator issues,
// and it always has a human owner who answers for it.
type ServiceAccount struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Role        string     `json:"role"`
	OwnerID     *string    `json:"owner_id,omitempty"`
	OwnerEmail  *string    `json:"owner_email,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	DisabledAt  *time.Time `json:"disabled_at,omitempty"`
	Tokens      []APIToken `json:"tokens,omitempty"`
}

var saName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,40}$`)

// ErrInvalid is a validation failure.
type ErrInvalid struct{ Msg string }

func (e *ErrInvalid) Error() string { return e.Msg }

// CreateServiceAccount creates the account (system transaction: users is global).
func (s *Service) CreateServiceAccount(ctx context.Context, tx pgx.Tx, tenantID, orgSlug, name, description, ownerID string) (*ServiceAccount, error) {
	if !saName.MatchString(name) {
		return nil, &ErrInvalid{"name must be 2-41 lowercase letters, digits or dashes"}
	}
	a := &ServiceAccount{ID: ids.New(), Name: name, Description: description, OwnerID: &ownerID}
	email := fmt.Sprintf("%s@%s.service.aetherion.invalid", name, orgSlug)
	err := tx.QueryRow(ctx, `INSERT INTO users(id,email,display_name,kind,service_tenant_id,service_owner_id,description)
		VALUES ($1,$2,$3,'service',$4,$5,$6) RETURNING created_at`, a.ID, email, "service:"+name, tenantID, ownerID, description).Scan(&a.CreatedAt)
	return a, err
}

// ServiceAccounts lists the organisation's accounts (system transaction).
func (s *Service) ServiceAccounts(ctx context.Context, tx pgx.Tx, tenantID string) ([]ServiceAccount, error) {
	rows, err := tx.Query(ctx, `SELECT u.id, substr(u.display_name, 9), u.description, COALESCE(m.role,''), u.service_owner_id::text, o.email, u.created_at, u.disabled_at
		FROM users u LEFT JOIN memberships m ON m.user_id=u.id AND m.tenant_id=$1 LEFT JOIN users o ON o.id=u.service_owner_id
		WHERE u.kind='service' AND u.service_tenant_id=$1 ORDER BY u.display_name`, tenantID)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (ServiceAccount, error) {
		var a ServiceAccount
		err := r.Scan(&a.ID, &a.Name, &a.Description, &a.Role, &a.OwnerID, &a.OwnerEmail, &a.CreatedAt, &a.DisabledAt)
		return a, err
	})
	if err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].Tokens, err = s.ListAPITokens(ctx, tx, out[i].ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// ServiceAccountOf checks that id is a service account of tenantID.
func (s *Service) ServiceAccountOf(ctx context.Context, tx pgx.Tx, tenantID, id string) error {
	var ok bool
	err := tx.QueryRow(ctx, `SELECT true FROM users WHERE id=$1 AND kind='service' AND service_tenant_id=$2`, id, tenantID).Scan(&ok)
	return db.NotFound(err)
}

// DisableUser disables an account, revoking its sessions and tokens.
func (s *Service) DisableUser(ctx context.Context, tx pgx.Tx, userID, by, reason string) error {
	if _, err := tx.Exec(ctx, `UPDATE users SET disabled=true, disabled_at=COALESCE(disabled_at, now()) WHERE id=$1`, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at=now(), revoked_by=$2, revoke_reason=$3 WHERE user_id=$1 AND revoked_at IS NULL`, userID, by, reason); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE api_tokens SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, userID)
	return err
}

// Session is a login session (never the token).
type Session struct {
	ID           string     `json:"id"`
	CreatedAt    time.Time  `json:"created_at"`
	ExpiresAt    time.Time  `json:"expires_at"`
	LastSeenAt   *time.Time `json:"last_seen_at,omitempty"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	RevokedBy    *string    `json:"revoked_by,omitempty"`
	RevokeReason *string    `json:"revoke_reason,omitempty"`
	UserAgent    *string    `json:"user_agent,omitempty"`
	IP           *string    `json:"ip,omitempty"`
	Current      bool       `json:"current"`
}

// Sessions lists a user's sessions of the last 30 days, newest first.
func (s *Service) Sessions(ctx context.Context, userID, currentID, ssoTenantID string) ([]Session, error) {
	var out []Session
	err := s.DB.System(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id,created_at,expires_at,last_seen_at,revoked_at,revoked_by,revoke_reason,user_agent,ip
			FROM sessions WHERE user_id=$1 AND ($2='' OR sso_tenant_id::text=$2) AND created_at > now() - interval '30 days' ORDER BY created_at DESC LIMIT 100`, userID, ssoTenantID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Session, error) {
			var x Session
			err := r.Scan(&x.ID, &x.CreatedAt, &x.ExpiresAt, &x.LastSeenAt, &x.RevokedAt, &x.RevokedBy, &x.RevokeReason, &x.UserAgent, &x.IP)
			x.Current = x.ID == currentID
			return x, err
		})
		return err
	})
	return out, err
}

// RevokeSessions revokes a user's sessions (one when sessionID is set, else all but keepID).
// It returns how many were revoked (CAP-TEN-012).
func (s *Service) RevokeSessions(ctx context.Context, userID, sessionID, keepID, by, reason string) (int, error) {
	return s.revokeSessions(ctx, userID, sessionID, keepID, "", by, reason)
}

// RevokeOwn ends one of the caller's own sessions, or all but the current one. A session from an
// organization's identity provider reaches only the sessions that provider signed in.
func (s *Service) RevokeOwn(ctx context.Context, p *Principal, sessionID, reason string) (int, error) {
	keep := p.SessionID
	if sessionID != "" {
		keep = ""
	}
	return s.revokeSessions(ctx, p.UserID, sessionID, keep, p.SSOTenantID, p.Actor(), reason)
}

func (s *Service) revokeSessions(ctx context.Context, userID, sessionID, keepID, ssoTenantID, by, reason string) (int, error) {
	var n int
	err := s.DB.System(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at=now(), revoked_by=$4, revoke_reason=$5
			WHERE user_id=$1 AND revoked_at IS NULL AND ($2 = '' OR id::text = $2) AND ($3 = '' OR id::text <> $3) AND ($6 = '' OR sso_tenant_id::text = $6)`,
			userID, sessionID, keepID, by, reason, ssoTenantID)
		n = int(tag.RowsAffected())
		return err
	})
	if err == nil && sessionID != "" && n == 0 {
		return 0, db.ErrNotFound
	}
	return n, err
}

// MaxDelegatedTTL bounds tokens minted by token exchange.
const MaxDelegatedTTL = time.Hour

// ErrDelegation is a refused token exchange.
var ErrDelegation = errors.New("delegation refused")

// Delegate mints a short-lived token for the same principal, narrower than the caller
// (CAP-TEN-017). From an API token the scopes must be a subset of the parent's and the
// child dies with the parent; from a session the scopes are explicit. TTL is capped.
func (s *Service) Delegate(ctx context.Context, tx pgx.Tx, p *Principal, tenantID, cellID, purpose string, scopes []string, ttl time.Duration, covers func(parent, req []string) bool) (string, *APIToken, error) {
	if ttl <= 0 || ttl > MaxDelegatedTTL {
		return "", nil, fmt.Errorf("%w: ttl must be between 1s and %s", ErrDelegation, MaxDelegatedTTL)
	}
	if len(scopes) == 0 {
		return "", nil, fmt.Errorf("%w: delegated tokens need explicit scopes", ErrDelegation)
	}
	var parent *string
	if p.Kind == "api_token" {
		if !covers(p.Scopes, scopes) {
			return "", nil, fmt.Errorf("%w: requested scopes exceed the parent token", ErrDelegation)
		}
		parent = &p.TokenID
	}
	tok := ids.Token(APITokenPrefix)
	t := &APIToken{ID: ids.New(), Name: "delegated: " + purpose, Scopes: scopes, ParentID: parent}
	err := tx.QueryRow(ctx, `INSERT INTO api_tokens(id,tenant_id,cell_id,user_id,name,token_hash,scopes,expires_at,parent_token_id,purpose)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING created_at, expires_at`,
		t.ID, tenantID, cellID, p.UserID, t.Name, hashToken(tok), scopes, time.Now().Add(ttl), parent, purpose).Scan(&t.CreatedAt, &t.ExpiresAt)
	return tok, t, err
}

// CreateServiceToken issues a token for a service account; createdBy is the administrator.
func (s *Service) CreateServiceToken(ctx context.Context, tx pgx.Tx, tenantID, cellID, accountID, createdBy, name string, scopes []string, ttl time.Duration) (string, *APIToken, error) {
	tok := ids.Token(APITokenPrefix)
	t := &APIToken{ID: ids.New(), Name: name, Scopes: scopes}
	err := tx.QueryRow(ctx, `INSERT INTO api_tokens(id,tenant_id,cell_id,user_id,name,token_hash,scopes,expires_at,created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING created_at, expires_at`,
		t.ID, tenantID, cellID, accountID, name, hashToken(tok), scopes, time.Now().Add(ttl), createdBy).Scan(&t.CreatedAt, &t.ExpiresAt)
	return tok, t, err
}
