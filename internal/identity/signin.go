package identity

import (
	"context"
	"crypto/sha256"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/db"
)

// ThrottledError is returned while sign-in for an account is delayed after failed attempts.
type ThrottledError struct{ Wait time.Duration }

func (e *ThrottledError) Error() string {
	return fmt.Sprintf("too many failed sign-ins; try again in %s", e.Wait.Round(time.Second))
}

// Failures are counted per account and client address, which stops guessing from one place without
// letting a stranger lock the owner out, and per account alone with a high threshold and a short
// delay, which slows guessing from many places. Unknown accounts are counted the same way, so the
// answer does not reveal whether an account exists.
var throttleRules = []struct {
	free int // failures before delays start
	max  time.Duration
}{{5, 15 * time.Minute}, {50, time.Minute}}

func throttleKeys(account, ip string) [][]byte {
	a, b := sha256.Sum256([]byte("account+address\x00"+account+"\x00"+ip)), sha256.Sum256([]byte("account\x00"+account))
	return [][]byte{a[:], b[:]}
}

// SignInAllowed returns a *ThrottledError while sign-in from ip to the account is delayed.
// account is an email address or, for a directory, the organization and user name.
func (s *Service) SignInAllowed(ctx context.Context, account, ip string) error {
	return s.DB.System(ctx, func(tx pgx.Tx) error {
		var until *time.Time
		if err := tx.QueryRow(ctx, `SELECT max(blocked_until) FROM login_throttle WHERE key = ANY($1)`, throttleKeys(account, ip)).Scan(&until); err != nil {
			return err
		}
		if until != nil {
			if wait := time.Until(*until); wait > 0 {
				return &ThrottledError{wait}
			}
		}
		return nil
	})
}

// SignInFailed records a failed attempt and delays the next one: 2 s, 4 s, 8 s and so on, once
// the free attempts are used.
func (s *Service) SignInFailed(ctx context.Context, account, ip string) error {
	return s.DB.System(ctx, func(tx pgx.Tx) error {
		for i, key := range throttleKeys(account, ip) {
			r := throttleRules[i]
			if _, err := tx.Exec(ctx, `INSERT INTO login_throttle AS t (key,failures) VALUES ($1,1)
				ON CONFLICT (key) DO UPDATE SET failures = CASE WHEN t.updated_at < now() - interval '1 day' THEN 1 ELSE t.failures+1 END, updated_at=now(),
				  blocked_until = CASE WHEN t.updated_at >= now() - interval '1 day' AND t.failures+1 > $2
				    THEN now() + least(power(2, least(t.failures+1-$2, 20)), $3) * interval '1 second' ELSE now() END`,
				key, r.free, r.max.Seconds()); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `DELETE FROM login_throttle WHERE key IN (SELECT key FROM login_throttle WHERE updated_at < now() - interval '1 day' LIMIT 100)`)
		return err
	})
}

// SignInSucceeded forgets earlier failures.
func (s *Service) SignInSucceeded(ctx context.Context, account, ip string) error {
	return s.DB.System(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM login_throttle WHERE key = ANY($1)`, throttleKeys(account, ip))
		return err
	})
}

// ChangePassword replaces the user's password after checking the current one, and ends the user's
// other sessions. It runs in a system transaction so callers can audit in the same one.
func (s *Service) ChangePassword(ctx context.Context, tx pgx.Tx, userID, keepSession, current, next string) (ended int64, err error) {
	var hash *string
	if err := tx.QueryRow(ctx, `SELECT password_hash FROM users WHERE id=$1 AND kind='human' AND NOT disabled FOR UPDATE`, userID).Scan(&hash); err != nil {
		return 0, db.NotFound(err)
	}
	if hash == nil {
		return 0, &ErrInvalid{"this account signs in through your organization's identity provider and has no password here"}
	}
	if !VerifyPassword(*hash, current) {
		return 0, ErrInvalidCredentials
	}
	if current == next {
		return 0, &ErrInvalid{"the new password must be different"}
	}
	h, err := HashPassword(next)
	if err != nil {
		return 0, &ErrInvalid{err.Error()}
	}
	if _, err := tx.Exec(ctx, `UPDATE users SET password_hash=$2 WHERE id=$1`, userID, h); err != nil {
		return 0, err
	}
	tag, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at=now(), revoked_by='self', revoke_reason='password changed' WHERE user_id=$1 AND id<>$2 AND revoked_at IS NULL`, userID, keepSession)
	return tag.RowsAffected(), err
}
