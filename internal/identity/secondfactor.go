package identity

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 and every authenticator app use HMAC-SHA-1
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/db"
)

// Second factor: a six-digit code from an authenticator app (TOTP, RFC 6238), or one of ten
// recovery codes that each work once.

var (
	// ErrSecondFactorNeeded means the password was right and a code is missing.
	ErrSecondFactorNeeded = errors.New("enter the code from your authenticator app, or a recovery code")
	// ErrWrongCode is a wrong, expired or already used code.
	ErrWrongCode = errors.New("the code is wrong, expired or was already used")
)

// Sealer encrypts authenticator secrets at rest.
type Sealer interface {
	Seal(plaintext []byte, aad string) (nonce, ciphertext []byte, err error)
	Open(nonce, ciphertext []byte, aad string) ([]byte, error)
}

const (
	totpStep      = 30
	recoveryCount = 10
	// freshSignIn is how recent a sign-in must be to set up a second factor without a password here.
	freshSignIn = 15 * time.Minute
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// TOTP returns the code of a time step.
func TOTP(secret []byte, step int64) string {
	m := hmac.New(sha1.New, secret)
	_ = binary.Write(m, binary.BigEndian, step)
	h := m.Sum(nil)
	o := h[len(h)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(h[o:])&0x7fffffff)%1_000_000)
}

// TOTPStep is the time step of t.
func TOTPStep(t time.Time) int64 { return t.Unix() / totpStep }

// matchStep returns the step a code belongs to, allowing one step of clock difference, and only
// steps after the last one used.
func matchStep(secret []byte, code string, now time.Time, last int64) (int64, bool) {
	for s := TOTPStep(now) - 1; s <= TOTPStep(now)+1; s++ {
		if s > last && hmac.Equal([]byte(TOTP(secret, s)), []byte(code)) {
			return s, true
		}
	}
	return 0, false
}

func secondFactorAAD(userID string) string { return "second-factor:" + userID }

func cleanCode(c string) string {
	return strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(c))
}

func recoveryHash(userID, code string) []byte {
	h := sha256.Sum256([]byte("recovery\x00" + userID + "\x00" + code))
	return h[:]
}

// HasSecondFactor reports whether the user set one up.
func (s *Service) HasSecondFactor(ctx context.Context, tx pgx.Tx, userID string) (bool, error) {
	var ok bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM user_second_factors WHERE user_id=$1 AND confirmed_at IS NOT NULL)`, userID).Scan(&ok)
	return ok, err
}

// SignInCode checks the second step of a sign-in. passed is false when the user has no second
// factor, which is not an error here; organizations may still require one.
func (s *Service) SignInCode(ctx context.Context, tx pgx.Tx, userID, code string) (passed bool, err error) {
	has, err := s.HasSecondFactor(ctx, tx, userID)
	if err != nil || !has {
		return false, err
	}
	if cleanCode(code) == "" {
		return false, ErrSecondFactorNeeded
	}
	return true, s.useCode(ctx, tx, userID, code, true)
}

// useCode accepts a code once. The row lock makes two uses of the same code take turns.
func (s *Service) useCode(ctx context.Context, tx pgx.Tx, userID, code string, recovery bool) error {
	code = cleanCode(code)
	var nonce, ct []byte
	var last int64
	if err := tx.QueryRow(ctx, `SELECT nonce,secret_ct,last_step FROM user_second_factors WHERE user_id=$1 FOR UPDATE`, userID).Scan(&nonce, &ct, &last); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return &ErrInvalid{"no second factor is set up"}
		}
		return err
	}
	if len(code) == 6 {
		secret, err := s.Sealer.Open(nonce, ct, secondFactorAAD(userID))
		if err != nil {
			return err
		}
		step, ok := matchStep(secret, code, time.Now(), last)
		if !ok {
			return ErrWrongCode
		}
		_, err = tx.Exec(ctx, `UPDATE user_second_factors SET last_step=$2 WHERE user_id=$1`, userID, step)
		return err
	}
	if !recovery {
		return ErrWrongCode
	}
	tag, err := tx.Exec(ctx, `UPDATE user_recovery_codes SET used_at=now() WHERE user_id=$1 AND code_hash=$2 AND used_at IS NULL`, userID, recoveryHash(userID, code))
	if err == nil && tag.RowsAffected() == 0 {
		return ErrWrongCode
	}
	return err
}

// SecondFactor is the state shown to its owner.
type SecondFactor struct {
	Enabled       bool       `json:"enabled"`
	Since         *time.Time `json:"since,omitempty"`
	RecoveryLeft  int        `json:"recovery_codes_left"`
	NeedsPassword bool       `json:"needs_password"` // setting it up asks for the password kept here
}

// SecondFactorState reads the state.
func (s *Service) SecondFactorState(ctx context.Context, tx pgx.Tx, userID string) (f SecondFactor, err error) {
	err = tx.QueryRow(ctx, `SELECT f.confirmed_at, u.password_hash IS NOT NULL,
			(SELECT count(*) FROM user_recovery_codes r WHERE r.user_id=u.id AND r.used_at IS NULL)
		FROM users u LEFT JOIN user_second_factors f ON f.user_id=u.id WHERE u.id=$1`, userID).Scan(&f.Since, &f.NeedsPassword, &f.RecoveryLeft)
	f.Enabled = f.Since != nil
	return f, db.NotFound(err)
}

// StartSecondFactor makes a secret for an authenticator app. It counts only once a code confirms it.
// The password is asked again, so that a stolen session cannot lock the owner out.
func (s *Service) StartSecondFactor(ctx context.Context, tx pgx.Tx, p *Principal, password string) (secret, uri string, err error) {
	var hash *string
	var confirmed, fresh bool
	if err := tx.QueryRow(ctx, `SELECT u.password_hash, coalesce((SELECT confirmed_at IS NOT NULL FROM user_second_factors WHERE user_id=u.id),false),
			EXISTS (SELECT 1 FROM sessions WHERE id=$2 AND created_at > now() - $3 * interval '1 second')
		FROM users u WHERE u.id=$1 FOR UPDATE OF u`, p.UserID, p.SessionID, freshSignIn.Seconds()).Scan(&hash, &confirmed, &fresh); err != nil {
		return "", "", db.NotFound(err)
	}
	if confirmed {
		return "", "", &ErrInvalid{"a second factor is already set up; turn it off first to move to another device"}
	}
	if hash != nil {
		if !VerifyPassword(*hash, password) {
			return "", "", ErrInvalidCredentials
		}
	} else if !fresh {
		return "", "", &ErrInvalid{"sign in again first, then set up the second factor within 15 minutes"}
	} else if p.SSOTenantID != "" {
		// Without a password only the organization's provider vouches for the person, and the
		// second factor is asked for everywhere.
		own, err := s.ManagedBy(ctx, tx, p.UserID, p.SSOTenantID)
		if err != nil {
			return "", "", err
		}
		if !own {
			return "", "", &ErrInvalid{"this account belongs to more than one organization; a sign-in through one of them cannot change it"}
		}
	}
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	nonce, ct, err := s.Sealer.Seal(raw, secondFactorAAD(p.UserID))
	if err != nil {
		return "", "", err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO user_second_factors(user_id,nonce,secret_ct) VALUES ($1,$2,$3)
		ON CONFLICT (user_id) DO UPDATE SET nonce=EXCLUDED.nonce, secret_ct=EXCLUDED.secret_ct, created_at=now(), last_step=0`, p.UserID, nonce, ct); err != nil {
		return "", "", err
	}
	secret = b32.EncodeToString(raw)
	return secret, "otpauth://totp/" + url.PathEscape("AETHERION:"+p.Email) + "?secret=" + secret + "&issuer=AETHERION", nil
}

// ConfirmSecondFactor turns the second factor on with a first code, marks this session as signed in
// with it, ends the others and returns the recovery codes, which are shown once.
func (s *Service) ConfirmSecondFactor(ctx context.Context, tx pgx.Tx, p *Principal, code string) ([]string, error) {
	if has, err := s.HasSecondFactor(ctx, tx, p.UserID); err != nil || has {
		if err == nil {
			err = &ErrInvalid{"the second factor is already on"}
		}
		return nil, err
	}
	if err := s.useCode(ctx, tx, p.UserID, code, false); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE user_second_factors SET confirmed_at=now() WHERE user_id=$1`, p.UserID); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE sessions SET second_factor=true WHERE id=$1`, p.SessionID); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at=now(), revoked_by='self', revoke_reason='second factor set up' WHERE user_id=$1 AND id<>$2 AND revoked_at IS NULL`, p.UserID, p.SessionID); err != nil {
		return nil, err
	}
	return s.newRecoveryCodes(ctx, tx, p.UserID)
}

// RenewRecoveryCodes replaces the recovery codes after checking a code from the app.
func (s *Service) RenewRecoveryCodes(ctx context.Context, tx pgx.Tx, userID, code string) ([]string, error) {
	if has, err := s.HasSecondFactor(ctx, tx, userID); err != nil || !has {
		if err == nil {
			err = &ErrInvalid{"no second factor is set up"}
		}
		return nil, err
	}
	if err := s.useCode(ctx, tx, userID, code, false); err != nil {
		return nil, err
	}
	return s.newRecoveryCodes(ctx, tx, userID)
}

func (s *Service) newRecoveryCodes(ctx context.Context, tx pgx.Tx, userID string) ([]string, error) {
	if _, err := tx.Exec(ctx, `DELETE FROM user_recovery_codes WHERE user_id=$1`, userID); err != nil {
		return nil, err
	}
	out := make([]string, recoveryCount)
	for i := range out {
		b := make([]byte, 10)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		c := b32.EncodeToString(b) // 16 characters, 80 bits
		if _, err := tx.Exec(ctx, `INSERT INTO user_recovery_codes(user_id,code_hash) VALUES ($1,$2)`, userID, recoveryHash(userID, c)); err != nil {
			return nil, err
		}
		out[i] = c[:4] + "-" + c[4:8] + "-" + c[8:12] + "-" + c[12:]
	}
	return out, nil
}

// DisableSecondFactor turns it off after checking a code from the app or a recovery code.
func (s *Service) DisableSecondFactor(ctx context.Context, tx pgx.Tx, userID, code string) error {
	if err := s.useCode(ctx, tx, userID, code, true); err != nil {
		return err
	}
	return s.removeSecondFactor(ctx, tx, userID)
}

func (s *Service) removeSecondFactor(ctx context.Context, tx pgx.Tx, userID string) error {
	for _, q := range []string{`DELETE FROM user_second_factors WHERE user_id=$1`, `DELETE FROM user_recovery_codes WHERE user_id=$1`,
		`UPDATE sessions SET second_factor=false WHERE user_id=$1`} {
		if _, err := tx.Exec(ctx, q, userID); err != nil {
			return err
		}
	}
	return nil
}

// ResetSecondFactor removes the second factor of someone who lost it, and ends their sessions.
func (s *Service) ResetSecondFactor(ctx context.Context, tx pgx.Tx, email, by, reason string) (*User, error) {
	u, err := s.FindUserByEmail(ctx, tx, email)
	if err != nil {
		return nil, err
	}
	has, err := s.HasSecondFactor(ctx, tx, u.ID)
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, &ErrInvalid{"this account has no second factor"}
	}
	if err := s.removeSecondFactor(ctx, tx, u.ID); err != nil {
		return nil, err
	}
	_, err = tx.Exec(ctx, `UPDATE sessions SET revoked_at=now(), revoked_by=$2, revoke_reason=$3 WHERE user_id=$1 AND revoked_at IS NULL`, u.ID, by, "second factor reset: "+reason)
	return u, err
}
