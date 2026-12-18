package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/aetherion/aetherion/pkg/provider"
)

// ReissueCredential sets a new password on the connection's own login role (CAP-MIG-030). The
// statement is built server-side with format('%I', '%L') so the password is quoted by
// PostgreSQL. With password_encryption = scram-sha-256 the server stores only a verifier.
func (p *Provider) ReissueCredential(ctx context.Context, c provider.Connection, newSecret string) (*provider.ReissueResult, error) {
	if len(newSecret) < 24 {
		return nil, provider.Permanent("new credential is too short", nil)
	}
	conn, _, err := p.connect(ctx, c, "")
	if err != nil {
		return nil, err
	}
	res := &provider.ReissueResult{}
	var stmt string
	if err := conn.QueryRow(ctx, `SELECT current_user, format('ALTER ROLE %I PASSWORD %L', current_user, $1::text)`, newSecret).Scan(&res.Principal, &stmt); err != nil {
		conn.Close(ctx)
		return nil, classify("prepare re-issue", err)
	}
	_, err = conn.Exec(ctx, stmt)
	conn.Close(ctx)
	if err != nil {
		return nil, classify("alter role", err)
	}
	res.Applied = true
	// Prove the new credential with a fresh session.
	nc := c
	nc.Secret = newSecret
	if fresh, _, err := p.connect(ctx, nc, ""); err != nil {
		res.Detail = "the new credential was set but a fresh login failed: " + err.Error()
	} else {
		fresh.Close(ctx)
		res.NewVerified = true
	}
	// The old credential must now be refused (it is not, for example, under trust authentication).
	if old, _, err := p.connect(ctx, c, ""); err == nil {
		old.Close(ctx)
		res.Detail = joinDetail(res.Detail, "the old credential still logs in (check pg_hba.conf for trust or peer rules)")
	} else {
		var pe *provider.Error
		var pg *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == provider.CodeAuth || errors.As(err, &pg) && (pg.Code == "28P01" || pg.Code == "28000") {
			res.OldRejected = true
		} else {
			res.Detail = joinDetail(res.Detail, "could not confirm the old credential is refused: "+err.Error())
		}
	}
	return res, nil
}

func joinDetail(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}
