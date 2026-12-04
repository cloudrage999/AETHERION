package change

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
)

// LedgerEntry is one chained status transition of the engineering change ledger (CAP-CHG-008).
type LedgerEntry struct {
	Seq      int64     `json:"seq"`
	ChangeID string    `json:"change_id"`
	From     string    `json:"from"`
	To       string    `json:"to"`
	Actor    string    `json:"actor"`
	Note     string    `json:"note"`
	At       time.Time `json:"at"`
	PrevHash string    `json:"prev_hash"`
	Hash     string    `json:"hash"`
}

func ledgerHash(prev string, seq int64, changeID, from, to, actor, note string, at time.Time) string {
	b, _ := json.Marshal([]any{prev, seq, changeID, from, to, actor, note, at.UTC().Format(time.RFC3339Nano)})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// appendLedger writes a chained change event. A per-tenant advisory lock serialises the chain.
func appendLedger(ctx context.Context, tx pgx.Tx, tenantID, cellID, changeID, from, to, actor, note string) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('ledger:' || $1, 0))`, tenantID); err != nil {
		return err
	}
	var seq int64
	prev := audit.GenesisHash
	err := tx.QueryRow(ctx, `SELECT seq, hash FROM change_events WHERE tenant_id=$1 AND seq IS NOT NULL ORDER BY seq DESC LIMIT 1`, tenantID).Scan(&seq, &prev)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	seq++
	at := time.Now().UTC().Truncate(time.Microsecond)
	h := ledgerHash(prev, seq, changeID, from, to, actor, note, at)
	_, err = tx.Exec(ctx, `INSERT INTO change_events(tenant_id,cell_id,change_id,from_status,to_status,actor,note,at,seq,prev_hash,hash)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, tenantID, cellID, changeID, from, to, actor, note, at, seq, prev, h)
	return err
}

// Ledger lists chained entries newest first.
func Ledger(ctx context.Context, tx pgx.Tx, beforeSeq int64, limit int) ([]LedgerEntry, error) {
	if beforeSeq <= 0 {
		beforeSeq = 1<<62 - 1
	}
	rows, err := tx.Query(ctx, `SELECT seq,change_id,from_status,to_status,actor,note,at,prev_hash,hash FROM change_events
		WHERE seq IS NOT NULL AND seq < $1 ORDER BY seq DESC LIMIT $2`, beforeSeq, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (LedgerEntry, error) {
		var e LedgerEntry
		err := r.Scan(&e.Seq, &e.ChangeID, &e.From, &e.To, &e.Actor, &e.Note, &e.At, &e.PrevHash, &e.Hash)
		return e, err
	})
}

// LedgerVerification is the result of recomputing the chain.
type LedgerVerification struct {
	Valid       bool   `json:"valid"`
	Entries     int64  `json:"entries"`
	Unchained   int64  `json:"unchained"` // events written before the ledger existed
	HeadSeq     int64  `json:"head_seq"`
	HeadHash    string `json:"head_hash"`
	BrokenAtSeq int64  `json:"broken_at_seq,omitempty"`
	Problem     string `json:"problem,omitempty"`
}

// VerifyLedger recomputes every hash of the tenant in tx.
func VerifyLedger(ctx context.Context, tx pgx.Tx) (*LedgerVerification, error) {
	v := &LedgerVerification{Valid: true, HeadHash: audit.GenesisHash}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM change_events WHERE seq IS NULL`).Scan(&v.Unchained); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT seq,change_id,from_status,to_status,actor,note,at,prev_hash,hash FROM change_events WHERE seq IS NOT NULL ORDER BY seq`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	prev, want := audit.GenesisHash, int64(1)
	for rows.Next() {
		var e LedgerEntry
		if err := rows.Scan(&e.Seq, &e.ChangeID, &e.From, &e.To, &e.Actor, &e.Note, &e.At, &e.PrevHash, &e.Hash); err != nil {
			return nil, err
		}
		v.Entries++
		switch {
		case e.Seq != want:
			v.Valid, v.BrokenAtSeq, v.Problem = false, e.Seq, "sequence gap"
		case e.PrevHash != prev:
			v.Valid, v.BrokenAtSeq, v.Problem = false, e.Seq, "previous hash mismatch"
		case ledgerHash(e.PrevHash, e.Seq, e.ChangeID, e.From, e.To, e.Actor, e.Note, e.At) != e.Hash:
			v.Valid, v.BrokenAtSeq, v.Problem = false, e.Seq, "entry hash mismatch"
		}
		if !v.Valid {
			return v, nil
		}
		prev, want = e.Hash, want+1
		v.HeadSeq, v.HeadHash = e.Seq, e.Hash
	}
	return v, rows.Err()
}
