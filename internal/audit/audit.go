// Package audit implements the tenant-scoped, hash-chained audit log (ADR-0009).
package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// GenesisHash is prev_hash of the first entry in every tenant chain.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Entry is an audit record to append.
type Entry struct {
	Actor     string
	ActorKind string // user | api_token | worker | system | agent
	Action    string // e.g. change.approve
	Target    string // e.g. change:<id>
	Outcome   string // success | denied | failure
	RequestID string
	Payload   map[string]any
}

// Record is a stored audit row.
type Record struct {
	Seq         int64          `json:"seq"`
	TS          time.Time      `json:"ts"`
	Actor       string         `json:"actor"`
	ActorKind   string         `json:"actor_kind"`
	Action      string         `json:"action"`
	Target      string         `json:"target"`
	Outcome     string         `json:"outcome"`
	RequestID   string         `json:"request_id"`
	Payload     map[string]any `json:"payload"`
	PayloadHash string         `json:"payload_hash"`
	PrevHash    string         `json:"prev_hash"`
	EntryHash   string         `json:"entry_hash"`
}

// canonicalPayload normalises a payload so that hashing is stable across JSONB round-trips.
func canonicalPayload(p map[string]any) ([]byte, error) {
	if p == nil {
		p = map[string]any{}
	}
	b, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	var norm any
	if err := json.Unmarshal(b, &norm); err != nil {
		return nil, err
	}
	return json.Marshal(norm)
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// EntryHash computes the chained hash of a record.
func EntryHash(prev string, seq int64, ts time.Time, actor, actorKind, action, target, outcome, payloadHash string) string {
	b, _ := json.Marshal([]any{prev, seq, ts.UTC().Format(time.RFC3339Nano), actor, actorKind, action, target, outcome, payloadHash})
	return sum(b)
}

// Append writes an entry inside tx. A per-tenant transaction advisory lock serialises the chain.
func Append(ctx context.Context, tx pgx.Tx, tenantID, cellID string, e Entry) (*Record, error) {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('audit:' || $1, 0))`, tenantID); err != nil {
		return nil, err
	}
	var prevSeq int64
	prev := GenesisHash
	err := tx.QueryRow(ctx, `SELECT seq, entry_hash FROM audit_log WHERE tenant_id=$1 ORDER BY seq DESC LIMIT 1`, tenantID).Scan(&prevSeq, &prev)
	if err != nil && err != pgx.ErrNoRows {
		return nil, err
	}
	pb, err := canonicalPayload(e.Payload)
	if err != nil {
		return nil, fmt.Errorf("audit payload: %w", err)
	}
	r := &Record{Seq: prevSeq + 1, TS: time.Now().UTC().Truncate(time.Microsecond), Actor: e.Actor, ActorKind: e.ActorKind,
		Action: e.Action, Target: e.Target, Outcome: e.Outcome, RequestID: e.RequestID, PayloadHash: sum(pb), PrevHash: prev}
	if r.Outcome == "" {
		r.Outcome = "success"
	}
	r.EntryHash = EntryHash(r.PrevHash, r.Seq, r.TS, r.Actor, r.ActorKind, r.Action, r.Target, r.Outcome, r.PayloadHash)
	_, err = tx.Exec(ctx, `INSERT INTO audit_log(tenant_id,seq,cell_id,ts,actor,actor_kind,action,target,outcome,request_id,payload,payload_hash,prev_hash,entry_hash)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		tenantID, r.Seq, cellID, r.TS, r.Actor, r.ActorKind, r.Action, r.Target, r.Outcome, r.RequestID, pb, r.PayloadHash, r.PrevHash, r.EntryHash)
	return r, err
}

// List returns audit records newest first.
func List(ctx context.Context, tx pgx.Tx, tenantID string, beforeSeq int64, limit int, action string) ([]Record, error) {
	if beforeSeq <= 0 {
		beforeSeq = 1<<62 - 1
	}
	rows, err := tx.Query(ctx, `SELECT seq,ts,actor,actor_kind,action,target,outcome,request_id,payload,payload_hash,prev_hash,entry_hash
		FROM audit_log WHERE tenant_id=$1 AND seq < $2 AND ($4 = '' OR action LIKE $4 || '%') ORDER BY seq DESC LIMIT $3`, tenantID, beforeSeq, limit, action)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanRecord)
}

func scanRecord(r pgx.CollectableRow) (Record, error) {
	var x Record
	err := r.Scan(&x.Seq, &x.TS, &x.Actor, &x.ActorKind, &x.Action, &x.Target, &x.Outcome, &x.RequestID, &x.Payload, &x.PayloadHash, &x.PrevHash, &x.EntryHash)
	return x, err
}

// VerifyResult reports chain integrity.
type VerifyResult struct {
	Valid       bool   `json:"valid"`
	Entries     int64  `json:"entries"`
	HeadSeq     int64  `json:"head_seq"`
	HeadHash    string `json:"head_hash"`
	BrokenAtSeq int64  `json:"broken_at_seq,omitempty"`
	// PrunedThroughSeq is set when retention pruned the chain's prefix; verification then
	// starts from the checkpoint hash recorded at that sequence.
	PrunedThroughSeq int64  `json:"pruned_through_seq,omitempty"`
	Problem          string `json:"problem,omitempty"`
}

// Verify recomputes the whole chain for a tenant, streaming in order.
func Verify(ctx context.Context, tx pgx.Tx, tenantID string) (*VerifyResult, error) {
	var cpSeq int64
	var cpHash string
	err := tx.QueryRow(ctx, `SELECT up_to_seq, entry_hash FROM audit_checkpoints WHERE tenant_id=$1 ORDER BY up_to_seq DESC LIMIT 1`, tenantID).Scan(&cpSeq, &cpHash)
	if err != nil && err != pgx.ErrNoRows {
		return nil, err
	}
	hasCP := err == nil
	rows, err := tx.Query(ctx, `SELECT seq,ts,actor,actor_kind,action,target,outcome,request_id,payload,payload_hash,prev_hash,entry_hash
		FROM audit_log WHERE tenant_id=$1 ORDER BY seq ASC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	res := &VerifyResult{Valid: true, HeadHash: GenesisHash}
	prev, expectSeq := GenesisHash, int64(1)
	if hasCP {
		prev, expectSeq, res.PrunedThroughSeq = cpHash, cpSeq+1, cpSeq
		res.HeadSeq, res.HeadHash = cpSeq, cpHash
	}
	for rows.Next() {
		x, err := scanRecord(rows)
		if err != nil {
			return nil, err
		}
		fail := func(p string) { res.Valid, res.BrokenAtSeq, res.Problem = false, x.Seq, p }
		pb, _ := canonicalPayload(x.Payload)
		switch {
		case x.Seq != expectSeq:
			fail(fmt.Sprintf("sequence gap: expected %d", expectSeq))
		case x.PrevHash != prev:
			fail("prev_hash does not match previous entry")
		case sum(pb) != x.PayloadHash:
			fail("payload does not match payload_hash")
		case EntryHash(x.PrevHash, x.Seq, x.TS, x.Actor, x.ActorKind, x.Action, x.Target, x.Outcome, x.PayloadHash) != x.EntryHash:
			fail("entry_hash mismatch (fields modified)")
		}
		if !res.Valid {
			rows.Close()
			return res, nil
		}
		prev, expectSeq = x.EntryHash, x.Seq+1
		res.Entries++
		res.HeadSeq, res.HeadHash = x.Seq, x.EntryHash
	}
	return res, rows.Err()
}
