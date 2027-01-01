// Package compliance provides audit export and external anchoring, audit and evidence
// retention with checkpoints and legal hold, continuous control checks (security posture),
// point-in-time compliance evidence collection, and framework mappings
// (CAP-SEC-010/011/020/026/027).
//
// Mappings say where AETHERION produces supporting evidence for a framework requirement.
// They are not a certification and never claim a requirement is met by the platform alone.
package compliance

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/blueprint"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/ops"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/pkg/auditexport"
)

// Error is a typed failure with an HTTP-like status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error      { return &Error{400, fmt.Sprintf(f, a...)} }
func conflict(f string, a ...any) error { return &Error{409, fmt.Sprintf(f, a...)} }

// Service wires compliance.
type Service struct {
	DB         *db.DB
	Evidence   *evidence.Service
	Blueprints *blueprint.Service
	Ops        *ops.Service
	Log        *slog.Logger
	Secrets    SecretResolver // reads the secrets of audit streams
}

func kindOf(actor string) string {
	switch {
	case strings.HasPrefix(actor, "system"):
		return "system"
	case strings.HasPrefix(actor, "token:"):
		return "api_token"
	}
	return "user"
}

func record(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, action, target string, payload map[string]any) error {
	_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: action, Target: target, Outcome: "success", Payload: payload})
	return err
}

// ---- audit export (CAP-SEC-010) ----

// MaxExport bounds one export.
const MaxExport = 100000

// Export streams audit entries [fromSeq, toSeq] as JSON lines followed by a signed manifest.
// It returns the manifest after writing it. The export is recorded in the audit log after
// the range is read, so it never contains its own record.
func (s *Service) Export(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, fromSeq, toSeq int64, w io.Writer) (*auditexport.Manifest, error) {
	if fromSeq < 1 {
		fromSeq = 1
	}
	if toSeq <= 0 {
		toSeq = 1<<62 - 1
	}
	if toSeq < fromSeq {
		return nil, bad("to_seq must not be before from_seq")
	}
	var prev string
	err := tx.QueryRow(ctx, `SELECT entry_hash FROM audit_log WHERE tenant_id=$1 AND seq < $2 ORDER BY seq DESC LIMIT 1`, tenantID, fromSeq).Scan(&prev)
	if err == pgx.ErrNoRows {
		prev = audit.GenesisHash
		_ = tx.QueryRow(ctx, `SELECT entry_hash FROM audit_checkpoints WHERE tenant_id=$1 AND up_to_seq < $2 ORDER BY up_to_seq DESC LIMIT 1`, tenantID, fromSeq).Scan(&prev)
	} else if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT seq,ts,actor,actor_kind,action,target,outcome,request_id,payload,payload_hash,prev_hash,entry_hash
		FROM audit_log WHERE tenant_id=$1 AND seq BETWEEN $2 AND $3 ORDER BY seq LIMIT $4`, tenantID, fromSeq, toSeq, MaxExport)
	if err != nil {
		return nil, err
	}
	bw := bufio.NewWriter(w)
	digest := sha256.New()
	m := &auditexport.Manifest{Type: "manifest", Format: auditexport.Format, TenantID: tenantID, PrevHash: prev, HeadHash: prev}
	for rows.Next() {
		var e auditexport.Entry
		if err := rows.Scan(&e.Seq, &e.TS, &e.Actor, &e.ActorKind, &e.Action, &e.Target, &e.Outcome, &e.RequestID, &e.Payload, &e.PayloadHash, &e.PrevHash, &e.EntryHash); err != nil {
			rows.Close()
			return nil, err
		}
		e.Type = "entry"
		b, err := json.Marshal(e)
		if err != nil {
			rows.Close()
			return nil, err
		}
		b = append(b, '\n')
		digest.Write(b)
		if _, err := bw.Write(b); err != nil {
			rows.Close()
			return nil, err
		}
		if m.Count == 0 {
			m.FirstSeq = e.Seq
		}
		m.Count++
		m.LastSeq, m.HeadHash = e.Seq, e.EntryHash
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	m.EntriesSHA256 = hex.EncodeToString(digest.Sum(nil))
	m.ExportedAt = time.Now().UTC().Truncate(time.Second)
	keyID, sig, pub, err := s.sign(ctx, tx, tenantID, cellID, m)
	if err != nil {
		return nil, err
	}
	m.KeyID, m.PublicKey, m.Signature = keyID, pub, sig
	b, _ := json.Marshal(m)
	if _, err := bw.Write(b); err != nil {
		return nil, err
	}
	if err := bw.Flush(); err != nil {
		return nil, err
	}
	return m, record(ctx, tx, tenantID, cellID, actor, "audit.exported", "audit", map[string]any{"first_seq": m.FirstSeq, "last_seq": m.LastSeq,
		"count": m.Count, "head_hash": m.HeadHash})
}

// sign signs a manifest; the public key goes into the manifest before signing.
func (s *Service) sign(ctx context.Context, tx pgx.Tx, tenantID, cellID string, m *auditexport.Manifest) (keyID, sig, pub string, err error) {
	keyID, _, err = s.Blueprints.SignWithOrgKey(ctx, tx, tenantID, cellID, []byte("probe"))
	if err != nil {
		return "", "", "", err
	}
	var pk []byte
	if err := tx.QueryRow(ctx, `SELECT public_key FROM signing_keys WHERE key_id=$1`, keyID).Scan(&pk); err != nil {
		return "", "", "", err
	}
	m.KeyID, m.PublicKey = keyID, base64.StdEncoding.EncodeToString(pk)
	_, raw, err := s.Blueprints.SignWithOrgKey(ctx, tx, tenantID, cellID, m.SigningBytes())
	if err != nil {
		return "", "", "", err
	}
	return keyID, base64.StdEncoding.EncodeToString(raw), m.PublicKey, nil
}

// ---- anchors ----

// Anchor is a signed statement of the audit chain head at a point in time, meant to be
// published outside AETHERION (a ticket, a transparency log, a notary) so later tampering
// with history would be detectable by anyone holding the statement.
type Anchor struct {
	ID           string         `json:"id"`
	Seq          int64          `json:"seq"`
	EntryHash    string         `json:"entry_hash"`
	Statement    map[string]any `json:"statement"`
	KeyID        string         `json:"key_id"`
	Signature    string         `json:"signature"`
	PublishedRef string         `json:"published_ref"`
	CreatedBy    string         `json:"created_by"`
	CreatedAt    time.Time      `json:"created_at"`
}

func statementBytes(st map[string]any) []byte { b, _ := json.Marshal(st); return b }

// CreateAnchor signs the current chain head after verifying the whole chain, and keeps the signed
// statement as evidence too.
func (s *Service) CreateAnchor(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, publishedRef string) (*Anchor, error) {
	if len(publishedRef) > 500 {
		return nil, bad("published_ref is at most 500 characters")
	}
	v, err := audit.Verify(ctx, tx, tenantID)
	if err != nil {
		return nil, err
	}
	if !v.Valid {
		return nil, conflict("the audit chain does not verify (broken at seq %d: %s); refusing to anchor it", v.BrokenAtSeq, v.Problem)
	}
	st := map[string]any{"format": "aetherion.audit-anchor.v1", "tenant_id": tenantID, "seq": v.HeadSeq, "entry_hash": v.HeadHash,
		"entries": v.Entries, "pruned_through_seq": v.PrunedThroughSeq, "at": time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)}
	keyID, sig, err := s.Blueprints.SignWithOrgKey(ctx, tx, tenantID, cellID, statementBytes(st))
	if err != nil {
		return nil, err
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO audit_anchors(id,tenant_id,cell_id,seq,entry_hash,statement,key_id,signature,published_ref,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		id, tenantID, cellID, v.HeadSeq, v.HeadHash, st, keyID, sig, publishedRef, actor); err != nil {
		return nil, err
	}
	if err := record(ctx, tx, tenantID, cellID, actor, "audit.anchored", "audit_anchor:"+id, map[string]any{"seq": v.HeadSeq, "entry_hash": v.HeadHash, "key_id": keyID}); err != nil {
		return nil, err
	}
	a, err := s.getAnchor(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	// Whoever can rewrite the log in this database can also remove the anchors in it. As evidence the
	// anchor is copied to the organization's own vault, when it has one, where neither can happen.
	var pk []byte
	if err := tx.QueryRow(ctx, `SELECT public_key FROM signing_keys WHERE key_id=$1`, keyID).Scan(&pk); err != nil {
		return nil, err
	}
	item, err := evidence.NewItem("audit_anchor", map[string]any{"anchor": a, "public_key": base64.StdEncoding.EncodeToString(pk)})
	if err != nil {
		return nil, err
	}
	_, err = s.Evidence.Save(ctx, tx, tenantID, cellID, &evidence.Bundle{Subject: "audit_anchor:" + id, Kind: "audit_anchor", CreatedAt: time.Now().UTC(),
		Items: []evidence.BundleItem{item}, Summary: map[string]any{"seq": a.Seq, "entry_hash": a.EntryHash, "key_id": keyID}})
	return a, err
}

func (s *Service) getAnchor(ctx context.Context, tx pgx.Tx, id string) (*Anchor, error) {
	a := &Anchor{}
	var sig []byte
	err := tx.QueryRow(ctx, `SELECT id,seq,entry_hash,statement,key_id,signature,published_ref,created_by,created_at FROM audit_anchors WHERE id::text=$1`, id).
		Scan(&a.ID, &a.Seq, &a.EntryHash, &a.Statement, &a.KeyID, &sig, &a.PublishedRef, &a.CreatedBy, &a.CreatedAt)
	a.Signature = base64.StdEncoding.EncodeToString(sig)
	return a, db.NotFound(err)
}

// Anchors lists anchors, newest first.
func (s *Service) Anchors(ctx context.Context, tx pgx.Tx, before string) ([]Anchor, error) {
	rows, err := tx.Query(ctx, `SELECT id::text FROM audit_anchors WHERE ($1='' OR (seq,created_at,id) < (SELECT seq,created_at,id FROM audit_anchors WHERE id=nullif($1,'')::uuid))
		ORDER BY seq DESC, created_at DESC, id DESC LIMIT 200`, before)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	out := []Anchor{}
	for _, id := range list {
		a, err := s.getAnchor(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, nil
}

// AnchorCheck is the verification of one anchor.
type AnchorCheck struct {
	AnchorID       string `json:"anchor_id"`
	Seq            int64  `json:"seq"`
	SignatureValid bool   `json:"signature_valid"`
	KeyRevoked     bool   `json:"key_revoked"`
	ChainMatches   *bool  `json:"chain_matches,omitempty"`
	Status         string `json:"status"` // ok | mismatch | missing | pruned | bad_signature
}

// AnchorReport verifies the chain and that every anchor still matches it.
type AnchorReport struct {
	Valid   bool                `json:"valid"`
	Chain   *audit.VerifyResult `json:"chain"`
	Checked int                 `json:"checked"` // all anchors; the list has the newest and every one with a problem
	Anchors []AnchorCheck       `json:"anchors"`
}

// anchorPage is how many anchors one page of Anchors has.
const anchorPage = 200

// VerifyAnchors checks signatures and that anchored hashes still appear in the chain. Anchors
// before a retention checkpoint are reported as pruned; the checkpoint itself is checked. An entry
// that was anchored and is gone without having been pruned is missing: somebody removed it.
func (s *Service) VerifyAnchors(ctx context.Context, tx pgx.Tx, tenantID string) (*AnchorReport, error) {
	v, err := audit.Verify(ctx, tx, tenantID)
	if err != nil {
		return nil, err
	}
	rep := &AnchorReport{Valid: v.Valid, Chain: v, Anchors: []AnchorCheck{}}
	before := ""
	for {
		page, err := s.Anchors(ctx, tx, before)
		if err != nil {
			return nil, err
		}
		if err := s.checkAnchors(ctx, tx, tenantID, rep, page); err != nil {
			return nil, err
		}
		if len(page) < anchorPage {
			return rep, nil
		}
		before = page[len(page)-1].ID
	}
}

func (s *Service) checkAnchors(ctx context.Context, tx pgx.Tx, tenantID string, rep *AnchorReport, anchors []Anchor) error {
	var err error
	for _, a := range anchors {
		rep.Checked++
		c := AnchorCheck{AnchorID: a.ID, Seq: a.Seq}
		sig, _ := base64.StdEncoding.DecodeString(a.Signature)
		c.SignatureValid, c.KeyRevoked, err = s.Blueprints.VerifyOrgSignature(ctx, tx, tenantID, a.KeyID, statementBytes(a.Statement), sig)
		if err != nil {
			return err
		}
		var hash string
		err := tx.QueryRow(ctx, `SELECT entry_hash FROM audit_log WHERE tenant_id=$1 AND seq=$2`, tenantID, a.Seq).Scan(&hash)
		if err == pgx.ErrNoRows {
			err = tx.QueryRow(ctx, `SELECT entry_hash FROM audit_checkpoints WHERE tenant_id=$1 AND up_to_seq=$2`, tenantID, a.Seq).Scan(&hash)
		}
		switch {
		case err == pgx.ErrNoRows && a.Seq < rep.Chain.PrunedThroughSeq:
			c.Status = "pruned"
		case err == pgx.ErrNoRows:
			c.Status = "missing"
		case err != nil:
			return err
		default:
			m := hash == a.EntryHash
			c.ChainMatches = &m
			c.Status = map[bool]string{true: "ok", false: "mismatch"}[m]
		}
		if !c.SignatureValid {
			c.Status = "bad_signature"
		}
		bad := c.Status != "ok" && c.Status != "pruned"
		if bad {
			rep.Valid = false
		}
		if bad || rep.Checked <= anchorPage {
			rep.Anchors = append(rep.Anchors, c)
		}
	}
	return nil
}

// ---- retention with checkpoints and legal hold (CAP-SEC-011) ----

// Settings are the organization's audit and evidence retention.
type Settings struct {
	AuditDays     int            `json:"audit_days"`
	EvidenceDays  int            `json:"evidence_days"`
	LegalHold     bool           `json:"legal_hold"`
	HoldReason    string         `json:"hold_reason"`
	Configured    bool           `json:"configured"`
	UpdatedBy     string         `json:"updated_by,omitempty"`
	UpdatedAt     *time.Time     `json:"updated_at,omitempty"`
	LastAppliedAt *time.Time     `json:"last_applied_at,omitempty"`
	LastResult    map[string]any `json:"last_result,omitempty"`
}

// Defaults keep everything for seven years until an organization decides otherwise.
const (
	DefaultAuditDays    = 2555
	DefaultEvidenceDays = 2555
)

// GetSettings returns retention settings, or the defaults when none were saved.
func (s *Service) GetSettings(ctx context.Context, tx pgx.Tx) (*Settings, error) {
	st := &Settings{AuditDays: DefaultAuditDays, EvidenceDays: DefaultEvidenceDays}
	err := tx.QueryRow(ctx, `SELECT audit_days,evidence_days,legal_hold,hold_reason,updated_by,updated_at,last_applied_at,last_result FROM compliance_settings`).
		Scan(&st.AuditDays, &st.EvidenceDays, &st.LegalHold, &st.HoldReason, &st.UpdatedBy, &st.UpdatedAt, &st.LastAppliedAt, &st.LastResult)
	if err == pgx.ErrNoRows {
		return st, nil
	}
	st.Configured = err == nil
	return st, err
}

// SettingsInput updates retention settings.
type SettingsInput struct {
	AuditDays    int    `json:"audit_days"`
	EvidenceDays int    `json:"evidence_days"`
	LegalHold    bool   `json:"legal_hold"`
	HoldReason   string `json:"hold_reason"`
}

// PutSettings saves retention settings. A legal hold needs a reason.
func (s *Service) PutSettings(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in SettingsInput) (*Settings, error) {
	if in.AuditDays < 90 || in.AuditDays > 36500 {
		return nil, bad("audit_days must be 90-36500")
	}
	if in.EvidenceDays < 30 || in.EvidenceDays > 36500 {
		return nil, bad("evidence_days must be 30-36500")
	}
	in.HoldReason = strings.TrimSpace(in.HoldReason)
	if in.LegalHold && in.HoldReason == "" {
		return nil, bad("a legal hold needs a reason")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO compliance_settings(tenant_id,cell_id,audit_days,evidence_days,legal_hold,hold_reason,updated_by) VALUES ($1,$2,$3,$4,$5,$6,$7)
		ON CONFLICT (tenant_id) DO UPDATE SET audit_days=EXCLUDED.audit_days,evidence_days=EXCLUDED.evidence_days,legal_hold=EXCLUDED.legal_hold,
		hold_reason=EXCLUDED.hold_reason,updated_by=EXCLUDED.updated_by,updated_at=now()`, tenantID, cellID, in.AuditDays, in.EvidenceDays, in.LegalHold, in.HoldReason, actor); err != nil {
		return nil, err
	}
	if err := record(ctx, tx, tenantID, cellID, actor, "compliance.retention_set", "compliance", map[string]any{"audit_days": in.AuditDays,
		"evidence_days": in.EvidenceDays, "legal_hold": in.LegalHold, "hold_reason": in.HoldReason}); err != nil {
		return nil, err
	}
	return s.GetSettings(ctx, tx)
}

// RetentionResult reports what a retention run did.
type RetentionResult struct {
	AuditPruned        int64    `json:"audit_pruned"`
	AuditCheckpointSeq int64    `json:"audit_checkpoint_seq,omitempty"`
	EvidenceDeleted    int      `json:"evidence_deleted"`
	EvidenceReferenced int      `json:"evidence_retained_referenced"`
	BlobsDeleted       int      `json:"blobs_deleted"`
	Notes              []string `json:"notes"`
}

// ApplyRetention prunes audit entries and evidence older than the configured windows.
// Audit pruning stops at the newest anchor older than the cut, so the pruned history stays
// attested; the prefix is replaced by a checkpoint and the chain keeps verifying. Evidence
// still referenced by a record (a change, incident, backup...) is kept. A legal hold blocks it.
// Blob files are removed only after the transaction commits.
func (s *Service) ApplyRetention(ctx context.Context, tenantID, cellID, actor string, now time.Time) (*RetentionResult, error) {
	var res *RetentionResult
	var blobs []string
	if err := s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		res, blobs, err = s.applyRetention(ctx, tx, tenantID, cellID, actor, now)
		return err
	}); err != nil {
		return nil, err
	}
	if deleter, ok := s.Evidence.Store.(evidence.Deleter); ok {
		for _, sha := range blobs {
			if err := deleter.Delete(ctx, tenantID, sha); err != nil {
				s.Log.Warn("retention: blob delete failed", "sha", sha, "err", err)
				continue
			}
			res.BlobsDeleted++
		}
	}
	return res, nil
}

func (s *Service) applyRetention(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, now time.Time) (*RetentionResult, []string, error) {
	st, err := s.GetSettings(ctx, tx)
	if err != nil {
		return nil, nil, err
	}
	if !st.Configured {
		return nil, nil, conflict("configure retention before applying it")
	}
	if st.LegalHold {
		return nil, nil, conflict("a legal hold is in place (%s); nothing may be deleted", st.HoldReason)
	}
	res := &RetentionResult{Notes: []string{}}
	v, err := audit.Verify(ctx, tx, tenantID)
	if err != nil {
		return nil, nil, err
	}
	if !v.Valid {
		return nil, nil, conflict("the audit chain does not verify; fix it before pruning")
	}
	cut := now.Add(-time.Duration(st.AuditDays) * 24 * time.Hour)
	var anchorID string
	var anchorSeq int64
	err = tx.QueryRow(ctx, `SELECT a.id::text, a.seq FROM audit_anchors a WHERE a.seq <= coalesce((SELECT max(seq) FROM audit_log WHERE ts < $1),0)
		AND a.seq > coalesce((SELECT max(up_to_seq) FROM audit_checkpoints),0) ORDER BY a.seq DESC LIMIT 1`, cut).Scan(&anchorID, &anchorSeq)
	switch {
	case err == pgx.ErrNoRows:
		res.Notes = append(res.Notes, "No audit entries to prune: nothing is older than the window, or no anchor covers the expired range yet (anchor first).")
	case err != nil:
		return nil, nil, err
	default:
		var hash string
		if err := tx.QueryRow(ctx, `SELECT entry_hash FROM audit_log WHERE tenant_id=$1 AND seq=$2`, tenantID, anchorSeq).Scan(&hash); err != nil {
			return nil, nil, err
		}
		if _, err := tx.Exec(ctx, `SET LOCAL app.audit_maintenance = 'on'`); err != nil {
			return nil, nil, err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM audit_log WHERE tenant_id=$1 AND seq <= $2`, tenantID, anchorSeq)
		if err != nil {
			return nil, nil, err
		}
		if _, err := tx.Exec(ctx, `SET LOCAL app.audit_maintenance = 'off'`); err != nil {
			return nil, nil, err
		}
		res.AuditPruned, res.AuditCheckpointSeq = tag.RowsAffected(), anchorSeq
		if _, err := tx.Exec(ctx, `INSERT INTO audit_checkpoints(tenant_id,cell_id,up_to_seq,entry_hash,pruned,anchor_id,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			tenantID, cellID, anchorSeq, hash, res.AuditPruned, anchorID, actor); err != nil {
			return nil, nil, err
		}
	}
	ecut := now.Add(-time.Duration(st.EvidenceDays) * 24 * time.Hour)
	rows, err := tx.Query(ctx, `SELECT id::text, blob_sha256 FROM evidence WHERE created_at < $1 ORDER BY created_at LIMIT 5000`, ecut)
	if err != nil {
		return nil, nil, err
	}
	type ev struct{ id, sha string }
	var old []ev
	for rows.Next() {
		var e ev
		if err := rows.Scan(&e.id, &e.sha); err != nil {
			rows.Close()
			return nil, nil, err
		}
		old = append(old, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	var blobs []string
	for _, e := range old {
		if _, err := tx.Exec(ctx, `SAVEPOINT ev`); err != nil {
			return nil, nil, err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM evidence WHERE id=$1`, e.id); err != nil {
			if db.IsForeignKeyViolation(err) {
				if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT ev`); err != nil {
					return nil, nil, err
				}
				res.EvidenceReferenced++
				continue
			}
			return nil, nil, err
		}
		if _, err := tx.Exec(ctx, `RELEASE SAVEPOINT ev`); err != nil {
			return nil, nil, err
		}
		res.EvidenceDeleted++
		var still bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM evidence WHERE blob_sha256=$1)`, e.sha).Scan(&still); err != nil {
			return nil, nil, err
		}
		if !still {
			blobs = append(blobs, e.sha)
		}
	}
	if res.EvidenceReferenced > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("%d expired evidence record(s) kept because records still reference them.", res.EvidenceReferenced))
	}
	payload := map[string]any{"audit_pruned": res.AuditPruned, "checkpoint_seq": res.AuditCheckpointSeq, "evidence_deleted": res.EvidenceDeleted,
		"evidence_referenced": res.EvidenceReferenced, "blobs_to_delete": len(blobs)}
	if _, err := tx.Exec(ctx, `UPDATE compliance_settings SET last_applied_at=now(), last_result=$1`, payload); err != nil {
		return nil, nil, err
	}
	return res, blobs, record(ctx, tx, tenantID, cellID, actor, "compliance.retention_applied", "compliance", payload)
}
