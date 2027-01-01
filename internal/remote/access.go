package remote

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/ssh"

	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// ---- just-in-time access (CAP-ROC-003) ----

// Grant is a time-boxed right for one user to open sessions to one target.
type Grant struct {
	ID           string     `json:"id"`
	TargetID     string     `json:"target_id"`
	TargetName   string     `json:"target_name"`
	UserID       string     `json:"user_id"`
	RequestedBy  string     `json:"requested_by"`
	Reason       string     `json:"reason"`
	Minutes      int        `json:"minutes"`
	Status       string     `json:"status"`
	DecidedBy    *string    `json:"decided_by,omitempty"`
	DecidedAt    *time.Time `json:"decided_at,omitempty"`
	DecisionNote string     `json:"decision_note,omitempty"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	// ChangeID is the change the access is for; the access ends with it.
	ChangeID    *string `json:"change_id,omitempty"`
	ChangeTitle *string `json:"change_title,omitempty"`
}

// PendingTTL is how long an undecided request waits before it expires.
const PendingTTL = 24 * time.Hour

// RequestInput asks for access.
type RequestInput struct {
	TargetID string `json:"target_id"`
	Reason   string `json:"reason"`
	Minutes  int    `json:"minutes"`
	ChangeID string `json:"change_id"` // optional: the change the access is for
}

// RequestAccess creates a grant: approved at once when the target does not need approval,
// otherwise pending until someone else approves it.
func (s *Service) RequestAccess(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor string, in RequestInput) (*Grant, error) {
	t, err := s.GetTarget(ctx, tx, in.TargetID)
	if err != nil {
		return nil, bad("target not found")
	}
	in.Reason = strings.TrimSpace(in.Reason)
	if len(in.Reason) < 10 || len(in.Reason) > 1000 {
		return nil, bad("reason must be 10 to 1000 characters (say what you will do)")
	}
	if in.Minutes == 0 {
		in.Minutes = min(60, t.MaxMinutes)
	}
	if in.Minutes < 5 || in.Minutes > t.MaxMinutes {
		return nil, bad("minutes must be 5 to %d for this target", t.MaxMinutes)
	}
	if in.ChangeID != "" {
		if !ids.Valid(in.ChangeID) {
			return nil, bad("change not found")
		}
		over, err := changeOver(ctx, tx, in.ChangeID)
		if err == pgx.ErrNoRows {
			return nil, bad("change not found")
		}
		if err != nil {
			return nil, err
		}
		if over {
			return nil, conflict("that change is already finished")
		}
	}
	var open int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM rm_grants WHERE target_id=$1 AND user_id=$2 AND (status='pending' OR (status='approved' AND expires_at > $3))`, t.ID, userID, s.now()).Scan(&open); err != nil {
		return nil, err
	}
	if open > 0 {
		return nil, conflict("you already have an open request or active grant for %s", t.Name)
	}
	id, now := ids.New(), s.now()
	status := "pending"
	var expires *time.Time
	if !*t.RequireApproval {
		status = "approved"
		e := now.Add(time.Duration(in.Minutes) * time.Minute)
		expires = &e
	}
	if _, err := tx.Exec(ctx, `INSERT INTO rm_grants (id, tenant_id, cell_id, target_id, user_id, requested_by, reason, minutes, status, expires_at, decided_by, decided_at, created_at, change_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10, CASE WHEN $9='approved' THEN 'policy:no-approval-required' END, CASE WHEN $9='approved' THEN $11::timestamptz END, $11, nullif($12,'')::uuid)`,
		id, tenantID, cellID, t.ID, userID, actor, in.Reason, in.Minutes, status, expires, now, in.ChangeID); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "remote.access_requested", "remote_target:"+t.ID, map[string]any{"grant_id": id, "minutes": in.Minutes, "reason": in.Reason, "status": status, "change_id": in.ChangeID}); err != nil {
		return nil, err
	}
	return s.GetGrant(ctx, tx, id)
}

// changeOver reports whether a change has ended, however it ended.
func changeOver(ctx context.Context, tx pgx.Tx, id string) (over bool, err error) {
	err = tx.QueryRow(ctx, `SELECT status<>ALL($2) FROM change_requests WHERE id=$1`, id, openChange).Scan(&over)
	return
}

// openChange are the states of a change that has not ended.
var openChange = []string{"planning", "awaiting_approval", "approved", "executing", "executed", "verifying"}

const grantCols = `g.id, g.target_id, t.name, g.user_id, g.requested_by, g.reason, g.minutes, g.status, g.decided_by, g.decided_at, g.decision_note, g.expires_at, g.created_at, g.change_id::text, (SELECT title FROM change_requests c WHERE c.id=g.change_id)`

func scanGrant(r pgx.Row) (*Grant, error) {
	g := &Grant{}
	return g, r.Scan(&g.ID, &g.TargetID, &g.TargetName, &g.UserID, &g.RequestedBy, &g.Reason, &g.Minutes, &g.Status, &g.DecidedBy, &g.DecidedAt, &g.DecisionNote, &g.ExpiresAt, &g.CreatedAt, &g.ChangeID, &g.ChangeTitle)
}

// GetGrant returns one grant.
func (s *Service) GetGrant(ctx context.Context, tx pgx.Tx, id string) (*Grant, error) {
	if !ids.Valid(id) {
		return nil, notFound("access request")
	}
	g, err := scanGrant(tx.QueryRow(ctx, `SELECT `+grantCols+` FROM rm_grants g JOIN rm_targets t ON t.id=g.target_id WHERE g.id=$1`, id))
	if err == pgx.ErrNoRows {
		return nil, notFound("access request")
	}
	return g, err
}

// Grants lists access requests, optionally for one user and status.
func (s *Service) Grants(ctx context.Context, tx pgx.Tx, userID, status string, before string, limit int) ([]Grant, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := tx.Query(ctx, `SELECT `+grantCols+` FROM rm_grants g JOIN rm_targets t ON t.id=g.target_id
		WHERE ($1='' OR g.user_id::text=$1) AND ($2='' OR g.status=$2) AND ($4='' OR (g.created_at,g.id) < (SELECT created_at,id FROM rm_grants WHERE id=nullif($4,'')::uuid)) ORDER BY g.created_at DESC, g.id DESC LIMIT $3`, userID, status, limit, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Grant{}
	for rows.Next() {
		g, err := scanGrant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *g)
	}
	return out, rows.Err()
}

// Decide approves or denies a pending request. The requester can never decide their own.
func (s *Service) Decide(ctx context.Context, tx pgx.Tx, tenantID, cellID, deciderID, actor, id string, approve bool, note string) (*Grant, error) {
	g, err := s.GetGrant(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if g.Status != "pending" {
		return nil, conflict("request is %s", g.Status)
	}
	if g.UserID == deciderID || g.RequestedBy == actor {
		return nil, forbidden("you cannot decide your own access request")
	}
	now := s.now()
	if approve && g.ChangeID != nil {
		if over, err := changeOver(ctx, tx, *g.ChangeID); err != nil {
			return nil, err
		} else if over {
			return nil, conflict("the change this access is for is already finished")
		}
	}
	status := "denied"
	var expires *time.Time
	if approve {
		status = "approved"
		e := now.Add(time.Duration(g.Minutes) * time.Minute)
		expires = &e
	}
	if _, err := tx.Exec(ctx, `UPDATE rm_grants SET status=$2, decided_by=$3, decided_at=$4, decision_note=$5, expires_at=$6 WHERE id=$1 AND status='pending'`,
		id, status, actor, now, strings.TrimSpace(note), expires); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "remote.access_"+status, "remote_grant:"+id, map[string]any{"target": g.TargetName, "user_id": g.UserID, "note": note}); err != nil {
		return nil, err
	}
	return s.GetGrant(ctx, tx, id)
}

// RevokeGrant ends a grant and every session opened under it.
func (s *Service) RevokeGrant(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id, reason string) (*Grant, error) {
	g, err := s.GetGrant(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if g.Status != "approved" && g.Status != "pending" {
		return nil, conflict("request is %s", g.Status)
	}
	if strings.TrimSpace(reason) == "" {
		return nil, bad("reason is required")
	}
	if _, err := tx.Exec(ctx, `UPDATE rm_grants SET status='revoked', decision_note=$2 WHERE id=$1`, id, reason); err != nil {
		return nil, err
	}
	sess, err := s.Sessions(ctx, tx, SessionFilter{GrantID: id, Status: "active"})
	if err != nil {
		return nil, err
	}
	for _, x := range sess {
		if err := s.end(ctx, tx, tenantID, cellID, &x, "revoked", actor, "access revoked: "+reason); err != nil {
			return nil, err
		}
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "remote.access_revoked", "remote_grant:"+id, map[string]any{"reason": reason, "sessions": len(sess)}); err != nil {
		return nil, err
	}
	return s.GetGrant(ctx, tx, id)
}

// ---- sessions (CAP-ROC-002/004/005/006) ----

// Session is one brokered connection.
type Session struct {
	ID             string     `json:"id"`
	GrantID        string     `json:"grant_id"`
	TargetID       string     `json:"target_id"`
	TargetName     string     `json:"target_name"`
	Protocol       string     `json:"protocol"`
	UserID         string     `json:"user_id"`
	Actor          string     `json:"actor"`
	Mode           string     `json:"mode"`
	CertSerial     *int64     `json:"cert_serial,omitempty"`
	KeyFingerprint string     `json:"key_fingerprint,omitempty"`
	Status         string     `json:"status"`
	StartedAt      time.Time  `json:"started_at"`
	ExpiresAt      time.Time  `json:"expires_at"`
	EndedAt        *time.Time `json:"ended_at,omitempty"`
	EndedBy        *string    `json:"ended_by,omitempty"`
	EndReason      string     `json:"end_reason,omitempty"`
	Recording      string     `json:"recording,omitempty"`
	EvidenceID     *string    `json:"evidence_id,omitempty"`
	publicKey      string
}

// Launch is what the requester receives to connect.
type Launch struct {
	Session     *Session `json:"session"`
	Certificate string   `json:"certificate,omitempty"` // OpenSSH user certificate for the caller's key
	SSHCommand  string   `json:"ssh_command,omitempty"`
	URL         string   `json:"url,omitempty"` // Guacamole client URL carrying a session token
}

// StartInput opens a session.
type StartInput struct {
	GrantID   string `json:"grant_id"`
	PublicKey string `json:"public_key"` // ssh_ca targets: the caller's OpenSSH public key
}

// Start opens a session under an approved, unexpired grant that belongs to the caller.
func (s *Service) Start(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor string, in StartInput) (*Launch, error) {
	g, err := s.GetGrant(ctx, tx, in.GrantID)
	if err != nil {
		return nil, err
	}
	if g.UserID != userID {
		return nil, forbidden("this access was granted to someone else")
	}
	now := s.now()
	if g.Status != "approved" || g.ExpiresAt == nil || !g.ExpiresAt.After(now) {
		return nil, conflict("access is %s; request access first", map[bool]string{true: "expired", false: g.Status}[g.Status == "approved"])
	}
	if g.ChangeID != nil {
		if over, err := changeOver(ctx, tx, *g.ChangeID); err != nil {
			return nil, err
		} else if over {
			return nil, conflict("the change this access was for is finished; request access again if you still need it")
		}
	}
	t, err := s.GetTarget(ctx, tx, g.TargetID)
	if err != nil {
		return nil, err
	}
	until := *g.ExpiresAt
	if lim := now.Add(time.Duration(t.MaxMinutes) * time.Minute); lim.Before(until) {
		until = lim
	}
	id := ids.New()
	sess := &Session{ID: id, GrantID: g.ID, TargetID: t.ID, TargetName: t.Name, Protocol: t.Protocol, UserID: userID, Actor: actor, Status: "active", StartedAt: now, ExpiresAt: until}
	out := &Launch{Session: sess}
	var nonce, sealed []byte
	switch t.CredentialMode {
	case "ssh_ca":
		pk, err := ParseUserKey(in.PublicKey)
		if err != nil {
			return nil, bad("%s", err.Error())
		}
		cert, serial, err := s.signUserCert(ctx, tx, tenantID, cellID, pk, "aetherion:"+id+":"+actor, t.Username, until)
		if err != nil {
			return nil, err
		}
		sr := int64(serial)
		sess.Mode, sess.CertSerial, sess.KeyFingerprint, sess.publicKey = "ssh_certificate", &sr, ssh.FingerprintSHA256(pk), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
		out.Certificate = cert
		out.SSHCommand = fmt.Sprintf("ssh -o CertificateFile=<cert-file> -i <key-file> -p %d %s@%s", t.Port, t.Username, t.Host)
	default:
		gw, err := s.GetGateway(ctx, tx, *t.GatewayID)
		if err != nil {
			return nil, err
		}
		keyHex, err := s.Secrets.Resolve(ctx, tenantID, gw.KeyRef)
		if err != nil {
			return nil, &Error{502, "gateway key could not be resolved: " + err.Error()}
		}
		key, err := ParseGuacKey(keyHex)
		if err != nil {
			return nil, &Error{502, err.Error()}
		}
		params := map[string]string{"hostname": t.Host, "port": fmt.Sprint(t.Port)}
		if t.Username != "" {
			params["username"] = t.Username
		}
		if t.CredentialMode == "secret" {
			cred, err := s.Secrets.Resolve(ctx, tenantID, t.SecretRef)
			if err != nil {
				return nil, &Error{502, "target credential could not be resolved: " + err.Error()}
			}
			if t.Protocol == "ssh" && strings.Contains(cred, "PRIVATE KEY-----") {
				params["private-key"] = cred
			} else {
				params["password"] = cred
			}
		}
		if t.Protocol == "rdp" {
			params["security"] = "any"
		}
		if t.Record {
			sess.Recording = gw.RecordingPath + "/" + id
			params["recording-path"] = gw.RecordingPath
			params["recording-name"] = id
			params["create-recording-path"] = "true"
			if t.Protocol == "ssh" {
				params["typescript-path"] = gw.RecordingPath
				params["typescript-name"] = id + ".typescript"
				params["create-typescript-path"] = "true"
			}
		}
		conn := t.Name + " (" + id[len(id)-8:] + ")"
		data, err := EncryptGuacPayload(key, GuacPayload{Username: strings.TrimPrefix(actor, "user:"), Expires: until.UnixMilli(), Connections: map[string]GuacConnection{conn: {Protocol: t.Protocol, Parameters: params}}})
		if err != nil {
			return nil, err
		}
		token, err := GuacLogin(ctx, gw.URL, data)
		if err != nil {
			return nil, &Error{502, err.Error()}
		}
		if nonce, sealed, err = s.Secrets.Seal([]byte(token), tenantID+"|guac|"+id); err != nil {
			return nil, err
		}
		sess.Mode = "gateway"
		out.URL = gw.URL + "/#/client/" + GuacClientID(conn) + "?token=" + token
	}
	if _, err := tx.Exec(ctx, `INSERT INTO rm_sessions (id, tenant_id, cell_id, grant_id, target_id, user_id, actor, mode, cert_serial, public_key, key_fingerprint, token_nonce, token_sealed, status, started_at, expires_at, recording)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,'active',$14,$15,$16)`,
		id, tenantID, cellID, g.ID, t.ID, userID, actor, sess.Mode, sess.CertSerial, sess.publicKey, sess.KeyFingerprint, nonce, sealed, now, until, sess.Recording); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "remote.session_started", "remote_target:"+t.ID, map[string]any{"session_id": id, "grant_id": g.ID, "mode": sess.Mode, "expires_at": until, "recording": sess.Recording, "key_fingerprint": sess.KeyFingerprint}); err != nil {
		return nil, err
	}
	return out, nil
}

const sessionCols = `s.id, s.grant_id, s.target_id, t.name, t.protocol, s.user_id, s.actor, s.mode, s.cert_serial, s.key_fingerprint, s.status, s.started_at, s.expires_at, s.ended_at, s.ended_by, s.end_reason, s.recording, s.evidence_id, s.public_key`

func scanSession(r pgx.Row) (*Session, error) {
	x := &Session{}
	return x, r.Scan(&x.ID, &x.GrantID, &x.TargetID, &x.TargetName, &x.Protocol, &x.UserID, &x.Actor, &x.Mode, &x.CertSerial, &x.KeyFingerprint, &x.Status, &x.StartedAt, &x.ExpiresAt, &x.EndedAt, &x.EndedBy, &x.EndReason, &x.Recording, &x.EvidenceID, &x.publicKey)
}

// GetSession returns one session.
func (s *Service) GetSession(ctx context.Context, tx pgx.Tx, id string) (*Session, error) {
	if !ids.Valid(id) {
		return nil, notFound("session")
	}
	x, err := scanSession(tx.QueryRow(ctx, `SELECT `+sessionCols+` FROM rm_sessions s JOIN rm_targets t ON t.id=s.target_id WHERE s.id=$1`, id))
	if err == pgx.ErrNoRows {
		return nil, notFound("session")
	}
	return x, err
}

// SessionFilter narrows session lists.
type SessionFilter struct {
	Before                            string // id of the last entry of the previous page
	GrantID, TargetID, UserID, Status string
	Limit                             int
}

// Sessions lists sessions.
func (s *Service) Sessions(ctx context.Context, tx pgx.Tx, f SessionFilter) ([]Session, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 200
	}
	rows, err := tx.Query(ctx, `SELECT `+sessionCols+` FROM rm_sessions s JOIN rm_targets t ON t.id=s.target_id
		WHERE ($1='' OR s.grant_id::text=$1) AND ($2='' OR s.target_id::text=$2) AND ($3='' OR s.user_id::text=$3) AND ($4='' OR s.status=$4) AND ($6='' OR (s.started_at,s.id) < (SELECT started_at,id FROM rm_sessions WHERE id=nullif($6,'')::uuid))
		ORDER BY s.started_at DESC, s.id DESC LIMIT $5`, f.GrantID, f.TargetID, f.UserID, f.Status, f.Limit, f.Before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Session{}
	for rows.Next() {
		x, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

// Close ends the caller's own session.
func (s *Service) Close(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor, id string) (*Session, error) {
	x, err := s.GetSession(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if x.UserID != userID {
		return nil, forbidden("not your session; revoke it instead")
	}
	if x.Status != "active" {
		return nil, conflict("session is %s", x.Status)
	}
	if err := s.end(ctx, tx, tenantID, cellID, x, "closed", actor, "closed by user"); err != nil {
		return nil, err
	}
	return s.GetSession(ctx, tx, id)
}

// Revoke ends someone's session now (CAP-ROC-005).
func (s *Service) Revoke(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id, reason string) (*Session, error) {
	x, err := s.GetSession(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if x.Status != "active" {
		return nil, conflict("session is %s", x.Status)
	}
	if strings.TrimSpace(reason) == "" {
		return nil, bad("reason is required")
	}
	if err := s.end(ctx, tx, tenantID, cellID, x, "revoked", actor, reason); err != nil {
		return nil, err
	}
	return s.GetSession(ctx, tx, id)
}

// end closes a session: a gateway token is logged out (which drops the connection), an SSH
// certificate's key joins the revoked-keys list until the certificate expires, and the
// session is sealed as evidence.
func (s *Service) end(ctx context.Context, tx pgx.Tx, tenantID, cellID string, x *Session, status, actor, reason string) error {
	gatewayNote := ""
	if x.Mode == "gateway" {
		var nonce, sealed []byte
		var gwURL string
		if err := tx.QueryRow(ctx, `SELECT s.token_nonce, s.token_sealed, g.url FROM rm_sessions s JOIN rm_targets t ON t.id=s.target_id JOIN rm_gateways g ON g.id=t.gateway_id WHERE s.id=$1`, x.ID).Scan(&nonce, &sealed, &gwURL); err == nil && sealed != nil {
			if tok, err := s.Secrets.Open(nonce, sealed, tenantID+"|guac|"+x.ID); err == nil {
				if err := GuacLogout(ctx, gwURL, string(tok)); err != nil {
					gatewayNote = "gateway logout failed: " + err.Error()
					if s.Log != nil {
						s.Log.Warn("guacamole logout failed", "session", x.ID, "err", err)
					}
				} else {
					gatewayNote = "gateway token invalidated"
				}
			}
		}
	}
	now := s.now()
	var grantReason, approvedBy string
	_ = tx.QueryRow(ctx, `SELECT reason, coalesce(decided_by,'') FROM rm_grants WHERE id=$1`, x.GrantID).Scan(&grantReason, &approvedBy)
	summary := map[string]any{"target": x.TargetName, "protocol": x.Protocol, "user": x.Actor, "mode": x.Mode, "grant_reason": grantReason, "approved_by": approvedBy,
		"started_at": x.StartedAt, "ended_at": now, "end": status, "end_reason": reason, "recording": x.Recording, "key_fingerprint": x.KeyFingerprint, "gateway": gatewayNote}
	sj, _ := json.Marshal(summary)
	item, err := evidence.NewItem("session", string(sj))
	if err != nil {
		return err
	}
	rec, err := s.Evidence.Save(ctx, tx, tenantID, cellID, &evidence.Bundle{Subject: "remote_session:" + x.ID, Kind: "remote_session", CreatedAt: now, Items: []evidence.BundleItem{item}, Summary: summary})
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE rm_sessions SET status=$2, ended_at=$3, ended_by=$4, end_reason=$5, evidence_id=$6, token_nonce=NULL, token_sealed=NULL WHERE id=$1`, x.ID, status, now, actor, reason, rec.ID); err != nil {
		return err
	}
	return s.audit(ctx, tx, tenantID, cellID, actor, "remote.session_"+status, "remote_session:"+x.ID, map[string]any{"target": x.TargetName, "reason": reason, "evidence_id": rec.ID, "gateway": gatewayNote})
}

// RevokedKeys lists the public keys of revoked SSH sessions whose certificates have not yet
// expired, in the format sshd's RevokedKeys file accepts (one key per line).
func (s *Service) RevokedKeys(ctx context.Context, tx pgx.Tx) (string, error) {
	rows, err := tx.Query(ctx, `SELECT public_key FROM rm_sessions WHERE mode='ssh_certificate' AND status='revoked' AND expires_at > $1 ORDER BY ended_at`, s.now())
	if err != nil {
		return "", err
	}
	keys, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return "", err
	}
	if len(keys) == 0 {
		return "", nil
	}
	return strings.Join(keys, "\n") + "\n", nil
}

// SSHDConfig explains how a host trusts the organization's CA.
func SSHDConfig(caPub string) string {
	sum := sha256.Sum256([]byte(caPub))
	return "# /etc/ssh/aetherion_ca.pub (fingerprint " + hex.EncodeToString(sum[:8]) + ")\n" + caPub + "\n\n" +
		"# /etc/ssh/sshd_config\nTrustedUserCAKeys /etc/ssh/aetherion_ca.pub\nRevokedKeys /etc/ssh/aetherion_revoked_keys\n" +
		"# Refresh the revoked keys list every minute with a read-only token:\n# curl -fsS -H \"Authorization: Bearer $TOKEN\" $AETHERION/api/v1/orgs/<org>/remote/ssh-ca/revoked-keys -o /etc/ssh/aetherion_revoked_keys\n"
}

// ---- expiry ----

// Tick expires grants and sessions past their time and pending requests nobody decided, and ends the
// access that was given for a change once that change is over.
func (s *Service) Tick(ctx context.Context) (int, error) {
	type row struct{ id, tenant, cell, kind string }
	var due []row
	now := s.now()
	if err := s.DB.System(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, tenant_id::text, cell_id, 'session' FROM rm_sessions WHERE status='active' AND expires_at <= $1
			UNION ALL SELECT id::text, tenant_id::text, cell_id, 'grant' FROM rm_grants WHERE (status='approved' AND expires_at <= $1) OR (status='pending' AND created_at <= $2)
			UNION ALL SELECT g.id::text, g.tenant_id::text, g.cell_id, 'change' FROM rm_grants g JOIN change_requests c ON c.id=g.change_id
				WHERE g.status IN ('approved','pending') AND c.status<>ALL($3)
			LIMIT 500`, now, now.Add(-PendingTTL), openChange)
		if err != nil {
			return err
		}
		due, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
			var x row
			return x, r.Scan(&x.id, &x.tenant, &x.cell, &x.kind)
		})
		return err
	}); err != nil {
		return 0, err
	}
	n := 0
	for _, d := range due {
		err := s.DB.InTenant(ctx, d.tenant, func(tx pgx.Tx) error {
			if d.kind == "change" {
				_, err := s.RevokeGrant(ctx, tx, d.tenant, d.cell, "system:remote", d.id, "the change it was for is finished")
				return err
			}
			if d.kind == "grant" {
				_, err := tx.Exec(ctx, `UPDATE rm_grants SET status='expired' WHERE id=$1 AND status IN ('approved','pending')`, d.id)
				return err
			}
			x, err := s.GetSession(ctx, tx, d.id)
			if err != nil || x.Status != "active" {
				return err
			}
			return s.end(ctx, tx, d.tenant, d.cell, x, "expired", "system:remote", "time limit reached")
		})
		if err != nil {
			if s.Log != nil {
				s.Log.Warn("remote expiry failed", "id", d.id, "err", err)
			}
			continue
		}
		n++
	}
	return n, nil
}

// RunScheduler runs Tick every interval until ctx ends.
func (s *Service) RunScheduler(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := s.Tick(ctx); err != nil && s.Log != nil {
				s.Log.Warn("remote tick failed", "err", err)
			}
		}
	}
}
