// Package remote is the remote operations center (CAP-ROC-*): an inventory of SSH, RDP and VNC
// targets, just-in-time access with approval and expiry, and sessions whose credentials are
// brokered by AETHERION (an SSH certificate for the user's own key, or an encrypted Guacamole
// connection) so no browser or agent ever holds a target credential.
package remote

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/secrets"
)

// Error is a typed failure with an HTTP-like status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error      { return &Error{400, fmt.Sprintf(f, a...)} }
func notFound(what string) error        { return &Error{404, what + " not found"} }
func conflict(f string, a ...any) error { return &Error{409, fmt.Sprintf(f, a...)} }
func forbidden(f string, a ...any) error {
	return &Error{403, fmt.Sprintf(f, a...)}
}

// Service wires remote operations.
type Service struct {
	DB       *db.DB
	Evidence *evidence.Service
	Secrets  *secrets.Service
	Log      *slog.Logger
	Now      func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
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

func (s *Service) audit(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, action, target string, payload map[string]any) error {
	_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: action, Target: target, Outcome: "success", Payload: payload})
	return err
}

// ---- gateways ----

// Gateway is a session gateway (Apache Guacamole with the JSON auth extension).
type Gateway struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Kind          string    `json:"kind"`
	URL           string    `json:"url"`
	KeyRef        string    `json:"key_ref"`
	RecordingPath string    `json:"recording_path"`
	CreatedBy     string    `json:"created_by"`
	CreatedAt     time.Time `json:"created_at"`
}

// CreateGateway registers a gateway. The shared key is only a secret reference.
func (s *Service) CreateGateway(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Gateway) (*Gateway, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Kind == "" {
		in.Kind = "guacamole"
	}
	if in.Name == "" || len(in.Name) > 100 {
		return nil, bad("name is required")
	}
	if in.Kind != "guacamole" {
		return nil, bad("kind must be guacamole")
	}
	u, err := url.Parse(in.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, bad("url must be an http(s) URL of the Guacamole web application")
	}
	if in.KeyRef == "" || !secrets.ValidRef(in.KeyRef) {
		return nil, bad("key_ref must be a secret reference to the json-secret-key")
	}
	if in.RecordingPath != "" && !strings.HasPrefix(in.RecordingPath, "/") {
		return nil, bad("recording_path must be an absolute path on the Guacamole host")
	}
	in.ID = ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO rm_gateways (id, tenant_id, cell_id, name, kind, url, key_ref, recording_path, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		in.ID, tenantID, cellID, in.Name, in.Kind, strings.TrimRight(in.URL, "/"), in.KeyRef, in.RecordingPath, actor); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, conflict("a gateway named %s exists", in.Name)
		}
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "remote.gateway_created", "gateway:"+in.ID, map[string]any{"name": in.Name, "url": in.URL}); err != nil {
		return nil, err
	}
	return s.GetGateway(ctx, tx, in.ID)
}

// GetGateway returns one gateway.
func (s *Service) GetGateway(ctx context.Context, tx pgx.Tx, id string) (*Gateway, error) {
	if !ids.Valid(id) {
		return nil, notFound("gateway")
	}
	g := &Gateway{}
	err := tx.QueryRow(ctx, `SELECT id, name, kind, url, key_ref, recording_path, created_by, created_at FROM rm_gateways WHERE id=$1`, id).
		Scan(&g.ID, &g.Name, &g.Kind, &g.URL, &g.KeyRef, &g.RecordingPath, &g.CreatedBy, &g.CreatedAt)
	if err == pgx.ErrNoRows {
		return nil, notFound("gateway")
	}
	return g, err
}

// Gateways lists gateways.
func (s *Service) Gateways(ctx context.Context, tx pgx.Tx) ([]Gateway, error) {
	rows, err := tx.Query(ctx, `SELECT id, name, kind, url, key_ref, recording_path, created_by, created_at FROM rm_gateways ORDER BY name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Gateway, error) {
		var g Gateway
		return g, r.Scan(&g.ID, &g.Name, &g.Kind, &g.URL, &g.KeyRef, &g.RecordingPath, &g.CreatedBy, &g.CreatedAt)
	})
}

// ---- targets (CAP-ROC-001) ----

// Target is something people connect to.
type Target struct {
	ID              string            `json:"id"`
	Name            string            `json:"name"`
	Protocol        string            `json:"protocol"`
	Host            string            `json:"host"`
	Port            int               `json:"port"`
	Username        string            `json:"username"`
	EntityID        *string           `json:"entity_id,omitempty"`
	Tier            string            `json:"tier"`
	GatewayID       *string           `json:"gateway_id,omitempty"`
	CredentialMode  string            `json:"credential_mode"`
	SecretRef       string            `json:"secret_ref,omitempty"`
	RequireApproval *bool             `json:"require_approval"`
	MaxMinutes      int               `json:"max_minutes"`
	Record          bool              `json:"record"`
	Labels          map[string]string `json:"labels"`
	CreatedBy       string            `json:"created_by"`
	CreatedAt       time.Time         `json:"created_at"`
	ActiveSessions  int               `json:"active_sessions"`
}

var defaultPorts = map[string]int{"ssh": 22, "rdp": 3389, "vnc": 5900}
var tiers = []string{"development", "staging", "production"}

// CreateTarget validates and stores a target.
func (s *Service) CreateTarget(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Target) (*Target, error) {
	in.Name, in.Host, in.Username = strings.TrimSpace(in.Name), strings.TrimSpace(in.Host), strings.TrimSpace(in.Username)
	if in.Name == "" || len(in.Name) > 100 {
		return nil, bad("name is required")
	}
	if _, ok := defaultPorts[in.Protocol]; !ok {
		return nil, bad("protocol must be ssh, rdp or vnc")
	}
	if in.Host == "" || len(in.Host) > 253 || strings.ContainsAny(in.Host, " /@") {
		return nil, bad("host must be a host name or IP address")
	}
	if net.ParseIP(in.Host) == nil && strings.Trim(in.Host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-") != "" {
		return nil, bad("host must be a host name or IP address")
	}
	if in.Port == 0 {
		in.Port = defaultPorts[in.Protocol]
	}
	if in.Port < 1 || in.Port > 65535 {
		return nil, bad("port must be 1-65535")
	}
	if in.Tier == "" {
		in.Tier = "development"
	}
	if !slices.Contains(tiers, in.Tier) {
		return nil, bad("tier must be development, staging or production")
	}
	if in.MaxMinutes == 0 {
		in.MaxMinutes = 60
	}
	if in.MaxMinutes < 5 || in.MaxMinutes > 480 {
		return nil, bad("max_minutes must be 5 to 480")
	}
	if in.Username != "" && (len(in.Username) > 64 || strings.ContainsAny(in.Username, " \t\n:@/")) {
		return nil, bad("username is not valid")
	}
	if in.CredentialMode == "" {
		in.CredentialMode = map[bool]string{true: "ssh_ca", false: "secret"}[in.Protocol == "ssh" && in.GatewayID == nil]
	}
	switch in.CredentialMode {
	case "ssh_ca":
		if in.Protocol != "ssh" {
			return nil, bad("ssh_ca credentials are only for ssh targets")
		}
		if in.GatewayID != nil {
			return nil, bad("ssh_ca targets are reached directly with a certificate, not through a gateway")
		}
		if in.Username == "" {
			return nil, bad("ssh_ca targets need the login username the certificate is issued for")
		}
		if in.Record {
			return nil, bad("direct SSH sessions cannot be recorded by the platform; use a gateway target or set record to false")
		}
		in.SecretRef = ""
	case "secret", "none":
		if in.GatewayID == nil {
			return nil, bad("%s targets need gateway_id (sessions are brokered through a gateway)", in.Protocol)
		}
		if in.CredentialMode == "secret" && (in.SecretRef == "" || !secrets.ValidRef(in.SecretRef)) {
			return nil, bad("secret_ref must be a secret reference")
		}
		if in.CredentialMode == "none" {
			in.SecretRef = ""
		}
	default:
		return nil, bad("credential_mode must be ssh_ca, secret or none")
	}
	if in.GatewayID != nil {
		g, err := s.GetGateway(ctx, tx, *in.GatewayID)
		if err != nil {
			return nil, bad("gateway not found")
		}
		if in.Record && g.RecordingPath == "" {
			return nil, bad("gateway %s has no recording_path, so it cannot record", g.Name)
		}
	}
	if in.EntityID != nil && !ids.Valid(*in.EntityID) {
		return nil, bad("entity_id is not valid")
	}
	req := true
	if in.RequireApproval != nil {
		req = *in.RequireApproval
	}
	if in.Tier == "production" {
		req = true // production access always needs a second person
	}
	if in.Labels == nil {
		in.Labels = map[string]string{}
	}
	lj, _ := json.Marshal(in.Labels)
	in.ID = ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO rm_targets (id, tenant_id, cell_id, name, protocol, host, port, username, entity_id, tier, gateway_id, credential_mode, secret_ref, require_approval, max_minutes, record, labels, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`,
		in.ID, tenantID, cellID, in.Name, in.Protocol, in.Host, in.Port, in.Username, in.EntityID, in.Tier, in.GatewayID, in.CredentialMode, in.SecretRef, req, in.MaxMinutes, in.Record, lj, actor); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, conflict("a target named %s exists", in.Name)
		}
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "remote.target_created", "remote_target:"+in.ID, map[string]any{"name": in.Name, "protocol": in.Protocol, "host": in.Host, "tier": in.Tier}); err != nil {
		return nil, err
	}
	return s.GetTarget(ctx, tx, in.ID)
}

const targetCols = `t.id, t.name, t.protocol, t.host, t.port, t.username, t.entity_id, t.tier, t.gateway_id, t.credential_mode, t.secret_ref, t.require_approval, t.max_minutes, t.record, t.labels, t.created_by, t.created_at,
	(SELECT count(*) FROM rm_sessions s WHERE s.target_id=t.id AND s.status='active')`

func scanTarget(r pgx.Row) (*Target, error) {
	t := &Target{}
	var req bool
	err := r.Scan(&t.ID, &t.Name, &t.Protocol, &t.Host, &t.Port, &t.Username, &t.EntityID, &t.Tier, &t.GatewayID, &t.CredentialMode, &t.SecretRef, &req, &t.MaxMinutes, &t.Record, &t.Labels, &t.CreatedBy, &t.CreatedAt, &t.ActiveSessions)
	t.RequireApproval = &req
	return t, err
}

// GetTarget returns one target.
func (s *Service) GetTarget(ctx context.Context, tx pgx.Tx, id string) (*Target, error) {
	if !ids.Valid(id) {
		return nil, notFound("target")
	}
	t, err := scanTarget(tx.QueryRow(ctx, `SELECT `+targetCols+` FROM rm_targets t WHERE t.id=$1`, id))
	if err == pgx.ErrNoRows {
		return nil, notFound("target")
	}
	return t, err
}

// Targets lists targets, optionally by protocol, tier or a search string.
func (s *Service) Targets(ctx context.Context, tx pgx.Tx, protocol, tier, q, before string) ([]Target, error) {
	rows, err := tx.Query(ctx, `SELECT `+targetCols+` FROM rm_targets t WHERE ($1='' OR t.protocol=$1) AND ($2='' OR t.tier=$2)
		AND ($3='' OR t.name ILIKE '%'||$3||'%' OR t.host ILIKE '%'||$3||'%') AND ($4='' OR (t.name,t.id) > (SELECT name,id FROM rm_targets WHERE id=nullif($4,'')::uuid)) ORDER BY t.name, t.id LIMIT 1000`, protocol, tier, q, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Target{}
	for rows.Next() {
		t, err := scanTarget(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

// DeleteTarget removes a target that has no active session.
func (s *Service) DeleteTarget(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) error {
	t, err := s.GetTarget(ctx, tx, id)
	if err != nil {
		return err
	}
	if t.ActiveSessions > 0 {
		return conflict("target has %d active session(s); revoke them first", t.ActiveSessions)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM rm_targets WHERE id=$1`, id); err != nil {
		return err
	}
	return s.audit(ctx, tx, tenantID, cellID, actor, "remote.target_deleted", "remote_target:"+id, map[string]any{"name": t.Name})
}
