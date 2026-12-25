// Package workspace runs developer workspaces (CAP-DEV-002..007, CAP-DEV-010): browser IDEs
// (OpenVSCode Server, code-server) on a Docker host connection, each with a persistent home
// volume, snapshots and restore, per-organization quotas, a TTL and idle stop, and no network
// egress unless the organization allows it. The control plane decides and records; the worker
// executes on the host. Only a workspace's owner can obtain its access token.
package workspace

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/aetherion/aetherion/internal/quota"
	"log/slog"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/ssh"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/discovery"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/providers"
	"github.com/aetherion/aetherion/internal/secrets"
	"github.com/aetherion/aetherion/internal/workflow"
	"github.com/aetherion/aetherion/pkg/provider"
)

// Error is a typed failure with an HTTP-like status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error      { return &Error{400, fmt.Sprintf(f, a...)} }
func conflict(f string, a ...any) error { return &Error{409, fmt.Sprintf(f, a...)} }

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,40}$`)

// DefaultImages are used when the organization names none.
var DefaultImages = map[string]string{"openvscode": "gitpod/openvscode-server:1.96.4", "code-server": "codercom/code-server:4.96.4"}

// IDEs are the workspace kinds. "ssh" has no public default image: the organization builds
// deploy/images/workspace-ssh and names it in images.ssh (CAP-DEV-009).
var IDEs = []string{"openvscode", "code-server", "theia", "ssh"}

// Service wires workspaces.
type Service struct {
	DB       *db.DB
	Engine   *workflow.Engine
	Registry *providers.Registry
	Secrets  *secrets.Service
	Log      *slog.Logger
}

// Settings are the organization's workspace policy.
type Settings struct {
	ConnectionID    *string           `json:"connection_id"`
	Images          map[string]string `json:"images"`
	ForwarderImage  string            `json:"forwarder_image"`
	HelperImage     string            `json:"helper_image"`
	BindAddress     string            `json:"bind_address"`
	AccessHost      string            `json:"access_host"`
	MaxPerUser      int               `json:"max_per_user"`
	MaxCPUs         float64           `json:"max_cpus"`
	MaxMemoryMB     int               `json:"max_memory_mb"`
	DefaultTTLHours int               `json:"default_ttl_hours"`
	MaxTTLHours     int               `json:"max_ttl_hours"`
	IdleStopMinutes int               `json:"idle_stop_minutes"`
	AllowEgress     bool              `json:"allow_egress"`
	// DevContainerImages are the image prefixes a devcontainer.json may name; empty
	// disables dev containers.
	DevContainerImages []string   `json:"devcontainer_images"`
	Configured         bool       `json:"configured"`
	UpdatedBy          string     `json:"updated_by,omitempty"`
	UpdatedAt          *time.Time `json:"updated_at,omitempty"`
}

func defaults() Settings {
	return Settings{Images: map[string]string{}, HelperImage: "alpine:3.20", BindAddress: "127.0.0.1", AccessHost: "127.0.0.1", MaxPerUser: 2, MaxCPUs: 4,
		MaxMemoryMB: 8192, DefaultTTLHours: 72, MaxTTLHours: 720, IdleStopMinutes: 60}
}

// GetSettings reads the policy, or the defaults.
func (s *Service) GetSettings(ctx context.Context, tx pgx.Tx) (*Settings, error) {
	st := defaults()
	err := tx.QueryRow(ctx, `SELECT connection_id::text, images, forwarder_image, helper_image, bind_address, access_host, max_per_user, max_cpus::float8, max_memory_mb,
		default_ttl_hours, max_ttl_hours, idle_stop_minutes, allow_egress, devcontainer_images, updated_by, updated_at FROM workspace_settings`).
		Scan(&st.ConnectionID, &st.Images, &st.ForwarderImage, &st.HelperImage, &st.BindAddress, &st.AccessHost, &st.MaxPerUser, &st.MaxCPUs, &st.MaxMemoryMB,
			&st.DefaultTTLHours, &st.MaxTTLHours, &st.IdleStopMinutes, &st.AllowEgress, &st.DevContainerImages, &st.UpdatedBy, &st.UpdatedAt)
	if err == pgx.ErrNoRows {
		return &st, nil
	}
	st.Configured = err == nil
	return &st, err
}

// PutSettings validates and stores the policy.
func (s *Service) PutSettings(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Settings) (*Settings, error) {
	if in.ConnectionID == nil {
		return nil, bad("connection_id (a Docker host) is required")
	}
	c, err := s.conn(ctx, tx, *in.ConnectionID)
	if err != nil {
		return nil, err
	}
	if p, ok := s.Registry.Get(c.Provider); !ok {
		return nil, bad("provider %s is not installed", c.Provider)
	} else if _, ok := p.(provider.WorkspaceHost); !ok {
		return nil, bad("connection %s (%s) cannot host workspaces", c.Name, c.Provider)
	}
	if in.Images == nil {
		in.Images = map[string]string{}
	}
	for k, v := range in.Images {
		if !slices.Contains(IDEs, k) || v == "" || len(v) > 300 || strings.ContainsAny(v, " \n") {
			return nil, bad("images maps openvscode, code-server, theia or ssh to an image reference")
		}
	}
	if in.ForwarderImage == "" || strings.ContainsAny(in.ForwarderImage, " \n") {
		return nil, bad("forwarder_image is required: the AETHERION worker image, which runs the port forwarder")
	}
	d := defaults()
	if in.HelperImage == "" {
		in.HelperImage = d.HelperImage
	}
	if in.BindAddress == "" {
		in.BindAddress = d.BindAddress
	}
	if in.AccessHost == "" {
		in.AccessHost = d.AccessHost
	}
	if strings.ContainsAny(in.AccessHost, "/?#@ ") {
		return nil, bad("access_host must be a host name or address")
	}
	switch {
	case in.MaxPerUser < 1 || in.MaxPerUser > 50:
		return nil, bad("max_per_user must be 1-50")
	case in.MaxCPUs <= 0 || in.MaxCPUs > 64:
		return nil, bad("max_cpus must be 0-64")
	case in.MaxMemoryMB < 256 || in.MaxMemoryMB > 262144:
		return nil, bad("max_memory_mb must be 256-262144")
	case in.MaxTTLHours < 1 || in.MaxTTLHours > 8760 || in.DefaultTTLHours < 1 || in.DefaultTTLHours > in.MaxTTLHours:
		return nil, bad("ttl: 1 <= default_ttl_hours <= max_ttl_hours <= 8760")
	case in.IdleStopMinutes < 0 || in.IdleStopMinutes > 10080:
		return nil, bad("idle_stop_minutes must be 0 (never) to 10080")
	}
	if in.DevContainerImages == nil {
		in.DevContainerImages = []string{}
	}
	for _, p := range in.DevContainerImages {
		if p == "" || len(p) > 300 || strings.ContainsAny(p, " \n*") {
			return nil, bad("devcontainer_images are image reference prefixes such as mcr.microsoft.com/devcontainers/")
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO workspace_settings (tenant_id,cell_id,connection_id,images,forwarder_image,helper_image,bind_address,access_host,max_per_user,max_cpus,max_memory_mb,
		default_ttl_hours,max_ttl_hours,idle_stop_minutes,allow_egress,updated_by,devcontainer_images) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
		ON CONFLICT (tenant_id) DO UPDATE SET connection_id=$3,images=$4,forwarder_image=$5,helper_image=$6,bind_address=$7,access_host=$8,max_per_user=$9,max_cpus=$10,
		max_memory_mb=$11,default_ttl_hours=$12,max_ttl_hours=$13,idle_stop_minutes=$14,allow_egress=$15,updated_by=$16,devcontainer_images=$17,updated_at=now()`,
		tenantID, cellID, in.ConnectionID, in.Images, in.ForwarderImage, in.HelperImage, in.BindAddress, in.AccessHost, in.MaxPerUser, in.MaxCPUs, in.MaxMemoryMB,
		in.DefaultTTLHours, in.MaxTTLHours, in.IdleStopMinutes, in.AllowEgress, actor, in.DevContainerImages); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "workspace.settings.updated", Target: "workspaces", Outcome: "success",
		Payload: map[string]any{"connection_id": *in.ConnectionID, "max_per_user": in.MaxPerUser, "max_cpus": in.MaxCPUs, "max_memory_mb": in.MaxMemoryMB, "allow_egress": in.AllowEgress,
			"idle_stop_minutes": in.IdleStopMinutes, "max_ttl_hours": in.MaxTTLHours, "devcontainer_images": in.DevContainerImages}}); err != nil {
		return nil, err
	}
	return s.GetSettings(ctx, tx)
}

func (s *Service) conn(ctx context.Context, tx pgx.Tx, id string) (*discovery.Connection, error) {
	if !ids.Valid(id) {
		return nil, bad("connection_id is not valid")
	}
	c, err := (&discovery.Service{Registry: s.Registry}).Get(ctx, tx, id)
	if err != nil {
		return nil, bad("connection not found")
	}
	if c.Status == "retired" {
		return nil, conflict("connection %s is retired", c.Name)
	}
	return c, nil
}

// Workspace is one developer workspace.
type Workspace struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	HostName       string     `json:"host_name"`
	Owner          string     `json:"owner"`
	ConnectionID   string     `json:"connection_id"`
	IDE            string     `json:"ide"`
	Image          string     `json:"image"`
	CPUs           float64    `json:"cpus"`
	MemoryMB       int        `json:"memory_mb"`
	AllowEgress    bool       `json:"allow_egress"`
	Status         string     `json:"status"`
	PendingAction  *string    `json:"pending_action,omitempty"`
	StopReason     *string    `json:"stop_reason,omitempty"`
	HostPort       *int       `json:"host_port,omitempty"`
	ExpiresAt      time.Time  `json:"expires_at"`
	LastActivityAt time.Time  `json:"last_activity_at"`
	Error          *string    `json:"error,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
	Snapshots      []Snapshot `json:"snapshots,omitempty"`
	// DevContainer is the applied devcontainer.json subset, when the workspace has one.
	DevContainer *provider.DevContainer `json:"devcontainer,omitempty"`
	// DevContainerIgnored lists devcontainer.json keys that had no effect (on creation only).
	DevContainerIgnored []string `json:"devcontainer_ignored,omitempty"`
	// SSHKeys are the owner's public keys for an ssh workspace.
	SSHKeys     []string `json:"ssh_keys,omitempty"`
	lastTraffic int64
}

// Snapshot is a copy of a workspace's home volume.
type Snapshot struct {
	ID          string    `json:"id"`
	WorkspaceID string    `json:"workspace_id"`
	Name        string    `json:"name"`
	Status      string    `json:"status"`
	Error       *string   `json:"error,omitempty"`
	CreatedBy   string    `json:"created_by"`
	CreatedAt   time.Time `json:"created_at"`
	volume      *string
}

const wsCols = `id::text, name, host_name, owner, connection_id::text, ide, image, cpus::float8, memory_mb, allow_egress, status, pending_action, stop_reason, host_port,
	expires_at, last_activity_at, error, created_at, updated_at, last_traffic, devcontainer, ssh_keys`

func scanWS(r pgx.Row) (*Workspace, error) {
	var w Workspace
	err := r.Scan(&w.ID, &w.Name, &w.HostName, &w.Owner, &w.ConnectionID, &w.IDE, &w.Image, &w.CPUs, &w.MemoryMB, &w.AllowEgress, &w.Status, &w.PendingAction,
		&w.StopReason, &w.HostPort, &w.ExpiresAt, &w.LastActivityAt, &w.Error, &w.CreatedAt, &w.UpdatedAt, &w.lastTraffic, &w.DevContainer, &w.SSHKeys)
	return &w, err
}

// List lists workspaces that are not deleted; owner "" lists everyone's.
func (s *Service) List(ctx context.Context, tx pgx.Tx, owner string) ([]Workspace, error) {
	rows, err := tx.Query(ctx, `SELECT `+wsCols+` FROM workspaces WHERE status <> 'deleted' AND ($1 = '' OR owner = $1) ORDER BY created_at`, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Workspace{}
	for rows.Next() {
		w, err := scanWS(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *w)
	}
	return out, rows.Err()
}

// Get reads a workspace with its snapshots.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Workspace, error) {
	w, err := scanWS(tx.QueryRow(ctx, `SELECT `+wsCols+` FROM workspaces WHERE id=$1`, id))
	if err != nil {
		return nil, db.NotFound(err)
	}
	rows, err := tx.Query(ctx, `SELECT id::text, workspace_id::text, name, status, error, created_by, created_at, volume FROM workspace_snapshots WHERE workspace_id=$1 AND status<>'deleted' ORDER BY created_at`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var sn Snapshot
		if err := rows.Scan(&sn.ID, &sn.WorkspaceID, &sn.Name, &sn.Status, &sn.Error, &sn.CreatedBy, &sn.CreatedAt, &sn.volume); err != nil {
			return nil, err
		}
		w.Snapshots = append(w.Snapshots, sn)
	}
	return w, rows.Err()
}

// Input creates a workspace.
type Input struct {
	Name         string  `json:"name"`
	IDE          string  `json:"ide"`
	CPUs         float64 `json:"cpus"`
	MemoryMB     int     `json:"memory_mb"`
	TTLHours     int     `json:"ttl_hours"`
	AllowEgress  bool    `json:"allow_egress"`
	FromSnapshot string  `json:"from_snapshot,omitempty"`
	// DevContainer is a devcontainer.json, as a JSON object or as its text (comments allowed).
	DevContainer json.RawMessage `json:"devcontainer,omitempty"`
	// SSHKeys are OpenSSH public keys (authorized_keys lines) for ide "ssh".
	SSHKeys []string `json:"ssh_keys,omitempty"`
}

func shortID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Create checks the quotas, stores the workspace with a sealed token and starts it.
func (s *Service) Create(ctx context.Context, tx pgx.Tx, tenantID, cellID, owner string, in Input, corrID string) (*Workspace, error) {
	st, err := s.GetSettings(ctx, tx)
	if err != nil {
		return nil, err
	}
	if !st.Configured || st.ConnectionID == nil {
		return nil, conflict("workspaces are not configured for this organization")
	}
	if !nameRe.MatchString(in.Name) {
		return nil, bad("name must be 2-41 lowercase letters, digits or dashes")
	}
	if in.IDE == "" {
		in.IDE = "openvscode"
	}
	image := st.Images[in.IDE]
	if image == "" {
		image = DefaultImages[in.IDE]
	}
	if in.IDE == "ssh" && image == "" {
		return nil, bad("ssh workspaces need an image: build deploy/images/workspace-ssh and set images.ssh in the workspace settings")
	}
	if in.IDE == "theia" && image == "" {
		return nil, bad("theia workspaces need an image: set images.theia in the workspace settings (an Eclipse Theia browser image serving /home/project on port 3000)")
	}
	if image == "" {
		return nil, bad("ide must be openvscode, code-server, theia or ssh")
	}
	if in.IDE == "ssh" {
		if len(in.SSHKeys) == 0 || len(in.SSHKeys) > 10 {
			return nil, bad("an ssh workspace needs 1-10 public keys in ssh_keys")
		}
		for i, k := range in.SSHKeys {
			k = strings.TrimSpace(k)
			pk, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(k))
			if err != nil || len(rest) > 0 || strings.ContainsAny(k, "\r\n") {
				return nil, bad("ssh_keys[%d] is not an OpenSSH public key", i)
			}
			if pk.Type() == ssh.KeyAlgoDSA {
				return nil, bad("ssh_keys[%d]: DSA keys are not accepted", i)
			}
			in.SSHKeys[i] = k
		}
	} else if len(in.SSHKeys) > 0 {
		return nil, bad("ssh_keys is only for ssh workspaces")
	}
	var dc *DevContainerResult
	if len(in.DevContainer) > 0 && string(in.DevContainer) != "null" {
		raw := []byte(in.DevContainer)
		var text string
		if json.Unmarshal(raw, &text) == nil {
			raw = []byte(text)
		}
		if len(raw) > 64<<10 {
			return nil, bad("devcontainer is larger than 64 KiB")
		}
		if len(st.DevContainerImages) == 0 {
			return nil, &Error{403, "dev containers are not enabled: the organization lists no devcontainer_images"}
		}
		if in.IDE != "openvscode" {
			return nil, bad("dev containers run with the openvscode IDE")
		}
		var err error
		if dc, err = ParseDevContainer(raw, st.DevContainerImages); err != nil {
			return nil, err
		}
	}
	if in.CPUs == 0 {
		in.CPUs = min(2, st.MaxCPUs)
	}
	if in.MemoryMB == 0 {
		in.MemoryMB = min(4096, st.MaxMemoryMB)
	}
	if in.TTLHours == 0 {
		in.TTLHours = st.DefaultTTLHours
	}
	switch {
	case in.CPUs <= 0 || in.CPUs > st.MaxCPUs:
		return nil, &Error{403, fmt.Sprintf("cpus must be within the organization's limit of %g", st.MaxCPUs)}
	case in.MemoryMB < 256 || in.MemoryMB > st.MaxMemoryMB:
		return nil, &Error{403, fmt.Sprintf("memory_mb must be 256 to the organization's limit of %d", st.MaxMemoryMB)}
	case in.TTLHours < 1 || in.TTLHours > st.MaxTTLHours:
		return nil, &Error{403, fmt.Sprintf("ttl_hours must be 1 to the organization's limit of %d", st.MaxTTLHours)}
	case in.AllowEgress && !st.AllowEgress:
		return nil, &Error{403, "the organization does not allow workspaces with network egress"}
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM workspaces WHERE owner=$1 AND status <> 'deleted'`, owner).Scan(&n); err != nil {
		return nil, err
	}
	if n >= st.MaxPerUser {
		return nil, &Error{403, fmt.Sprintf("quota reached: %d workspaces per user", st.MaxPerUser)}
	}
	c, err := s.conn(ctx, tx, *st.ConnectionID)
	if err != nil {
		return nil, err
	}
	var from string
	if in.FromSnapshot != "" {
		if !ids.Valid(in.FromSnapshot) {
			return nil, bad("from_snapshot is not valid")
		}
		var vol *string
		var status, snapOwner string
		err := tx.QueryRow(ctx, `SELECT s.volume, s.status, w.owner FROM workspace_snapshots s JOIN workspaces w ON w.id=s.workspace_id WHERE s.id=$1`, in.FromSnapshot).Scan(&vol, &status, &snapOwner)
		if err != nil {
			return nil, bad("snapshot not found")
		}
		if snapOwner != owner {
			return nil, &Error{403, "only the owner of a snapshot's workspace can restore it"}
		}
		if status != "ready" || vol == nil {
			return nil, conflict("snapshot is %s", status)
		}
		from = *vol
	}
	if err := quota.Check(ctx, tx, tenantID, "workspaces", 1); err != nil {
		return nil, err
	}
	token := make([]byte, 24)
	_, _ = rand.Read(token)
	id := ids.New()
	nonce, ct, err := s.Secrets.Seal([]byte(hex.EncodeToString(token)), "workspace:"+id)
	if err != nil {
		return nil, err
	}
	host := "w" + shortID()
	var dcCfg *provider.DevContainer
	if dc != nil {
		dcCfg = &dc.Config
	}
	if _, err := tx.Exec(ctx, `INSERT INTO workspaces (id,tenant_id,cell_id,name,host_name,owner,connection_id,ide,image,cpus,memory_mb,allow_egress,token_nonce,token_ct,expires_at,devcontainer,ssh_keys)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,now() + make_interval(hours => $15),$16,$17)`,
		id, tenantID, cellID, in.Name, host, owner, c.ID, in.IDE, image, in.CPUs, in.MemoryMB, in.AllowEgress, nonce, ct, in.TTLHours, dcCfg, in.SSHKeys); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, conflict("a workspace named %s exists", in.Name)
		}
		return nil, err
	}
	w, err := s.Get(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, owner, "workspace.created", w, map[string]any{"ide": in.IDE, "cpus": in.CPUs, "memory_mb": in.MemoryMB,
		"ttl_hours": in.TTLHours, "allow_egress": in.AllowEgress, "from_snapshot": in.FromSnapshot, "devcontainer": dc, "ssh_keys": len(in.SSHKeys)}); err != nil {
		return nil, err
	}
	if err := s.enqueue(ctx, tx, tenantID, cellID, owner, w, st, provider.WSEnsure, from, "", "", corrID); err != nil {
		return nil, err
	}
	w, err = s.Get(ctx, tx, id)
	if err == nil && dc != nil {
		w.DevContainerIgnored = dc.Ignored
	}
	return w, err
}

func (s *Service) audit(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, action string, w *Workspace, payload map[string]any) error {
	kind := "user"
	if actor == "system" || strings.HasPrefix(actor, "system") {
		kind = "system"
	}
	if payload == nil {
		payload = map[string]any{}
	}
	payload["name"], payload["owner"] = w.Name, w.Owner
	_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kind, Action: action, Target: "workspace:" + w.ID, Outcome: "success", Payload: payload})
	return err
}

func (s *Service) enqueue(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, w *Workspace, st *Settings, action, from, snapID, reason, corrID string) error {
	c, err := s.conn(ctx, tx, w.ConnectionID)
	if err != nil {
		return err
	}
	req := provider.WorkspaceRequest{Action: action, Name: w.HostName, IDE: w.IDE, Image: w.Image, CPUs: w.CPUs, MemoryMB: w.MemoryMB, AllowEgress: w.AllowEgress,
		BindAddress: st.BindAddress, ForwarderImage: st.ForwarderImage, HelperImage: st.HelperImage, FromVolume: from, DevContainer: w.DevContainer, SSHKeys: w.SSHKeys}
	if snapID != "" {
		req.Snapshot = "s" + strings.ReplaceAll(snapID, "-", "")[20:]
	}
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "workspace."+action, "workspace:"+w.ID, corrID, actor)
	if err != nil {
		return err
	}
	if _, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolData, Kind: jobs.KindWorkspace,
		Key: "workspace:" + w.ID + ":" + action + ":" + ids.New(), Input: jobs.WorkspaceInput{WorkspaceID: w.ID, SnapshotID: snapID, Reason: reason, Connection: c.Ref(), Request: req}, MaxAttempts: 3}); err != nil {
		return err
	}
	if action == provider.WSStatus {
		return nil
	}
	_, err = tx.Exec(ctx, `UPDATE workspaces SET pending_action=$2, updated_at=now() WHERE id=$1`, w.ID, action)
	return err
}

// mutable loads a workspace for an action by actor (the owner, or an admin when admin is true).
func (s *Service) mutable(ctx context.Context, tx pgx.Tx, id, actor string, admin bool) (*Workspace, *Settings, error) {
	w, err := s.Get(ctx, tx, id)
	if err != nil {
		return nil, nil, err
	}
	if w.Owner != actor && !admin {
		return nil, nil, &Error{403, "only the workspace's owner or an organization admin can do this"}
	}
	if w.Status == "deleted" {
		return nil, nil, conflict("workspace is deleted")
	}
	if w.PendingAction != nil && *w.PendingAction != "" {
		return nil, nil, conflict("workspace has a %s in progress", *w.PendingAction)
	}
	st, err := s.GetSettings(ctx, tx)
	return w, st, err
}

// Act starts, stops or deletes a workspace.
func (s *Service) Act(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id, action string, admin bool, corrID string) (*Workspace, error) {
	w, st, err := s.mutable(ctx, tx, id, actor, admin)
	if err != nil {
		return nil, err
	}
	switch action {
	case "start":
		if w.ExpiresAt.Before(time.Now()) {
			return nil, conflict("workspace expired at %s; extend it or create a new one", w.ExpiresAt.Format(time.RFC3339))
		}
		action = provider.WSEnsure
	case "stop":
		action = provider.WSStop
	case "delete":
		action = provider.WSDelete
	default:
		return nil, bad("unknown action")
	}
	if err := s.enqueue(ctx, tx, tenantID, cellID, actor, w, st, action, "", "", "user", corrID); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "workspace."+action+".requested", w, nil); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

// Extend sets a new expiry within the organization's maximum TTL from now.
func (s *Service) Extend(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string, hours int, admin bool) (*Workspace, error) {
	w, st, err := s.mutable(ctx, tx, id, actor, admin)
	if err != nil {
		return nil, err
	}
	if hours < 1 || hours > st.MaxTTLHours {
		return nil, &Error{403, fmt.Sprintf("hours must be 1 to the organization's limit of %d", st.MaxTTLHours)}
	}
	if _, err := tx.Exec(ctx, `UPDATE workspaces SET expires_at=now() + make_interval(hours => $2), updated_at=now() WHERE id=$1`, id, hours); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "workspace.extended", w, map[string]any{"hours": hours}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

// TakeSnapshot copies a stopped workspace's home volume.
func (s *Service) TakeSnapshot(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id, name string, corrID string) (*Snapshot, error) {
	w, st, err := s.mutable(ctx, tx, id, actor, false)
	if err != nil {
		return nil, err
	}
	if w.Status != "stopped" {
		return nil, conflict("stop the workspace before taking a snapshot")
	}
	if !nameRe.MatchString(name) {
		return nil, bad("name must be 2-41 lowercase letters, digits or dashes")
	}
	sid := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO workspace_snapshots (id,tenant_id,cell_id,workspace_id,name,created_by) VALUES ($1,$2,$3,$4,$5,$6)`, sid, tenantID, cellID, id, name, actor); err != nil {
		return nil, err
	}
	if err := s.enqueue(ctx, tx, tenantID, cellID, actor, w, st, provider.WSSnapshot, "", sid, "", corrID); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "workspace.snapshot.requested", w, map[string]any{"snapshot_id": sid, "snapshot": name}); err != nil {
		return nil, err
	}
	return &Snapshot{ID: sid, WorkspaceID: id, Name: name, Status: "pending", CreatedBy: actor, CreatedAt: time.Now().UTC()}, nil
}

// Access returns the owner's URL and token. Nobody else, admins included, can read the token.
type Access struct {
	URL      string `json:"url"`
	Token    string `json:"token,omitempty"`
	TokenUse string `json:"token_use"`
	// SSH is set for ssh workspaces: how desktop IDEs and terminals connect (CAP-DEV-009).
	SSH *SSHAccess `json:"ssh,omitempty"`
}

// SSHAccess is everything a desktop IDE needs to reach an ssh workspace. KnownHosts pins the
// workspace's host key, so the first connection needs no trust-on-first-use.
type SSHAccess struct {
	Host       string            `json:"host"`
	Port       int               `json:"port"`
	User       string            `json:"user"`
	Folder     string            `json:"folder"`
	Command    string            `json:"command"`
	KnownHosts string            `json:"known_hosts"`
	SSHConfig  string            `json:"ssh_config"`
	Links      map[string]string `json:"links"`
	Notes      []string          `json:"notes"`
}

func sshAccess(name, host string, port int, token string) (*SSHAccess, error) {
	_, pub, err := provider.WorkspaceSSHHostKey(token)
	if err != nil {
		return nil, err
	}
	alias := "aeth-" + name
	hp := host
	if port != 22 {
		hp = fmt.Sprintf("[%s]:%d", host, port)
	}
	folder := "/home/workspace"
	a := &SSHAccess{Host: host, Port: port, User: "workspace", Folder: folder,
		Command:    fmt.Sprintf("ssh -p %d workspace@%s", port, host),
		KnownHosts: hp + " " + pub,
		SSHConfig: fmt.Sprintf("Host %s\n  HostName %s\n  Port %d\n  User workspace\n  StrictHostKeyChecking yes\n",
			alias, host, port),
		Links: map[string]string{
			"vscode":            fmt.Sprintf("vscode://vscode-remote/ssh-remote+%s%s", alias, folder),
			"jetbrains_gateway": fmt.Sprintf("jetbrains-gateway://connect#type=ssh&deploy=false&host=%s&port=%d&user=workspace&projectPath=%s", host, port, url.QueryEscape(folder)),
		},
		Notes: []string{
			"Add the known_hosts line to ~/.ssh/known_hosts and the ssh_config entry to ~/.ssh/config; the host key is then checked on the first connection.",
			"VS Code Remote-SSH, JetBrains Gateway (IntelliJ, CLion and the other JetBrains IDEs), Visual Studio's Linux targets and Qt Creator connect with the ssh_config entry.",
			"Without egress the workspace cannot download IDE servers: set VS Code's remote.SSH.localServerDownload to always, and let JetBrains Gateway upload the backend from the client.",
		},
	}
	return a, nil
}

// Access reveals the access URL and token to the owner and audits it.
func (s *Service) Access(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) (*Access, error) {
	w, err := s.Get(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if w.Owner != actor {
		return nil, &Error{403, "only the workspace's owner can open it"}
	}
	if w.Status != "running" || w.HostPort == nil {
		return nil, conflict("workspace is %s", w.Status)
	}
	tok, err := s.token(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	st, err := s.GetSettings(ctx, tx)
	if err != nil {
		return nil, err
	}
	base := fmt.Sprintf("http://%s:%d/", st.AccessHost, *w.HostPort)
	a := &Access{URL: base, Token: tok, TokenUse: "password on the login page"}
	switch w.IDE {
	case "openvscode":
		a.URL, a.TokenUse = base+"?tkn="+tok, "included in the URL as tkn"
	case "theia":
		a.URL, a.TokenUse = base+"?tkn="+tok, "included in the URL as tkn; the forwarder swaps it for a session cookie"
	case "ssh":
		sa, err := sshAccess(w.Name, st.AccessHost, *w.HostPort, tok)
		if err != nil {
			return nil, err
		}
		a.URL, a.Token, a.TokenUse, a.SSH = fmt.Sprintf("ssh://workspace@%s:%d", st.AccessHost, *w.HostPort), "", "not used: SSH key authentication with the keys given at creation", sa
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "workspace.accessed", w, nil); err != nil {
		return nil, err
	}
	return a, nil
}

func (s *Service) token(ctx context.Context, tx pgx.Tx, id string) (string, error) {
	var nonce, ct []byte
	if err := tx.QueryRow(ctx, `SELECT token_nonce, token_ct FROM workspaces WHERE id=$1`, id).Scan(&nonce, &ct); err != nil {
		return "", db.NotFound(err)
	}
	b, err := s.Secrets.Open(nonce, ct, "workspace:"+id)
	return string(b), err
}

// BrokerToken returns the token for a leased workspace job (the worker's credential broker).
func (s *Service) BrokerToken(ctx context.Context, tenantID string, input json.RawMessage) (string, string, error) {
	var in jobs.WorkspaceInput
	if err := json.Unmarshal(input, &in); err != nil || !ids.Valid(in.WorkspaceID) {
		return "", "", bad("job has no workspace")
	}
	var tok string
	err := s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		tok, err = s.token(ctx, tx, in.WorkspaceID)
		return err
	})
	return tok, in.WorkspaceID, err
}

// Register installs the job handlers.
func (s *Service) Register() {
	s.Engine.Register(jobs.KindWorkspace, workflow.Handler{OnSuccess: s.onDone, OnFailure: s.onFailed})
}

func (s *Service) onDone(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.WorkspaceInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var st provider.WorkspaceState
	if err := json.Unmarshal(result, &st); err != nil {
		return err
	}
	switch in.Request.Action {
	case provider.WSEnsure:
		status := "running"
		if st.State != "running" {
			status = "failed"
		}
		if _, err := tx.Exec(ctx, `UPDATE workspaces SET status=$2, host_port=$3, pending_action=NULL, stop_reason=NULL, error=NULLIF($4,''), last_activity_at=now(), last_traffic=$5, updated_at=now() WHERE id=$1`,
			in.WorkspaceID, status, st.HostPort, st.Detail, st.TrafficBytes); err != nil {
			return err
		}
	case provider.WSStop:
		if _, err := tx.Exec(ctx, `UPDATE workspaces SET status='stopped', host_port=NULL, pending_action=NULL, stop_reason=$2, updated_at=now() WHERE id=$1`, in.WorkspaceID, in.Reason); err != nil {
			return err
		}
	case provider.WSDelete:
		if _, err := tx.Exec(ctx, `UPDATE workspaces SET status='deleted', host_port=NULL, pending_action=NULL, updated_at=now() WHERE id=$1`, in.WorkspaceID); err != nil {
			return err
		}
	case provider.WSSnapshot:
		if _, err := tx.Exec(ctx, `UPDATE workspace_snapshots SET status='ready', volume=$2 WHERE id=$1`, in.SnapshotID, st.Snapshot); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE workspaces SET pending_action=NULL, updated_at=now() WHERE id=$1`, in.WorkspaceID); err != nil {
			return err
		}
	case provider.WSDropSnap:
		if _, err := tx.Exec(ctx, `UPDATE workspace_snapshots SET status='deleted' WHERE id=$1`, in.SnapshotID); err != nil {
			return err
		}
	case provider.WSStatus:
		if err := s.observe(ctx, tx, job, in, &st); err != nil {
			return err
		}
	}
	return s.Engine.FinishRun(ctx, tx, job.RunID, "succeeded", "")
}

func (s *Service) onFailed(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.WorkspaceInput
	_ = json.Unmarshal(job.Input, &in)
	switch in.Request.Action {
	case provider.WSStatus:
	case provider.WSSnapshot, provider.WSDropSnap:
		if _, err := tx.Exec(ctx, `UPDATE workspace_snapshots SET status='failed', error=$2 WHERE id=$1 AND status='pending'`, in.SnapshotID, msg); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE workspaces SET pending_action=NULL, updated_at=now() WHERE id=$1`, in.WorkspaceID); err != nil {
			return err
		}
	default:
		status := "failed"
		if in.Request.Action == provider.WSStop {
			status = "running" // still running; the next sweep retries
		}
		if _, err := tx.Exec(ctx, `UPDATE workspaces SET status=CASE WHEN $3='running' AND status='running' THEN status ELSE $3 END, pending_action=NULL, error=$2, updated_at=now() WHERE id=$1`,
			in.WorkspaceID, msg, status); err != nil {
			return err
		}
	}
	return s.Engine.FinishRun(ctx, tx, job.RunID, "failed", msg)
}

// observe records traffic and stops a workspace that has been idle too long.
func (s *Service) observe(ctx context.Context, tx pgx.Tx, job *workflow.Job, in jobs.WorkspaceInput, st *provider.WorkspaceState) error {
	w, err := s.Get(ctx, tx, in.WorkspaceID)
	if err != nil {
		return err
	}
	if st.State != "running" {
		if w.Status == "running" && w.PendingAction == nil {
			_, err := tx.Exec(ctx, `UPDATE workspaces SET status='stopped', host_port=NULL, stop_reason='found stopped on the host', updated_at=now() WHERE id=$1`, w.ID)
			return err
		}
		return nil
	}
	if st.TrafficBytes != 0 && st.TrafficBytes != w.lastTraffic {
		_, err := tx.Exec(ctx, `UPDATE workspaces SET last_traffic=$2, last_activity_at=now() WHERE id=$1`, w.ID, st.TrafficBytes)
		return err
	}
	set, err := s.GetSettings(ctx, tx)
	if err != nil || set.IdleStopMinutes == 0 || w.PendingAction != nil {
		return err
	}
	if time.Since(w.LastActivityAt) >= time.Duration(set.IdleStopMinutes)*time.Minute {
		if err := s.enqueue(ctx, tx, job.TenantID, job.CellID, "system", w, set, provider.WSStop, "", "", "idle", ""); err != nil {
			return err
		}
		return s.audit(ctx, tx, job.TenantID, job.CellID, "system", "workspace.idle_stop", w, map[string]any{"idle_minutes": set.IdleStopMinutes})
	}
	return nil
}

// Sweep stops expired workspaces and queues status checks for idle detection, in one
// organization or ("" ) in every one. It returns how many jobs it queued.
func (s *Service) Sweep(ctx context.Context, tenantID string) (int, error) {
	type row struct {
		tenant, cell, id string
		expired          bool
	}
	var rows []row
	if err := s.DB.System(ctx, func(tx pgx.Tx) error {
		r, err := tx.Query(ctx, `SELECT tenant_id::text, cell_id, id::text, expires_at < now() FROM workspaces WHERE status='running' AND pending_action IS NULL AND ($1 = '' OR tenant_id::text = $1)`, tenantID)
		if err != nil {
			return err
		}
		defer r.Close()
		for r.Next() {
			var x row
			if err := r.Scan(&x.tenant, &x.cell, &x.id, &x.expired); err != nil {
				return err
			}
			rows = append(rows, x)
		}
		return r.Err()
	}); err != nil {
		return 0, err
	}
	n := 0
	for _, x := range rows {
		err := s.DB.InTenant(ctx, x.tenant, func(tx pgx.Tx) error {
			w, err := s.Get(ctx, tx, x.id)
			if err != nil {
				return err
			}
			st, err := s.GetSettings(ctx, tx)
			if err != nil {
				return err
			}
			if x.expired {
				if err := s.enqueue(ctx, tx, x.tenant, x.cell, "system", w, st, provider.WSStop, "", "", "ttl", ""); err != nil {
					return err
				}
				return s.audit(ctx, tx, x.tenant, x.cell, "system", "workspace.expired", w, map[string]any{"expires_at": w.ExpiresAt})
			}
			return s.enqueue(ctx, tx, x.tenant, x.cell, "system", w, st, provider.WSStatus, "", "", "", "")
		})
		if err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// RunSweeper sweeps on an interval.
func (s *Service) RunSweeper(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := s.Sweep(ctx, ""); err != nil && s.Log != nil {
				s.Log.Error("workspace sweeper", "err", err)
			}
		}
	}
}

// DropSnapshot deletes a snapshot volume.
func (s *Service) DropSnapshot(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, snapID string, corrID string) error {
	var wsID, status string
	if err := tx.QueryRow(ctx, `SELECT workspace_id::text, status FROM workspace_snapshots WHERE id=$1`, snapID).Scan(&wsID, &status); err != nil {
		return db.NotFound(err)
	}
	w, err := s.Get(ctx, tx, wsID)
	if err != nil {
		return err
	}
	if w.Owner != actor {
		return &Error{403, "only the owner can delete a snapshot"}
	}
	if status != "ready" && status != "failed" {
		return conflict("snapshot is %s", status)
	}
	st, err := s.GetSettings(ctx, tx)
	if err != nil {
		return err
	}
	if err := s.enqueue(ctx, tx, tenantID, cellID, actor, w, st, provider.WSDropSnap, "", snapID, "", corrID); err != nil {
		return err
	}
	// The workspace itself is not busy while a snapshot volume is removed.
	_, err = tx.Exec(ctx, `UPDATE workspaces SET pending_action=NULL WHERE id=$1 AND pending_action=$2`, w.ID, provider.WSDropSnap)
	return err
}
