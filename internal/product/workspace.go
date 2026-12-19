package product

// Development workspaces for a product (CAP-S2P-007): a browser IDE inside a dev container
// that matches the accepted stack. The organization's workspace policy (quotas, egress, dev
// container image allowlist) applies unchanged; the product only supplies the defaults.

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/workspace"
)

// StackImages are the dev container images proposed for each accepted stack language.
var StackImages = map[string]string{
	"go":      "mcr.microsoft.com/devcontainers/go:1",
	"python":  "mcr.microsoft.com/devcontainers/python:3",
	"node":    "mcr.microsoft.com/devcontainers/typescript-node:22",
	"generic": "mcr.microsoft.com/devcontainers/base:bookworm",
}

// WorkspaceInput overrides the derived defaults.
type WorkspaceInput struct {
	Name         string          `json:"name,omitempty"`
	CPUs         float64         `json:"cpus,omitempty"`
	MemoryMB     int             `json:"memory_mb,omitempty"`
	TTLHours     int             `json:"ttl_hours,omitempty"`
	AllowEgress  bool            `json:"allow_egress,omitempty"`
	DevContainer json.RawMessage `json:"devcontainer,omitempty"`
}

// DefaultDevContainer is the devcontainer.json proposed for an accepted idea.
func DefaultDevContainer(x *Idea) map[string]any {
	lang, _ := x.Decision["stack"].(string)
	img := StackImages[lang]
	if img == "" {
		img = StackImages["generic"]
	}
	return map[string]any{"name": x.Name, "image": img, "remoteUser": "vscode", "workspaceFolder": "/workspaces/" + x.Name,
		"containerEnv": map[string]string{"AETHERION_PRODUCT": x.Name}}
}

// ProvisionWorkspace creates a workspace for the caller from the accepted idea.
func (s *Service) ProvisionWorkspace(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, ideaID string, in WorkspaceInput, requestID string) (*workspace.Workspace, error) {
	if s.Workspaces == nil {
		return nil, conflict("workspaces are not available")
	}
	x, err := s.GetIdea(ctx, tx, ideaID)
	if err != nil {
		return nil, err
	}
	if x.Status != "accepted" {
		return nil, conflict("accept an architecture before provisioning workspaces")
	}
	dc := in.DevContainer
	if len(dc) == 0 || string(dc) == "null" {
		if dc, err = json.Marshal(DefaultDevContainer(x)); err != nil {
			return nil, err
		}
	}
	name := in.Name
	if name == "" {
		name = x.Name + "-dev"
		if len(name) > 41 {
			name = name[:41]
		}
	}
	w, err := s.Workspaces.Create(ctx, tx, tenantID, cellID, actor, workspace.Input{Name: name, IDE: "openvscode", CPUs: in.CPUs, MemoryMB: in.MemoryMB,
		TTLHours: in.TTLHours, AllowEgress: in.AllowEgress, DevContainer: dc}, requestID)
	if err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "product_workspace.provisioned", "product_idea:"+ideaID,
		map[string]any{"workspace_id": w.ID, "image": w.DevContainer.Image}); err != nil {
		return nil, err
	}
	return w, nil
}
