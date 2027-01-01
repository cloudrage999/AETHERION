package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/intent"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/logx"
	"github.com/aetherion/aetherion/internal/tenancy"
)

// Intents (CAP-NEX-016) and their natural-language front end (CAP-AIF-011).

func (s *Server) parseIntent(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Name string `json:"name"`
		Text string `json:"text"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ChangeRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Intents.Parse(r.Context(), tx, in.Name, in.Text)
	})
}

func (s *Server) createIntent(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Document   intent.Document `json:"document"`
		SourceText string          `json:"source_text"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ChangeCreate, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		if in.Document.ProjectID == "" && s.settings(r, t).RequireProjectForChanges {
			return nil, httpx.Errorf(400, "project_required", "this organisation requires every change to name a project")
		}
		if in.Document.ProjectID != "" {
			if err := tenancy.CanUseProject(r.Context(), tx, in.Document.ProjectID, t.P.UserID, t.Role); err != nil {
				return nil, err
			}
		}
		return s.Intents.Create(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in.Document, in.SourceText)
	})
}

func (s *Server) listIntents(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ChangeRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		xs, err := s.Intents.List(r.Context(), tx, before)
		return map[string]any{"items": xs}, err
	})
}

func (s *Server) getIntent(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ChangeRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Intents.Get(r.Context(), tx, r.PathValue("id"))
	})
}

// executeIntent runs the plan as the caller, who must hold every permission the plan lists.
func (s *Server) executeIntent(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ChangeCreate, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, err := s.Intents.Get(r.Context(), tx, r.PathValue("id"))
		if err != nil {
			return nil, err
		}
		if p := x.Document.ProjectID; p != "" {
			if err := tenancy.CanUseProject(r.Context(), tx, p, t.P.UserID, t.Role); err != nil {
				return nil, err
			}
		}
		return s.Intents.Execute(r.Context(), tx, t.Org.ID, t.Org.CellID, x.ID, intent.Exec{UserID: t.P.UserID, Actor: t.actor(),
			RequestID: logx.RequestID(r.Context()), DefaultTTLHours: s.settings(r, t).DefaultEnvironmentTTLHours}, t.can)
	})
}
