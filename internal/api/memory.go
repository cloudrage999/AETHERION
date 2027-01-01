package api

import (
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/memory"
	"github.com/aetherion/aetherion/internal/platform/httpx"
)

// can reports whether the caller also holds perm (for endpoints whose results span modules).
func (t *tenantCtx) can(perm string) bool {
	return authz.Check(t.subject(), perm).Allowed
}

func queryTime(r *http.Request, key string, def time.Time) (time.Time, error) {
	v := r.URL.Query().Get(key)
	if v == "" {
		return def, nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return t, httpx.Errorf(400, "invalid_request", "%s must be an RFC 3339 time", key)
	}
	return t.UTC(), nil
}

// ---- decisions and lessons ----

func (s *Server) listDecisions(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	s.opsTx(w, r, authz.MemoryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Memory.Decisions(r.Context(), tx, q.Get("status"), q.Get("tag"), q.Get("subject_kind"), q.Get("subject_id"), before)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) createDecision(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[memory.DecisionInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.MemoryWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		d, err := s.Memory.CreateDecision(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"decision": d}, err
	})
}

func (s *Server) getDecision(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.MemoryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		d, err := s.Memory.DecisionDetail(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"decision": d}, err
	})
}

func (s *Server) updateDecision(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[memory.DecisionInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.MemoryWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		d, err := s.Memory.UpdateDecision(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in)
		return map[string]any{"decision": d}, err
	})
}

func (s *Server) supersedeDecision(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[memory.DecisionInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.MemoryWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		d, err := s.Memory.Supersede(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in)
		return map[string]any{"decision": d}, err
	})
}

func (s *Server) listLessons(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	s.opsTx(w, r, authz.MemoryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Memory.Lessons(r.Context(), tx, q.Get("tag"), q.Get("subject_kind"), q.Get("subject_id"), before)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) createLesson(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[memory.LessonInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.MemoryWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		l, err := s.Memory.CreateLesson(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"lesson": l}, err
	})
}

func (s *Server) importPostmortemLessons(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.MemoryWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		n, err := s.Memory.ImportPostmortems(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor())
		return map[string]any{"imported": n}, err
	})
}

// ---- knowledge graph ----

func (s *Server) createMemoryLink(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[memory.LinkInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.MemoryWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		id, err := s.Memory.Link(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"id": id}, err
	})
}

func (s *Server) deleteMemoryLink(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.MemoryWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return map[string]any{"deleted": true}, s.Memory.Unlink(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
	})
}

func (s *Server) memoryGraph(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.opsTx(w, r, authz.MemoryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		nodes, edges, err := s.Memory.Graph(r.Context(), tx, q.Get("kind"), q.Get("id"), httpx.QueryInt(r, "depth", 2, 1, 3))
		return map[string]any{"nodes": nodes, "edges": edges}, err
	})
}

// ---- time machine ----

func (s *Server) timeline(w http.ResponseWriter, r *http.Request) {
	kind := r.URL.Query().Get("kind")
	perm := authz.InventoryRead
	if kind == "service" {
		perm = authz.OpsRead
	}
	now := time.Now().UTC()
	if s.Memory.Now != nil {
		now = s.Memory.Now().UTC()
	}
	s.opsTx(w, r, perm, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		from, err := queryTime(r, "from", now.AddDate(0, 0, -30))
		if err != nil {
			return nil, err
		}
		to, err := queryTime(r, "to", now)
		if err != nil {
			return nil, err
		}
		out, err := s.Memory.Timeline(r.Context(), tx, kind, r.URL.Query().Get("id"), from, to)
		return map[string]any{"items": out, "from": from, "to": to}, err
	})
}

func (s *Server) compareEntity(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.InventoryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		t1, err := queryTime(r, "at1", time.Time{})
		if err != nil {
			return nil, err
		}
		t2, err := queryTime(r, "at2", time.Now().UTC())
		if err != nil {
			return nil, err
		}
		if t1.IsZero() {
			return nil, httpx.Errorf(400, "invalid_request", "at1 is required")
		}
		return s.Memory.Compare(r.Context(), tx, r.PathValue("id"), t1, t2)
	})
}

func (s *Server) reconstructIncident(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Memory.Reconstruct(r.Context(), tx, r.PathValue("id"))
	})
}

// ---- search ----

var searchPerms = map[string]string{
	"service": authz.OpsRead, "incident": authz.OpsRead, "runbook": authz.OpsRead, "entity": authz.InventoryRead,
	"environment": authz.EnvironmentRead, "change": authz.ChangeRead, "decision": authz.MemoryRead, "lesson": authz.MemoryRead, "project": authz.ProjectRead,
}

func (s *Server) search(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OrgRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		want := r.URL.Query()["kind"]
		allowed := []string{}
		for _, k := range memory.SearchKinds {
			if (len(want) == 0 || contains(want, k)) && t.can(searchPerms[k]) {
				allowed = append(allowed, k)
			}
		}
		out, err := s.Memory.Search(r.Context(), tx, r.URL.Query().Get("q"), allowed, httpx.QueryInt(r, "limit", 30, 1, 100))
		return map[string]any{"items": out, "searched": allowed}, err
	})
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// ---- evolution findings, unknowns, integration health ----

func (s *Server) runDetectors(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.MemoryManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Memory.Detect(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor())
	})
}

func (s *Server) listFindings(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	s.opsTx(w, r, authz.MemoryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Memory.Findings(r.Context(), tx, q.Get("detector"), q.Get("status"), before)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) updateFinding(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[memory.FindingInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.MemoryWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		if in.Status != nil && *in.Status == "accepted" && !t.can(authz.MemoryManage) {
			return nil, httpx.Errorf(403, "forbidden", "accepting a finding needs %s", authz.MemoryManage)
		}
		f, err := s.Memory.UpdateFinding(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in)
		return map[string]any{"finding": f}, err
	})
}

func (s *Server) listUnknowns(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.MemoryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Memory.Unknowns(r.Context(), tx, r.URL.Query().Get("status"), before)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) addUnknown(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[memory.UnknownInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.MemoryWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		u, err := s.Memory.AddUnknown(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"unknown": u}, err
	})
}

func (s *Server) setUnknownStatus(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Status string `json:"status"`
		Note   string `json:"note"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.MemoryWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		u, err := s.Memory.SetUnknownStatus(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.Status, in.Note)
		return map[string]any{"unknown": u}, err
	})
}

func (s *Server) integrationHealth(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ConnectionRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, overall, err := s.Memory.Integrations(r.Context(), tx)
		return map[string]any{"items": out, "score": overall}, err
	})
}
