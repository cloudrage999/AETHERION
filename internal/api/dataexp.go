package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/dataexp"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/logx"
)

func (t *tenantCtx) dataPerms() dataexp.Perms {
	return dataexp.Perms{Write: t.can(authz.DataWrite), Unmask: t.can(authz.DataUnmask)}
}

func (s *Server) listDataProfiles(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DataRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Data.Profiles(r.Context(), tx)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) createDataProfile(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[dataexp.ProfileInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DataManage, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		p, err := s.Data.CreateProfile(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"profile": p}, err
	})
}

func (s *Server) getDataProfile(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DataRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		p, err := s.Data.Profile(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"profile": p}, err
	})
}

func (s *Server) updateDataProfile(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[dataexp.ProfileInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DataManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		p, err := s.Data.UpdateProfile(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in)
		return map[string]any{"profile": p}, err
	})
}

func (s *Server) refreshDataSnapshot(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.opsTx(w, r, authz.DataRead, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
			x, err := s.Data.Refresh(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), kind, logx.RequestID(r.Context()))
			return map[string]any{"snapshot": x}, err
		})
	}
}

func (s *Server) latestDataSnapshot(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.opsTx(w, r, authz.DataRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
			x, err := s.Data.Latest(r.Context(), tx, r.PathValue("id"), kind)
			return map[string]any{"snapshot": x}, err
		})
	}
}

func (s *Server) getDataSnapshot(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DataRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, err := s.Data.Snapshot(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"snapshot": x}, err
	})
}

func (s *Server) listDataClassifications(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DataRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		if _, err := s.Data.Profile(r.Context(), tx, r.PathValue("id")); err != nil {
			return nil, err
		}
		out, err := s.Data.Classifications(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"items": orEmpty(out), "classes": dataexp.Classes}, err
	})
}

func (s *Server) setDataClassification(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[dataexp.Classification](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DataManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		c, err := s.Data.SetClassification(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in)
		return map[string]any{"classification": c}, err
	})
}

func (s *Server) classifyDataSQL(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		SQL string `json:"sql"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DataRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		v, err := dataexp.Classify(in.SQL)
		if err != nil {
			return nil, err
		}
		return map[string]any{"classification": v}, nil
	})
}

func (s *Server) submitDataQuery(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[dataexp.QueryInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DataQuery, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		q, err := s.Data.Submit(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), logx.RequestID(r.Context()), t.dataPerms(), r.PathValue("id"), "editor", in)
		return map[string]any{"query": q}, err
	})
}

func (s *Server) importDataCSV(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[dataexp.ImportInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DataWrite, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		q, err := s.Data.Import(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), logx.RequestID(r.Context()), t.dataPerms(), r.PathValue("id"), in)
		return map[string]any{"query": q}, err
	})
}

func (s *Server) listDataQueries(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	s.opsTx(w, r, authz.DataRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		f := dataexp.QueryFilter{Before: before, ProfileID: q.Get("profile_id"), Status: q.Get("status"), Kind: q.Get("kind"), Text: q.Get("q"),
			RequestedBy: q.Get("requested_by"), Limit: httpx.QueryInt(r, "limit", 100, 1, 500)}
		if q.Get("mine") == "true" {
			f.RequestedBy = t.actor()
		}
		out, err := s.Data.Queries(r.Context(), tx, f)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) getDataQuery(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DataRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		q, err := s.Data.Query(r.Context(), tx, r.PathValue("id"), t.can(authz.DataUnmask))
		return map[string]any{"query": q}, err
	})
}

func (s *Server) decideDataQuery(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		in, ok := decodeInto[struct {
			Note string `json:"note"`
		}](w, r)
		if !ok {
			return
		}
		perm := authz.DataApprove
		if action == "cancel" {
			perm = authz.DataQuery
		}
		s.opsTx(w, r, perm, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
			var q *dataexp.Query
			var err error
			switch action {
			case "approve":
				q, err = s.Data.Approve(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), logx.RequestID(r.Context()), r.PathValue("id"), in.Note)
			case "reject":
				q, err = s.Data.Reject(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.Note)
			default:
				cur, e := s.Data.Query(r.Context(), tx, r.PathValue("id"), false)
				if e != nil {
					return nil, e
				}
				if cur.RequestedBy != t.actor() && !t.can(authz.DataApprove) {
					return nil, httpx.Errorf(403, "forbidden", "only the requester or an approver can cancel")
				}
				q, err = s.Data.Cancel(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
			}
			return map[string]any{"query": q}, err
		})
	}
}

func (s *Server) exportDataQuery(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.DataQuery)
	if t == nil {
		return
	}
	var out []byte
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		out, err = s.Data.CSV(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), t.can(authz.DataUnmask))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="query-`+r.PathValue("id")+`.csv"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(200)
	_, _ = w.Write(out)
}

func (s *Server) listSavedDataQueries(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DataRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Data.SavedQueries(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) saveDataQuery(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Name string `json:"name"`
		SQL  string `json:"sql"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DataQuery, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, err := s.Data.SaveQuery(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.Name, in.SQL)
		return map[string]any{"saved": x}, err
	})
}

func (s *Server) deleteSavedDataQuery(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DataQuery, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return map[string]any{"deleted": true}, s.Data.DeleteSaved(r.Context(), tx, r.PathValue("saved"))
	})
}
