package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/remote"
)

// Remote operations API (CAP-ROC-*).

func needUser(t *tenantCtx) error {
	if t.P.UserID == "" {
		return &remote.Error{Code: 403, Msg: "remote access is personal: use a user session or a user's token"}
	}
	return nil
}

func (s *Server) listGateways(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.RemoteRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Remote.Gateways(r.Context(), tx)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) createGateway(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[remote.Gateway](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.RemoteManage, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		g, err := s.Remote.CreateGateway(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"gateway": g}, err
	})
}

func (s *Server) listRemoteTargets(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	s.opsTx(w, r, authz.RemoteRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Remote.Targets(r.Context(), tx, q.Get("protocol"), q.Get("tier"), q.Get("q"), before)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) createRemoteTarget(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[remote.Target](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.RemoteManage, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		tg, err := s.Remote.CreateTarget(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"target": tg}, err
	})
}

func (s *Server) getRemoteTarget(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.RemoteRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		tg, err := s.Remote.GetTarget(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"target": tg}, err
	})
}

func (s *Server) deleteRemoteTarget(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.RemoteManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return map[string]any{"deleted": true}, s.Remote.DeleteTarget(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
	})
}

func (s *Server) listAccessRequests(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	s.opsTx(w, r, authz.RemoteRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		user := ""
		if q.Get("mine") == "true" {
			user = t.P.UserID
		}
		out, err := s.Remote.Grants(r.Context(), tx, user, q.Get("status"), before, httpx.QueryInt(r, "limit", 100, 1, 500))
		return map[string]any{"items": out}, err
	})
}

func (s *Server) requestAccess(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[remote.RequestInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.RemoteRequest, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		if err := needUser(t); err != nil {
			return nil, err
		}
		g, err := s.Remote.RequestAccess(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), in)
		return map[string]any{"request": g}, err
	})
}

type decisionBody struct {
	Note   string `json:"note"`
	Reason string `json:"reason"`
}

func (s *Server) decideAccess(w http.ResponseWriter, r *http.Request, approve bool) {
	in, ok := decodeInto[decisionBody](w, r)
	if !ok {
		return
	}
	s.opsTx(w, withStandIns(r), authz.RemoteApprove, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		asked, err := s.Remote.GetGrant(r.Context(), tx, r.PathValue("id"))
		if err != nil {
			return nil, err
		}
		if _, err := s.decides(r, tx, t, authz.RemoteApprove, asked.RequestedBy, "remote_grant:"+asked.ID); err != nil {
			return nil, err
		}
		g, err := s.Remote.Decide(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), r.PathValue("id"), approve, in.Note)
		return map[string]any{"request": g}, err
	})
}

func (s *Server) approveAccess(w http.ResponseWriter, r *http.Request) { s.decideAccess(w, r, true) }
func (s *Server) denyAccess(w http.ResponseWriter, r *http.Request)    { s.decideAccess(w, r, false) }

func (s *Server) revokeAccess(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[decisionBody](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.RemoteApprove, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		g, err := s.Remote.RevokeGrant(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.Reason)
		return map[string]any{"request": g}, err
	})
}

func (s *Server) listRemoteSessions(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	s.opsTx(w, r, authz.RemoteRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		f := remote.SessionFilter{Before: before, TargetID: q.Get("target_id"), Status: q.Get("status"), GrantID: q.Get("grant_id"), Limit: httpx.QueryInt(r, "limit", 200, 1, 1000)}
		if q.Get("mine") == "true" {
			f.UserID = t.P.UserID
		}
		out, err := s.Remote.Sessions(r.Context(), tx, f)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) startRemoteSession(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[remote.StartInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.RemoteRequest, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		if err := needUser(t); err != nil {
			return nil, err
		}
		return s.Remote.Start(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), in)
	})
}

func (s *Server) getRemoteSession(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.RemoteRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, err := s.Remote.GetSession(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"session": x}, err
	})
}

func (s *Server) closeRemoteSession(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.RemoteRequest, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, err := s.Remote.Close(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), r.PathValue("id"))
		return map[string]any{"session": x}, err
	})
}

func (s *Server) revokeRemoteSession(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[decisionBody](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.RemoteApprove, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, err := s.Remote.Revoke(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.Reason)
		return map[string]any{"session": x}, err
	})
}

func (s *Server) sshCA(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.RemoteRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		pub, err := s.Remote.CA(r.Context(), tx, t.Org.ID, t.Org.CellID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"public_key": pub, "sshd_config": remote.SSHDConfig(pub)}, nil
	})
}

// sshRevokedKeys serves the RevokedKeys file sshd reads (text, one key per line).
func (s *Server) sshRevokedKeys(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.RemoteRead)
	if t == nil {
		return
	}
	var out string
	if err := s.tx(r, t, func(tx pgx.Tx) error { var err error; out, err = s.Remote.RevokedKeys(r.Context(), tx); return err }); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(out))
}
