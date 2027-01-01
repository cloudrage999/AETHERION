package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/platform/logx"
)

func (s *Server) listDeadLetters(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.WorkflowRead)
	if t == nil {
		return
	}
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	all := r.URL.Query().Get("include_replayed") == "true"
	run(s, w, r, t, 200, func(tx pgx.Tx) (map[string]any, error) {
		out, err := s.Engine.DeadLetters(r.Context(), tx, all, before, httpx.QueryInt(r, "limit", 50, 1, 500))
		for i := range out {
			out[i].Input = redactInput(out[i].Input)
		}
		return map[string]any{"items": out}, err
	})
}

// listDeadEvents lists events that a consumer (notifications, ticket sync, extensions, the event
// bus) never managed to process.
func (s *Server) listDeadEvents(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.WorkflowRead)
	if t == nil {
		return
	}
	run(s, w, r, t, 200, func(tx pgx.Tx) (map[string]any, error) {
		out, err := events.Dead(r.Context(), tx, t.Org.ID, httpx.QueryInt(r, "limit", 50, 1, 500))
		return map[string]any{"items": out}, err
	})
}

// retryDeadEvents offers one dead event, or all of them, to the consumers that failed.
func (s *Server) retryDeadEvents(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.WorkflowOperate)
	if t == nil {
		return
	}
	var in struct {
		ID string `json:"id"`
	}
	if r.ContentLength != 0 {
		if err := httpx.Decode(r, &in); err != nil {
			httpx.Fail(w, r, err)
			return
		}
	}
	if in.ID != "" && !ids.Valid(in.ID) {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "invalid event id"))
		return
	}
	run(s, w, r, t, 202, func(tx pgx.Tx) (map[string]any, error) {
		n, err := events.RetryDead(r.Context(), tx, t.Org.ID, in.ID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"retried": n}, s.auditTx(r, tx, t, "event.retry", "events", map[string]any{"id": in.ID, "count": n})
	})
}

func (s *Server) replayDeadLetter(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.WorkflowOperate)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	run(s, w, r, t, 202, func(tx pgx.Tx) (map[string]any, error) {
		jid, err := s.Engine.Replay(r.Context(), tx, id, t.actor(), in.Reason)
		if err != nil {
			return nil, err
		}
		if _, err := audit.Append(r.Context(), tx, t.Org.ID, t.Org.CellID, audit.Entry{Actor: t.actor(), ActorKind: "user", Action: "job.replay",
			Target: "job:" + id, Outcome: "success", RequestID: logx.RequestID(r.Context()), Payload: map[string]any{"replay_job_id": jid, "reason": in.Reason}}); err != nil {
			return nil, err
		}
		return map[string]any{"job_id": jid, "replay_of": id}, nil
	})
}

func (s *Server) changeLedger(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ChangeRead)
	if t == nil {
		return
	}
	run(s, w, r, t, 200, func(tx pgx.Tx) (map[string]any, error) {
		out, err := change.Ledger(r.Context(), tx, int64(httpx.QueryInt(r, "before", 0, 0, 1<<30)), httpx.QueryInt(r, "limit", 100, 1, 1000))
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) verifyChangeLedger(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ChangeRead)
	if t == nil {
		return
	}
	run(s, w, r, t, 200, func(tx pgx.Tx) (*change.LedgerVerification, error) {
		return change.VerifyLedger(r.Context(), tx)
	})
}

func (s *Server) listEventTypes(w http.ResponseWriter, r *http.Request) {
	out, err := events.Types()
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": out})
}
