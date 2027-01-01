package api

import (
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/updates"
)

// ---- updates of the installation itself (CAP-ADM-007) ----

// update runs fn for a platform administrator who is signed in as a person. An API token may read,
// but the record must name somebody for what it does.
func (s *Server) update(w http.ResponseWriter, r *http.Request, status int, fn func(tx pgx.Tx, by updates.Person) (*updates.Update, error)) {
	p := principal(r)
	if p != nil && p.PlatformAdmin && p.Kind != "user" {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "sign in as a person to act on an update"))
		return
	}
	s.system(w, r, status, func(tx pgx.Tx) (any, error) {
		u, err := fn(tx, updates.Person{ID: p.UserID, Actor: p.Actor()})
		return u, updateErr(err)
	})
}

func updateErr(err error) error {
	var e *updates.Error
	if errors.As(err, &e) {
		return httpx.Errorf(e.Code, errCode(e.Code), "%s", e.Msg)
	}
	return err
}

func (s *Server) listUpdates(w http.ResponseWriter, r *http.Request) {
	s.system(w, r, 200, func(tx pgx.Tx) (any, error) {
		out, err := s.Updates.List(r.Context(), tx)
		return map[string]any{"items": orEmpty(out), "version": Version}, err
	})
}

func (s *Server) getUpdate(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	s.system(w, r, 200, func(tx pgx.Tx) (any, error) { return s.Updates.Get(r.Context(), tx, id) })
}

func (s *Server) requestUpdate(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[updates.Input](w, r)
	if !ok {
		return
	}
	s.update(w, r, 201, func(tx pgx.Tx, by updates.Person) (*updates.Update, error) {
		return s.Updates.Request(r.Context(), tx, by, in)
	})
}

func (s *Server) setUpdateBackup(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	in, ok := decodeInto[updates.Backup](w, r)
	if !ok {
		return
	}
	s.update(w, r, 200, func(tx pgx.Tx, by updates.Person) (*updates.Update, error) {
		return s.Updates.SetBackup(r.Context(), tx, id, by, in)
	})
}

func (s *Server) approveUpdate(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	s.update(w, r, 200, func(tx pgx.Tx, by updates.Person) (*updates.Update, error) {
		return s.Updates.Approve(r.Context(), tx, id, by)
	})
}

func (s *Server) withReason(w http.ResponseWriter, r *http.Request, fn func(tx pgx.Tx, id string, by updates.Person, reason string) (*updates.Update, error)) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	in, ok := decodeInto[struct {
		Reason string `json:"reason"`
	}](w, r)
	if !ok {
		return
	}
	s.update(w, r, 200, func(tx pgx.Tx, by updates.Person) (*updates.Update, error) { return fn(tx, id, by, in.Reason) })
}

func (s *Server) startUpdate(w http.ResponseWriter, r *http.Request) {
	s.withReason(w, r, func(tx pgx.Tx, id string, by updates.Person, reason string) (*updates.Update, error) {
		return s.Updates.Start(r.Context(), tx, id, by, reason)
	})
}

func (s *Server) cancelUpdate(w http.ResponseWriter, r *http.Request) {
	s.withReason(w, r, func(tx pgx.Tx, id string, by updates.Person, reason string) (*updates.Update, error) {
		return s.Updates.Cancel(r.Context(), tx, id, by, reason)
	})
}
