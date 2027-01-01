package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/tenancy"
)

// Streams are exempt from the in-flight limit because they stay open, so they have their own.
const (
	maxStreamsPerUser = 20
	maxStreamsPerOrg  = 500
)

// streamPing is how often an open stream is kept alive and its access checked again.
var streamPing = 20 * time.Second

type streamCount struct {
	mu sync.Mutex
	n  map[string]int
}

// open counts one stream for a user and an organization, or reports that there are too many.
func (c *streamCount) open(org, user string) (func(), bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n == nil {
		c.n = map[string]int{}
	}
	o, u := "o:"+org, "u:"+user
	if c.n[o] >= maxStreamsPerOrg || c.n[u] >= maxStreamsPerUser {
		return nil, false
	}
	c.n[o]++
	c.n[u]++
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		for _, k := range []string{o, u} {
			if c.n[k]--; c.n[k] == 0 {
				delete(c.n, k)
			}
		}
	}, true
}

// stillAllowed repeats the checks that opened a stream: the credential may have been revoked
// or expired, the member removed or given a role that may not read.
func (s *Server) stillAllowed(r *http.Request, t *tenantCtx, perm string) bool {
	p, err := s.Identity.Resolve(r.Context(), credential(r))
	if err != nil || p.UserID != t.P.UserID || !p.InOrg(t.Org.ID) {
		return false
	}
	var o *tenancy.Org
	if err := s.DB.System(r.Context(), func(tx pgx.Tx) error {
		var err error
		o, err = tenancy.ResolveMembership(r.Context(), tx, t.Org.ID, p.UserID)
		return err
	}); err != nil || (p.Kind == "user" && o.SecondFactorRequired && secondFactorMissing(p, o.ID)) {
		return false
	}
	now := &tenantCtx{Org: o, P: p, Role: o.Role}
	return authz.Check(now.subject(), perm).Allowed
}

// eventStream streams live tenant events as Server-Sent Events.
func (s *Server) eventStream(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgRead)
	if t == nil {
		return
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		if u, ok2 := w.(interface{ Unwrap() http.ResponseWriter }); ok2 {
			fl, ok = u.Unwrap().(http.Flusher)
		}
	}
	if !ok {
		httpx.Fail(w, r, httpx.Errorf(500, "streaming_unsupported", "streaming unsupported"))
		return
	}
	closed, ok := s.streams.open(t.Org.ID, t.P.UserID)
	if !ok {
		httpx.Fail(w, r, httpx.Errorf(429, "too_many_streams", "too many event streams are open; close some first"))
		return
	}
	defer closed()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	ch, stop := s.Dispatcher.Listen(t.Org.ID)
	defer stop()
	fmt.Fprintf(w, ": connected\n\n")
	fl.Flush()
	ping := time.NewTicker(streamPing)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			if !s.stillAllowed(r, t, authz.OrgRead) {
				return
			}
			fmt.Fprintf(w, ": ping\n\n")
			fl.Flush()
		case e := <-ch:
			b, _ := json.Marshal(e)
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", e.Type, b)
			fl.Flush()
		}
	}
}
