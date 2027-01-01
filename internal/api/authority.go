package api

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/attention"
	"github.com/aetherion/aetherion/internal/authority"
	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/compliance"
	"github.com/aetherion/aetherion/internal/identity"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/logx"
	"github.com/aetherion/aetherion/internal/policy"
)

// Authority beyond the role (stand-ins, emergency access), maintenance windows, the replay of a
// policy on past changes, and audit streams.

// standInsKey marks a request whose handler knows who asked for what is decided. Only there does a
// stand-in's authority count, because nobody may approve in the place of whoever asked.
type standInsKey struct{}

func withStandIns(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), standInsKey{}, true))
}

// extraOf reads the extra authority of a caller. Service accounts have none, and API tokens have no
// emergency access: that needs the person to be there.
func extraOf(ctx context.Context, tx pgx.Tx, p *identity.Principal, tenantID string) ([]authority.Extra, error) {
	if p.Service || p.UserID == "" {
		return nil, nil
	}
	xs, err := authority.Load(ctx, tx, tenantID, p.UserID)
	return slices.DeleteFunc(xs, func(x authority.Extra) bool { return x.ForUser == "" && p.Kind != "user" }), err
}

func extraJSON(xs []authority.Extra) []map[string]any {
	out := []map[string]any{}
	for _, x := range xs {
		kind := "stand_in"
		if x.ForUser == "" {
			kind = "emergency"
		}
		out = append(out, map[string]any{"id": x.ID, "kind": kind, "role": x.Role, "why": x.Why, "until": x.Until})
	}
	return out
}

// approver is the caller as the change module sees who decides.
func (t *tenantCtx) approver() change.Approver {
	a := change.Approver{UserID: t.P.UserID, Actor: t.actor(), Role: t.Role}
	for _, x := range t.extra {
		if x.Grants(authz.ChangeApprove) {
			a.Also = append(a.Also, change.StandIn{Role: x.Role, ForUser: x.ForUser, ForEmail: x.ForActor})
		}
	}
	return a
}

// inboxViewer is the caller as the inbox sees who asks.
func (t *tenantCtx) inboxViewer() attention.Viewer {
	v := attention.Viewer{UserID: t.P.UserID, Actor: t.actor(), Role: t.Role, Can: t.can}
	for _, x := range t.extra {
		if x.ForUser != "" {
			v.StandsIn = append(v.StandsIn, attention.StandsIn{User: x.ForUser, Actor: x.ForActor, Role: x.Role, Can: func(perm string) bool {
				return x.Grants(perm) && (len(t.scopes()) == 0 || slices.Contains(t.scopes(), perm))
			}})
		}
	}
	return v
}

// decides returns the roles a caller decides with on something that requester asked for, and records
// when a stand-in uses another person's authority for it.
func (s *Server) decides(r *http.Request, tx pgx.Tx, t *tenantCtx, perm, requester, target string) ([]string, error) {
	var roles []string
	if slices.Contains(authz.Roles[t.Role], perm) {
		roles = append(roles, t.Role)
	}
	refused := ""
	for _, x := range t.extra {
		if !x.Grants(perm) || slices.Contains(roles, "admin") || slices.Contains(roles, "owner") {
			continue
		}
		if x.ForUser != "" {
			if x.ForActor == requester {
				refused = x.ForActor
				continue
			}
			if err := s.auditTx(r, tx, t, "approval.stand_in", target, map[string]any{"for": x.ForActor, "permission": perm, "stand_in_id": x.ID}); err != nil {
				return nil, err
			}
		}
		roles = append(roles, x.Role)
	}
	if len(roles) == 0 {
		return nil, httpx.Errorf(403, "forbidden", "separation_of_duties: %s asked for this, so nobody can approve it in their place", refused)
	}
	return roles, nil
}

func (t *tenantCtx) authorityCaller(r *http.Request) authority.Caller {
	return authority.Caller{TenantID: t.Org.ID, CellID: t.Org.CellID, UserID: t.P.UserID, Actor: t.actor(), Role: t.Role, RequestID: logx.RequestID(r.Context())}
}

// person refuses callers that are no person signed in.
func (t *tenantCtx) person() error {
	if t.P.Kind != "user" || t.P.Service {
		return httpx.Errorf(403, "forbidden", "sign in to do this; tokens and service accounts cannot")
	}
	return nil
}

// ---- stand-ins ----

func (s *Server) listStandIns(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ChangeRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Authority.StandIns(r.Context(), tx)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) createStandIn(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[authority.StandInInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ChangeRead, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		if err := t.person(); err != nil {
			return nil, err
		}
		return s.Authority.AddStandIn(r.Context(), tx, t.authorityCaller(r), in)
	})
}

func (s *Server) endStandIn(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ChangeRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		if err := t.person(); err != nil {
			return nil, err
		}
		return s.Authority.EndStandIn(r.Context(), tx, t.authorityCaller(r), id)
	})
}

// ---- emergency access ----

func (s *Server) listEmergencyMembers(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OrgRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Authority.EmergencyMembers(r.Context(), tx)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) putEmergencyMember(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	in, ok := decodeInto[struct {
		Role       string `json:"role"`
		MaxMinutes int    `json:"max_minutes"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.MembersManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Authority.PutEmergencyMember(r.Context(), tx, t.authorityCaller(r), id, in.Role, in.MaxMinutes)
	})
}

func (s *Server) removeEmergencyMember(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	s.opsTx(w, r, authz.MembersManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return map[string]any{"removed": id}, s.Authority.RemoveEmergencyMember(r.Context(), tx, t.authorityCaller(r), id)
	})
}

func (s *Server) listEmergencies(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OrgRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Authority.Emergencies(r.Context(), tx, httpx.QueryInt(r, "limit", 50, 1, 200))
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) takeEmergency(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[authority.EmergencyInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OrgRead, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		if err := t.person(); err != nil {
			return nil, err
		}
		return s.Authority.TakeEmergency(r.Context(), tx, t.authorityCaller(r), in)
	})
}

func (s *Server) getEmergency(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	s.opsTx(w, r, authz.AuditRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Authority.GetEmergency(r.Context(), tx, id)
	})
}

func (s *Server) decideEmergency(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	in, ok := decodeInto[struct {
		Approve *bool  `json:"approve"`
		Note    string `json:"note"`
	}](w, r)
	if !ok {
		return
	}
	if in.Approve == nil {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid_request", "approve must be true or false"))
		return
	}
	s.opsTx(w, r, authz.MembersManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		if err := t.person(); err != nil {
			return nil, err
		}
		return s.Authority.DecideEmergency(r.Context(), tx, t.authorityCaller(r), id, *in.Approve, in.Note)
	})
}

func (s *Server) endEmergency(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OrgRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Authority.EndEmergency(r.Context(), tx, t.authorityCaller(r), id)
	})
}

func (s *Server) reviewEmergency(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	in, ok := decodeInto[struct {
		Justified *bool  `json:"justified"`
		Note      string `json:"note"`
	}](w, r)
	if !ok {
		return
	}
	if in.Justified == nil {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid_request", "justified must be true or false"))
		return
	}
	s.opsTx(w, r, authz.MembersManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		if err := t.person(); err != nil {
			return nil, err
		}
		return s.Authority.ReviewEmergency(r.Context(), tx, t.authorityCaller(r), id, *in.Justified, in.Note)
	})
}

// ---- maintenance windows ----

func (s *Server) listWindows(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ChangeRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Changes.Windows(r.Context(), tx)
		return map[string]any{"items": orEmpty(out), "now": time.Now().UTC()}, err
	})
}

func (s *Server) createWindow(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[change.WindowInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.PolicyManage, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, err := s.Changes.CreateWindow(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		if err != nil {
			return nil, err
		}
		return x, s.auditTx(r, tx, t, "maintenance_window.create", "maintenance-window:"+x.ID, map[string]any{"name": x.Name, "environments": x.Environments,
			"kind": x.Kind, "days": x.Days, "start_time": x.StartTime, "timezone": x.Timezone, "starts_at": x.StartsAt, "minutes": x.Minutes})
	})
}

func (s *Server) endWindow(w http.ResponseWriter, r *http.Request) {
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
	s.opsTx(w, r, authz.PolicyManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, err := s.Changes.EndWindow(r.Context(), tx, id, t.actor(), in.Reason)
		if err != nil {
			return nil, err
		}
		return x, s.auditTx(r, tx, t, "maintenance_window.end", "maintenance-window:"+id, map[string]any{"name": x.Name, "reason": in.Reason})
	})
}

func (s *Server) startChangeNow(w http.ResponseWriter, r *http.Request) {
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
	s.opsTx(w, withStandIns(r), authz.ChangeApprove, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Changes.StartNow(r.Context(), tx, t.Org.ID, t.Org.CellID, id, t.approver(), in.Reason, logx.RequestID(r.Context()))
	})
}

// ---- policy replay ----

func (s *Server) replayChangePolicy(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[policy.ReplayInput](w, r)
	if !ok {
		return
	}
	// The result names changes, so it needs more than the right to simulate.
	s.opsTx(w, r, authz.ChangeRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Policies.Replay(r.Context(), tx, in)
	})
}

// ---- audit streams ----

func (s *Server) listAuditStreams(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.AuditRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Compliance.Streams(r.Context(), tx)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) createAuditStream(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[compliance.StreamInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OrgAdmin, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, err := s.Compliance.AddStream(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		if err != nil {
			return nil, err
		}
		host := ""
		if u, err := url.Parse(x.URL); err == nil {
			host = u.Host
		}
		return x, s.auditTx(r, tx, t, "audit_stream.create", "audit_stream:"+x.ID, map[string]any{"name": x.Name, "host": host, "from_start": in.FromStart})
	})
}

func (s *Server) setAuditStream(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	in, ok := decodeInto[struct {
		Enabled *bool `json:"enabled"`
	}](w, r)
	if !ok {
		return
	}
	if in.Enabled == nil {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid_request", "enabled must be true or false"))
		return
	}
	s.opsTx(w, r, authz.OrgAdmin, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, err := s.Compliance.SetStream(r.Context(), tx, id, *in.Enabled)
		if err != nil {
			return nil, err
		}
		return x, s.auditTx(r, tx, t, "audit_stream.update", "audit_stream:"+id, map[string]any{"name": x.Name, "enabled": x.Enabled})
	})
}

func (s *Server) deleteAuditStream(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OrgAdmin, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		name, err := s.Compliance.RemoveStream(r.Context(), tx, id)
		if err != nil {
			return nil, err
		}
		return map[string]any{"removed": id}, s.auditTx(r, tx, t, "audit_stream.delete", "audit_stream:"+id, map[string]any{"name": name})
	})
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
