package api

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/ops"
	"github.com/aetherion/aetherion/internal/platform/httpx"
)

// Operations API: services, on-call, alerts, incidents, runbooks, postmortems, tasks, SLOs
// (CAP-OBS-001/003/004/005/006/007/008/009/010/011/012/013/014).

func decodeInto[T any](w http.ResponseWriter, r *http.Request) (T, bool) {
	var in T
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return in, false
	}
	return in, true
}

func (s *Server) opsTx(w http.ResponseWriter, r *http.Request, perm string, status int, fn func(t *tenantCtx, tx pgx.Tx) (any, error)) {
	s.migTx(w, r, perm, status, fn)
}

// ---- services, map, health, SLA ----

func (s *Server) listOpsServices(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Ops.Services(r.Context(), tx)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) createOpsService(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[ops.ServiceInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsConfigure, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		sv, err := s.Ops.CreateService(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"service": sv}, err
	})
}

func (s *Server) getOpsService(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		id := r.PathValue("id")
		sv, err := s.Ops.GetService(r.Context(), tx, id)
		if err != nil {
			return nil, err
		}
		slos, err := s.Ops.SLOs(r.Context(), tx, id)
		if err != nil {
			return nil, err
		}
		incs, err := s.Ops.Incidents(r.Context(), tx, ops.IncidentFilter{ServiceID: id, Limit: 20})
		return map[string]any{"service": sv, "slos": slos, "incidents": orEmpty(incs)}, err
	})
}

func (s *Server) updateOpsService(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[ops.ServiceInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsConfigure, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		sv, err := s.Ops.UpdateService(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in)
		return map[string]any{"service": sv}, err
	})
}

func (s *Server) addOpsDependency(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		DependsOnID string `json:"depends_on_id"`
		Note        string `json:"note"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsConfigure, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		sv, err := s.Ops.AddDependency(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.DependsOnID, in.Note)
		return map[string]any{"service": sv}, err
	})
}

func (s *Server) removeOpsDependency(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsConfigure, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return map[string]any{"removed": true}, s.Ops.RemoveDependency(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), r.PathValue("dep_id"))
	})
}

func (s *Server) opsServiceSLA(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Ops.SLA(r.Context(), tx, r.PathValue("id"), httpx.QueryInt(r, "months", 3, 1, 24))
	})
}

func (s *Server) opsServiceMap(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) { return s.Ops.Map(r.Context(), tx) })
}

func (s *Server) opsHealth(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		h, err := s.Ops.Health(r.Context(), tx)
		counts := map[string]int{}
		for _, x := range h {
			counts[x.State]++
		}
		return map[string]any{"items": h, "counts": counts}, err
	})
}

// ---- on-call ----

func (s *Server) listSchedules(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Ops.Schedules(r.Context(), tx)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) createSchedule(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[ops.ScheduleInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsConfigure, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		sc, err := s.Ops.CreateSchedule(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"schedule": sc}, err
	})
}

func (s *Server) getSchedule(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		sc, err := s.Ops.GetSchedule(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"schedule": sc}, err
	})
}

func (s *Server) scheduleShifts(w http.ResponseWriter, r *http.Request) {
	from, to := time.Now().UTC(), time.Time{}
	if v := r.URL.Query().Get("from"); v != "" {
		ts, err := time.Parse(time.RFC3339, v)
		if err != nil {
			httpx.Fail(w, r, httpx.Errorf(400, "invalid", "from must be RFC 3339"))
			return
		}
		from = ts
	}
	to = from.Add(14 * 24 * time.Hour)
	if v := r.URL.Query().Get("to"); v != "" {
		ts, err := time.Parse(time.RFC3339, v)
		if err != nil {
			httpx.Fail(w, r, httpx.Errorf(400, "invalid", "to must be RFC 3339"))
			return
		}
		to = ts
	}
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		sh, err := s.Ops.Shifts(r.Context(), tx, r.PathValue("id"), from, to)
		return map[string]any{"items": sh, "from": from, "to": to}, err
	})
}

func (s *Server) addScheduleOverride(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[ops.OverrideInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsRespond, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		sc, err := s.Ops.AddOverride(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in)
		return map[string]any{"schedule": sc}, err
	})
}

func (s *Server) onCallNow(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Ops.OnCallNow(r.Context(), tx)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) listEscalationPolicies(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Ops.Policies(r.Context(), tx)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) createEscalationPolicy(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[ops.PolicyInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsConfigure, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		p, err := s.Ops.CreatePolicy(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"policy": p}, err
	})
}

func (s *Server) getEscalationPolicy(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		p, err := s.Ops.GetPolicy(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"policy": p}, err
	})
}

// ---- alert rules and alerts ----

func (s *Server) listAlertRules(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Ops.Rules(r.Context(), tx)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) createAlertRule(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[ops.RuleInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsConfigure, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		rule, err := s.Ops.CreateRule(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"rule": rule}, err
	})
}

func (s *Server) updateAlertRule(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[ops.RuleInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsConfigure, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		rule, err := s.Ops.UpdateRule(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in)
		return map[string]any{"rule": rule}, err
	})
}

func (s *Server) listAlerts(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Ops.Alerts(r.Context(), tx, ops.AlertFilter{Before: before, Status: q.Get("status"), ServiceID: q.Get("service_id"), IncidentID: q.Get("incident_id"),
			Limit: httpx.QueryInt(r, "limit", 100, 1, 500)})
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) ingestAlerts(w http.ResponseWriter, r *http.Request, list []ops.AlertInput) {
	if len(list) == 0 || len(list) > 500 {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "send 1-500 alerts"))
		return
	}
	s.opsTx(w, r, authz.OpsRespond, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out := make([]*ops.IngestResult, 0, len(list))
		counts := map[string]int{}
		for _, in := range list {
			res, err := s.Ops.Ingest(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
			if err != nil {
				return nil, err
			}
			counts[res.Action]++
			out = append(out, res)
		}
		return map[string]any{"results": out, "counts": counts}, nil
	})
}

func (s *Server) postAlerts(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Alerts []ops.AlertInput `json:"alerts"`
	}](w, r)
	if !ok {
		return
	}
	s.ingestAlerts(w, r, in.Alerts)
}

// postAlertmanager accepts the Prometheus Alertmanager webhook as sent (unknown fields allowed).
func (s *Server) postAlertmanager(w http.ResponseWriter, r *http.Request) {
	var p ops.AlertmanagerPayload
	if err := json.NewDecoder(io.LimitReader(r.Body, httpx.MaxBodyBytes)).Decode(&p); err != nil {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid_json", "body is not a valid Alertmanager webhook payload"))
		return
	}
	list, err := ops.FromAlertmanager(p)
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	s.ingestAlerts(w, r, list)
}

func (s *Server) getAlert(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		a, err := s.Ops.GetAlert(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"alert": a}, err
	})
}

func (s *Server) ackAlert(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRespond, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		a, err := s.Ops.AckAlert(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
		return map[string]any{"alert": a}, err
	})
}

func (s *Server) resolveAlert(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRespond, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Ops.ResolveAlert(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
	})
}

// ---- incidents ----

func (s *Server) listIncidents(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Ops.Incidents(r.Context(), tx, ops.IncidentFilter{Before: before, Open: q.Get("open") == "true", ServiceID: q.Get("service_id"), Limit: httpx.QueryInt(r, "limit", 100, 1, 500)})
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) createIncident(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[ops.IncidentInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsRespond, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		inc, err := s.Ops.OpenIncident(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in, nil)
		return map[string]any{"incident": inc}, err
	})
}

func (s *Server) getIncident(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		id := r.PathValue("id")
		inc, err := s.Ops.GetIncident(r.Context(), tx, id)
		if err != nil {
			return nil, err
		}
		tl, err := s.Ops.Timeline(r.Context(), tx, id)
		if err != nil {
			return nil, err
		}
		alerts, err := s.Ops.Alerts(r.Context(), tx, ops.AlertFilter{IncidentID: id, Limit: 500})
		if err != nil {
			return nil, err
		}
		tasks, err := s.Ops.Tasks(r.Context(), tx, ops.TaskFilter{IncidentID: id})
		if err != nil {
			return nil, err
		}
		runs, err := s.Ops.Executions(r.Context(), tx, id)
		if err != nil {
			return nil, err
		}
		var pm *ops.Postmortem
		if p, err := s.Ops.GetPostmortem(r.Context(), tx, id); err == nil {
			pm = p
		}
		return map[string]any{"incident": inc, "timeline": orEmpty(tl), "alerts": orEmpty(alerts), "actions": tasks, "runbooks": runs, "postmortem": pm}, nil
	})
}

func (s *Server) updateIncident(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[ops.IncidentPatch](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsRespond, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		inc, err := s.Ops.Update(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in)
		return map[string]any{"incident": inc}, err
	})
}

func (s *Server) setIncidentStatus(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Status string `json:"status"`
		Note   string `json:"note"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsRespond, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		inc, err := s.Ops.SetStatus(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), t.P.UserID, r.PathValue("id"), in.Status, in.Note)
		return map[string]any{"incident": inc}, err
	})
}

func (s *Server) assignIncident(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		CommanderID string `json:"commander_id"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsRespond, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		inc, err := s.Ops.Assign(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.CommanderID)
		return map[string]any{"incident": inc}, err
	})
}

func (s *Server) addIncidentNote(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Body string `json:"body"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsRespond, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		e, err := s.Ops.AddNote(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.Body)
		return map[string]any{"entry": e}, err
	})
}

func (s *Server) incidentCorrelation(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Ops.Correlate(r.Context(), tx, r.PathValue("id"), time.Duration(httpx.QueryInt(r, "lookback_hours", 24, 1, 336))*time.Hour)
	})
}

func (s *Server) closeIncident(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRespond, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		inc, err := s.Ops.Close(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
		return map[string]any{"incident": inc}, err
	})
}

func (s *Server) startIncidentRunbook(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		RunbookID string `json:"runbook_id"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsRespond, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		e, err := s.Ops.StartRunbook(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.RunbookID)
		return map[string]any{"execution": e}, err
	})
}

func (s *Server) completeRunbookStep(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Status string `json:"status"`
		Note   string `json:"note"`
	}](w, r)
	if !ok {
		return
	}
	idx, err := strconv.Atoi(r.PathValue("index"))
	if err != nil {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "step index must be a number"))
		return
	}
	s.opsTx(w, r, authz.OpsRespond, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		e, err := s.Ops.CompleteStep(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), r.PathValue("exec_id"), idx, in.Status, in.Note)
		return map[string]any{"execution": e}, err
	})
}

// ---- postmortems ----

func (s *Server) startPostmortem(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRespond, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		p, err := s.Ops.StartPostmortem(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
		return map[string]any{"postmortem": p}, err
	})
}

func (s *Server) getPostmortem(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		p, err := s.Ops.GetPostmortem(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"postmortem": p}, err
	})
}

func (s *Server) editPostmortem(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[ops.PostmortemInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsRespond, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		p, err := s.Ops.EditPostmortem(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in)
		return map[string]any{"postmortem": p}, err
	})
}

func (s *Server) submitPostmortem(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRespond, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		p, err := s.Ops.SubmitPostmortem(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
		return map[string]any{"postmortem": p}, err
	})
}

func (s *Server) publishPostmortem(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRespond, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		p, err := s.Ops.PublishPostmortem(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
		return map[string]any{"postmortem": p}, err
	})
}

func (s *Server) addPostmortemAction(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[ops.TaskInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsRespond, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		id := r.PathValue("id")
		if _, err := s.Ops.GetPostmortem(r.Context(), tx, id); err != nil {
			return nil, err
		}
		in.IncidentID = &id
		task, err := s.Ops.CreateTask(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in, "postmortem", nil)
		return map[string]any{"task": task}, err
	})
}

// ---- tasks ----

func (s *Server) listOpsTasks(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		f := ops.TaskFilter{Before: before, IncidentID: q.Get("incident_id"), Status: q.Get("status"), Source: q.Get("source"), Overdue: q.Get("overdue") == "true"}
		if q.Get("mine") == "true" {
			f.OwnerID = t.P.UserID
		}
		out, err := s.Ops.Tasks(r.Context(), tx, f)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) createOpsTask(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[ops.TaskInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsRespond, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		task, err := s.Ops.CreateTask(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in, "manual", nil)
		return map[string]any{"task": task}, err
	})
}

func (s *Server) updateOpsTask(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[ops.TaskPatch](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsRespond, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		task, err := s.Ops.UpdateTask(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in)
		return map[string]any{"task": task}, err
	})
}

// ---- runbooks ----

func (s *Server) listRunbooks(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Ops.Runbooks(r.Context(), tx, r.URL.Query().Get("name"))
		return map[string]any{"items": out}, err
	})
}

func (s *Server) saveRunbook(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[ops.RunbookInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsConfigure, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		rb, err := s.Ops.SaveRunbook(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"runbook": rb}, err
	})
}

func (s *Server) getRunbook(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		rb, err := s.Ops.GetRunbook(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"runbook": rb}, err
	})
}

// ---- SLOs ----

func (s *Server) listSLOs(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Ops.SLOs(r.Context(), tx, r.URL.Query().Get("service_id"))
		return map[string]any{"items": out}, err
	})
}

func (s *Server) createSLO(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[ops.SLOInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsConfigure, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		o, err := s.Ops.CreateSLO(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"slo": o}, err
	})
}

func (s *Server) getSLO(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		o, err := s.Ops.GetSLO(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"slo": o}, err
	})
}

func (s *Server) addSLOSamples(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Samples []ops.Sample `json:"samples"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsRespond, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		o, n, err := s.Ops.AddSamples(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.Samples)
		return map[string]any{"slo": o, "accepted": n}, err
	})
}
