package api

import (
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/oracle"
	"github.com/aetherion/aetherion/internal/platform/httpx"
)

// Metrics, capacity and forecasts API (CAP-NEX-023..027, CAP-FIN-006/007/009).

func (s *Server) listMetricSources(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Oracle.Sources(r.Context(), tx)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) createMetricSource(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[oracle.Source](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsConfigure, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, err := s.Oracle.CreateSource(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"source": x}, err
	})
}

func (s *Server) pullMetricSource(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsConfigure, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Oracle.Pull(r.Context(), tx, t.Org.ID, r.PathValue("id"))
	})
}

func (s *Server) listMetricSeries(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Oracle.ListSeries(r.Context(), tx)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) createMetricSeries(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[oracle.Series](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsConfigure, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, err := s.Oracle.CreateSeries(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"series": x}, err
	})
}

func (s *Server) getMetricSeries(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, err := s.Oracle.GetSeries(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"series": x}, err
	})
}

func (s *Server) pushMetricSamples(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Samples []oracle.Point `json:"samples"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsConfigure, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		n, err := s.Oracle.PushSamples(r.Context(), tx, t.Org.ID, r.PathValue("id"), in.Samples)
		return map[string]any{"stored": n}, err
	})
}

func (s *Server) metricSamples(w http.ResponseWriter, r *http.Request) {
	h := httpx.QueryInt(r, "hours", 24*7, 1, 24*90)
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		now := time.Now().UTC()
		out, err := s.Oracle.Samples(r.Context(), tx, r.PathValue("id"), now.Add(-time.Duration(h)*time.Hour), now)
		return map[string]any{"samples": orEmpty(out)}, err
	})
}

func (s *Server) metricRegression(w http.ResponseWriter, r *http.Request) {
	b := httpx.QueryInt(r, "baseline_hours", 24*7, 1, 24*60)
	rc := httpx.QueryInt(r, "recent_hours", 24, 1, 24*14)
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Oracle.DetectRegression(r.Context(), tx, r.PathValue("id"), time.Duration(b)*time.Hour, time.Duration(rc)*time.Hour)
	})
}

func (s *Server) listCapacity(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Oracle.CapacityItems(r.Context(), tx, t.Org.ID, t.Org.CellID)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) createCapacity(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[oracle.CapacityInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OpsConfigure, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, err := s.Oracle.CreateCapacity(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"item": x}, err
	})
}

func (s *Server) getCapacity(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, err := s.Oracle.GetCapacity(r.Context(), tx, t.Org.ID, t.Org.CellID, r.PathValue("id"))
		return map[string]any{"item": x}, err
	})
}

func (s *Server) capacityRightsizing(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.CostRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Oracle.RightsizingReport(r.Context(), tx, t.Org.ID, t.Org.CellID)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) costForecast(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.CostRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Oracle.ForecastCost(r.Context(), tx, t.Org.ID, t.Org.CellID, r.URL.Query().Get("project_id"), httpx.QueryInt(r, "months", 3, 1, 12))
		return map[string]any{"items": out}, err
	})
}

func (s *Server) deploymentRisk(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DeliveryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Oracle.DeploymentRisk(r.Context(), tx, r.URL.Query().Get("service_id"), r.URL.Query().Get("stage"))
	})
}

func (s *Server) forecastCalibration(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Oracle.CalibrationReport(r.Context(), tx)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) evaluateForecasts(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsConfigure, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		n, err := s.Oracle.Evaluate(r.Context(), tx)
		return map[string]any{"evaluated": n}, err
	})
}
