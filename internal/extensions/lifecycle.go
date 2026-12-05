package extensions

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/supplychain"
	"github.com/aetherion/aetherion/internal/workflow"
)

// Register wires the invocation job handlers and the event trigger.
func (s *Service) Register(d *events.Dispatcher) {
	s.Engine.Register(jobs.KindExtInvoke, workflow.Handler{OnSuccess: s.onInvoked, OnFailure: s.onInvokeFailed})
	if d != nil {
		d.Subscribe("extensions", "", s.onEvent)
	}
}

func (s *Service) onInvoked(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.ExtensionInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var r jobs.ExtensionResult
	if err := json.Unmarshal(result, &r); err != nil {
		return err
	}
	out := r.Output
	if len(out) == 0 || !json.Valid(out) {
		out = json.RawMessage(`null`)
	}
	var canary bool
	if err := tx.QueryRow(ctx, `UPDATE ext_invocations SET status='succeeded', output=$2, stderr=NULLIF($3,''), duration_ms=$4, finished_at=now() WHERE id=$1 RETURNING canary`,
		in.InvocationID, out, r.Stderr, r.DurationMS).Scan(&canary); err != nil {
		return err
	}
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, "succeeded", ""); err != nil {
		return err
	}
	return s.checkHealth(ctx, tx, job.TenantID, job.CellID, in.InstallID, canary)
}

func (s *Service) onInvokeFailed(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.ExtensionInput
	_ = json.Unmarshal(job.Input, &in)
	var canary bool
	if err := tx.QueryRow(ctx, `UPDATE ext_invocations SET status='failed', error=$2, finished_at=now() WHERE id=$1 RETURNING canary`, in.InvocationID, msg).Scan(&canary); err != nil {
		return err
	}
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, "failed", msg); err != nil {
		return err
	}
	if err := s.audit(ctx, tx, job.TenantID, job.CellID, "worker", "extension.invocation_failed", "extension_install:"+in.InstallID,
		map[string]any{"invocation_id": in.InvocationID, "class": class, "error": msg, "version": in.Version, "canary": canary}); err != nil {
		return err
	}
	return s.checkHealth(ctx, tx, job.TenantID, job.CellID, in.InstallID, canary)
}

// matches reports whether an event type matches a manifest subscription: an exact type, or a
// prefix ending in ".*".
func matches(sub, typ string) bool {
	if strings.HasSuffix(sub, ".*") {
		return strings.HasPrefix(typ, strings.TrimSuffix(sub, "*"))
	}
	return sub == typ
}

// onEvent invokes every active install that subscribes to the event. Extension events are
// never delivered to extensions, so an extension cannot trigger itself in a loop.
func (s *Service) onEvent(ctx context.Context, e events.Event) error {
	if strings.HasPrefix(e.Type, "extension.") || e.TenantID == "" {
		return nil
	}
	return s.DB.InTenant(ctx, e.TenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT i.id::text, COALESCE(v.manifest->'events','[]'::jsonb) FROM ext_installs i JOIN ext_versions v ON v.id=i.version_id
			WHERE i.status='active' AND jsonb_array_length(COALESCE(v.manifest->'events','[]'::jsonb))>0`)
		if err != nil {
			return err
		}
		type target struct {
			id  string
			evs []string
		}
		ts, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (target, error) {
			var t target
			var raw []byte
			err := r.Scan(&t.id, &raw)
			_ = json.Unmarshal(raw, &t.evs)
			return t, err
		})
		if err != nil {
			return err
		}
		for _, t := range ts {
			hit := false
			for _, sub := range t.evs {
				if matches(sub, e.Type) {
					hit = true
					break
				}
			}
			if !hit {
				continue
			}
			var dup bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM ext_invocations WHERE install_id=$1 AND trigger='event' AND trigger_ref=$2)`, t.id, e.ID).Scan(&dup); err != nil {
				return err
			}
			if dup {
				continue // at-least-once delivery: one invocation per event
			}
			payload, _ := json.Marshal(map[string]any{"event": map[string]any{"id": e.ID, "type": e.Type, "occurred_at": e.OccurredAt,
				"correlation_id": e.CorrelationID}, "payload": e.Payload})
			if _, err := s.Invoke(ctx, tx, e.TenantID, e.CellID, "system:events", t.id, "event", e.ID, payload); err != nil {
				return err
			}
		}
		return nil
	})
}

// ---- trust ----

// TrustSignal is one input to a trust score.
type TrustSignal struct {
	Name   string `json:"name"`
	Points int    `json:"points"`
	Max    int    `json:"max"`
	Detail string `json:"detail"`
}

// Trust is an evidence-based score (0-100) for a version, from the caller's point of view.
type Trust struct {
	Package string        `json:"package"`
	Version string        `json:"version"`
	Score   int           `json:"score"`
	Grade   string        `json:"grade"`
	Signals []TrustSignal `json:"signals"`
}

// TrustScore scores a version from: a verified signature, a verified publisher, an attached
// SBOM, license fit with the caller's policy, known vulnerabilities (when the caller has
// admitted the version) and the caller's invocation success rate. Missing evidence earns no
// points; nothing is assumed.
func (s *Service) TrustScore(ctx context.Context, tx pgx.Tx, tenantID, pkg, version string) (*Trust, error) {
	v, err := s.Version(ctx, tx, tenantID, pkg, version)
	if err != nil {
		return nil, err
	}
	t := &Trust{Package: pkg, Version: version}
	add := func(name string, pts, max int, detail string) {
		t.Signals = append(t.Signals, TrustSignal{name, pts, max, detail})
		t.Score += pts
	}
	if v.Status == "revoked" {
		add("signature", 0, 20, "version is revoked by its publisher")
	} else {
		add("signature", 20, 20, "Ed25519 signature verified at publish with key "+v.Fingerprint)
	}
	var verified bool
	if err := tx.QueryRow(ctx, `SELECT n.verified FROM ext_packages p JOIN ext_namespaces n ON n.name=p.namespace WHERE p.full_name=$1`, pkg).Scan(&verified); err != nil {
		return nil, err
	}
	if verified {
		add("publisher", 20, 20, "namespace is verified")
	} else {
		add("publisher", 0, 20, "namespace is not verified")
	}
	if v.HasSBOM {
		add("sbom", 15, 15, "SBOM attached and parsed")
	} else {
		add("sbom", 0, 15, "no SBOM")
	}
	pol := supplychain.DefaultPolicy()
	if s.SupplyChain != nil {
		if p, err := s.SupplyChain.GetPolicy(ctx, tx); err == nil {
			pol = p
		}
	}
	switch supplychain.EvaluateLicense(v.License, pol.LicenseAllow, pol.LicenseDeny) {
	case supplychain.LicenseAllowed:
		add("license", 15, 15, v.License+" is allowed by policy")
	case supplychain.LicenseUnknown:
		add("license", 7, 15, v.License+" is not on the allow list")
	default:
		add("license", 0, 15, v.License+" is denied by policy")
	}
	var adRaw []byte
	err = tx.QueryRow(ctx, `SELECT i.admission FROM ext_installs i WHERE i.version_id=$1 OR i.candidate_version_id=$1 LIMIT 1`, v.ID).Scan(&adRaw)
	switch {
	case err == pgx.ErrNoRows || len(adRaw) == 0:
		add("vulnerabilities", 0, 15, "not admitted in this organization yet")
	case err != nil:
		return nil, err
	default:
		var ad Admission
		_ = json.Unmarshal(adRaw, &ad)
		n := 0
		for _, c := range ad.Vulnerabilities {
			n += c
		}
		switch {
		case !ad.SBOM:
			add("vulnerabilities", 0, 15, "no SBOM to match advisories against")
		case n == 0:
			add("vulnerabilities", 15, 15, "no open advisories at admission")
		case ad.Vulnerabilities["critical"]+ad.Vulnerabilities["high"] == 0:
			add("vulnerabilities", 8, 15, "only medium or low advisories")
		default:
			add("vulnerabilities", 0, 15, "high or critical advisories")
		}
	}
	var ok, total int
	if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status='succeeded'), count(*) FROM (SELECT status FROM ext_invocations WHERE version_id=$1
		AND status IN ('succeeded','failed') ORDER BY created_at DESC LIMIT 100) t`, v.ID).Scan(&ok, &total); err != nil {
		return nil, err
	}
	if total == 0 {
		add("health", 0, 15, "no invocations yet")
	} else {
		add("health", 15*ok/total, 15, strings.TrimSpace(strings.Join([]string{itoa(ok), "of", itoa(total), "recent invocations succeeded"}, " ")))
	}
	switch {
	case t.Score >= 85:
		t.Grade = "A"
	case t.Score >= 70:
		t.Grade = "B"
	case t.Score >= 50:
		t.Grade = "C"
	default:
		t.Grade = "D"
	}
	return t, nil
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
