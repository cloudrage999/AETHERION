package finops

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// GPU and AI workload cost analysis (CAP-FIN-012). It joins two sources AETHERION already
// holds: imported actual cost (cloud exports, OpenCost, CSV) for GPU and AI infrastructure, and
// the AI gateway's per-request token and cost records. Every GPU line says which rule
// classified it, so the total is explainable. GPU utilization is not measured here; an endpoint
// that served no tokens against GPU cost is reported as idle.

// gpuRules classify a cost line as GPU or AI infrastructure; the first match wins.
var gpuRules = []struct {
	Name  string
	Match func(service string, labels map[string]string) bool
}{
	{"label gpu=true", func(_ string, l map[string]string) bool {
		return strings.EqualFold(l["gpu"], "true") || strings.EqualFold(l["tag:gpu"], "true")
	}},
	{"FOCUS service category AI and Machine Learning", func(_ string, l map[string]string) bool {
		return strings.EqualFold(l["service_category"], "AI and Machine Learning")
	}},
	{"managed AI service", func(s string, _ map[string]string) bool { return aiServiceRe.MatchString(s) }},
	{"GPU instance family", func(_ string, l map[string]string) bool {
		return gpuFamilyRe.MatchString(l["resource_name"]) || gpuFamilyRe.MatchString(l["instance_type"]) || gpuFamilyRe.MatchString(l["tag:instance_type"])
	}},
	{"mentions GPU", func(s string, l map[string]string) bool {
		if strings.Contains(strings.ToLower(s), "gpu") {
			return true
		}
		for _, k := range []string{"resource_name", "allocation", "controller"} {
			if strings.Contains(strings.ToLower(l[k]), "gpu") {
				return true
			}
		}
		return false
	}},
}

var (
	aiServiceRe = regexp.MustCompile(`(?i)\b(sagemaker|bedrock|vertex ai|azure machine learning|azure openai|azure ai|cloud tpu)\b`)
	// Accelerated instance families of AWS (p, g, trn, inf), Google Cloud (a2, a3, g2) and Azure (NC, ND, NV).
	gpuFamilyRe = regexp.MustCompile(`(?i)(^|[^a-z0-9])(p3|p4d|p4de|p5|p5e|p5en|g4dn|g5|g6|g6e|trn1|trn2|inf2|a2-[a-z]+|a3-[a-z]+|g2-standard|standard_n[cdv][a-z0-9_]*)([^a-z0-9]|$)`)
)

// GPULine groups GPU cost.
type GPULine struct {
	Key     string  `json:"key"`
	Amount  float64 `json:"amount"`
	Records int     `json:"records"`
}

// ModelUsage is the gateway's spend for one model alias.
type ModelUsage struct {
	Alias        string  `json:"alias"`
	Requests     int     `json:"requests"`
	InputTokens  int64   `json:"input_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	Cost         float64 `json:"cost"`
	FailedCost   float64 `json:"failed_cost"`
	CostPerMTok  float64 `json:"cost_per_mtok"`
}

// SelfHosted compares a customer-hosted endpoint's GPU cost per million tokens with the
// cheapest external model at the same input/output mix.
type SelfHosted struct {
	Endpoint     string  `json:"endpoint"`
	GPUCost      float64 `json:"gpu_cost"`
	InputTokens  int64   `json:"input_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	CostPerMTok  float64 `json:"cost_per_mtok,omitempty"`
	External     string  `json:"cheapest_external,omitempty"`
	ExternalCost float64 `json:"external_would_cost,omitempty"`
	Verdict      string  `json:"verdict"`
}

// AIAnalysis is the report.
type AIAnalysis struct {
	From       time.Time        `json:"from"`
	To         time.Time        `json:"to"`
	Currency   string           `json:"currency"`
	GPUTotal   float64          `json:"gpu_total"`
	ByRule     []GPULine        `json:"gpu_by_rule"`
	ByProject  []GPULine        `json:"gpu_by_project"`
	ByService  []GPULine        `json:"gpu_by_service"`
	Gateway    []ModelUsage     `json:"gateway_by_model"`
	GatewayTot float64          `json:"gateway_total"`
	SelfHosted []SelfHosted     `json:"self_hosted"`
	Notes      []string         `json:"notes"`
	Other      map[string]int64 `json:"other_currencies,omitempty"`
}

func classify(service string, labels map[string]string) string {
	for _, r := range gpuRules {
		if r.Match(service, labels) {
			return r.Name
		}
	}
	return ""
}

func lines(m map[string]*GPULine) []GPULine {
	out := make([]GPULine, 0, len(m))
	for _, v := range m {
		v.Amount = round2(v.Amount)
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Amount != out[j].Amount {
			return out[i].Amount > out[j].Amount
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// AnalyzeAI builds the report for [from, to) in one currency. Gateway costs are computed from
// the model prices configured in the gateway, which carry no currency; the caller states that
// they are in the same currency (aiPricesInCurrency), otherwise the comparison is withheld.
func (s *Service) AnalyzeAI(ctx context.Context, tx pgx.Tx, from, to time.Time, currency string, aiPricesInCurrency bool) (*AIAnalysis, error) {
	if !currencyRe.MatchString(currency) {
		return nil, bad("currency must be an ISO 4217 code such as EUR")
	}
	if !to.After(from) || to.Sub(from) > 370*24*time.Hour {
		return nil, bad("the window must be positive and at most a year")
	}
	a := &AIAnalysis{From: from, To: to, Currency: currency, Notes: []string{
		"GPU utilization is not measured; an endpoint that served no tokens against GPU cost is reported as idle.",
	}}
	rows, err := tx.Query(ctx, `SELECT c.currency, c.amount::float8, c.service, c.labels, COALESCE(p.slug,'(unattributed)')
		FROM cost_records c LEFT JOIN projects p ON p.id=c.project_id
		WHERE c.kind='actual' AND c.period_start >= $1 AND c.period_start < $2`, from, to)
	if err != nil {
		return nil, err
	}
	byRule, byProject, byService := map[string]*GPULine{}, map[string]*GPULine{}, map[string]*GPULine{}
	endpointGPU := map[string]float64{}
	add := func(m map[string]*GPULine, k string, v float64) {
		if m[k] == nil {
			m[k] = &GPULine{Key: k}
		}
		m[k].Amount += v
		m[k].Records++
	}
	for rows.Next() {
		var cur, service, project string
		var amount float64
		var labels map[string]string
		if err := rows.Scan(&cur, &amount, &service, &labels, &project); err != nil {
			rows.Close()
			return nil, err
		}
		rule := classify(service, labels)
		if rule == "" {
			continue
		}
		if cur != currency {
			if a.Other == nil {
				a.Other = map[string]int64{}
			}
			a.Other[cur]++
			continue
		}
		a.GPUTotal += amount
		add(byRule, rule, amount)
		add(byProject, project, amount)
		svc := service
		if svc == "" {
			svc = "(none)"
		}
		add(byService, svc, amount)
		for _, k := range []string{"tag:ai_endpoint", "tag:aetherion.io/ai-endpoint", "ai_endpoint"} {
			if ep := labels[k]; ep != "" {
				endpointGPU[ep] += amount
				break
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(a.Other) > 0 {
		a.Notes = append(a.Notes, fmt.Sprintf("GPU lines in other currencies are not converted or included: %v", a.Other))
	}
	a.GPUTotal = round2(a.GPUTotal)
	a.ByRule, a.ByProject, a.ByService = lines(byRule), lines(byProject), lines(byService)

	// Gateway spend per model alias.
	grows, err := tx.Query(ctx, `SELECT alias, count(*), COALESCE(sum(input_tokens),0), COALESCE(sum(output_tokens),0),
		COALESCE(sum(cost),0)::float8, COALESCE(sum(cost) FILTER (WHERE status<>'succeeded'),0)::float8
		FROM ai_requests WHERE created_at >= $1 AND created_at < $2 GROUP BY alias ORDER BY 5 DESC, 1`, from, to)
	if err != nil {
		return nil, err
	}
	a.Gateway, err = pgx.CollectRows(grows, func(r pgx.CollectableRow) (ModelUsage, error) {
		var u ModelUsage
		err := r.Scan(&u.Alias, &u.Requests, &u.InputTokens, &u.OutputTokens, &u.Cost, &u.FailedCost)
		if t := u.InputTokens + u.OutputTokens; t > 0 {
			u.CostPerMTok = round6(u.Cost / float64(t) * 1e6)
		}
		u.Cost, u.FailedCost = round6(u.Cost), round6(u.FailedCost)
		a.GatewayTot += u.Cost
		return u, err
	})
	if err != nil {
		return nil, err
	}
	a.GatewayTot = round6(a.GatewayTot)
	if !aiPricesInCurrency {
		a.Notes = append(a.Notes, "Gateway costs use the model prices configured in the AI gateway, which carry no currency; pass ai_prices_in_currency=true to compare them with GPU cost.")
	}

	// Customer-hosted endpoints: GPU cost per million tokens against the cheapest external model.
	type ext struct {
		name    string
		in, out float64
	}
	var exts []ext
	erows, err := tx.Query(ctx, `SELECT m.name||'@'||m.version, m.price_in_per_mtok::float8, m.price_out_per_mtok::float8
		FROM ai_models m JOIN ai_endpoints e ON e.id=m.endpoint_id
		WHERE e.deployment_kind='external_api' AND m.status='active' AND e.enabled AND (m.price_in_per_mtok > 0 OR m.price_out_per_mtok > 0)`)
	if err != nil {
		return nil, err
	}
	for erows.Next() {
		var x ext
		if err := erows.Scan(&x.name, &x.in, &x.out); err != nil {
			erows.Close()
			return nil, err
		}
		exts = append(exts, x)
	}
	erows.Close()
	if err := erows.Err(); err != nil {
		return nil, err
	}
	hrows, err := tx.Query(ctx, `SELECT e.name, COALESCE(sum(r.input_tokens),0), COALESCE(sum(r.output_tokens),0)
		FROM ai_endpoints e LEFT JOIN ai_requests r ON r.endpoint_id=e.id AND r.status='succeeded' AND r.created_at >= $1 AND r.created_at < $2
		WHERE e.deployment_kind='customer_hosted' GROUP BY e.name ORDER BY e.name`, from, to)
	if err != nil {
		return nil, err
	}
	for hrows.Next() {
		var h SelfHosted
		if err := hrows.Scan(&h.Endpoint, &h.InputTokens, &h.OutputTokens); err != nil {
			hrows.Close()
			return nil, err
		}
		h.GPUCost = round2(endpointGPU[h.Endpoint])
		tokens := h.InputTokens + h.OutputTokens
		switch {
		case h.GPUCost == 0:
			h.Verdict = "no GPU cost is tagged with this endpoint (tag ai_endpoint=<name>)"
		case tokens == 0:
			h.Verdict = "idle: GPU cost with no tokens served"
		default:
			h.CostPerMTok = round6(h.GPUCost / float64(tokens) * 1e6)
			best := math.Inf(1)
			for _, x := range exts {
				c := float64(h.InputTokens)*x.in/1e6 + float64(h.OutputTokens)*x.out/1e6
				if c < best {
					best, h.External = c, x.name
				}
			}
			switch {
			case h.External == "":
				h.Verdict = "no priced external model to compare with"
			case !aiPricesInCurrency:
				h.ExternalCost = round6(best)
				h.Verdict = "not compared: model prices have no stated currency"
			case best < h.GPUCost:
				h.ExternalCost = round6(best)
				h.Verdict = fmt.Sprintf("external is cheaper by %.2f %s at this volume", h.GPUCost-best, currency)
			default:
				h.ExternalCost = round6(best)
				h.Verdict = fmt.Sprintf("self-hosting is cheaper by %.2f %s at this volume", best-h.GPUCost, currency)
			}
		}
		a.SelfHosted = append(a.SelfHosted, h)
	}
	hrows.Close()
	if a.SelfHosted == nil {
		a.SelfHosted = []SelfHosted{}
	}
	return a, hrows.Err()
}

func round6(v float64) float64 { return math.Round(v*1e6) / 1e6 }
