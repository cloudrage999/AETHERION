package finops

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Cloud cost exports and OpenCost (CAP-INT-101). Both are parsed into ordinary cost records and
// go through Import, so attribution, idempotency and budget alerts work the same as for any
// other source.

// FOCUSOptions selects how a FOCUS export is read.
type FOCUSOptions struct {
	// CostColumn is "effective" (EffectiveCost, amortized; the default) or "billed" (BilledCost).
	CostColumn string
}

// ParseFOCUS reads a FinOps Open Cost and Usage Specification (FOCUS 1.x) CSV export, the
// format AWS Data Exports, Azure Cost Management, Google Cloud Billing and OCI produce.
//
// Each line's identity (provider, sub-account, charge period, resource, SKU, charge category
// and description) becomes a stable key, so re-importing a corrected export updates the same
// records. Lines sharing an identity are summed. Negative lines (credits, refunds) are reported,
// not imported, because cost records are non-negative. ResourceId is matched to discovered
// entities; the tags project, team, product and environment_id attribute the line; other tags
// become labels.
func ParseFOCUS(r io.Reader, opt FOCUSOptions) ([]Record, []RowError, error) {
	costCol := "effectivecost"
	switch opt.CostColumn {
	case "", "effective":
	case "billed":
		costCol = "billedcost"
	default:
		return nil, nil, bad("cost_column must be effective or billed")
	}
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.ReuseRecord = false
	head, err := cr.Read()
	if err != nil {
		return nil, nil, bad("csv: %v", err)
	}
	col := map[string]int{}
	for i, h := range head {
		col[strings.ToLower(strings.TrimSpace(strings.TrimPrefix(h, "\ufeff")))] = i
	}
	for _, need := range []string{costCol, "billingcurrency", "chargeperiodstart", "chargeperiodend"} {
		if _, ok := col[need]; !ok {
			return nil, nil, bad("not a FOCUS export: column %q is missing", need)
		}
	}
	get := func(f []string, name string) string {
		if i, ok := col[name]; ok && i < len(f) {
			return strings.TrimSpace(f[i])
		}
		return ""
	}
	byKey := map[string]*Record{}
	var order []string
	var errs []RowError
	row := 1
	for {
		f, err := cr.Read()
		if err == io.EOF {
			break
		}
		row++
		if err != nil {
			errs = append(errs, RowError{Row: row, Error: err.Error()})
			continue
		}
		if len(order)+len(errs) >= MaxRecords {
			return nil, nil, bad("import is limited to %d rows", MaxRecords)
		}
		amount, err := strconv.ParseFloat(get(f, costCol), 64)
		if err != nil || math.IsNaN(amount) || math.IsInf(amount, 0) {
			errs = append(errs, RowError{Row: row, Error: "cost is not a number"})
			continue
		}
		start, err1 := parseTime(get(f, "chargeperiodstart"))
		end, err2 := parseTime(get(f, "chargeperiodend"))
		if err1 != nil || err2 != nil {
			errs = append(errs, RowError{Row: row, Error: "charge period is not RFC 3339"})
			continue
		}
		provider := get(f, "serviceprovidername")
		if provider == "" {
			provider = get(f, "providername")
		}
		ident := []string{provider, get(f, "subaccountid"), start.Format(time.RFC3339), end.Format(time.RFC3339), get(f, "resourceid"),
			get(f, "skuid"), get(f, "skupriceid"), get(f, "chargecategory"), get(f, "chargedescription"), get(f, "billingcurrency")}
		h := sha256.Sum256([]byte(strings.Join(ident, "\x1f")))
		key := "focus:" + hex.EncodeToString(h[:16])
		if rec, ok := byKey[key]; ok {
			rec.Amount += amount
			continue
		}
		rec := &Record{Key: key, PeriodStart: start, PeriodEnd: end, Amount: amount, Currency: get(f, "billingcurrency"),
			Service: truncate(get(f, "servicename"), 100), ProviderRef: get(f, "resourceid"), Labels: map[string]string{}}
		for k, name := range map[string]string{"provider": provider, "sub_account": get(f, "subaccountname"), "region": get(f, "regionid"),
			"charge_category": get(f, "chargecategory"), "service_category": get(f, "servicecategory"), "resource_name": get(f, "resourcename")} {
			if name != "" {
				rec.Labels[k] = truncate(name, 200)
			}
		}
		if tags := get(f, "tags"); tags != "" {
			var m map[string]any
			if json.Unmarshal([]byte(tags), &m) != nil {
				errs = append(errs, RowError{Row: row, Key: key, Error: "Tags is not a JSON object"})
				continue
			}
			applyTags(rec, m)
		}
		byKey[key] = rec
		order = append(order, key)
	}
	out := make([]Record, 0, len(order))
	for _, k := range order {
		rec := byKey[k]
		if rec.Amount < 0 {
			errs = append(errs, RowError{Key: k, Error: fmt.Sprintf("negative amount %.6f (credit or refund) is not imported", rec.Amount)})
			continue
		}
		out = append(out, *rec)
	}
	return out, errs, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "")
	}
	return s
}

// applyTags maps well-known tags to attribution and keeps up to 20 others as labels.
func applyTags(rec *Record, m map[string]any) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v, ok := m[k].(string)
		if !ok || v == "" {
			continue
		}
		switch strings.ToLower(k) {
		case "project", "aetherion:project", "aetherion.io/project":
			rec.TagProject = v
			rec.Labels["tag_project"] = truncate(v, 200)
		case "team", "aetherion:team", "aetherion.io/team":
			rec.Team = truncate(v, 100)
		case "product", "aetherion:product", "aetherion.io/product":
			rec.Product = truncate(v, 100)
		case "environment_id", "aetherion:environment", "aetherion.io/environment":
			if validUUID(v) {
				rec.EnvironmentID = v
			}
		default:
			if len(rec.Labels) < 20 {
				rec.Labels["tag:"+truncate(k, 60)] = truncate(v, 200)
			}
		}
	}
}

// openCostAllocation is one allocation in an OpenCost /allocation response.
type openCostAllocation struct {
	Name       string `json:"name"`
	Properties struct {
		Cluster         string            `json:"cluster"`
		Namespace       string            `json:"namespace"`
		Controller      string            `json:"controller"`
		ControllerKind  string            `json:"controllerKind"`
		Labels          map[string]string `json:"labels"`
		NamespaceLabels map[string]string `json:"namespaceLabels"`
	} `json:"properties"`
	Start     time.Time `json:"start"`
	End       time.Time `json:"end"`
	TotalCost float64   `json:"totalCost"`
}

// ParseOpenCost reads the body of OpenCost's allocation API
// (GET /allocation/compute?window=...&step=...&aggregate=...): {"code":200,"data":[{name: allocation}]}
// with one map per step. OpenCost does not report a currency; the import's currency applies.
// Pod and namespace labels project, team and product attribute the line; cluster, namespace
// and controller become labels. Idle and unallocated costs are kept, labelled as such.
func ParseOpenCost(r io.Reader) ([]Record, []RowError, error) {
	var body struct {
		Code int                             `json:"code"`
		Data []map[string]openCostAllocation `json:"data"`
	}
	if err := json.NewDecoder(r).Decode(&body); err != nil {
		return nil, nil, bad("not an OpenCost allocation response: %v", err)
	}
	if body.Code != 0 && body.Code != 200 {
		return nil, nil, bad("OpenCost response code %d", body.Code)
	}
	var out []Record
	var errs []RowError
	for step, m := range body.Data {
		names := make([]string, 0, len(m))
		for n := range m {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			a := m[n]
			if len(out)+len(errs) >= MaxRecords {
				return nil, nil, bad("import is limited to %d rows", MaxRecords)
			}
			if a.Start.IsZero() || a.End.IsZero() {
				errs = append(errs, RowError{Row: step + 1, Key: n, Error: "allocation has no window"})
				continue
			}
			if a.TotalCost < 0 || math.IsNaN(a.TotalCost) || math.IsInf(a.TotalCost, 0) {
				errs = append(errs, RowError{Row: step + 1, Key: n, Error: "totalCost is not a non-negative number"})
				continue
			}
			p := a.Properties
			id := p.Cluster + "/" + n + "@" + a.Start.UTC().Format(time.RFC3339) + "/" + a.End.UTC().Format(time.RFC3339)
			h := sha256.Sum256([]byte(id))
			rec := Record{Key: "opencost:" + hex.EncodeToString(h[:16]), PeriodStart: a.Start.UTC(), PeriodEnd: a.End.UTC(), Amount: a.TotalCost,
				Service: "kubernetes", Labels: map[string]string{"allocation": truncate(n, 200)}}
			for k, v := range map[string]string{"cluster": p.Cluster, "namespace": p.Namespace, "controller": p.Controller, "controller_kind": p.ControllerKind} {
				if v != "" {
					rec.Labels[k] = truncate(v, 200)
				}
			}
			if n == "__idle__" || n == "__unallocated__" {
				rec.Labels["kind"] = strings.Trim(n, "_")
			}
			tags := map[string]any{}
			for k, v := range p.NamespaceLabels {
				tags[strings.TrimPrefix(k, "label_")] = v
			}
			for k, v := range p.Labels { // pod labels win over namespace labels
				tags[strings.TrimPrefix(k, "label_")] = v
			}
			// Only attribution tags; other Kubernetes labels are too many to keep per line.
			for k := range tags {
				switch strings.ToLower(k) {
				case "project", "team", "product", "environment_id", "aetherion.io/project", "aetherion.io/team", "aetherion.io/product", "aetherion.io/environment", "ai_endpoint", "aetherion.io/ai-endpoint":
				default:
					delete(tags, k)
				}
			}
			applyTags(&rec, tags)
			out = append(out, rec)
		}
	}
	return out, errs, nil
}
