package grafana

// Grafana to Grafana migrations (CAP-MIG-029): folders, dashboards and Grafana-managed alert
// rules are copied by uid and compared by content hash. Data sources and contact points hold
// credentials, so they are never copied: their uids are checked on the target and anything
// missing is reported so it can be created there with fresh credentials.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"sort"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

// Item is one migrated object.
type Item struct {
	Kind   string `json:"kind"` // folder | dashboard | alert_rule
	UID    string `json:"uid"`
	Title  string `json:"title"`
	Folder string `json:"folder,omitempty"`
	Hash   string `json:"hash"`
	model  map[string]any
}

// Inventory is the migratable content of one Grafana.
type Inventory struct {
	Items       []Item   `json:"items"`
	DataSources []string `json:"data_sources"` // uids referenced by dashboards and rules
	Contacts    []string `json:"contact_points"`
	Version     string   `json:"version"`
}

func hashOf(v any) string {
	b, _ := json.Marshal(v)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

var ruleFields = []string{"title", "condition", "data", "noDataState", "execErrState", "for", "annotations", "labels", "folderUID", "ruleGroup", "isPaused"}

func ruleModel(r map[string]any) map[string]any {
	m := map[string]any{"uid": r["uid"]}
	for _, f := range ruleFields {
		if v, ok := r[f]; ok {
			m[f] = v
		}
	}
	return normalize(m)
}

// collectDS walks a model for datasource uid references.
func collectDS(v any, out map[string]bool) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if (k == "datasourceUid") || (k == "datasource") {
				switch d := val.(type) {
				case string:
					if d != "" && d != "__expr__" && d[0] != '$' && d != "-- Grafana --" {
						out[d] = true
					}
				case map[string]any:
					if u, ok := d["uid"].(string); ok && u != "" && u != "__expr__" && u[0] != '$' && u != "grafana" && u != "-- Grafana --" {
						out[u] = true
					}
				}
			}
			collectDS(val, out)
		}
	case []any:
		for _, e := range x {
			collectDS(e, out)
		}
	}
}

// Content reads folders, dashboards and alert rules (optionally only those in folders).
func Content(ctx context.Context, cn provider.Connection, folders []string) (*Inventory, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	inv := &Inventory{Items: []Item{}, DataSources: []string{}, Contacts: []string{}}
	var health struct {
		Version string `json:"version"`
	}
	if _, err := c.Do(ctx, "GET", "/api/health", nil, &health); err != nil {
		return nil, err
	}
	inv.Version = health.Version
	want := func(f string) bool { return len(folders) == 0 || slices.Contains(folders, f) }
	var fl []struct {
		UID   string `json:"uid"`
		Title string `json:"title"`
	}
	if _, err := c.Do(ctx, "GET", "/api/folders?limit=1000", nil, &fl); err != nil {
		return nil, err
	}
	for _, f := range fl {
		if want(f.UID) {
			m := map[string]any{"uid": f.UID, "title": f.Title}
			inv.Items = append(inv.Items, Item{Kind: "folder", UID: f.UID, Title: f.Title, Hash: hashOf(m), model: m})
		}
	}
	var hits []struct {
		UID       string `json:"uid"`
		FolderUID string `json:"folderUid"`
	}
	if _, err := c.Do(ctx, "GET", "/api/search?type=dash-db&limit=5000", nil, &hits); err != nil {
		return nil, err
	}
	ds := map[string]bool{}
	for _, h := range hits {
		if !want(h.FolderUID) {
			continue
		}
		d, err := get(ctx, c, h.UID)
		if err != nil || d == nil {
			if err == nil {
				continue
			}
			return nil, err
		}
		m := normalize(d.Dashboard)
		delete(m, "id")
		delete(m, "version")
		delete(m, "iteration")
		collectDS(m, ds)
		t, _ := m["title"].(string)
		inv.Items = append(inv.Items, Item{Kind: "dashboard", UID: h.UID, Title: t, Folder: d.Meta.FolderUID, Hash: hashOf(map[string]any{"m": m, "f": d.Meta.FolderUID}), model: m})
	}
	var rules []map[string]any
	if _, err := c.Do(ctx, "GET", "/api/v1/provisioning/alert-rules", nil, &rules); err != nil {
		return nil, err
	}
	for _, r := range rules {
		m := ruleModel(r)
		f, _ := m["folderUID"].(string)
		if !want(f) {
			continue
		}
		collectDS(m, ds)
		u, _ := m["uid"].(string)
		t, _ := m["title"].(string)
		inv.Items = append(inv.Items, Item{Kind: "alert_rule", UID: u, Title: t, Folder: f, Hash: hashOf(m), model: m})
	}
	var cps []struct {
		UID  string `json:"uid"`
		Name string `json:"name"`
	}
	if _, err := c.Do(ctx, "GET", "/api/v1/provisioning/contact-points", nil, &cps); err != nil {
		return nil, err
	}
	for _, cp := range cps {
		inv.Contacts = append(inv.Contacts, cp.Name)
	}
	for u := range ds {
		inv.DataSources = append(inv.DataSources, u)
	}
	sort.Strings(inv.DataSources)
	sort.Strings(inv.Contacts)
	order := map[string]int{"folder": 0, "dashboard": 1, "alert_rule": 2}
	sort.SliceStable(inv.Items, func(i, j int) bool {
		if order[inv.Items[i].Kind] != order[inv.Items[j].Kind] {
			return order[inv.Items[i].Kind] < order[inv.Items[j].Kind]
		}
		return inv.Items[i].UID < inv.Items[j].UID
	})
	return inv, nil
}

// MissingDataSources returns the referenced data source uids that dst does not have.
func MissingDataSources(ctx context.Context, dst provider.Connection, uids []string) ([]string, error) {
	c, err := client(dst)
	if err != nil {
		return nil, err
	}
	var have []struct {
		UID string `json:"uid"`
	}
	if _, err := c.Do(ctx, "GET", "/api/datasources", nil, &have); err != nil {
		return nil, err
	}
	out := []string{}
	for _, u := range uids {
		if !slices.ContainsFunc(have, func(h struct {
			UID string `json:"uid"`
		}) bool {
			return h.UID == u
		}) {
			out = append(out, u)
		}
	}
	return out, nil
}

// CopyResult is the outcome for one item.
type CopyResult struct {
	Item
	Status string `json:"status"` // copied | unchanged | failed
	Error  string `json:"error,omitempty"`
}

// Copy writes every source item whose hash differs on the target. Items are written in
// dependency order (folders, dashboards, alert rules); rules are written without provenance
// so they stay editable on the target. Nothing on the target is deleted.
func Copy(ctx context.Context, src *Inventory, dst provider.Connection) ([]CopyResult, error) {
	c, err := client(dst)
	if err != nil {
		return nil, err
	}
	cur, err := Content(ctx, dst, nil)
	if err != nil {
		return nil, err
	}
	c.Header = map[string]string{"X-Disable-Provenance": "true"} // rules stay editable on the target
	have := map[string]string{}
	for _, it := range cur.Items {
		have[it.Kind+"/"+it.UID] = it.Hash
	}
	out := make([]CopyResult, 0, len(src.Items))
	for _, it := range src.Items {
		r := CopyResult{Item: it, Status: "unchanged"}
		h, exists := have[it.Kind+"/"+it.UID]
		if exists && h == it.Hash {
			out = append(out, r)
			continue
		}
		var code int
		var werr error
		switch it.Kind {
		case "folder":
			if exists {
				var f struct {
					Version int `json:"version"`
				}
				if _, werr = c.Do(ctx, "GET", "/api/folders/"+it.UID, nil, &f); werr == nil {
					code, werr = c.Do(ctx, "PUT", "/api/folders/"+it.UID, map[string]any{"title": it.Title, "version": f.Version, "overwrite": true}, nil)
				}
			} else {
				code, werr = c.Do(ctx, "POST", "/api/folders", map[string]any{"uid": it.UID, "title": it.Title}, nil)
			}
		case "dashboard":
			code, werr = c.Do(ctx, "POST", "/api/dashboards/db", map[string]any{"dashboard": it.model, "folderUid": it.Folder, "overwrite": true,
				"message": "migrated by AETHERION"}, nil)
		case "alert_rule":
			code, werr = writeRule(ctx, c, it.model, exists)
		}
		switch {
		case werr != nil:
			r.Status, r.Error = "failed", werr.Error()
		case code >= 300:
			r.Status, r.Error = "failed", http.StatusText(code)
		default:
			r.Status = "copied"
		}
		r.model = nil
		out = append(out, r)
	}
	return out, nil
}

func writeRule(ctx context.Context, c *restclient.Client, m map[string]any, exists bool) (int, error) {
	method, path := "POST", "/api/v1/provisioning/alert-rules"
	if exists {
		method, path = "PUT", path+"/"+m["uid"].(string)
	}
	code, b, err := c.Raw(ctx, method, path, m, "application/json")
	if err == nil && code >= 300 {
		return code, provider.Business("alert rule %v: %d %s", m["uid"], code, string(b[:min(len(b), 200)]))
	}
	return code, err
}
