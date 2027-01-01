// Package clickhouse is the first-party ClickHouse provider over the HTTP interface:
// discovery of the server, databases, tables (engine, rows, bytes), disks and clusters, and
// database creation and removal with verification from system tables.
package clickhouse

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Name is the provider identifier.
const Name = "clickhouse"

// maxTables bounds one discovery.
const maxTables = 5000

// Provider implements provider.Provider for ClickHouse.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var (
	identRe = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,63}$`)
	system  = map[string]bool{"system": true, "information_schema": true, "INFORMATION_SCHEMA": true, "default": true}
)

type client struct {
	base, user, pass string
	http             *http.Client
}

func newClient(cn provider.Connection) (*client, error) {
	u := strings.TrimRight(provider.StringParam(cn.Config, "url"), "/")
	pu, err := url.Parse(u)
	if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" || pu.User != nil || (pu.Path != "" && pu.Path != "/") {
		return nil, provider.Permanent("url must be the HTTP interface, http(s)://host:8123", err)
	}
	user := provider.StringParam(cn.Config, "user")
	if user == "" {
		user = "default"
	}
	return &client{base: u, user: user, pass: cn.Secret, http: &http.Client{CheckRedirect: netguard.SameHostRedirect, Timeout: 60 * time.Second, Transport: &http.Transport{Proxy: nil, DialContext: netguard.DialContext}}}, nil
}

// query runs SQL and decodes FORMAT JSON rows.
func (c *client) query(ctx context.Context, sql string, readonly bool) ([]map[string]any, error) {
	q := url.Values{"default_format": {"JSON"}}
	if readonly {
		q.Set("readonly", "1")
	}
	req, err := http.NewRequestWithContext(ctx, "POST", c.base+"/?"+q.Encode(), bytes.NewBufferString(sql))
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-ClickHouse-User", c.user)
	req.Header.Set("X-ClickHouse-Key", c.pass)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, provider.WithCode(provider.Transient("ClickHouse unreachable", err), provider.CodeUnavailable)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if resp.StatusCode != 200 {
		msg := strings.TrimSpace(string(b))
		if len(msg) > 500 {
			msg = strings.ToValidUTF8(msg[:500], "")
		}
		if strings.Contains(msg, "AUTHENTICATION_FAILED") || strings.Contains(msg, "Code: 516") || resp.StatusCode == 401 || resp.StatusCode == 403 {
			return nil, provider.WithCode(provider.Permanent("authentication failed", nil), provider.CodeAuth)
		}
		return nil, provider.Business("ClickHouse: %s", msg)
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return nil, nil
	}
	var out struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, provider.Transient("unreadable response", err)
	}
	return out.Data, nil
}

func quoteStr(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	db := provider.ParamSpec{Name: "database", Type: "string", Required: true}
	return provider.Capabilities{
		Name: Name, DisplayName: "ClickHouse", Category: "database", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"ClickHouse 24.8"}, Discover: provider.Supported,
		Config:     []provider.ParamSpec{{Name: "url", Type: "string", Required: true, Description: "HTTP interface, http(s)://host:8123"}, {Name: "user", Type: "string", Default: "default"}},
		SecretHint: "The user's password, stored as a secret reference.",
		Operations: []provider.OperationSpec{
			{Name: "clickhouse.create_database", Title: "Create database", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "CREATE DATABASE IF NOT EXISTS with the Atomic engine.", Rollback: "clickhouse.drop_database while it is empty",
				Undo: provider.UndoBy("clickhouse.drop_database", "database"), Params: []provider.ParamSpec{db}},
			{Name: "clickhouse.drop_database", Title: "Drop database", Support: provider.Supported, BaseRisk: "high", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "DROP DATABASE; refused while it holds tables unless force is set.", Rollback: "none: data is only recoverable from a backup",
				Params: []provider.ParamSpec{db, {Name: "force", Type: "bool", Default: false}}},
		},
		Limitations: []string{"Discovery queries run with readonly=1; table data is never read.", "Cluster-wide (ON CLUSTER) DDL is not used: changes apply to the connected server.",
			"Tested against ClickHouse 24.8."},
		CatalogIDs: []string{"CAP-INT-054"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := newClient(provider.Connection{Config: m})
	return err
}

// Health runs SELECT 1.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := newClient(cn)
	if err != nil {
		return err
	}
	_, err = c.query(ctx, "SELECT 1", true)
	return err
}

func s(v any) string { return fmt.Sprint(v) }

// Discover reads system tables.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	ver, err := c.query(ctx, "SELECT version() AS v, uptime() AS up, hostName() AS h", true)
	if err != nil {
		return nil, err
	}
	srv := "clickhouse://" + strings.TrimPrefix(strings.TrimPrefix(c.base, "http://"), "https://")
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"source": "system tables (readonly=1)", "not_inspected": []string{"table data"}}}
	rel := func(a, b string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: a, DstRef: b, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
	}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "clickhouse.server", Name: s(ver[0]["h"]), ProviderRef: srv,
		Attrs: map[string]any{"version": s(ver[0]["v"])}, ObservedState: map[string]any{"uptime_seconds": ver[0]["up"]}})
	dbs, err := c.query(ctx, "SELECT name, engine FROM system.databases ORDER BY name", true)
	if err != nil {
		return nil, err
	}
	for _, d := range dbs {
		name := s(d["name"])
		if system[name] && name != "default" {
			continue
		}
		ref := srv + "/" + name
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "clickhouse.database", Name: name, ProviderRef: ref, Attrs: map[string]any{"engine": s(d["engine"])}})
		rel(srv, ref)
	}
	tables, err := c.query(ctx, `SELECT database, name, engine, total_rows, total_bytes, partition_key, sorting_key FROM system.tables
		WHERE database NOT IN ('system','information_schema','INFORMATION_SCHEMA') AND NOT is_temporary ORDER BY database, name LIMIT 5001`, true)
	if err != nil {
		return nil, err
	}
	if len(tables) > maxTables {
		tables = tables[:maxTables]
		o.NotRead(fmt.Sprintf("tables discovered for the first %d only", maxTables), provider.Scope{Type: "clickhouse.table"})
	}
	for _, t := range tables {
		ref := srv + "/" + s(t["database"]) + "/" + s(t["name"])
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "clickhouse.table", Name: s(t["database"]) + "." + s(t["name"]), ProviderRef: ref,
			Attrs:         map[string]any{"engine": s(t["engine"]), "partition_key": s(t["partition_key"]), "sorting_key": s(t["sorting_key"])},
			ObservedState: map[string]any{"rows": t["total_rows"], "bytes": t["total_bytes"]}})
		rel(srv+"/"+s(t["database"]), ref)
	}
	if disks, err := c.query(ctx, "SELECT name, path, free_space, total_space FROM system.disks", true); err == nil {
		for _, d := range disks {
			ref := srv + "#disk:" + s(d["name"])
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "clickhouse.disk", Name: s(d["name"]), ProviderRef: ref,
				ObservedState: map[string]any{"free_bytes": d["free_space"], "total_bytes": d["total_space"]}})
			rel(srv, ref)
		}
	}
	return o, nil
}

func parse(r provider.ChangeRequest) (string, error) {
	db := provider.StringParam(r.Params, "database")
	if !identRe.MatchString(db) || system[db] {
		return "", provider.Business("database must be a lowercase identifier and not a system database")
	}
	if r.Operation != "clickhouse.create_database" && r.Operation != "clickhouse.drop_database" {
		return "", provider.Business("unknown operation %q", r.Operation)
	}
	return db, nil
}

func (c *client) state(ctx context.Context, db string) (bool, int, error) {
	rows, err := c.query(ctx, "SELECT count() AS n FROM system.databases WHERE name = "+quoteStr(db), true)
	if err != nil {
		return false, 0, err
	}
	if s(rows[0]["n"]) == "0" {
		return false, 0, nil
	}
	t, err := c.query(ctx, "SELECT count() AS n FROM system.tables WHERE database = "+quoteStr(db), true)
	if err != nil {
		return true, 0, err
	}
	var n int
	fmt.Sscan(s(t[0]["n"]), &n)
	return true, n, nil
}

// Plan reads system.databases.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	db, err := parse(r)
	if err != nil {
		return nil, err
	}
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	exists, tables, err := c.state(ctx, db)
	if err != nil {
		return nil, err
	}
	ref := c.base + "/" + db
	pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"exists": exists, "tables": tables}}
	if r.Operation == "clickhouse.create_database" {
		if exists {
			pl.Noop = true
			pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "clickhouse.database", ProviderRef: ref}}
			return pl, nil
		}
		pl.Statements = []string{"CREATE DATABASE IF NOT EXISTS " + db}
		pl.Changes = []provider.PlannedChange{{Action: "create", Type: "clickhouse.database", ProviderRef: ref}}
		return pl, nil
	}
	if !exists {
		pl.Noop = true
		pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "clickhouse.database", ProviderRef: ref, Detail: "already absent"}}
		return pl, nil
	}
	if tables > 0 && !provider.BoolParam(r.Params, "force", false) {
		return nil, provider.Business("database %s holds %d tables; set force to drop it anyway", db, tables)
	}
	pl.Statements = []string{"DROP DATABASE " + db + " SYNC"}
	pl.Changes = []provider.PlannedChange{{Action: "delete", Type: "clickhouse.database", ProviderRef: ref, Detail: fmt.Sprintf("%d tables", tables)}}
	if tables > 0 {
		pl.Warnings = append(pl.Warnings, fmt.Sprintf("%d tables and their data will be deleted", tables))
	}
	return pl, nil
}

// Apply runs the DDL.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	db, err := parse(r)
	if err != nil {
		return nil, err
	}
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	stmt := "CREATE DATABASE IF NOT EXISTS " + db
	if r.Operation == "clickhouse.drop_database" {
		_, tables, err := c.state(ctx, db)
		if err != nil {
			return nil, err
		}
		if tables > 0 && !provider.BoolParam(r.Params, "force", false) {
			return nil, provider.Business("database %s now holds %d tables; refusing without force", db, tables)
		}
		stmt = "DROP DATABASE IF EXISTS " + db + " SYNC"
	}
	if _, err := c.query(ctx, stmt, false); err != nil {
		return nil, err
	}
	return &provider.ApplyResult{Applied: true, Output: []string{stmt}}, nil
}

// Verify reads system.databases again.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	db, err := parse(r)
	if err != nil {
		return nil, err
	}
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	exists, _, err := c.state(ctx, db)
	if err != nil {
		return nil, err
	}
	ok, name := exists, "database exists"
	if r.Operation == "clickhouse.drop_database" {
		ok, name = !exists, "database is gone"
	}
	out := provider.Verified
	if !ok {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{{Name: name, Passed: ok, Detail: fmt.Sprintf("system.databases: exists=%v", exists)}}}, nil
}
