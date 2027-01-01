// Package oracle is the first-party Oracle Database provider: discovery of the instance,
// pluggable databases, tablespaces, schemas and tables from the data dictionary, and
// narrowly-scoped schema creation (schema-only accounts, no password), tablespace quota
// changes and schema removal, each verified. The driver is pure Go (go-ora), so no Oracle
// client libraries are needed.
package oracle

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	goora "github.com/sijms/go-ora/v2"
	"github.com/sijms/go-ora/v2/network"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
)

// Name is the provider identifier.
const Name = "oracle"

// Provider implements provider.Provider for Oracle Database.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var (
	// Unquoted Oracle identifiers: letter first, letters, digits, _ $ #, at most 128 bytes.
	identRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_$#]{0,127}$`)
	// Schemas AETHERION will never touch even when the dictionary says they are not maintained.
	reserved = map[string]bool{"SYS": true, "SYSTEM": true, "PUBLIC": true, "PDBADMIN": true, "SYSBACKUP": true, "SYSDG": true, "SYSKM": true, "SYSRAC": true}
)

type config struct {
	host, service, user string
	port                int
	ssl                 bool
}

func parseConfig(m map[string]any) (config, error) {
	c := config{host: provider.StringParam(m, "host"), service: provider.StringParam(m, "service"), user: provider.StringParam(m, "user"),
		port: provider.IntParam(m, "port", 1521), ssl: provider.BoolParam(m, "ssl", false)}
	var errs []error
	if c.host == "" || strings.ContainsAny(c.host, "/?#@ ;()") {
		errs = append(errs, errors.New("host is required"))
	}
	if c.port <= 0 || c.port > 65535 {
		errs = append(errs, errors.New("port must be 1-65535"))
	}
	if c.service == "" || !regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.$#-]{0,127}$`).MatchString(c.service) {
		errs = append(errs, errors.New("service (service name, such as FREEPDB1) is required"))
	}
	if c.user == "" || strings.ContainsAny(c.user, ";@/ ()") {
		errs = append(errs, errors.New("user is required"))
	}
	return c, errors.Join(errs...)
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	schema := provider.ParamSpec{Name: "schema", Type: "string", Required: true, Description: "Schema (user) name; unquoted identifier, stored upper-case"}
	ts := provider.ParamSpec{Name: "tablespace", Type: "string", Default: "USERS", Description: "Default tablespace"}
	quota := provider.ParamSpec{Name: "quota_mb", Type: "int", Default: 100, Description: "Quota on the tablespace in MiB; 0 means none, -1 unlimited"}
	return provider.Capabilities{
		Name: Name, DisplayName: "Oracle Database", Category: "database", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Oracle Database 23ai Free (container)"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "host", Type: "string", Required: true}, {Name: "port", Type: "int", Default: 1521},
			{Name: "service", Type: "string", Required: true, Description: "Service name of the container or pluggable database"},
			{Name: "user", Type: "string", Required: true, Description: "Database user; SELECT ANY DICTIONARY is enough for discovery, CREATE/ALTER/DROP USER for changes"},
			{Name: "ssl", Type: "bool", Default: false, Description: "Connect with TLS (TCPS)"}},
		SecretHint: "The user's password, stored as a secret reference.",
		Operations: []provider.OperationSpec{
			{Name: "oracle.create_schema", Title: "Create schema", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "CREATE USER ... NO AUTHENTICATION (a schema-only account: nobody can log in as it) with a default tablespace and quota.",
				Rollback:    "oracle.drop_schema while it is still empty",
				Undo:        provider.UndoBy("oracle.drop_schema", "schema"), Params: []provider.ParamSpec{schema, ts, quota}},
			{Name: "oracle.set_quota", Title: "Set tablespace quota", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "ALTER USER ... QUOTA on a tablespace. Lowering a quota below current use blocks new extents; the plan says so.",
				Rollback:    "set the previous quota recorded in the plan",
				Undo:        provider.UndoBy("oracle.set_quota", "schema", "tablespace=$?param:tablespace", "quota_mb=$fact:previous_quota_mb"), Params: []provider.ParamSpec{schema, ts, quota}},
			{Name: "oracle.drop_schema", Title: "Drop schema", Support: provider.Supported, BaseRisk: "high", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "DROP USER; refused while the schema owns objects or has sessions unless force is set (force uses CASCADE; sessions still block it).",
				Rollback:    "none: data is only recoverable from a backup", Params: []provider.ParamSpec{schema, {Name: "force", Type: "bool", Default: false}}},
		},
		Limitations: []string{"Password authentication only; Kerberos, RADIUS and wallets are not supported.",
			"Schemas created here are schema-only accounts (NO AUTHENTICATION); granting logins is out of scope.",
			"Tables are discovered for at most 5000 tables in schemas that Oracle does not maintain.",
			"Tested against Oracle Database 23ai Free in a container; RAC, Data Guard and Autonomous Database are untested."},
		CatalogIDs: []string{"CAP-INT-050"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := parseConfig(m)
	return err
}

func (c config) addr() string { return net.JoinHostPort(c.host, strconv.Itoa(c.port)) }

func open(ctx context.Context, conn provider.Connection) (*sql.DB, config, error) {
	c, err := parseConfig(conn.Config)
	if err != nil {
		return nil, c, provider.Permanent("invalid connection configuration", err)
	}
	opts := map[string]string{"CONNECTION TIMEOUT": "10", "PROGRAM": "aetherion"}
	if c.ssl {
		opts["SSL"] = "true"
	}
	connector := goora.NewConnector(goora.BuildUrl(c.host, c.port, c.service, c.user, conn.Secret, opts)).(*goora.OracleConnector)
	connector.Dialer(netguard.Dialer(10 * time.Second))
	d := sql.OpenDB(connector)
	d.SetMaxOpenConns(2)
	if err := d.PingContext(ctx); err != nil {
		d.Close()
		return nil, c, classify(err)
	}
	return d, c, nil
}

func classify(err error) error {
	var oe *network.OracleError
	if errors.As(err, &oe) {
		switch oe.ErrCode {
		case 1017, 1031, 1045, 28000, 1919:
			return provider.WithCode(provider.Permanent("access denied", err), provider.CodeAuth)
		case 12514, 12505:
			return provider.WithCode(provider.Business("unknown service name"), provider.CodeNotFound)
		case 1920:
			return provider.WithCode(provider.Business("%s", strings.TrimSpace(oe.ErrMsg)), provider.CodeConflict)
		case 959, 1918:
			return provider.WithCode(provider.Business("%s", strings.TrimSpace(oe.ErrMsg)), provider.CodeNotFound)
		}
		return provider.Business("oracle error ORA-%05d: %s", oe.ErrCode, strings.TrimSpace(oe.ErrMsg))
	}
	return provider.WithCode(provider.Transient("oracle unreachable", err), provider.CodeUnavailable)
}

// Health connects and pings.
func (p *Provider) Health(ctx context.Context, conn provider.Connection) error {
	d, _, err := open(ctx, conn)
	if err != nil {
		return err
	}
	return d.Close()
}

// Discover reads the instance, pluggable databases, tablespaces, schemas and tables.
func (p *Provider) Discover(ctx context.Context, conn provider.Connection) (*provider.Observation, error) {
	d, c, err := open(ctx, conn)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	srv := "oracle://" + c.addr() + "/" + c.service
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"source": "data dictionary views", "not_inspected": []string{"row data", "Oracle-maintained schemas"}}}
	var version, container string
	if err := d.QueryRowContext(ctx, `SELECT version_full, SYS_CONTEXT('USERENV','CON_NAME') FROM product_component_version WHERE ROWNUM=1`).Scan(&version, &container); err != nil {
		if err := d.QueryRowContext(ctx, `SELECT banner, SYS_CONTEXT('USERENV','CON_NAME') FROM v$version WHERE ROWNUM=1`).Scan(&version, &container); err != nil {
			return nil, classify(err)
		}
	}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "oracle.database", Name: c.service, ProviderRef: srv,
		Attrs: map[string]any{"version": version, "container": container, "service": c.service}, ObservedState: map[string]any{"reachable": true}})
	rel := func(a, b string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: a, DstRef: b, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
	}
	if rows, err := d.QueryContext(ctx, `SELECT name, open_mode FROM v$pdbs`); err == nil {
		for rows.Next() {
			var n, mode string
			if rows.Scan(&n, &mode) == nil && n != container {
				ref := "oracle://" + c.addr() + "/pdb/" + n
				o.Entities = append(o.Entities, provider.EntityObservation{Type: "oracle.pdb", Name: n, ProviderRef: ref, ObservedState: map[string]any{"open_mode": mode}})
				rel(srv, ref)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, classify(err)
		}
	} else {
		o.NotRead("pluggable databases not readable with this user", provider.Scope{Type: "oracle.pdb"})
	}
	rows, err := d.QueryContext(ctx, `SELECT t.tablespace_name, t.status, t.contents, NVL((SELECT SUM(bytes) FROM dba_data_files f WHERE f.tablespace_name=t.tablespace_name),0)
		FROM dba_tablespaces t ORDER BY 1`)
	if err != nil {
		return nil, classify(err)
	}
	for rows.Next() {
		var n, st, contents string
		var size int64
		if err := rows.Scan(&n, &st, &contents, &size); err != nil {
			rows.Close()
			return nil, err
		}
		ref := srv + "/tablespace/" + n
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "oracle.tablespace", Name: n, ProviderRef: ref,
			Attrs: map[string]any{"contents": contents}, ObservedState: map[string]any{"status": st, "size_bytes": size}})
		rel(srv, ref)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, classify(err)
	}
	rows, err = d.QueryContext(ctx, `SELECT username, account_status, default_tablespace, authentication_type, created FROM dba_users WHERE oracle_maintained='N' ORDER BY 1`)
	if err != nil {
		return nil, classify(err)
	}
	for rows.Next() {
		var n, st, ts, auth string
		var created time.Time
		if err := rows.Scan(&n, &st, &ts, &auth, &created); err != nil {
			rows.Close()
			return nil, err
		}
		ref := srv + "/schema/" + n
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "oracle.schema", Name: n, ProviderRef: ref,
			Attrs: map[string]any{"default_tablespace": ts, "authentication": auth, "created": created.UTC()}, ObservedState: map[string]any{"account_status": st}})
		rel(srv, ref)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, classify(err)
	}
	rows, err = d.QueryContext(ctx, `SELECT t.owner, t.table_name, NVL(t.num_rows,-1), NVL(t.tablespace_name,'') FROM dba_tables t JOIN dba_users u ON u.username=t.owner
		WHERE u.oracle_maintained='N' AND t.nested='NO' AND t.secondary='N' ORDER BY 1,2 FETCH FIRST 5001 ROWS ONLY`)
	if err != nil {
		o.NotRead("tables not readable with this user", provider.Scope{Type: "oracle.table"})
		return o, nil
	}
	n := 0
	for rows.Next() {
		var owner, name, ts string
		var nr int64
		if err := rows.Scan(&owner, &name, &nr, &ts); err != nil {
			rows.Close()
			return nil, err
		}
		if n++; n > 5000 {
			o.NotRead("tables discovered for the first 5000 only", provider.Scope{Type: "oracle.table"})
			break
		}
		state := map[string]any{}
		if nr >= 0 {
			state["rows_estimate"] = nr // optimizer statistics, not a count
		}
		ref := srv + "/schema/" + owner + "/" + name
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "oracle.table", Name: owner + "." + name, ProviderRef: ref,
			Attrs: map[string]any{"schema": owner, "tablespace": ts}, ObservedState: state})
		rel(srv+"/schema/"+owner, ref)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, classify(err)
	}
	return o, nil
}

type params struct {
	schema, ts string
	quotaMB    int
}

func parse(r provider.ChangeRequest) (params, error) {
	p := params{schema: strings.ToUpper(provider.StringParam(r.Params, "schema")), ts: strings.ToUpper(provider.StringParam(r.Params, "tablespace")), quotaMB: provider.IntParam(r.Params, "quota_mb", 100)}
	if !identRe.MatchString(p.schema) || reserved[p.schema] || strings.HasPrefix(p.schema, "SYS") || strings.HasPrefix(p.schema, "C##") {
		return p, provider.Business("schema must be an unquoted identifier and not a system or common user")
	}
	if p.ts == "" {
		p.ts = "USERS"
	}
	if !identRe.MatchString(p.ts) {
		return p, provider.Business("tablespace must be an unquoted identifier")
	}
	if p.quotaMB < -1 || p.quotaMB > 10_000_000 {
		return p, provider.Business("quota_mb must be -1 (unlimited), 0 or a size in MiB")
	}
	return p, nil
}

type schemaState struct {
	exists, maintained bool
	ts                 string
	objects, sessions  int
	quotaMB            int // -1 unlimited, 0 none
	usedBytes          int64
	tsExists           bool
}

func state(ctx context.Context, d *sql.DB, ps params) (schemaState, error) {
	var s schemaState
	var n int
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM dba_tablespaces WHERE tablespace_name=:1`, ps.ts).Scan(&n); err != nil {
		return s, classify(err)
	}
	s.tsExists = n == 1
	var maintained string
	err := d.QueryRowContext(ctx, `SELECT default_tablespace, oracle_maintained FROM dba_users WHERE username=:1`, ps.schema).Scan(&s.ts, &maintained)
	if errors.Is(err, sql.ErrNoRows) {
		return s, nil
	}
	if err != nil {
		return s, classify(err)
	}
	s.exists, s.maintained = true, maintained == "Y"
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM dba_objects WHERE owner=:1`, ps.schema).Scan(&s.objects); err != nil {
		return s, classify(err)
	}
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM v$session WHERE username=:1`, ps.schema).Scan(&s.sessions); err != nil {
		return s, classify(err)
	}
	var maxBytes int64
	err = d.QueryRowContext(ctx, `SELECT max_bytes, bytes FROM dba_ts_quotas WHERE username=:1 AND tablespace_name=:2`, ps.schema, ps.ts).Scan(&maxBytes, &s.usedBytes)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		s.quotaMB = 0
	case err != nil:
		return s, classify(err)
	case maxBytes < 0:
		s.quotaMB = -1
	default:
		s.quotaMB = int(maxBytes / (1 << 20))
	}
	return s, nil
}

func quotaClause(ps params) string {
	switch ps.quotaMB {
	case -1:
		return "QUOTA UNLIMITED ON " + ps.ts
	default:
		return fmt.Sprintf("QUOTA %dM ON %s", ps.quotaMB, ps.ts)
	}
}

func statements(op string, ps params, force bool) []string {
	switch op {
	case "oracle.create_schema":
		return []string{fmt.Sprintf("CREATE USER %s NO AUTHENTICATION DEFAULT TABLESPACE %s %s", ps.schema, ps.ts, quotaClause(ps))}
	case "oracle.set_quota":
		return []string{fmt.Sprintf("ALTER USER %s %s", ps.schema, quotaClause(ps))}
	case "oracle.drop_schema":
		if force {
			return []string{"DROP USER " + ps.schema + " CASCADE"}
		}
		return []string{"DROP USER " + ps.schema}
	}
	return nil
}

func (c config) ref(schema string) string {
	return "oracle://" + c.addr() + "/" + c.service + "/schema/" + schema
}

// Plan reads the current state and states the exact statements.
func (p *Provider) Plan(ctx context.Context, conn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	ps, err := parse(r)
	if err != nil {
		return nil, err
	}
	d, c, err := open(ctx, conn)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	st, err := state(ctx, d, ps)
	if err != nil {
		return nil, err
	}
	if st.maintained {
		return nil, provider.Business("schema %s is maintained by Oracle and is never changed", ps.schema)
	}
	ref := c.ref(ps.schema)
	pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"exists": st.exists, "objects": st.objects, "sessions": st.sessions,
		"previous_quota_mb": st.quotaMB, "used_bytes": st.usedBytes}}
	noop := func(detail string) (*provider.Plan, error) {
		pl.Noop = true
		pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "oracle.schema", ProviderRef: ref, Detail: detail}}
		return pl, nil
	}
	if r.Operation != "oracle.drop_schema" && !st.tsExists {
		return nil, provider.WithCode(provider.Business("tablespace %s does not exist", ps.ts), provider.CodeNotFound)
	}
	switch r.Operation {
	case "oracle.create_schema":
		if st.exists {
			if st.ts != ps.ts {
				pl.Warnings = append(pl.Warnings, "the schema exists with default tablespace "+st.ts+"; it is not altered")
			}
			return noop("exists")
		}
		pl.Changes = []provider.PlannedChange{{Action: "create", Type: "oracle.schema", ProviderRef: ref, Detail: "schema-only on " + ps.ts}}
	case "oracle.set_quota":
		if !st.exists {
			return nil, provider.WithCode(provider.Business("schema %s does not exist", ps.schema), provider.CodeNotFound)
		}
		if st.quotaMB == ps.quotaMB {
			return noop(fmt.Sprintf("quota already %d MiB", ps.quotaMB))
		}
		pl.Changes = []provider.PlannedChange{{Action: "update", Type: "oracle.schema", ProviderRef: ref, Detail: fmt.Sprintf("quota %d -> %d MiB on %s", st.quotaMB, ps.quotaMB, ps.ts)}}
		if ps.quotaMB >= 0 && int64(ps.quotaMB)<<20 < st.usedBytes {
			pl.Warnings = append(pl.Warnings, fmt.Sprintf("the schema already uses %d bytes on %s; new extents will fail until space is freed", st.usedBytes, ps.ts))
		}
	case "oracle.drop_schema":
		if !st.exists {
			return noop("already absent")
		}
		force := provider.BoolParam(r.Params, "force", false)
		if st.sessions > 0 {
			return nil, provider.Business("schema %s has %d open sessions; end them first", ps.schema, st.sessions)
		}
		if st.objects > 0 && !force {
			return nil, provider.Business("schema %s owns %d objects; set force to drop it with CASCADE", ps.schema, st.objects)
		}
		pl.Changes = []provider.PlannedChange{{Action: "delete", Type: "oracle.schema", ProviderRef: ref, Detail: fmt.Sprintf("%d objects", st.objects)}}
		if st.objects > 0 {
			pl.Warnings = append(pl.Warnings, fmt.Sprintf("%d objects and their data will be deleted", st.objects))
		}
		pl.Statements = statements(r.Operation, ps, force)
		return pl, nil
	default:
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	pl.Statements = statements(r.Operation, ps, false)
	return pl, nil
}

// Apply re-checks the guards and runs the statements.
func (p *Provider) Apply(ctx context.Context, conn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	ps, err := parse(r)
	if err != nil {
		return nil, err
	}
	d, _, err := open(ctx, conn)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	st, err := state(ctx, d, ps)
	if err != nil {
		return nil, err
	}
	if st.maintained {
		return nil, provider.Business("schema %s is maintained by Oracle", ps.schema)
	}
	force := provider.BoolParam(r.Params, "force", false)
	switch r.Operation {
	case "oracle.create_schema":
		if st.exists {
			return &provider.ApplyResult{Applied: false, Output: []string{"schema already exists"}}, nil
		}
	case "oracle.drop_schema":
		if !st.exists {
			return &provider.ApplyResult{Applied: false, Output: []string{"schema already absent"}}, nil
		}
		if st.sessions > 0 || (st.objects > 0 && !force) {
			return nil, provider.Business("schema %s now has %d objects and %d sessions; refusing", ps.schema, st.objects, st.sessions)
		}
	case "oracle.set_quota":
		if !st.exists {
			return nil, provider.WithCode(provider.Business("schema %s does not exist", ps.schema), provider.CodeNotFound)
		}
	default:
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	var out []string
	for _, s := range statements(r.Operation, ps, force) {
		if _, err := d.ExecContext(ctx, s); err != nil {
			return &provider.ApplyResult{Applied: len(out) > 0, Output: out}, classify(err)
		}
		out = append(out, s)
	}
	return &provider.ApplyResult{Applied: true, Output: out}, nil
}

// Verify re-reads the data dictionary.
func (p *Provider) Verify(ctx context.Context, conn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	ps, err := parse(r)
	if err != nil {
		return nil, err
	}
	d, _, err := open(ctx, conn)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	st, err := state(ctx, d, ps)
	if err != nil {
		return nil, err
	}
	var checks []provider.Check
	switch r.Operation {
	case "oracle.create_schema":
		checks = append(checks, provider.Check{Name: "schema exists", Passed: st.exists},
			provider.Check{Name: "default tablespace is " + ps.ts, Passed: st.ts == ps.ts, Detail: "dba_users: " + st.ts},
			provider.Check{Name: fmt.Sprintf("quota is %d MiB", ps.quotaMB), Passed: st.quotaMB == ps.quotaMB, Detail: fmt.Sprintf("dba_ts_quotas: %d", st.quotaMB)})
	case "oracle.set_quota":
		checks = append(checks, provider.Check{Name: fmt.Sprintf("quota is %d MiB", ps.quotaMB), Passed: st.exists && st.quotaMB == ps.quotaMB, Detail: fmt.Sprintf("dba_ts_quotas: %d", st.quotaMB)})
	case "oracle.drop_schema":
		checks = append(checks, provider.Check{Name: "schema is gone", Passed: !st.exists})
	}
	out := provider.Verified
	for _, c := range checks {
		if !c.Passed {
			out = provider.VerifyFailed
		}
	}
	return &provider.VerifyResult{Outcome: out, Checks: checks}, nil
}
