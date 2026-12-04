// Package postgres is the first-party PostgreSQL provider: real discovery of servers, databases,
// schemas, tables, views, extensions and roles with dependency edges, plus a small set of
// narrowly-scoped, parameterised change operations with independent verification.
package postgres

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Name is the provider identifier.
const Name = "postgresql"

// Provider implements provider.Provider for PostgreSQL 13+.
type Provider struct {
	// MaxDatabases bounds discovery fan-out.
	MaxDatabases int
}

// New returns a provider with default bounds.
func New() *Provider { return &Provider{MaxDatabases: 25} }

var identRe = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	dbParam := provider.ParamSpec{Name: "database", Type: "string", Required: true, Description: "Database name"}
	schemaParam := provider.ParamSpec{Name: "schema", Type: "string", Required: true, Description: "Schema name (lowercase identifier)"}
	return provider.Capabilities{
		Name: Name, DisplayName: "PostgreSQL", Category: "database", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"16"},
		Discover:       provider.Supported,
		Config: []provider.ParamSpec{
			{Name: "host", Type: "string", Required: true, Description: "Hostname or IP"},
			{Name: "port", Type: "int", Default: 5432, Description: "TCP port"},
			{Name: "user", Type: "string", Required: true, Description: "Login role (a read-only role is enough for discovery)"},
			{Name: "database", Type: "string", Default: "postgres", Description: "Initial database"},
			{Name: "sslmode", Type: "string", Default: "prefer", Enum: []string{"disable", "allow", "prefer", "require", "verify-ca", "verify-full"}},
			{Name: "discover_all_databases", Type: "bool", Default: true, Description: "Connect to every database the role can access (bounded)"},
		},
		SecretHint: "Password for the login role, stored as a secret reference (local:<name> or env:AETHER_SECRET_*).",
		Operations: []provider.OperationSpec{
			{Name: "postgres.create_schema", Title: "Create schema", Support: provider.Supported, BaseRisk: "low",
				Description: "CREATE SCHEMA IF NOT EXISTS in a database.", Idempotent: true, PlanExact: true,
				Rollback: "postgres.drop_schema while the schema is still empty", Params: []provider.ParamSpec{dbParam, schemaParam}},
			{Name: "postgres.create_index", Title: "Create index", Support: provider.SupportedWithLimits, BaseRisk: "medium",
				Description: "CREATE INDEX CONCURRENTLY IF NOT EXISTS on existing columns.", Idempotent: true, PlanExact: true,
				Rollback: "DROP INDEX CONCURRENTLY (not yet exposed as an operation)",
				Params: []provider.ParamSpec{dbParam, schemaParam,
					{Name: "table", Type: "string", Required: true}, {Name: "columns", Type: "string_list", Required: true},
					{Name: "name", Type: "string", Required: true, Description: "Index name"}},
				Limitations: []string{"B-tree only", "no expressions or partial indexes", "a failed concurrent build leaves an INVALID index that verification reports"}},
			{Name: "postgres.drop_schema", Title: "Drop schema", Support: provider.Supported, BaseRisk: "high", Destructive: true,
				Description: "DROP SCHEMA (RESTRICT by default, CASCADE when explicitly requested).", Idempotent: true, PlanExact: true,
				Rollback: "none: dropped objects and data are only recoverable from a backup",
				Params:   []provider.ParamSpec{dbParam, schemaParam, {Name: "cascade", Type: "bool", Default: false, Description: "Also drop contained objects"}}},
		},
		Limitations: []string{
			"Discovery reads system catalogs only; it does not sample table data.",
			"Row counts are planner estimates (pg_class.reltuples), labeled as estimates.",
			"Logical replication, publications and foreign servers are not yet discovered.",
			"Only PostgreSQL 16 is tested in CI; other versions are unverified.",
		},
		CatalogIDs: []string{"CAP-INT-048", "CAP-DAT-015", "CAP-DAT-002"},
	}
}

type cfg struct {
	host, user, database, sslmode string
	port                          int
	all                           bool
}

func parseConfig(m map[string]any) (cfg, error) {
	c := cfg{host: provider.StringParam(m, "host"), user: provider.StringParam(m, "user"),
		database: provider.StringParam(m, "database"), sslmode: provider.StringParam(m, "sslmode"),
		port: provider.IntParam(m, "port", 5432), all: provider.BoolParam(m, "discover_all_databases", true)}
	if c.database == "" {
		c.database = "postgres"
	}
	if c.sslmode == "" {
		c.sslmode = "prefer"
	}
	var errs []error
	if c.host == "" || strings.ContainsAny(c.host, "/?#@ ") {
		errs = append(errs, errors.New("host is required and must be a hostname or IP"))
	}
	if c.user == "" || strings.ContainsAny(c.user, "/?#@ :") {
		errs = append(errs, errors.New("user is required"))
	}
	if c.port <= 0 || c.port > 65535 {
		errs = append(errs, errors.New("port must be 1-65535"))
	}
	switch c.sslmode {
	case "disable", "allow", "prefer", "require", "verify-ca", "verify-full":
	default:
		errs = append(errs, errors.New("invalid sslmode"))
	}
	return c, errors.Join(errs...)
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := parseConfig(m)
	return err
}

func (c cfg) dsn(secret, database string) string {
	u := url.URL{Scheme: "postgres", User: url.UserPassword(c.user, secret),
		Host: net.JoinHostPort(c.host, strconv.Itoa(c.port)), Path: "/" + database}
	q := url.Values{}
	q.Set("sslmode", c.sslmode)
	q.Set("connect_timeout", "10")
	q.Set("application_name", "aetherion-provider")
	u.RawQuery = q.Encode()
	return u.String()
}

func (p *Provider) connect(ctx context.Context, c provider.Connection, database string) (*pgx.Conn, cfg, error) {
	pc, err := parseConfig(c.Config)
	if err != nil {
		return nil, pc, provider.Permanent("invalid configuration", err)
	}
	if database == "" {
		database = pc.database
	}
	if !validDBName(database) {
		return nil, pc, provider.Permanent("invalid database name", nil)
	}
	conn, err := pgx.Connect(ctx, pc.dsn(c.Secret, database))
	if err != nil {
		return nil, pc, classify("connect", err)
	}
	if _, err := conn.Exec(ctx, "SET statement_timeout = '30s'; SET lock_timeout = '5s'"); err != nil {
		conn.Close(ctx)
		return nil, pc, classify("session setup", err)
	}
	return conn, pc, nil
}

func validDBName(s string) bool { return s != "" && len(s) <= 63 && !strings.ContainsAny(s, "/?#\x00") }

// classify maps PostgreSQL errors to transient/permanent classes.
func classify(op string, err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch {
		case pg.Code == "28P01" || pg.Code == "28000" || strings.HasPrefix(pg.Code, "42"):
			return provider.Permanent(op+" failed ("+pg.Code+")", errors.New(pg.Message))
		case strings.HasPrefix(pg.Code, "08") || pg.Code == "57P01" || pg.Code == "53300" || pg.Code == "55P03" || pg.Code == "40001" || pg.Code == "40P01":
			return provider.Transient(op+" failed ("+pg.Code+")", errors.New(pg.Message))
		}
		return provider.Permanent(op+" failed ("+pg.Code+")", errors.New(pg.Message))
	}
	var ne net.Error
	if errors.As(err, &ne) || errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "connect") {
		return provider.Transient(op+" failed", err)
	}
	return provider.Permanent(op+" failed", err)
}

// Health checks connectivity.
func (p *Provider) Health(ctx context.Context, c provider.Connection) error {
	conn, _, err := p.connect(ctx, c, "")
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	return conn.Ping(ctx)
}

func serverRef(c cfg) string { return fmt.Sprintf("pg://%s:%d", c.host, c.port) }

// Discover inspects the server and (optionally) every accessible database.
func (p *Provider) Discover(ctx context.Context, c provider.Connection) (*provider.Observation, error) {
	conn, pc, err := p.connect(ctx, c, "")
	if err != nil {
		return nil, err
	}
	defer conn.Close(ctx)
	obs := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{}}
	sref := serverRef(pc)

	var version, versionNum string
	var maxConn, activeConn int
	if err := conn.QueryRow(ctx, `SELECT version(), current_setting('server_version_num'), current_setting('max_connections')::int,
		(SELECT count(*) FROM pg_stat_activity)`).Scan(&version, &versionNum, &maxConn, &activeConn); err != nil {
		return nil, classify("read server info", err)
	}
	obs.Entities = append(obs.Entities, provider.EntityObservation{Type: "postgres.server", Name: fmt.Sprintf("%s:%d", pc.host, pc.port),
		ProviderRef: sref, Attrs: map[string]any{"version": version, "version_num": versionNum, "host": pc.host, "port": pc.port},
		ObservedState: map[string]any{"max_connections": maxConn, "active_connections": activeConn, "reachable": true}})

	// Roles (cluster level). Classified "sensitive" because they describe access.
	rows, err := conn.Query(ctx, `SELECT rolname, rolsuper, rolcanlogin, rolcreatedb, rolreplication FROM pg_roles WHERE rolname !~ '^pg_' ORDER BY rolname`)
	if err != nil {
		return nil, classify("list roles", err)
	}
	for rows.Next() {
		var name string
		var super, login, createdb, repl bool
		if err := rows.Scan(&name, &super, &login, &createdb, &repl); err != nil {
			rows.Close()
			return nil, classify("scan roles", err)
		}
		ref := sref + "/role/" + name
		obs.Entities = append(obs.Entities, provider.EntityObservation{Type: "postgres.role", Name: name, ProviderRef: ref, Classification: "sensitive",
			Attrs: map[string]any{"superuser": super, "login": login, "createdb": createdb, "replication": repl}})
		obs.Relationships = append(obs.Relationships, provider.RelationshipObservation{SrcRef: sref, DstRef: ref, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
	}
	rows.Close()

	type dbinfo struct {
		name  string
		size  int64
		owner string
		enc   string
	}
	var dbs []dbinfo
	rows, err = conn.Query(ctx, `SELECT d.datname, pg_database_size(d.oid), pg_get_userbyid(d.datdba), pg_encoding_to_char(d.encoding)
		FROM pg_database d WHERE NOT d.datistemplate AND d.datallowconn AND has_database_privilege(d.oid, 'CONNECT') ORDER BY d.datname`)
	if err != nil {
		return nil, classify("list databases", err)
	}
	for rows.Next() {
		var d dbinfo
		if err := rows.Scan(&d.name, &d.size, &d.owner, &d.enc); err != nil {
			rows.Close()
			return nil, classify("scan databases", err)
		}
		dbs = append(dbs, d)
	}
	rows.Close()

	inspected, skipped := []string{}, []string{}
	for i, d := range dbs {
		dref := sref + "/db/" + d.name
		obs.Entities = append(obs.Entities, provider.EntityObservation{Type: "postgres.database", Name: d.name, ProviderRef: dref,
			Attrs: map[string]any{"owner": d.owner, "encoding": d.enc}, ObservedState: map[string]any{"size_bytes": d.size}})
		obs.Relationships = append(obs.Relationships,
			provider.RelationshipObservation{SrcRef: sref, DstRef: dref, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1},
			provider.RelationshipObservation{SrcRef: dref, DstRef: sref + "/role/" + d.owner, Type: "owned_by", Method: provider.MethodObservedConfig, Confidence: 1})
		if (!pc.all && d.name != pc.database) || i >= p.MaxDatabases {
			skipped = append(skipped, d.name)
			continue
		}
		var dconn *pgx.Conn
		if d.name == pc.database {
			dconn = conn
		} else {
			dconn, _, err = p.connect(ctx, c, d.name)
			if err != nil {
				obs.Warnings = append(obs.Warnings, fmt.Sprintf("database %s not inspected: %v", d.name, err))
				skipped = append(skipped, d.name)
				continue
			}
		}
		err := discoverDatabase(ctx, dconn, dref, sref, obs)
		if dconn != conn {
			dconn.Close(ctx)
		}
		if err != nil {
			return nil, err
		}
		inspected = append(inspected, d.name)
	}
	obs.Coverage["databases_inspected"] = inspected
	obs.Coverage["databases_skipped"] = skipped
	obs.Coverage["not_discovered"] = []string{"functions", "triggers", "publications", "foreign servers", "table data"}
	return obs, nil
}

func discoverDatabase(ctx context.Context, conn *pgx.Conn, dref, sref string, obs *provider.Observation) error {
	const sysFilter = `n.nspname NOT IN ('pg_catalog','information_schema','pg_toast') AND n.nspname NOT LIKE 'pg_temp_%' AND n.nspname NOT LIKE 'pg_toast_temp_%'`
	rows, err := conn.Query(ctx, `SELECT n.nspname, pg_get_userbyid(n.nspowner) FROM pg_namespace n WHERE `+sysFilter+` ORDER BY 1`)
	if err != nil {
		return classify("list schemas", err)
	}
	for rows.Next() {
		var name, owner string
		if err := rows.Scan(&name, &owner); err != nil {
			rows.Close()
			return classify("scan schemas", err)
		}
		ref := dref + "/schema/" + name
		obs.Entities = append(obs.Entities, provider.EntityObservation{Type: "postgres.schema", Name: name, ProviderRef: ref, Attrs: map[string]any{"owner": owner}})
		obs.Relationships = append(obs.Relationships, provider.RelationshipObservation{SrcRef: dref, DstRef: ref, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
	}
	rows.Close()

	rows, err = conn.Query(ctx, `SELECT n.nspname, c.relname, c.relkind::text, c.reltuples::bigint, pg_total_relation_size(c.oid),
		(SELECT count(*) FROM pg_index i WHERE i.indrelid=c.oid), c.relrowsecurity
		FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
		WHERE c.relkind IN ('r','p','v','m') AND `+sysFilter+` ORDER BY 1,2`)
	if err != nil {
		return classify("list relations", err)
	}
	for rows.Next() {
		var schema, name, kind string
		var tuples, size, idx int64
		var rls bool
		if err := rows.Scan(&schema, &name, &kind, &tuples, &size, &idx, &rls); err != nil {
			rows.Close()
			return classify("scan relations", err)
		}
		typ := map[string]string{"r": "postgres.table", "p": "postgres.table", "v": "postgres.view", "m": "postgres.materialized_view"}[kind]
		ref := dref + "/schema/" + schema + "/rel/" + name
		state := map[string]any{"size_bytes": size}
		if kind == "r" || kind == "p" || kind == "m" {
			state["row_estimate"] = map[string]any{"value": max(tuples, 0), "level": "estimate", "source": "pg_class.reltuples"}
			state["index_count"] = idx
		}
		obs.Entities = append(obs.Entities, provider.EntityObservation{Type: typ, Name: schema + "." + name, ProviderRef: ref,
			Attrs: map[string]any{"schema": schema, "partitioned": kind == "p", "row_level_security": rls}, ObservedState: state})
		obs.Relationships = append(obs.Relationships, provider.RelationshipObservation{SrcRef: dref + "/schema/" + schema, DstRef: ref, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
	}
	rows.Close()

	// Foreign keys: referencing table depends_on referenced table.
	rows, err = conn.Query(ctx, `SELECT DISTINCT sn.nspname, s.relname, tn.nspname, t.relname, con.conname
		FROM pg_constraint con
		JOIN pg_class s ON s.oid=con.conrelid JOIN pg_namespace sn ON sn.oid=s.relnamespace
		JOIN pg_class t ON t.oid=con.confrelid JOIN pg_namespace tn ON tn.oid=t.relnamespace
		WHERE con.contype='f'`)
	if err != nil {
		return classify("list foreign keys", err)
	}
	for rows.Next() {
		var ss, sr, ts, tr, cn string
		if err := rows.Scan(&ss, &sr, &ts, &tr, &cn); err != nil {
			rows.Close()
			return classify("scan foreign keys", err)
		}
		obs.Relationships = append(obs.Relationships, provider.RelationshipObservation{
			SrcRef: dref + "/schema/" + ss + "/rel/" + sr, DstRef: dref + "/schema/" + ts + "/rel/" + tr,
			Type: "depends_on", Method: provider.MethodObservedConfig, Confidence: 1})
	}
	rows.Close()

	// Views depend on the relations they read (pg_depend through the rewrite rule).
	rows, err = conn.Query(ctx, `SELECT DISTINCT vn.nspname, v.relname, tn.nspname, t.relname
		FROM pg_depend d
		JOIN pg_rewrite r ON r.oid=d.objid
		JOIN pg_class v ON v.oid=r.ev_class JOIN pg_namespace vn ON vn.oid=v.relnamespace
		JOIN pg_class t ON t.oid=d.refobjid JOIN pg_namespace tn ON tn.oid=t.relnamespace
		WHERE d.classid='pg_rewrite'::regclass AND d.refclassid='pg_class'::regclass AND v.oid<>t.oid
		  AND v.relkind IN ('v','m') AND t.relkind IN ('r','p','v','m')`)
	if err != nil {
		return classify("list view dependencies", err)
	}
	for rows.Next() {
		var vs, vr, ts, tr string
		if err := rows.Scan(&vs, &vr, &ts, &tr); err != nil {
			rows.Close()
			return classify("scan view dependencies", err)
		}
		obs.Relationships = append(obs.Relationships, provider.RelationshipObservation{
			SrcRef: dref + "/schema/" + vs + "/rel/" + vr, DstRef: dref + "/schema/" + ts + "/rel/" + tr,
			Type: "depends_on", Method: provider.MethodObservedConfig, Confidence: 0.95})
	}
	rows.Close()

	rows, err = conn.Query(ctx, `SELECT extname, extversion FROM pg_extension ORDER BY 1`)
	if err != nil {
		return classify("list extensions", err)
	}
	for rows.Next() {
		var n, v string
		if err := rows.Scan(&n, &v); err != nil {
			rows.Close()
			return classify("scan extensions", err)
		}
		ref := dref + "/ext/" + n
		obs.Entities = append(obs.Entities, provider.EntityObservation{Type: "postgres.extension", Name: n, ProviderRef: ref, Attrs: map[string]any{"version": v}})
		obs.Relationships = append(obs.Relationships, provider.RelationshipObservation{SrcRef: dref, DstRef: ref, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
	}
	rows.Close()
	return nil
}

type op struct {
	database, schema, table, name string
	columns                       []string
	cascade                       bool
}

func parseOp(r provider.ChangeRequest) (op, error) {
	o := op{database: provider.StringParam(r.Params, "database"), schema: provider.StringParam(r.Params, "schema"),
		table: provider.StringParam(r.Params, "table"), name: provider.StringParam(r.Params, "name"),
		columns: provider.StringListParam(r.Params, "columns"), cascade: provider.BoolParam(r.Params, "cascade", false)}
	if !validDBName(o.database) {
		return o, provider.Business("parameter database is required")
	}
	if !identRe.MatchString(o.schema) {
		return o, provider.Business("parameter schema must be a lowercase identifier")
	}
	if strings.HasPrefix(o.schema, "pg_") || o.schema == "information_schema" {
		return o, provider.Business("system schemas cannot be changed")
	}
	if r.Operation == "postgres.create_index" {
		if !identRe.MatchString(o.table) || !identRe.MatchString(o.name) || len(o.columns) == 0 || len(o.columns) > 8 {
			return o, provider.Business("create_index needs table, name and 1-8 columns (lowercase identifiers)")
		}
		for _, c := range o.columns {
			if !identRe.MatchString(c) {
				return o, provider.Business("invalid column %q", c)
			}
		}
	}
	return o, nil
}

func qi(parts ...string) string { return pgx.Identifier(parts).Sanitize() }

func (p *Provider) schemaExists(ctx context.Context, conn *pgx.Conn, schema string) (bool, error) {
	var ok bool
	err := conn.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname=$1)`, schema).Scan(&ok)
	return ok, err
}

// Plan performs a read-only dry run against the live catalog.
func (p *Provider) Plan(ctx context.Context, c provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	o, err := parseOp(r)
	if err != nil {
		return nil, err
	}
	conn, pc, err := p.connect(ctx, c, o.database)
	if err != nil {
		return nil, err
	}
	defer conn.Close(ctx)
	dref := serverRef(pc) + "/db/" + o.database
	sref := dref + "/schema/" + o.schema
	exists, err := p.schemaExists(ctx, conn, o.schema)
	if err != nil {
		return nil, classify("inspect schema", err)
	}
	plan := &provider.Plan{Exact: true, Facts: map[string]any{"schema_exists": exists}}
	switch r.Operation {
	case "postgres.create_schema":
		plan.TargetRef = sref
		if exists {
			plan.Noop = true
			plan.Changes = []provider.PlannedChange{{Action: "noop", Type: "postgres.schema", ProviderRef: sref, Detail: "schema already exists"}}
			return plan, nil
		}
		plan.Statements = []string{"CREATE SCHEMA IF NOT EXISTS " + qi(o.schema)}
		plan.Changes = []provider.PlannedChange{{Action: "create", Type: "postgres.schema", ProviderRef: sref}}
	case "postgres.drop_schema":
		plan.TargetRef = sref
		if !exists {
			plan.Noop = true
			plan.Changes = []provider.PlannedChange{{Action: "noop", Type: "postgres.schema", ProviderRef: sref, Detail: "schema does not exist"}}
			return plan, nil
		}
		rows, err := conn.Query(ctx, `SELECT c.relname, c.relkind::text, c.reltuples::bigint FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
			WHERE n.nspname=$1 AND c.relkind IN ('r','p','v','m','S','f') ORDER BY 1`, o.schema)
		if err != nil {
			return nil, classify("inspect schema contents", err)
		}
		var objects []string
		var rowsLost int64
		for rows.Next() {
			var n, k string
			var t int64
			if err := rows.Scan(&n, &k, &t); err != nil {
				rows.Close()
				return nil, classify("scan contents", err)
			}
			objects = append(objects, n)
			if t > 0 {
				rowsLost += t
			}
			plan.Changes = append(plan.Changes, provider.PlannedChange{Action: "delete", Type: "postgres.relation", ProviderRef: sref + "/rel/" + n, Detail: "relkind " + k})
		}
		rows.Close()
		plan.Facts["contained_objects"] = len(objects)
		plan.Facts["estimated_rows_lost"] = map[string]any{"value": rowsLost, "level": "estimate", "source": "pg_class.reltuples"}
		stmt := "DROP SCHEMA " + qi(o.schema)
		if o.cascade {
			stmt += " CASCADE"
		} else {
			stmt += " RESTRICT"
			if len(objects) > 0 {
				plan.Warnings = append(plan.Warnings, fmt.Sprintf("schema contains %d objects; RESTRICT will fail. Use cascade=true to drop them (data loss).", len(objects)))
			}
		}
		plan.Statements = []string{stmt}
		plan.Changes = append([]provider.PlannedChange{{Action: "delete", Type: "postgres.schema", ProviderRef: sref}}, plan.Changes...)
	case "postgres.create_index":
		tref := sref + "/rel/" + o.table
		plan.TargetRef = tref
		var tableOK bool
		if err := conn.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relname=$2 AND c.relkind IN ('r','p','m'))`, o.schema, o.table).Scan(&tableOK); err != nil {
			return nil, classify("inspect table", err)
		}
		if !tableOK {
			return nil, provider.Business("table %s.%s does not exist", o.schema, o.table)
		}
		var missing []string
		for _, col := range o.columns {
			var ok bool
			if err := conn.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema=$1 AND table_name=$2 AND column_name=$3)`, o.schema, o.table, col).Scan(&ok); err != nil {
				return nil, classify("inspect columns", err)
			}
			if !ok {
				missing = append(missing, col)
			}
		}
		if len(missing) > 0 {
			return nil, provider.Business("columns not found: %s", strings.Join(missing, ", "))
		}
		var idxExists bool
		_ = conn.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relname=$2 AND c.relkind='i')`, o.schema, o.name).Scan(&idxExists)
		if idxExists {
			plan.Noop = true
			plan.Changes = []provider.PlannedChange{{Action: "noop", Type: "postgres.index", ProviderRef: tref + "/idx/" + o.name, Detail: "index already exists"}}
			return plan, nil
		}
		cols := make([]string, len(o.columns))
		for i, col := range o.columns {
			cols[i] = qi(col)
		}
		plan.Statements = []string{fmt.Sprintf("CREATE INDEX CONCURRENTLY IF NOT EXISTS %s ON %s (%s)", qi(o.name), qi(o.schema, o.table), strings.Join(cols, ", "))}
		plan.Changes = []provider.PlannedChange{{Action: "create", Type: "postgres.index", ProviderRef: tref + "/idx/" + o.name}}
		plan.Warnings = append(plan.Warnings, "CONCURRENTLY avoids blocking writes but takes longer and cannot run inside a transaction")
	default:
		return nil, provider.Permanent("unsupported operation "+r.Operation, nil)
	}
	return plan, nil
}

// Apply executes the operation. Statements are rebuilt from validated parameters, never taken
// from the stored plan text, so a tampered plan cannot inject SQL.
func (p *Provider) Apply(ctx context.Context, c provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	plan, err := p.Plan(ctx, c, r)
	if err != nil {
		return nil, err
	}
	if plan.Noop {
		return &provider.ApplyResult{Applied: false, Output: []string{"no-op: target already in desired state"}}, nil
	}
	o, _ := parseOp(r)
	conn, _, err := p.connect(ctx, c, o.database)
	if err != nil {
		return nil, err
	}
	defer conn.Close(ctx)
	res := &provider.ApplyResult{Applied: true}
	for _, stmt := range plan.Statements {
		if _, err := conn.Exec(ctx, stmt); err != nil {
			return nil, classify("apply", err)
		}
		res.Output = append(res.Output, "executed: "+stmt)
	}
	return res, nil
}

// Verify re-observes the target independently of Apply's response.
func (p *Provider) Verify(ctx context.Context, c provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	o, err := parseOp(r)
	if err != nil {
		return nil, err
	}
	conn, _, err := p.connect(ctx, c, o.database)
	if err != nil {
		return &provider.VerifyResult{Outcome: provider.Inconclusive, Checks: []provider.Check{{Name: "connect", Passed: false, Detail: err.Error()}}}, nil
	}
	defer conn.Close(ctx)
	exists, err := p.schemaExists(ctx, conn, o.schema)
	if err != nil {
		return &provider.VerifyResult{Outcome: provider.Inconclusive, Checks: []provider.Check{{Name: "inspect schema", Detail: err.Error()}}}, nil
	}
	v := &provider.VerifyResult{}
	switch r.Operation {
	case "postgres.create_schema":
		v.Checks = append(v.Checks, provider.Check{Name: "schema exists in pg_namespace", Passed: exists, Detail: o.schema})
	case "postgres.drop_schema":
		v.Checks = append(v.Checks, provider.Check{Name: "schema absent from pg_namespace", Passed: !exists, Detail: o.schema})
	case "postgres.create_index":
		var valid, ready, found bool
		err := conn.QueryRow(ctx, `SELECT i.indisvalid, i.indisready FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid
			JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relname=$2`, o.schema, o.name).Scan(&valid, &ready)
		found = err == nil
		v.Checks = append(v.Checks,
			provider.Check{Name: "index exists", Passed: found, Detail: o.schema + "." + o.name},
			provider.Check{Name: "index is valid (pg_index.indisvalid)", Passed: found && valid},
			provider.Check{Name: "index is ready (pg_index.indisready)", Passed: found && ready})
	default:
		return nil, provider.Permanent("unsupported operation", nil)
	}
	v.Outcome = provider.Verified
	for _, ch := range v.Checks {
		if !ch.Passed {
			v.Outcome = provider.VerifyFailed
		}
	}
	return v, nil
}
