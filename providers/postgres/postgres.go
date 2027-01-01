// Package postgres is the first-party PostgreSQL provider: real discovery of servers, databases,
// schemas, tables, views, extensions and roles with dependency edges, plus a small set of
// narrowly-scoped, parameterised change operations with independent verification.
package postgres

import (
	"context"
	"errors"
	"fmt"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"net"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/aetherion/aetherion/pkg/masking"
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
		Operations: append([]provider.OperationSpec{
			{Name: "postgres.create_schema", Title: "Create schema", Support: provider.Supported, BaseRisk: "low",
				Description: "CREATE SCHEMA IF NOT EXISTS in a database.", Idempotent: true, PlanExact: true,
				Rollback: "postgres.drop_schema while the schema is still empty",
				Undo:     provider.UndoBy("postgres.drop_schema", "database", "schema"), Params: []provider.ParamSpec{dbParam, schemaParam}},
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
			{Name: "postgres.drop_table", Title: "Drop table", Support: provider.Supported, BaseRisk: "high", Destructive: true,
				Description: "DROP TABLE (RESTRICT): fails if other objects depend on it.", Idempotent: true, PlanExact: true,
				Rollback: "none: dropped data is only recoverable from a backup",
				Params:   []provider.ParamSpec{dbParam, schemaParam, {Name: "table", Type: "string", Required: true}}},
			{Name: "postgres.clone_table_masked", Title: "Clone table with masking", Support: provider.SupportedWithLimits, BaseRisk: "low",
				Description: "Creates schema.table from source_schema.table on the same server and copies rows with a masking rule applied to every column (deny by default).",
				Idempotent:  true, PlanExact: true, Rollback: "postgres.drop_schema on the target schema",
				Params: []provider.ParamSpec{dbParam, {Name: "schema", Type: "string", Required: true, Description: "Target schema (must exist)"},
					{Name: "source_schema", Type: "string", Required: true}, {Name: "table", Type: "string", Required: true},
					{Name: "rules", Type: "string_list", Required: true, Description: "column:rule for every column; rules: keep, keep!, null, redact, hash, email, partial, fake_name, zero"},
					{Name: "salt", Type: "string", Default: "", Description: "Salt for hash-based rules (letters, digits, - and _)"}},
				Limitations: []string{"source and target on the same server and database", "constraints, indexes and defaults are not copied",
					"columns whose names look like personal data cannot use keep without the explicit keep! override"}},
		}, append(replicationOps(), vectorOps()...)...),
		Backup: &provider.BackupSupport{Support: provider.Supported, Method: "logical (schema DDL + canonical COPY data)",
			Consistency: provider.ConsistencyApplication, Scope: "one or more schemas of the connection's database",
			Encryption: "AES-256-GCM per tenant, applied by the control plane", Limitations: slices.Clone(BackupLimitations),
			Docs: "docs/datastores/postgresql.md"},
		Limitations: []string{
			"Discovery reads system catalogs only; it does not sample table data.",
			"Row counts are planner estimates (pg_class.reltuples), labeled as estimates.",
			"Logical replication, publications and foreign servers are not yet discovered (coexistence creates and removes its own).",
			"Only PostgreSQL 16 is tested in CI; other versions are unverified.",
		},
		CatalogIDs: []string{"CAP-INT-048", "CAP-DAT-015", "CAP-DAT-002", "CAP-BDR-014", "CAP-AIC-009", "CAP-MIG-018"},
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
	cc, err := pgx.ParseConfig(pc.dsn(c.Secret, database))
	if err != nil {
		return nil, pc, provider.Permanent("invalid connection settings", err)
	}
	cc.DialFunc = netguard.DialContext
	conn, err := pgx.ConnectConfig(ctx, cc)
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

// classify maps PostgreSQL errors onto the normalized provider error model (CAP-PRV-009).
func classify(op string, err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		msg := op + " failed (" + pg.Code + ")"
		inner := errors.New(pg.Message)
		e := &provider.Error{Class: provider.ClassPermanent, Code: provider.CodeInternal, Msg: msg, Err: inner}
		switch {
		case pg.Code == "28P01" || pg.Code == "28000" || pg.Code == "42501":
			e.Code = provider.CodeAuth
		case pg.Code == "53300" || pg.Code == "53400":
			e.Class, e.Code, e.RetryAfter = provider.ClassTransient, provider.CodeRateLimited, 5*time.Second
		case pg.Code == "57014":
			e.Class, e.Code = provider.ClassTransient, provider.CodeTimeout
		case strings.HasPrefix(pg.Code, "08") || pg.Code == "57P01" || pg.Code == "57P03" || pg.Code == "53200":
			e.Class, e.Code = provider.ClassTransient, provider.CodeUnavailable
		case pg.Code == "55P03" || pg.Code == "40001" || pg.Code == "40P01":
			e.Class, e.Code = provider.ClassTransient, provider.CodeConflict
		case pg.Code == "3D000" || pg.Code == "3F000" || pg.Code == "42P01" || pg.Code == "42704":
			e.Code = provider.CodeNotFound
		case strings.HasPrefix(pg.Code, "23") || pg.Code == "42P06" || pg.Code == "42P07" || pg.Code == "2BP01":
			e.Code = provider.CodeConflict
		case strings.HasPrefix(pg.Code, "42") || strings.HasPrefix(pg.Code, "22"):
			e.Code = provider.CodeInvalid
		}
		return e
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return &provider.Error{Class: provider.ClassTransient, Code: provider.CodeTimeout, Msg: op + " timed out", Err: err}
	}
	var ne net.Error
	if errors.As(err, &ne) || strings.Contains(err.Error(), "connect") {
		return &provider.Error{Class: provider.ClassTransient, Code: provider.CodeUnavailable, Msg: op + " failed", Err: err}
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
	if err := rows.Err(); err != nil {
		return nil, classify("list roles", err)
	}

	type dbinfo struct {
		name  string
		size  int64
		owner string
		enc   string
	}
	var dbs []dbinfo
	rows, err = conn.Query(ctx, `SELECT d.datname, coalesce(pg_database_size(d.oid), 0), pg_get_userbyid(d.datdba), pg_encoding_to_char(d.encoding)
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
	if err := rows.Err(); err != nil {
		return nil, classify("list databases", err)
	}

	inspected, skipped := []string{}, []string{}
	others := 0
	for _, d := range dbs {
		dref := sref + "/db/" + d.name
		obs.Entities = append(obs.Entities, provider.EntityObservation{Type: "postgres.database", Name: d.name, ProviderRef: dref,
			Attrs: map[string]any{"owner": d.owner, "encoding": d.enc}, ObservedState: map[string]any{"size_bytes": d.size}})
		obs.Relationships = append(obs.Relationships,
			provider.RelationshipObservation{SrcRef: sref, DstRef: dref, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1},
			provider.RelationshipObservation{SrcRef: dref, DstRef: sref + "/role/" + d.owner, Type: "owned_by", Method: provider.MethodObservedConfig, Confidence: 1})
		// The configured database is always inspected, however many others the server has.
		if d.name != pc.database && (!pc.all || others >= p.MaxDatabases-1) {
			skipped = append(skipped, d.name)
			obs.NotRead("", provider.Scope{Under: dref + "/"})
			continue
		}
		var dconn *pgx.Conn
		if d.name == pc.database {
			dconn = conn
		} else {
			others++
			dconn, _, err = p.connect(ctx, c, d.name)
			if err != nil {
				obs.NotRead(fmt.Sprintf("database %s not inspected: %v", d.name, err), provider.Scope{Under: dref + "/"})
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
	if err := rows.Err(); err != nil {
		return classify("list schemas", err)
	}

	rows, err = conn.Query(ctx, `SELECT n.nspname, c.relname, c.relkind::text, c.reltuples::bigint, coalesce(pg_total_relation_size(c.oid), 0),
		(SELECT count(*) FROM pg_index i WHERE i.indrelid=c.oid), c.relrowsecurity, coalesce(obj_description(c.oid, 'pg_class'), '')
		FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
		WHERE c.relkind IN ('r','p','v','m') AND `+sysFilter+` ORDER BY 1,2`)
	if err != nil {
		return classify("list relations", err)
	}
	for rows.Next() {
		var schema, name, kind, comment string
		var tuples, size, idx int64
		var rls bool
		if err := rows.Scan(&schema, &name, &kind, &tuples, &size, &idx, &rls, &comment); err != nil {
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
		attrs := map[string]any{"schema": schema, "partitioned": kind == "p", "row_level_security": rls}
		if kind == "r" && strings.HasPrefix(comment, vectorTag) {
			// A vector collection: metric and dimensions from its marker comment.
			typ = "postgres.vector_collection"
			for _, f := range strings.Fields(strings.TrimPrefix(comment, vectorTag)) {
				if k, v, ok := strings.Cut(f, "="); ok {
					attrs[k] = v
				}
			}
		}
		obs.Entities = append(obs.Entities, provider.EntityObservation{Type: typ, Name: schema + "." + name, ProviderRef: ref,
			Attrs: attrs, ObservedState: state})
		obs.Relationships = append(obs.Relationships, provider.RelationshipObservation{SrcRef: dref + "/schema/" + schema, DstRef: ref, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return classify("list relations", err)
	}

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
	if err := rows.Err(); err != nil {
		return classify("list foreign keys", err)
	}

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
	if err := rows.Err(); err != nil {
		return classify("list view dependencies", err)
	}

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
	if err := rows.Err(); err != nil {
		return classify("list extensions", err)
	}
	return nil
}

type op struct {
	database, schema, table, name, sourceSchema, salt string
	columns, rules                                    []string
	cascade                                           bool
}

func parseOp(r provider.ChangeRequest) (op, error) {
	o := op{database: provider.StringParam(r.Params, "database"), schema: provider.StringParam(r.Params, "schema"),
		table: provider.StringParam(r.Params, "table"), name: provider.StringParam(r.Params, "name"),
		columns: provider.StringListParam(r.Params, "columns"), cascade: provider.BoolParam(r.Params, "cascade", false),
		sourceSchema: provider.StringParam(r.Params, "source_schema"), rules: provider.StringListParam(r.Params, "rules"), salt: provider.StringParam(r.Params, "salt")}
	if !validDBName(o.database) {
		return o, provider.Business("parameter database is required")
	}
	if !identRe.MatchString(o.schema) {
		return o, provider.Business("parameter schema must be a lowercase identifier")
	}
	if strings.HasPrefix(o.schema, "pg_") || o.schema == "information_schema" {
		return o, provider.Business("system schemas cannot be changed")
	}
	if r.Operation == "postgres.drop_table" && !identRe.MatchString(o.table) {
		return o, provider.Business("drop_table needs a lowercase table name")
	}
	if r.Operation == "postgres.clone_table_masked" {
		if !identRe.MatchString(o.sourceSchema) || !identRe.MatchString(o.table) || len(o.rules) == 0 {
			return o, provider.Business("clone_table_masked needs source_schema, table and rules (lowercase identifiers)")
		}
		if o.sourceSchema == o.schema {
			return o, provider.Business("source and target schema must differ")
		}
		if _, err := masking.ParseRules(o.rules); err != nil {
			return o, provider.Business("%v", err)
		}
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
	if isReplicationOp(r.Operation) {
		return p.planReplication(ctx, c, r)
	}
	if isVectorOp(r.Operation) {
		plan, _, err := p.planVector(ctx, c, r)
		return plan, err
	}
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
		if err := rows.Err(); err != nil {
			return nil, classify("inspect schema contents", err)
		}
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
	case "postgres.drop_table":
		tref := sref + "/rel/" + o.table
		plan.TargetRef = tref
		var est int64
		err := conn.QueryRow(ctx, `SELECT c.reltuples::bigint FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relname=$2 AND c.relkind IN ('r','p')`, o.schema, o.table).Scan(&est)
		if errors.Is(err, pgx.ErrNoRows) {
			plan.Noop = true
			plan.Changes = []provider.PlannedChange{{Action: "noop", Type: "postgres.table", ProviderRef: tref, Detail: "table does not exist"}}
			return plan, nil
		}
		if err != nil {
			return nil, classify("inspect table", err)
		}
		plan.Facts["estimated_rows_lost"] = map[string]any{"value": max(est, 0), "level": "estimate", "source": "pg_class.reltuples"}
		plan.Statements = []string{"DROP TABLE " + qi(o.schema, o.table) + " RESTRICT"}
		plan.Changes = []provider.PlannedChange{{Action: "delete", Type: "postgres.table", ProviderRef: tref}}
	case "postgres.clone_table_masked":
		tref := sref + "/rel/" + o.table
		plan.TargetRef = tref
		if !exists {
			return nil, provider.Business("target schema %s does not exist", o.schema)
		}
		mp, cols, err := maskPlan(ctx, conn, o)
		if err != nil {
			return nil, err
		}
		var targetExists bool
		_ = conn.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relname=$2)`, o.schema, o.table).Scan(&targetExists)
		plan.Facts["masked_columns"] = mp.Masked
		plan.Facts["kept_columns"] = mp.Kept
		plan.Facts["source"] = o.sourceSchema + "." + o.table
		plan.Warnings = append(plan.Warnings, mp.Warnings...)
		if targetExists {
			plan.Noop = true
			plan.Changes = []provider.PlannedChange{{Action: "noop", Type: "postgres.table", ProviderRef: tref, Detail: "masked copy already exists"}}
			return plan, nil
		}
		defs := make([]string, len(cols))
		names := make([]string, len(cols))
		for i, c := range cols {
			defs[i] = qi(c.Name) + " " + c.sqlType
			names[i] = qi(c.Name)
		}
		var est int64
		_ = conn.QueryRow(ctx, `SELECT c.reltuples::bigint FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relname=$2`, o.sourceSchema, o.table).Scan(&est)
		plan.Facts["estimated_rows"] = map[string]any{"value": est, "level": "estimate", "source": "pg_class.reltuples"}
		plan.Statements = []string{
			fmt.Sprintf("CREATE TABLE %s (%s)", qi(o.schema, o.table), strings.Join(defs, ", ")),
			fmt.Sprintf("INSERT INTO %s (%s) SELECT %s FROM %s", qi(o.schema, o.table), strings.Join(names, ", "), strings.Join(mp.Exprs, ", "), qi(o.sourceSchema, o.table)),
		}
		plan.Changes = []provider.PlannedChange{{Action: "create", Type: "postgres.table", ProviderRef: tref,
			Detail: fmt.Sprintf("masked copy of %s.%s: %d masked, %d kept", o.sourceSchema, o.table, len(mp.Masked), len(mp.Kept))}}
	default:
		return nil, provider.Permanent("unsupported operation "+r.Operation, nil)
	}
	return plan, nil
}

type srcCol struct {
	masking.Column
	sqlType string
}

// maskPlan reads the source table's columns and builds the masking expressions.
func maskPlan(ctx context.Context, conn *pgx.Conn, o op) (*masking.Plan, []srcCol, error) {
	rows, err := conn.Query(ctx, `SELECT a.attname, format_type(a.atttypid, a.atttypmod), coalesce(c.data_type, ''), NOT a.attnotnull
		FROM pg_attribute a JOIN pg_class t ON t.oid=a.attrelid JOIN pg_namespace n ON n.oid=t.relnamespace
		LEFT JOIN information_schema.columns c ON c.table_schema=n.nspname AND c.table_name=t.relname AND c.column_name=a.attname
		WHERE n.nspname=$1 AND t.relname=$2 AND t.relkind IN ('r','p') AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum`, o.sourceSchema, o.table)
	if err != nil {
		return nil, nil, classify("inspect source columns", err)
	}
	var cols []srcCol
	for rows.Next() {
		var c srcCol
		if err := rows.Scan(&c.Name, &c.sqlType, &c.DataType, &c.Nullable); err != nil {
			rows.Close()
			return nil, nil, classify("scan source columns", err)
		}
		cols = append(cols, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, classify("inspect source columns", err)
	}
	if len(cols) == 0 {
		return nil, nil, provider.Business("source table %s.%s does not exist or has no columns", o.sourceSchema, o.table)
	}
	rules, _ := masking.ParseRules(o.rules)
	mc := make([]masking.Column, len(cols))
	for i, c := range cols {
		mc[i] = c.Column
	}
	mp, err := masking.Build(mc, rules, o.salt, func(s string) string { return qi(s) })
	if err != nil {
		return nil, nil, provider.Business("masking: %v", err)
	}
	return mp, cols, nil
}

// Apply executes the operation. Statements are rebuilt from validated parameters, never taken
// from the stored plan text, so a tampered plan cannot inject SQL.
func (p *Provider) Apply(ctx context.Context, c provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	if isReplicationOp(r.Operation) {
		return p.applyReplication(ctx, c, r)
	}
	if isVectorOp(r.Operation) {
		return p.applyVector(ctx, c, r)
	}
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
	if isReplicationOp(r.Operation) {
		return p.verifyReplication(ctx, c, r)
	}
	if isVectorOp(r.Operation) {
		return p.verifyVector(ctx, c, r)
	}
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
	case "postgres.clone_table_masked":
		v.Checks = append(v.Checks, verifyMasked(ctx, conn, o)...)
	case "postgres.drop_table":
		var present bool
		_ = conn.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relname=$2)`, o.schema, o.table).Scan(&present)
		v.Checks = append(v.Checks, provider.Check{Name: "table absent from pg_class", Passed: !present, Detail: o.schema + "." + o.table})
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

// verifyMasked independently checks the copy: the table exists, the row count matches the
// source, and no masked value appears unchanged among the source values of its column.
func verifyMasked(ctx context.Context, conn *pgx.Conn, o op) []provider.Check {
	src, dst := qi(o.sourceSchema, o.table), qi(o.schema, o.table)
	var n, m int64
	if err := conn.QueryRow(ctx, "SELECT count(*) FROM "+dst).Scan(&n); err != nil {
		return []provider.Check{{Name: "masked table exists", Passed: false, Detail: err.Error()}}
	}
	checks := []provider.Check{{Name: "masked table exists", Passed: true, Detail: o.schema + "." + o.table}}
	if err := conn.QueryRow(ctx, "SELECT count(*) FROM "+src).Scan(&m); err != nil {
		return append(checks, provider.Check{Name: "row count matches source", Passed: false, Detail: err.Error()})
	}
	checks = append(checks, provider.Check{Name: "row count matches source", Passed: n == m, Detail: fmt.Sprintf("source=%d copy=%d", m, n)})
	rules, _ := masking.ParseRules(o.rules)
	cols := make([]string, 0, len(rules))
	for c := range rules {
		cols = append(cols, c)
	}
	sort.Strings(cols)
	for _, c := range cols {
		rule := rules[c]
		col := qi(c)
		var leaked int64
		var err error
		switch rule {
		case masking.Keep, masking.KeepPII, masking.Zero:
			continue
		case masking.Null:
			err = conn.QueryRow(ctx, fmt.Sprintf("SELECT count(*) FROM %s WHERE %s IS NOT NULL", dst, col)).Scan(&leaked)
		default:
			extra := ""
			if rule == masking.Partial {
				extra = fmt.Sprintf(" AND length(t.%s) > 4", col)
			}
			err = conn.QueryRow(ctx, fmt.Sprintf("SELECT count(*) FROM %s t WHERE t.%s IS NOT NULL%s AND EXISTS (SELECT 1 FROM %s s WHERE s.%s::text = t.%s::text)",
				dst, col, extra, src, col, col)).Scan(&leaked)
		}
		if err != nil {
			checks = append(checks, provider.Check{Name: "column " + c + " masked (" + rule + ")", Passed: false, Detail: err.Error()})
			continue
		}
		checks = append(checks, provider.Check{Name: "column " + c + " masked (" + rule + ")", Passed: leaked == 0, Detail: fmt.Sprintf("%d values match the source", leaked)})
	}
	return checks
}
