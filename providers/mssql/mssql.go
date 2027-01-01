// Package mssql is the first-party Microsoft SQL Server provider: discovery of the server,
// databases (state, recovery model, size), tables and logins from the system catalog, and
// narrowly-scoped database creation, recovery-model changes and removal, each verified.
package mssql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	mssqldb "github.com/microsoft/go-mssqldb"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Name is the provider identifier.
const Name = "mssql"

// Provider implements provider.Provider for SQL Server.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var (
	identRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	system  = map[string]bool{"master": true, "model": true, "msdb": true, "tempdb": true}
)

type config struct {
	addr, user, encrypt string
	trust               bool
}

func parseConfig(m map[string]any) (config, error) {
	c := config{user: provider.StringParam(m, "user"), encrypt: provider.StringParam(m, "encrypt"), trust: provider.BoolParam(m, "trust_server_certificate", false)}
	h := provider.StringParam(m, "host")
	port := provider.IntParam(m, "port", 1433)
	var errs []error
	if h == "" || strings.ContainsAny(h, "/?#@ ;") {
		errs = append(errs, errors.New("host is required"))
	}
	if port <= 0 || port > 65535 {
		errs = append(errs, errors.New("port must be 1-65535"))
	}
	if c.user == "" || strings.ContainsAny(c.user, ";@") {
		errs = append(errs, errors.New("user is required"))
	}
	if c.encrypt == "" {
		c.encrypt = "true"
	}
	if c.encrypt != "true" && c.encrypt != "strict" && c.encrypt != "disable" {
		errs = append(errs, errors.New("encrypt must be true, strict or disable"))
	}
	c.addr = net.JoinHostPort(h, strconv.Itoa(port))
	return c, errors.Join(errs...)
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	db := provider.ParamSpec{Name: "database", Type: "string", Required: true, Description: "Database name (letters, digits, underscore)"}
	rm := provider.ParamSpec{Name: "recovery_model", Type: "string", Default: "FULL", Enum: []string{"FULL", "SIMPLE", "BULK_LOGGED"}}
	return provider.Capabilities{
		Name: Name, DisplayName: "Microsoft SQL Server", Category: "database", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"SQL Server 2022 (Developer edition, Linux container)"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "host", Type: "string", Required: true}, {Name: "port", Type: "int", Default: 1433},
			{Name: "user", Type: "string", Required: true, Description: "SQL login; VIEW ANY DEFINITION and VIEW SERVER STATE are enough for discovery"},
			{Name: "encrypt", Type: "string", Default: "true", Enum: []string{"true", "strict", "disable"}},
			{Name: "trust_server_certificate", Type: "bool", Default: false, Description: "Accept a self-signed server certificate (test servers only)"}},
		SecretHint: "The login's password, stored as a secret reference.",
		Operations: []provider.OperationSpec{
			{Name: "mssql.create_database", Title: "Create database", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "CREATE DATABASE with a recovery model.", Rollback: "mssql.drop_database while it is still empty",
				Undo: provider.UndoBy("mssql.drop_database", "database"), Params: []provider.ParamSpec{db, rm}},
			{Name: "mssql.set_recovery_model", Title: "Set recovery model", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "ALTER DATABASE ... SET RECOVERY. Leaving FULL breaks the log backup chain; the plan says so.", Rollback: "set the previous model recorded in the plan, then take a full backup",
				Undo:   provider.UndoBy("mssql.set_recovery_model", "database", "recovery_model=$fact:previous_recovery_model"),
				Params: []provider.ParamSpec{db, rm}},
			{Name: "mssql.drop_database", Title: "Drop database", Support: provider.Supported, BaseRisk: "high", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "DROP DATABASE; refused while it holds user tables or has sessions unless force is set (force disconnects sessions with SINGLE_USER WITH ROLLBACK IMMEDIATE).",
				Rollback:    "none: data is only recoverable from a backup", Params: []provider.ParamSpec{db, {Name: "force", Type: "bool", Default: false}}},
		},
		Limitations: []string{"Windows authentication and Azure AD logins are not supported; SQL logins only.", "Tables are discovered for at most 50 databases and 5000 tables.",
			"Always On availability groups are listed when present but untested.", "Tested against SQL Server 2022 on Linux; Azure SQL is untested."},
		CatalogIDs: []string{"CAP-INT-051"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := parseConfig(m)
	return err
}

func open(ctx context.Context, conn provider.Connection) (*sql.DB, config, error) {
	c, err := parseConfig(conn.Config)
	if err != nil {
		return nil, c, provider.Permanent("invalid connection configuration", err)
	}
	q := url.Values{"encrypt": {c.encrypt}, "TrustServerCertificate": {strconv.FormatBool(c.trust)}, "dial timeout": {"10"}, "app name": {"aetherion"}}
	u := &url.URL{Scheme: "sqlserver", User: url.UserPassword(c.user, conn.Secret), Host: c.addr, RawQuery: q.Encode()}
	connector, err := mssqldb.NewConnector(u.String())
	if err != nil {
		return nil, c, provider.Permanent("invalid connection settings", err)
	}
	connector.Dialer = netguard.Dialer(10 * time.Second)
	d := sql.OpenDB(connector)
	d.SetMaxOpenConns(2)
	if err := d.PingContext(ctx); err != nil {
		d.Close()
		return nil, c, classify(err)
	}
	return d, c, nil
}

func classify(err error) error {
	var me mssqldb.Error
	if errors.As(err, &me) {
		switch me.Number {
		case 18456, 229, 262, 15247:
			return provider.WithCode(provider.Permanent("access denied", err), provider.CodeAuth)
		case 911, 4060:
			return provider.WithCode(provider.Business("unknown database"), provider.CodeNotFound)
		case 1801:
			return provider.WithCode(provider.Business("%s", me.Message), provider.CodeConflict)
		}
		return provider.Business("sql server error %d: %s", me.Number, me.Message)
	}
	return provider.WithCode(provider.Transient("sql server unreachable", err), provider.CodeUnavailable)
}

// Health connects and pings.
func (p *Provider) Health(ctx context.Context, conn provider.Connection) error {
	d, _, err := open(ctx, conn)
	if err != nil {
		return err
	}
	return d.Close()
}

// Discover reads the server, databases, tables, logins and availability groups.
func (p *Provider) Discover(ctx context.Context, conn provider.Connection) (*provider.Observation, error) {
	d, c, err := open(ctx, conn)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	srv := "mssql://" + c.addr
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"source": "sys catalog views", "not_inspected": []string{"row data"}}}
	var version, edition, level string
	if err := d.QueryRowContext(ctx, `SELECT CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(64)), CAST(SERVERPROPERTY('Edition') AS nvarchar(128)), CAST(SERVERPROPERTY('ProductLevel') AS nvarchar(64))`).Scan(&version, &edition, &level); err != nil {
		return nil, classify(err)
	}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "mssql.server", Name: c.addr, ProviderRef: srv,
		Attrs: map[string]any{"version": version, "edition": edition, "level": level}, ObservedState: map[string]any{"reachable": true}})
	rel := func(a, b string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: a, DstRef: b, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
	}
	rows, err := d.QueryContext(ctx, `SELECT d.name, d.state_desc, d.recovery_model_desc, d.compatibility_level, d.is_read_only,
		COALESCE((SELECT SUM(CAST(size AS bigint))*8*1024 FROM sys.master_files f WHERE f.database_id=d.database_id),0)
		FROM sys.databases d ORDER BY d.name`)
	if err != nil {
		return nil, classify(err)
	}
	var dbs []string
	for rows.Next() {
		var name, st, rm string
		var compat int
		var ro bool
		var size int64
		if err := rows.Scan(&name, &st, &rm, &compat, &ro, &size); err != nil {
			rows.Close()
			return nil, err
		}
		if system[name] {
			continue
		}
		ref := srv + "/" + name
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "mssql.database", Name: name, ProviderRef: ref,
			Attrs: map[string]any{"recovery_model": rm, "compatibility_level": compat}, ObservedState: map[string]any{"state": st, "read_only": ro, "size_bytes": size}})
		rel(srv, ref)
		if st == "ONLINE" && identRe.MatchString(name) {
			dbs = append(dbs, name)
		} else {
			// The database itself was seen, its tables were not.
			o.NotRead(fmt.Sprintf("tables of %s not read: the database is %s or its name needs quoting AETHERION does not do", name, strings.ToLower(st)), provider.Scope{Under: ref + "/"})
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, classify(err)
	}
	tables := 0
	for i, db := range dbs {
		if i >= 50 {
			if i == 50 {
				o.NotRead("tables discovered for the first 50 databases only")
			}
			o.NotRead("", provider.Scope{Under: srv + "/" + db + "/"})
			continue
		}
		rows, err := d.QueryContext(ctx, fmt.Sprintf(`SELECT s.name, t.name, COALESCE(SUM(p.rows),0) FROM [%s].sys.tables t
			JOIN [%s].sys.schemas s ON s.schema_id=t.schema_id
			LEFT JOIN [%s].sys.partitions p ON p.object_id=t.object_id AND p.index_id IN (0,1)
			WHERE t.is_ms_shipped=0 GROUP BY s.name, t.name`, db, db, db))
		if err != nil {
			o.NotRead("tables of "+db+" not readable", provider.Scope{Under: srv + "/" + db + "/"})
			continue
		}
		for rows.Next() && tables < 5000 {
			var sch, name string
			var n int64
			if rows.Scan(&sch, &name, &n) == nil {
				ref := srv + "/" + db + "/" + sch + "." + name
				o.Entities = append(o.Entities, provider.EntityObservation{Type: "mssql.table", Name: db + "." + sch + "." + name, ProviderRef: ref,
					Attrs: map[string]any{"schema": sch, "database": db}, ObservedState: map[string]any{"rows": n}})
				rel(srv+"/"+db, ref)
				tables++
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, classify(err)
		}
	}
	if tables >= 5000 {
		o.NotRead("tables discovered for the first 5000 only", provider.Scope{Type: "mssql.table"})
	}
	if rows, err := d.QueryContext(ctx, `SELECT name, type_desc, is_disabled FROM sys.server_principals WHERE type IN ('S','U','G') AND name NOT LIKE '##%'`); err == nil {
		for rows.Next() {
			var n, typ string
			var dis bool
			if rows.Scan(&n, &typ, &dis) == nil {
				ref := srv + "/login/" + n
				o.Entities = append(o.Entities, provider.EntityObservation{Type: "mssql.login", Name: n, ProviderRef: ref, Attrs: map[string]any{"type": typ}, ObservedState: map[string]any{"disabled": dis}})
				rel(srv, ref)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, classify(err)
		}
	} else {
		o.NotRead("logins not readable with this login", provider.Scope{Type: "mssql.login"})
	}
	if rows, err := d.QueryContext(ctx, `SELECT name FROM sys.availability_groups`); err == nil {
		for rows.Next() {
			var n string
			if rows.Scan(&n) == nil {
				ref := srv + "/ag/" + n
				o.Entities = append(o.Entities, provider.EntityObservation{Type: "mssql.availability_group", Name: n, ProviderRef: ref})
				rel(srv, ref)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, classify(err)
		}
	} else {
		o.NotRead("availability groups not readable with this login", provider.Scope{Type: "mssql.availability_group"})
	}
	return o, nil
}

type params struct{ db, model string }

func parse(r provider.ChangeRequest) (params, error) {
	p := params{db: provider.StringParam(r.Params, "database"), model: strings.ToUpper(provider.StringParam(r.Params, "recovery_model"))}
	if !identRe.MatchString(p.db) || system[strings.ToLower(p.db)] {
		return p, provider.Business("database must be an identifier and not a system database")
	}
	if p.model == "" {
		p.model = "FULL"
	}
	if p.model != "FULL" && p.model != "SIMPLE" && p.model != "BULK_LOGGED" {
		return p, provider.Business("recovery_model must be FULL, SIMPLE or BULK_LOGGED")
	}
	return p, nil
}

type dbState struct {
	exists          bool
	model           string
	tables, session int
}

func state(ctx context.Context, d *sql.DB, db string) (dbState, error) {
	var s dbState
	err := d.QueryRowContext(ctx, `SELECT recovery_model_desc FROM sys.databases WHERE name=@p1`, db).Scan(&s.model)
	if errors.Is(err, sql.ErrNoRows) {
		return s, nil
	}
	if err != nil {
		return s, classify(err)
	}
	s.exists = true
	if err := d.QueryRowContext(ctx, fmt.Sprintf(`SELECT COUNT(*) FROM [%s].sys.tables WHERE is_ms_shipped=0`, db)).Scan(&s.tables); err != nil {
		return s, classify(err)
	}
	err = d.QueryRowContext(ctx, `SELECT COUNT(*) FROM sys.dm_exec_sessions WHERE database_id=DB_ID(@p1) AND session_id<>@@SPID`, db).Scan(&s.session)
	return s, err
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
	st, err := state(ctx, d, ps.db)
	if err != nil {
		return nil, err
	}
	ref := "mssql://" + c.addr + "/" + ps.db
	pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"exists": st.exists, "tables": st.tables, "sessions": st.session, "previous_recovery_model": st.model}}
	noop := func(detail string) (*provider.Plan, error) {
		pl.Noop = true
		pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "mssql.database", ProviderRef: ref, Detail: detail}}
		return pl, nil
	}
	switch r.Operation {
	case "mssql.create_database":
		if st.exists {
			if st.model != ps.model {
				pl.Warnings = append(pl.Warnings, "the database exists with recovery model "+st.model+"; it is not altered")
			}
			return noop("exists")
		}
		pl.Statements = statements(r.Operation, ps, false)
		pl.Changes = []provider.PlannedChange{{Action: "create", Type: "mssql.database", ProviderRef: ref, Detail: "recovery " + ps.model}}
	case "mssql.set_recovery_model":
		if !st.exists {
			return nil, provider.WithCode(provider.Business("database %s does not exist", ps.db), provider.CodeNotFound)
		}
		if st.model == ps.model {
			return noop("already " + ps.model)
		}
		pl.Statements = statements(r.Operation, ps, false)
		pl.Changes = []provider.PlannedChange{{Action: "update", Type: "mssql.database", ProviderRef: ref, Detail: st.model + " -> " + ps.model}}
		if st.model == "FULL" {
			pl.Warnings = append(pl.Warnings, "leaving FULL breaks the transaction log backup chain; point-in-time restore is lost until a new full backup")
		}
	case "mssql.drop_database":
		if !st.exists {
			return noop("already absent")
		}
		force := provider.BoolParam(r.Params, "force", false)
		if (st.tables > 0 || st.session > 0) && !force {
			return nil, provider.Business("database %s holds %d user tables and %d sessions; set force to drop it anyway", ps.db, st.tables, st.session)
		}
		pl.Statements = statements(r.Operation, ps, force)
		pl.Changes = []provider.PlannedChange{{Action: "delete", Type: "mssql.database", ProviderRef: ref, Detail: fmt.Sprintf("%d tables", st.tables)}}
		if st.tables > 0 {
			pl.Warnings = append(pl.Warnings, fmt.Sprintf("%d tables and their data will be deleted", st.tables))
		}
		if st.session > 0 {
			pl.Warnings = append(pl.Warnings, fmt.Sprintf("%d sessions will be disconnected and their transactions rolled back", st.session))
		}
	default:
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	return pl, nil
}

func statements(op string, ps params, force bool) []string {
	switch op {
	case "mssql.create_database":
		return []string{fmt.Sprintf("CREATE DATABASE [%s]", ps.db), fmt.Sprintf("ALTER DATABASE [%s] SET RECOVERY %s", ps.db, ps.model)}
	case "mssql.set_recovery_model":
		return []string{fmt.Sprintf("ALTER DATABASE [%s] SET RECOVERY %s", ps.db, ps.model)}
	case "mssql.drop_database":
		if force {
			return []string{fmt.Sprintf("ALTER DATABASE [%s] SET SINGLE_USER WITH ROLLBACK IMMEDIATE", ps.db), fmt.Sprintf("DROP DATABASE [%s]", ps.db)}
		}
		return []string{fmt.Sprintf("DROP DATABASE [%s]", ps.db)}
	}
	return nil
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
	st, err := state(ctx, d, ps.db)
	if err != nil {
		return nil, err
	}
	force := provider.BoolParam(r.Params, "force", false)
	switch r.Operation {
	case "mssql.create_database":
		if st.exists {
			return &provider.ApplyResult{Applied: false, Output: []string{"database already exists"}}, nil
		}
	case "mssql.drop_database":
		if !st.exists {
			return &provider.ApplyResult{Applied: false, Output: []string{"database already absent"}}, nil
		}
		if (st.tables > 0 || st.session > 0) && !force {
			return nil, provider.Business("database %s now holds %d tables and %d sessions; refusing without force", ps.db, st.tables, st.session)
		}
	case "mssql.set_recovery_model":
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

// Verify re-reads sys.databases.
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
	st, err := state(ctx, d, ps.db)
	if err != nil {
		return nil, err
	}
	var checks []provider.Check
	switch r.Operation {
	case "mssql.create_database", "mssql.set_recovery_model":
		checks = append(checks, provider.Check{Name: "database exists", Passed: st.exists},
			provider.Check{Name: "recovery model is " + ps.model, Passed: st.model == ps.model, Detail: "sys.databases: " + st.model})
	case "mssql.drop_database":
		checks = append(checks, provider.Check{Name: "database is gone", Passed: !st.exists})
	}
	out := provider.Verified
	for _, c := range checks {
		if !c.Passed {
			out = provider.VerifyFailed
		}
	}
	return &provider.VerifyResult{Outcome: out, Checks: checks}, nil
}
