// Package mysql is the first-party MySQL / MariaDB provider: discovery of the server,
// databases, tables and accounts from information_schema, and narrowly-scoped database
// creation and removal with independent verification.
package mysql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	drv "github.com/go-sql-driver/mysql"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Name is the provider identifier.
const Name = "mysql"

// maxTables bounds one discovery.
const maxTables = 5000

// Provider implements provider.Provider for MySQL 8 and MariaDB.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var (
	identRe   = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,63}$`)
	charsetRe = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)
	system    = map[string]bool{"mysql": true, "information_schema": true, "performance_schema": true, "sys": true}
)

type config struct {
	addr, user, tls string
}

func parseConfig(m map[string]any) (config, error) {
	c := config{user: provider.StringParam(m, "user"), tls: provider.StringParam(m, "tls")}
	h := provider.StringParam(m, "host")
	port := provider.IntParam(m, "port", 3306)
	var errs []error
	if h == "" || strings.ContainsAny(h, "/?#@ ") {
		errs = append(errs, errors.New("host is required"))
	}
	if port <= 0 || port > 65535 {
		errs = append(errs, errors.New("port must be 1-65535"))
	}
	if c.user == "" || strings.ContainsAny(c.user, "/@:") {
		errs = append(errs, errors.New("user is required"))
	}
	if c.tls == "" {
		c.tls = "preferred"
	}
	if c.tls != "true" && c.tls != "false" && c.tls != "preferred" {
		errs = append(errs, errors.New("tls must be true, false or preferred"))
	}
	c.addr = net.JoinHostPort(h, strconv.Itoa(port))
	return c, errors.Join(errs...)
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	db := provider.ParamSpec{Name: "database", Type: "string", Required: true, Description: "Database (schema) name, lowercase identifier"}
	return provider.Capabilities{
		Name: Name, DisplayName: "MySQL / MariaDB", Category: "database", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"MySQL 8.4"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "host", Type: "string", Required: true}, {Name: "port", Type: "int", Default: 3306},
			{Name: "user", Type: "string", Required: true, Description: "A role with SELECT on information_schema is enough for discovery"},
			{Name: "tls", Type: "string", Default: "preferred", Enum: []string{"true", "false", "preferred"}}},
		SecretHint: "The account password, stored as a secret reference.",
		Operations: []provider.OperationSpec{
			{Name: "mysql.create_database", Title: "Create database", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "CREATE DATABASE IF NOT EXISTS with a character set and collation.", Rollback: "mysql.drop_database while it is still empty",
				Undo:   provider.UndoBy("mysql.drop_database", "database"),
				Params: []provider.ParamSpec{db, {Name: "charset", Type: "string", Default: "utf8mb4"}, {Name: "collation", Type: "string", Default: "utf8mb4_0900_ai_ci"}}},
			{Name: "mysql.drop_database", Title: "Drop database", Support: provider.Supported, BaseRisk: "high", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "DROP DATABASE; refused while it holds tables unless force is set.", Rollback: "none: data is only recoverable from a backup",
				Params: []provider.ParamSpec{db, {Name: "force", Type: "bool", Default: false, Description: "Drop even when tables exist"}}},
		},
		Limitations: []string{"Discovery reads information_schema; row counts are estimates.", "Replication topology is not discovered.",
			"Tested against MySQL 8.4; MariaDB is expected to work but is untested.",
			"As a migration source into PostgreSQL: column types are translated, check constraints, expression and prefix indexes, triggers, routines and views are not; MySQL cannot be a migration target."},
		CatalogIDs: []string{"CAP-INT-049", "CAP-MIG-020"},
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
	dc := drv.NewConfig()
	dc.User, dc.Passwd, dc.Net, dc.Addr, dc.TLSConfig = c.user, conn.Secret, "tcp", c.addr, c.tls
	dc.Timeout, dc.ReadTimeout, dc.WriteTimeout = 10*time.Second, 60*time.Second, 60*time.Second
	dc.AllowNativePasswords = true
	dc.DialFunc = netguard.Dialer(10 * time.Second).DialContext
	connector, err := drv.NewConnector(dc)
	if err != nil {
		return nil, c, provider.Permanent("invalid connection settings", err)
	}
	d := sql.OpenDB(connector)
	d.SetMaxOpenConns(2)
	if err := d.PingContext(ctx); err != nil {
		d.Close()
		return nil, c, classify(err)
	}
	return d, c, nil
}

func classify(err error) error {
	var me *drv.MySQLError
	if errors.As(err, &me) {
		switch me.Number {
		case 1045, 1044, 1142, 1227:
			return provider.WithCode(provider.Permanent("access denied", err), provider.CodeAuth)
		case 1049:
			return provider.WithCode(provider.Business("unknown database"), provider.CodeNotFound)
		case 1007, 1050:
			return provider.WithCode(provider.Business("%s", me.Message), provider.CodeConflict)
		}
		return provider.Business("mysql error %d: %s", me.Number, me.Message)
	}
	return provider.WithCode(provider.Transient("mysql unreachable", err), provider.CodeUnavailable)
}

// Health connects and pings.
func (p *Provider) Health(ctx context.Context, conn provider.Connection) error {
	d, _, err := open(ctx, conn)
	if err != nil {
		return err
	}
	return d.Close()
}

// Discover reads the server, databases, tables and accounts.
func (p *Provider) Discover(ctx context.Context, conn provider.Connection) (*provider.Observation, error) {
	d, c, err := open(ctx, conn)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	srv := "mysql://" + c.addr
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"source": "information_schema", "not_inspected": []string{"row data", "replication"}}}
	var version, comment string
	if err := d.QueryRowContext(ctx, `SELECT VERSION(), @@version_comment`).Scan(&version, &comment); err != nil {
		return nil, classify(err)
	}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "mysql.server", Name: c.addr, ProviderRef: srv,
		Attrs: map[string]any{"version": version, "distribution": comment}, ObservedState: map[string]any{"reachable": true}})
	rel := func(a, b, typ string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: a, DstRef: b, Type: typ, Method: provider.MethodObservedConfig, Confidence: 1})
	}
	rows, err := d.QueryContext(ctx, `SELECT s.SCHEMA_NAME, s.DEFAULT_CHARACTER_SET_NAME, s.DEFAULT_COLLATION_NAME,
		COUNT(t.TABLE_NAME), COALESCE(SUM(t.DATA_LENGTH+t.INDEX_LENGTH),0)
		FROM information_schema.SCHEMATA s LEFT JOIN information_schema.TABLES t ON t.TABLE_SCHEMA=s.SCHEMA_NAME
		GROUP BY s.SCHEMA_NAME, s.DEFAULT_CHARACTER_SET_NAME, s.DEFAULT_COLLATION_NAME ORDER BY s.SCHEMA_NAME`)
	if err != nil {
		return nil, classify(err)
	}
	for rows.Next() {
		var name, cs, coll string
		var tables, size int64
		if err := rows.Scan(&name, &cs, &coll, &tables, &size); err != nil {
			rows.Close()
			return nil, err
		}
		if system[name] {
			continue
		}
		ref := srv + "/" + name
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "mysql.database", Name: name, ProviderRef: ref,
			Attrs: map[string]any{"charset": cs, "collation": coll}, ObservedState: map[string]any{"tables": tables, "size_bytes": size}})
		rel(srv, ref, "contains")
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, classify(err)
	}
	rows, err = d.QueryContext(ctx, `SELECT TABLE_SCHEMA, TABLE_NAME, COALESCE(ENGINE,''), TABLE_TYPE, COALESCE(TABLE_ROWS,0)
		FROM information_schema.TABLES WHERE TABLE_SCHEMA NOT IN ('mysql','information_schema','performance_schema','sys') ORDER BY TABLE_SCHEMA, TABLE_NAME LIMIT 5001`)
	if err != nil {
		return nil, classify(err)
	}
	for n := 1; rows.Next(); n++ {
		if n > maxTables {
			o.NotRead(fmt.Sprintf("tables discovered for the first %d only", maxTables), provider.Scope{Type: "mysql.table"}, provider.Scope{Type: "mysql.view"})
			break
		}
		var sch, name, engine, typ string
		var est int64
		if err := rows.Scan(&sch, &name, &engine, &typ, &est); err != nil {
			rows.Close()
			return nil, err
		}
		t := "mysql.table"
		if typ == "VIEW" {
			t = "mysql.view"
		}
		ref := srv + "/" + sch + "/" + name
		o.Entities = append(o.Entities, provider.EntityObservation{Type: t, Name: sch + "." + name, ProviderRef: ref,
			Attrs: map[string]any{"schema": sch, "engine": engine}, ObservedState: map[string]any{"rows_estimate": est}})
		rel(srv+"/"+sch, ref, "contains")
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, classify(err)
	}
	// Accounts, without authentication strings.
	if rows, err := d.QueryContext(ctx, `SELECT User, Host, account_locked FROM mysql.user`); err == nil {
		for rows.Next() {
			var u, h, locked string
			if rows.Scan(&u, &h, &locked) == nil {
				ref := srv + "/account/" + u + "@" + h
				o.Entities = append(o.Entities, provider.EntityObservation{Type: "mysql.account", Name: u + "@" + h, ProviderRef: ref,
					Attrs: map[string]any{"host": h}, ObservedState: map[string]any{"locked": locked == "Y"}})
				rel(srv, ref, "contains")
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, classify(err)
		}
	} else {
		o.NotRead("accounts not readable with this login", provider.Scope{Type: "mysql.account"})
	}
	return o, nil
}

type params struct{ db, charset, collation string }

func parse(r provider.ChangeRequest) (params, error) {
	p := params{db: provider.StringParam(r.Params, "database"), charset: provider.StringParam(r.Params, "charset"), collation: provider.StringParam(r.Params, "collation")}
	if !identRe.MatchString(p.db) || system[p.db] {
		return p, provider.Business("database must be a lowercase identifier and not a system schema")
	}
	if p.charset == "" {
		p.charset = "utf8mb4"
	}
	if p.collation == "" {
		p.collation = "utf8mb4_0900_ai_ci"
	}
	if !charsetRe.MatchString(p.charset) || !charsetRe.MatchString(p.collation) {
		return p, provider.Business("charset and collation must be simple names")
	}
	return p, nil
}

func state(ctx context.Context, d *sql.DB, db string) (exists bool, cs, coll string, tables int, err error) {
	err = d.QueryRowContext(ctx, `SELECT DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME=?`, db).Scan(&cs, &coll)
	if errors.Is(err, sql.ErrNoRows) {
		return false, "", "", 0, nil
	}
	if err != nil {
		return false, "", "", 0, classify(err)
	}
	err = d.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=?`, db).Scan(&tables)
	return true, cs, coll, tables, err
}

// Plan reads the current state and states the exact statement.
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
	exists, cs, coll, tables, err := state(ctx, d, ps.db)
	if err != nil {
		return nil, err
	}
	ref := "mysql://" + c.addr + "/" + ps.db
	pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"exists": exists, "tables": tables}}
	switch r.Operation {
	case "mysql.create_database":
		if exists {
			pl.Noop = true
			pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "mysql.database", ProviderRef: ref}}
			if cs != ps.charset || coll != ps.collation {
				pl.Warnings = append(pl.Warnings, fmt.Sprintf("the database exists with %s/%s; it is not altered", cs, coll))
			}
			return pl, nil
		}
		pl.Statements = []string{fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET %s COLLATE %s", ps.db, ps.charset, ps.collation)}
		pl.Changes = []provider.PlannedChange{{Action: "create", Type: "mysql.database", ProviderRef: ref}}
	case "mysql.drop_database":
		if !exists {
			pl.Noop = true
			pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "mysql.database", ProviderRef: ref, Detail: "already absent"}}
			return pl, nil
		}
		if tables > 0 && !provider.BoolParam(r.Params, "force", false) {
			return nil, provider.Business("database %s holds %d tables; set force to drop it anyway", ps.db, tables)
		}
		pl.Statements = []string{fmt.Sprintf("DROP DATABASE `%s`", ps.db)}
		pl.Changes = []provider.PlannedChange{{Action: "delete", Type: "mysql.database", ProviderRef: ref, Detail: fmt.Sprintf("%d tables", tables)}}
		if tables > 0 {
			pl.Warnings = append(pl.Warnings, fmt.Sprintf("%d tables and their data will be deleted", tables))
		}
	default:
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	return pl, nil
}

// Apply runs the statement.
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
	var stmt string
	switch r.Operation {
	case "mysql.create_database":
		stmt = fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET %s COLLATE %s", ps.db, ps.charset, ps.collation)
	case "mysql.drop_database":
		_, _, _, tables, err := state(ctx, d, ps.db)
		if err != nil {
			return nil, err
		}
		if tables > 0 && !provider.BoolParam(r.Params, "force", false) {
			return nil, provider.Business("database %s now holds %d tables; refusing without force", ps.db, tables)
		}
		stmt = fmt.Sprintf("DROP DATABASE IF EXISTS `%s`", ps.db)
	default:
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	if _, err := d.ExecContext(ctx, stmt); err != nil {
		return nil, classify(err)
	}
	return &provider.ApplyResult{Applied: true, Output: []string{stmt}}, nil
}

// Verify re-reads information_schema.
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
	exists, cs, _, _, err := state(ctx, d, ps.db)
	if err != nil {
		return nil, err
	}
	ok, name, detail := false, "", ""
	switch r.Operation {
	case "mysql.create_database":
		ok, name, detail = exists, "database exists", fmt.Sprintf("information_schema: exists=%v charset=%s", exists, cs)
	case "mysql.drop_database":
		ok, name, detail = !exists, "database is gone", fmt.Sprintf("information_schema: exists=%v", exists)
	}
	out := provider.Verified
	if !ok {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{{Name: name, Passed: ok, Detail: detail}}}, nil
}
