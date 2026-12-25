package postgres

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Coexistence by logical replication (CAP-MIG-018): a publication on the source, a
// subscription on the target, and a replication role whose password is generated on the
// worker and only ever written into the target's subscription. Cutover waits until the
// target has confirmed the source's current WAL position, compares row counts, carries
// sequence positions over and removes everything; rollback only removes.

var coexistIdent = regexp.MustCompile(`^[a-z_][a-z0-9_$]{0,62}$`)

const maxCoexistTables = 100

func coexistNames(id string) (pub, role string) {
	h := sha256.Sum256([]byte(id))
	s := hex.EncodeToString(h[:6])
	return "aeth_coexist_" + s, "aeth_repl_" + s
}

type qualTable struct{ schema, name string }

func (t qualTable) String() string { return t.schema + "." + t.name }
func (t qualTable) quoted() string { return pgx.Identifier{t.schema, t.name}.Sanitize() }

func parseTables(in []string) ([]qualTable, error) {
	if len(in) == 0 || len(in) > maxCoexistTables {
		return nil, provider.Business("tables must list 1 to %d tables", maxCoexistTables)
	}
	var out []qualTable
	for _, s := range in {
		sc, n, ok := strings.Cut(strings.ToLower(strings.TrimSpace(s)), ".")
		if !ok || !coexistIdent.MatchString(sc) || !coexistIdent.MatchString(n) {
			return nil, provider.Business("table %q must be schema.table (lower-case identifiers)", s)
		}
		t := qualTable{sc, n}
		if slices.Contains(out, t) {
			return nil, provider.Business("table %s is listed twice", t)
		}
		out = append(out, t)
	}
	return out, nil
}

func (p *Provider) coexistConns(ctx context.Context, src, dst provider.Connection, req provider.CoexistRequest) (*pgx.Conn, *pgx.Conn, cfg, error) {
	s, sc, err := p.connect(ctx, src, req.SourceDatabase)
	if err != nil {
		return nil, nil, sc, err
	}
	d, _, err := p.connect(ctx, dst, req.TargetDatabase)
	if err != nil {
		s.Close(ctx)
		return nil, nil, sc, err
	}
	return s, d, sc, nil
}

func count(ctx context.Context, c *pgx.Conn, t qualTable) (*int64, error) {
	var n int64
	if err := c.QueryRow(ctx, `SELECT count(*) FROM `+t.quoted()).Scan(&n); err != nil {
		return nil, err
	}
	return &n, nil
}

func columns(ctx context.Context, c *pgx.Conn, t qualTable) (map[string]string, error) {
	rows, err := c.Query(ctx, `SELECT a.attname, format_type(a.atttypid, a.atttypmod) FROM pg_attribute a
		WHERE a.attrelid = to_regclass($1) AND a.attnum > 0 AND NOT a.attisdropped AND a.attgenerated = ''`, t.quoted())
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for rows.Next() {
		var n, ty string
		if err := rows.Scan(&n, &ty); err != nil {
			return nil, err
		}
		out[n] = ty
	}
	return out, rows.Err()
}

// tableSequences lists sequences owned by (or defaulting into) the tables.
func tableSequences(ctx context.Context, c *pgx.Conn, ts []qualTable) ([]string, error) {
	var names []string
	for _, t := range ts {
		names = append(names, t.quoted())
	}
	rows, err := c.Query(ctx, `SELECT DISTINCT quote_ident(n.nspname)||'.'||quote_ident(s.relname) FROM pg_depend d
		JOIN pg_class s ON s.oid = d.objid AND s.relkind = 'S' JOIN pg_namespace n ON n.oid = s.relnamespace
		WHERE d.refobjid = ANY (SELECT to_regclass(x)::oid FROM unnest($1::text[]) x) AND d.deptype IN ('a','i') ORDER BY 1`, names)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// CoexistAssess checks that logical replication can keep the target in step safely.
func (p *Provider) CoexistAssess(ctx context.Context, src, dst provider.Connection, req provider.CoexistRequest) (*provider.CoexistAssessment, error) {
	ts, err := parseTables(req.Tables)
	if err != nil {
		return nil, err
	}
	s, d, _, err := p.coexistConns(ctx, src, dst, req)
	if err != nil {
		return nil, err
	}
	defer s.Close(ctx)
	defer d.Close(ctx)
	a := &provider.CoexistAssessment{Blockers: []string{}, Warnings: []string{}, Tables: []provider.CoexistTable{}, Sequences: []string{}}
	block := func(f string, x ...any) { a.Blockers = append(a.Blockers, fmt.Sprintf(f, x...)) }

	var wal string
	var ver, freeSlots int
	var super, createRole, repl bool
	if err := s.QueryRow(ctx, `SELECT current_setting('wal_level'), current_setting('server_version_num')::int,
		current_setting('max_replication_slots')::int - (SELECT count(*) FROM pg_replication_slots),
		r.rolsuper, r.rolcreaterole, r.rolreplication FROM pg_roles r WHERE r.rolname = current_user`).Scan(&wal, &ver, &freeSlots, &super, &createRole, &repl); err != nil {
		return nil, classify("assess source", err)
	}
	if wal != "logical" {
		block("the source has wal_level=%s; logical replication needs wal_level=logical (a restart)", wal)
	}
	if ver < 100000 {
		block("the source is older than PostgreSQL 10")
	}
	if freeSlots < 1 {
		block("the source has no free replication slot (max_replication_slots)")
	}
	if !super && !(createRole && repl) {
		block("the source connection's role must be a superuser, or have CREATEROLE and REPLICATION, to create the replication role")
	}
	var dsuper, canSub bool
	if err := d.QueryRow(ctx, `SELECT r.rolsuper, current_setting('server_version_num')::int >= 160000 AND pg_has_role(current_user, 'pg_create_subscription', 'MEMBER')
		FROM pg_roles r WHERE r.rolname = current_user`).Scan(&dsuper, &canSub); err != nil {
		// pg_create_subscription does not exist before 16.
		if err := d.QueryRow(ctx, `SELECT rolsuper, false FROM pg_roles WHERE rolname = current_user`).Scan(&dsuper, &canSub); err != nil {
			return nil, classify("assess target", err)
		}
	}
	if !dsuper && !canSub {
		block("the target connection's role must be a superuser or a member of pg_create_subscription to create a subscription")
	}
	pub, _ := coexistNames(req.ID)
	var exists bool
	_ = d.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_subscription WHERE subname=$1)`, pub).Scan(&exists)
	for _, t := range ts {
		ct := provider.CoexistTable{Name: t.String()}
		var srcOK bool
		var ident string
		var hasPK bool
		err := s.QueryRow(ctx, `SELECT true, c.relreplident::text, EXISTS (SELECT 1 FROM pg_index i WHERE i.indrelid = c.oid AND i.indisprimary)
			FROM pg_class c WHERE c.oid = to_regclass($1) AND c.relkind IN ('r','p')`, t.quoted()).Scan(&srcOK, &ident, &hasPK)
		if errors.Is(err, pgx.ErrNoRows) || !srcOK {
			block("%s does not exist on the source", t)
			a.Tables = append(a.Tables, ct)
			continue
		} else if err != nil {
			return nil, classify("assess source table", err)
		}
		switch {
		case ident == "f":
			ct.Key = "replica identity full"
			a.Warnings = append(a.Warnings, fmt.Sprintf("%s replicates updates and deletes by full row comparison (replica identity full): slower on large tables", t))
		case hasPK && ident == "d":
			ct.Key = "primary key"
		case ident == "i":
			ct.Key = "replica identity index"
		default:
			block("%s has no primary key or replica identity: its updates and deletes could not be replicated", t)
		}
		sc, err := columns(ctx, s, t)
		if err != nil {
			return nil, classify("assess source columns", err)
		}
		dcols, err := columns(ctx, d, t)
		if err != nil {
			return nil, classify("assess target columns", err)
		}
		if len(dcols) == 0 {
			block("%s does not exist on the target: create the schema there first (logical replication does not copy DDL)", t)
			a.Tables = append(a.Tables, ct)
			continue
		}
		for c, ty := range sc {
			if dty, ok := dcols[c]; !ok {
				block("%s: column %s is missing on the target", t, c)
			} else if dty != ty {
				block("%s: column %s is %s on the source and %s on the target", t, c, ty, dty)
			}
		}
		if ct.SourceRows, err = count(ctx, s, t); err != nil {
			return nil, classify("count source", err)
		}
		if ct.TargetRows, err = count(ctx, d, t); err != nil {
			return nil, classify("count target", err)
		}
		if *ct.TargetRows > 0 && !exists {
			block("%s already has %d rows on the target: the initial copy would duplicate them", t, *ct.TargetRows)
		}
		a.Tables = append(a.Tables, ct)
	}
	if a.Sequences, err = tableSequences(ctx, s, ts); err != nil {
		return nil, classify("assess sequences", err)
	}
	if a.Sequences == nil {
		a.Sequences = []string{}
	}
	if len(a.Sequences) > 0 {
		a.Warnings = append(a.Warnings, "sequences are not replicated continuously; their positions are carried over at cutover")
	}
	a.Warnings = append(a.Warnings, "schema changes (DDL) are not replicated: apply them to the target before the source while both run",
		"the target must not be written to while it follows the source")
	a.Safe = len(a.Blockers) == 0
	return a, nil
}

func sourceAddress(sc cfg, req provider.CoexistRequest) (string, string, error) {
	if req.SourceAddress == "" {
		return sc.host, strconv.Itoa(sc.port), nil
	}
	h, port, err := net.SplitHostPort(req.SourceAddress)
	if err != nil || h == "" || strings.ContainsAny(h, " '\\") {
		return "", "", provider.Business("source_address must be host:port")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", "", provider.Business("source_address must be host:port")
	}
	return h, port, nil
}

func randomPassword() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// CoexistStart creates the replication role and publication on the source and the
// subscription (with the initial copy) on the target.
func (p *Provider) CoexistStart(ctx context.Context, src, dst provider.Connection, req provider.CoexistRequest) (*provider.CoexistStatus, error) {
	a, err := p.CoexistAssess(ctx, src, dst, req)
	if err != nil {
		return nil, err
	}
	if !a.Safe {
		return nil, provider.Business("coexistence is not safe: %s", strings.Join(a.Blockers, "; "))
	}
	ts, _ := parseTables(req.Tables)
	s, d, sc, err := p.coexistConns(ctx, src, dst, req)
	if err != nil {
		return nil, err
	}
	defer s.Close(ctx)
	defer d.Close(ctx)
	host, port, err := sourceAddress(sc, req)
	if err != nil {
		return nil, err
	}
	pub, role := coexistNames(req.ID)
	srcDB := req.SourceDatabase
	if srcDB == "" {
		srcDB = sc.database
	}
	pw := randomPassword()
	var list, schemas []string
	for _, t := range ts {
		list = append(list, t.quoted())
		if !slices.Contains(schemas, t.schema) {
			schemas = append(schemas, t.schema)
		}
	}
	cleanupSource := func() {
		c := context.Background()
		_, _ = s.Exec(c, `DROP PUBLICATION IF EXISTS `+pgx.Identifier{pub}.Sanitize())
		_, _ = s.Exec(c, `DROP OWNED BY `+pgx.Identifier{role}.Sanitize())
		_, _ = s.Exec(c, `DROP ROLE IF EXISTS `+pgx.Identifier{role}.Sanitize())
	}
	var exists bool
	if err := d.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_subscription WHERE subname=$1)`, pub).Scan(&exists); err != nil {
		return nil, classify("check subscription", err)
	}
	if exists {
		return p.CoexistStatus(ctx, src, dst, req)
	}
	stmts := []string{
		`DROP PUBLICATION IF EXISTS ` + pgx.Identifier{pub}.Sanitize(),
		fmt.Sprintf(`DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = %s) THEN CREATE ROLE %s LOGIN REPLICATION; END IF; END $$`, lit(role), pgx.Identifier{role}.Sanitize()),
		fmt.Sprintf(`ALTER ROLE %s PASSWORD %s`, pgx.Identifier{role}.Sanitize(), lit(pw)),
	}
	for _, sch := range schemas {
		stmts = append(stmts, fmt.Sprintf(`GRANT USAGE ON SCHEMA %s TO %s`, pgx.Identifier{sch}.Sanitize(), pgx.Identifier{role}.Sanitize()))
	}
	stmts = append(stmts, fmt.Sprintf(`GRANT SELECT ON %s TO %s`, strings.Join(list, ", "), pgx.Identifier{role}.Sanitize()),
		fmt.Sprintf(`CREATE PUBLICATION %s FOR TABLE %s`, pgx.Identifier{pub}.Sanitize(), strings.Join(list, ", ")))
	for _, q := range stmts {
		if _, err := s.Exec(ctx, q); err != nil {
			cleanupSource()
			return nil, classify("prepare source", err)
		}
	}
	conninfo := fmt.Sprintf("host=%s port=%s dbname=%s user=%s password=%s application_name=%s", host, port, quoteConninfo(srcDB), role, pw, pub)
	if _, err := d.Exec(ctx, fmt.Sprintf(`CREATE SUBSCRIPTION %s CONNECTION %s PUBLICATION %s WITH (copy_data = true)`,
		pgx.Identifier{pub}.Sanitize(), lit(conninfo), pgx.Identifier{pub}.Sanitize())); err != nil {
		cleanupSource()
		return nil, classify("create subscription", fmt.Errorf("%s", strings.ReplaceAll(err.Error(), pw, "********")))
	}
	return p.CoexistStatus(ctx, src, dst, req)
}

func quoteConninfo(s string) string {
	if s != "" && !strings.ContainsAny(s, " '\\") {
		return s
	}
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

var substate = map[string]string{"i": "initializing", "d": "copying", "f": "copying", "s": "synchronized", "r": "ready"}

// CoexistStatus reads per-table sync state, the replication lag and row counts.
func (p *Provider) CoexistStatus(ctx context.Context, src, dst provider.Connection, req provider.CoexistRequest) (*provider.CoexistStatus, error) {
	ts, err := parseTables(req.Tables)
	if err != nil {
		return nil, err
	}
	s, d, _, err := p.coexistConns(ctx, src, dst, req)
	if err != nil {
		return nil, err
	}
	defer s.Close(ctx)
	defer d.Close(ctx)
	return p.coexistStatus(ctx, s, d, req.ID, ts)
}

func (p *Provider) coexistStatus(ctx context.Context, s, d *pgx.Conn, id string, ts []qualTable) (*provider.CoexistStatus, error) {
	pub, _ := coexistNames(id)
	st := &provider.CoexistStatus{State: "stopped", Tables: []provider.CoexistTable{}}
	states := map[string]string{}
	rows, err := d.Query(ctx, `SELECT n.nspname||'.'||c.relname, r.srsubstate::text FROM pg_subscription_rel r JOIN pg_subscription sub ON sub.oid = r.srsubid
		JOIN pg_class c ON c.oid = r.srrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE sub.subname = $1`, pub)
	if err != nil {
		return nil, classify("read subscription", err)
	}
	for rows.Next() {
		var n, x string
		if err := rows.Scan(&n, &x); err != nil {
			return nil, err
		}
		states[n] = substate[x]
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var subExists bool
	_ = d.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_subscription WHERE subname=$1)`, pub).Scan(&subExists)
	if subExists {
		st.State = "replicating"
		var cur, conf *string
		var lag *int64
		err := s.QueryRow(ctx, `SELECT pg_current_wal_lsn()::text, confirmed_flush_lsn::text, pg_wal_lsn_diff(pg_current_wal_lsn(), confirmed_flush_lsn)::bigint
			FROM pg_replication_slots WHERE slot_name = $1`, pub).Scan(&cur, &conf, &lag)
		if errors.Is(err, pgx.ErrNoRows) {
			st.Notes = append(st.Notes, "the replication slot is not on the source yet")
		} else if err != nil {
			return nil, classify("read replication slot", err)
		} else {
			st.LagBytes = lag
			if cur != nil {
				st.SourceLSN = *cur
			}
			if conf != nil {
				st.ConfirmLSN = *conf
			}
		}
	}
	all := subExists
	for _, t := range ts {
		ct := provider.CoexistTable{Name: t.String(), State: states[t.String()]}
		if ct.SourceRows, err = count(ctx, s, t); err != nil {
			return nil, classify("count source", err)
		}
		if ct.TargetRows, err = count(ctx, d, t); err != nil {
			return nil, classify("count target", err)
		}
		m := *ct.SourceRows == *ct.TargetRows
		ct.Match = &m
		all = all && m && ct.State == "ready"
		st.Tables = append(st.Tables, ct)
	}
	st.InSync = all && st.LagBytes != nil
	return st, nil
}

// CoexistStop ends replication, after carrying sequences over when cutting over.
func (p *Provider) CoexistStop(ctx context.Context, src, dst provider.Connection, req provider.CoexistRequest, cutover bool) (*provider.CoexistStatus, error) {
	ts, err := parseTables(req.Tables)
	if err != nil {
		return nil, err
	}
	s, d, _, err := p.coexistConns(ctx, src, dst, req)
	if err != nil {
		return nil, err
	}
	defer s.Close(ctx)
	defer d.Close(ctx)
	pub, role := coexistNames(req.ID)
	var notes []string
	if cutover {
		st, err := p.coexistStatus(ctx, s, d, req.ID, ts)
		if err != nil {
			return nil, err
		}
		if st.State != "replicating" {
			return nil, provider.Business("replication is not running")
		}
		for _, t := range st.Tables {
			if t.State != "ready" {
				return nil, provider.Business("%s is still %s: wait for the initial copy to finish", t.Name, t.State)
			}
		}
		// The target must confirm the source's current position.
		var target string
		if err := s.QueryRow(ctx, `SELECT pg_current_wal_lsn()::text`).Scan(&target); err != nil {
			return nil, classify("read source position", err)
		}
		deadline := time.Now().Add(60 * time.Second)
		for {
			var caught bool
			if err := s.QueryRow(ctx, `SELECT COALESCE(confirmed_flush_lsn >= $2::pg_lsn, false) FROM pg_replication_slots WHERE slot_name=$1`, pub, target).Scan(&caught); err != nil {
				return nil, classify("read replication slot", err)
			}
			if caught {
				break
			}
			if time.Now().After(deadline) {
				return nil, provider.Transient("the target did not confirm the source's position "+target+" within 60 seconds: stop writes on the source and retry", nil)
			}
			time.Sleep(time.Second)
		}
		st, err = p.coexistStatus(ctx, s, d, req.ID, ts)
		if err != nil {
			return nil, err
		}
		for _, t := range st.Tables {
			if t.Match == nil || !*t.Match {
				return nil, provider.Business("%s has %d rows on the source and %d on the target after catching up: writes are still reaching the source, or the target was written to", t.Name, *t.SourceRows, *t.TargetRows)
			}
		}
		seqs, err := tableSequences(ctx, s, ts)
		if err != nil {
			return nil, classify("list sequences", err)
		}
		for _, q := range seqs {
			var last int64
			var called bool
			if err := s.QueryRow(ctx, `SELECT last_value, is_called FROM `+q).Scan(&last, &called); err != nil {
				return nil, classify("read sequence", err)
			}
			if _, err := d.Exec(ctx, `SELECT setval($1::regclass, $2, $3)`, q, last, called); err != nil {
				return nil, classify("set sequence on the target", err)
			}
			notes = append(notes, fmt.Sprintf("sequence %s set to %d", q, last))
		}
	}
	var exists bool
	if err := d.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_subscription WHERE subname=$1)`, pub).Scan(&exists); err != nil {
		return nil, classify("check subscription", err)
	}
	if exists {
		for _, q := range []string{`ALTER SUBSCRIPTION %s DISABLE`, `ALTER SUBSCRIPTION %s SET (slot_name = NONE)`, `DROP SUBSCRIPTION %s`} {
			if _, err := d.Exec(ctx, fmt.Sprintf(q, pgx.Identifier{pub}.Sanitize())); err != nil {
				return nil, classify("drop subscription", err)
			}
		}
	}
	// The walsender ends shortly after the subscription is disabled; then the slot can go.
	deadline := time.Now().Add(30 * time.Second)
	for {
		_, err := s.Exec(ctx, `SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE slot_name = $1`, pub)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			return nil, classify("drop replication slot", err)
		}
		time.Sleep(time.Second)
	}
	for _, q := range []string{`DROP PUBLICATION IF EXISTS ` + pgx.Identifier{pub}.Sanitize(),
		fmt.Sprintf(`DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = %s) THEN EXECUTE 'DROP OWNED BY %s'; DROP ROLE %s; END IF; END $$`,
			lit(role), pgx.Identifier{role}.Sanitize(), pgx.Identifier{role}.Sanitize())} {
		if _, err := s.Exec(ctx, q); err != nil {
			return nil, classify("clean up the source", err)
		}
	}
	st, err := p.coexistStatus(ctx, s, d, req.ID, ts)
	if err != nil {
		return nil, err
	}
	st.Notes = append(st.Notes, notes...)
	return st, nil
}
