// Package dnsmig migrates DNS zones, their endpoints and the certificates that serve them
// (CAP-MIG-033). A worker reads the source zone (zone transfer from any authoritative server,
// or the PowerDNS API); the control plane rewrites endpoint addresses and names from the old
// estate to the new one, and the target zone is written by one ordinary change request
// (dns.import_zone), so it is planned as a diff, approved, verified through the API and over
// DNS, and evidenced. When the zone is in place, certificates for the migrated names can be
// issued from the new PKI, again as change requests. A dry run reports the mapping without
// changing anything.
package dnsmig

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/discovery"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/providers"
	"github.com/aetherion/aetherion/internal/workflow"
	"github.com/aetherion/aetherion/pkg/provider"
)

// Error is a typed failure with an HTTP-like status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &Error{400, fmt.Sprintf(f, a...)} }

var (
	nameRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
	labelRe = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+$`)
	pathRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9/_.-]{0,100}$`)
)

const maxCerts = 50

var terminal = []string{change.StatusSucceeded, change.StatusFailed, change.StatusRejected, change.StatusCancelled, change.StatusPolicyDenied,
	change.StatusVerificationFailed, change.StatusInconclusive, change.StatusPartiallyApplied}

// Service runs DNS migrations.
type Service struct {
	Engine    *workflow.Engine
	Registry  *providers.Registry
	Discovery *discovery.Service
	Changes   *change.Service
	Evidence  *evidence.Service
}

// Certificates asks for certificates for the migrated names from a Vault PKI connection.
type Certificates struct {
	ConnectionID string   `json:"connection_id"`
	Role         string   `json:"role"`
	StorePrefix  string   `json:"store_prefix"` // KV path prefix; each name is stored under <prefix>/<name>
	Names        []string `json:"names,omitempty"`
	TTL          string   `json:"ttl,omitempty"`
}

// Input starts a migration.
type Input struct {
	Name               string            `json:"name"`
	SourceConnectionID string            `json:"source_connection_id"`
	TargetConnectionID string            `json:"target_connection_id"`
	Zone               string            `json:"zone"`
	Nameservers        []string          `json:"nameservers,omitempty"`
	Rewrites           map[string]string `json:"rewrites,omitempty"` // old address or name -> new
	TTL                int               `json:"ttl,omitempty"`      // sets every record set's TTL (for example, lower before a cutover)
	Prune              bool              `json:"prune,omitempty"`
	Environment        string            `json:"environment,omitempty"`
	DryRun             bool              `json:"dry_run,omitempty"`
	Certificates       *Certificates     `json:"certificates,omitempty"`
}

// Rewritten records one changed record set.
type Rewritten struct {
	Name   string   `json:"name"`
	Type   string   `json:"type"`
	Before []string `json:"before"`
	After  []string `json:"after"`
}

// Report says what the migration maps.
type Report struct {
	Source       string               `json:"source"`
	Serial       uint32               `json:"serial"`
	ExportSHA256 string               `json:"export_sha256"`
	RRSets       int                  `json:"rrsets"`
	ByType       map[string]int       `json:"by_type"`
	Rewritten    []Rewritten          `json:"rewritten"`
	UnusedRules  []string             `json:"unused_rewrites"`
	Skipped      map[string]int       `json:"skipped"`
	CertNames    []string             `json:"certificate_names"`
	Plan         []provider.ZoneRRSet `json:"plan"`
}

// Migration is one zone migration.
type Migration struct {
	ID                 string     `json:"id"`
	Name               string     `json:"name"`
	SourceConnectionID string     `json:"source_connection_id"`
	TargetConnectionID string     `json:"target_connection_id"`
	Zone               string     `json:"zone"`
	Input              Input      `json:"input"`
	Status             string     `json:"status"`
	Report             *Report    `json:"report,omitempty"`
	ImportChangeID     *string    `json:"import_change_id,omitempty"`
	CertChangeIDs      []string   `json:"certificate_change_ids"`
	EvidenceID         *string    `json:"evidence_id,omitempty"`
	Error              *string    `json:"error,omitempty"`
	CreatedBy          string     `json:"created_by"`
	CreatedAt          time.Time  `json:"created_at"`
	FinishedAt         *time.Time `json:"finished_at,omitempty"`
}

func fqdn(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s != "" && !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}

// rewriteKey normalizes a rewrite rule side: an address, or a name.
func rewriteKey(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String(), true
	}
	n := fqdn(s)
	return n, labelRe.MatchString(n)
}

// Start validates and queues the export.
func (s *Service) Start(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor, corrID string, in Input) (*Migration, error) {
	if !nameRe.MatchString(in.Name) {
		return nil, bad("name must be 2-63 lowercase letters, digits or dashes")
	}
	in.Zone = fqdn(in.Zone)
	if !labelRe.MatchString(in.Zone) {
		return nil, bad("zone is not a domain name")
	}
	if in.Environment == "" {
		in.Environment = "production"
	}
	if in.TTL != 0 && (in.TTL < 30 || in.TTL > 604800) {
		return nil, bad("ttl must be between 30 and 604800 seconds")
	}
	if len(in.Rewrites) > 500 {
		return nil, bad("at most 500 rewrites")
	}
	rw := map[string]string{}
	for k, v := range in.Rewrites {
		kk, ok1 := rewriteKey(k)
		vv, ok2 := rewriteKey(v)
		if !ok1 || !ok2 {
			return nil, bad("rewrite %q -> %q: both sides must be addresses or domain names", k, v)
		}
		ka, kerr := netip.ParseAddr(kk)
		va, verr := netip.ParseAddr(vv)
		if (kerr == nil) != (verr == nil) || (kerr == nil && ka.Is4() != va.Is4()) {
			return nil, bad("rewrite %q -> %q: an address maps to an address of the same family, a name to a name", k, v)
		}
		rw[kk] = vv
	}
	in.Rewrites = rw
	for i, n := range in.Nameservers {
		in.Nameservers[i] = fqdn(n)
		if !labelRe.MatchString(in.Nameservers[i]) {
			return nil, bad("name server %q is not a domain name", n)
		}
	}
	src, err := s.Discovery.Get(ctx, tx, in.SourceConnectionID)
	if err != nil {
		return nil, bad("source connection not found")
	}
	if p, ok := s.Registry.Get(src.Provider); !ok {
		return nil, bad("provider %s is not installed", src.Provider)
	} else if _, ok := p.(provider.ZoneSource); !ok {
		return nil, bad("connection %s (%s) cannot export DNS zones", src.Name, src.Provider)
	}
	dst, err := s.Discovery.Get(ctx, tx, in.TargetConnectionID)
	if err != nil {
		return nil, bad("target connection not found")
	}
	if caps, ok := s.Registry.Describe(dst.Provider); !ok {
		return nil, bad("provider %s is not installed", dst.Provider)
	} else if _, ok := caps.Operation("dns.import_zone"); !ok {
		return nil, bad("connection %s (%s) cannot import zones", dst.Name, dst.Provider)
	}
	if src.ID == dst.ID {
		return nil, bad("source and target are the same connection")
	}
	if c := in.Certificates; c != nil {
		pki, err := s.Discovery.Get(ctx, tx, c.ConnectionID)
		if err != nil {
			return nil, bad("certificate connection not found")
		}
		if caps, ok := s.Registry.Describe(pki.Provider); !ok {
			return nil, bad("provider %s is not installed", pki.Provider)
		} else if _, ok := caps.Operation("vaultpki.issue_certificate"); !ok {
			return nil, bad("connection %s (%s) cannot issue certificates", pki.Name, pki.Provider)
		}
		if c.Role == "" || !pathRe.MatchString(c.StorePrefix) || strings.Contains(c.StorePrefix, "..") {
			return nil, bad("certificates need a role and a store_prefix (a KV path)")
		}
		if len(c.Names) > maxCerts {
			return nil, bad("at most %d certificate names", maxCerts)
		}
		for i, n := range c.Names {
			c.Names[i] = fqdn(n)
			if !strings.HasSuffix(c.Names[i], "."+in.Zone) && c.Names[i] != in.Zone {
				return nil, bad("certificate name %s is not in zone %s", n, in.Zone)
			}
		}
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO dns_migrations (id,tenant_id,cell_id,name,source_connection_id,target_connection_id,zone,input,created_by,created_by_user)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, id, tenantID, cellID, in.Name, src.ID, dst.ID, in.Zone, in, actor, userID); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, &Error{409, "a migration with this name exists, or this zone is already being migrated to this target"}
		}
		return nil, err
	}
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "dns.migrate", "dns_migration:"+id, corrID, actor)
	if err != nil {
		return nil, err
	}
	if _, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolMigration, Kind: jobs.KindZoneExport,
		Key: "dns_migration:" + id, Input: jobs.ZoneExportInput{MigrationID: id, Connection: src.Ref(), Zone: in.Zone}, MaxAttempts: 3}); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "dns.migration_started", Target: "dns_migration:" + id,
		Outcome: "success", Payload: map[string]any{"zone": in.Zone, "source": src.ID, "target": dst.ID, "dry_run": in.DryRun}}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

const cols = `id::text,name,source_connection_id::text,target_connection_id::text,zone,input,status,report,import_change_id::text,
	COALESCE(cert_change_ids::text[], '{}'),evidence_id::text,error,created_by,created_at,finished_at`

func scan(r pgx.Row) (*Migration, error) {
	var x Migration
	err := r.Scan(&x.ID, &x.Name, &x.SourceConnectionID, &x.TargetConnectionID, &x.Zone, &x.Input, &x.Status, &x.Report, &x.ImportChangeID,
		&x.CertChangeIDs, &x.EvidenceID, &x.Error, &x.CreatedBy, &x.CreatedAt, &x.FinishedAt)
	return &x, err
}

// Get reads a migration.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Migration, error) {
	if !ids.Valid(id) {
		return nil, &Error{404, "migration not found"}
	}
	x, err := scan(tx.QueryRow(ctx, `SELECT `+cols+` FROM dns_migrations WHERE id=$1`, id))
	return x, db.NotFound(err)
}

// List lists migrations, newest first.
func (s *Service) List(ctx context.Context, tx pgx.Tx, before string) ([]Migration, error) {
	rows, err := tx.Query(ctx, `SELECT `+cols+` FROM dns_migrations WHERE ($1='' OR (created_at,id) < (SELECT created_at,id FROM dns_migrations WHERE id=nullif($1,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT 200`, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Migration{}
	for rows.Next() {
		x, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

// Register installs the job and change hooks.
func (s *Service) Register() {
	s.Engine.Register(jobs.KindZoneExport, workflow.Handler{OnSuccess: s.onExported, OnFailure: s.onFailed})
	s.Changes.OnTerminal = append(s.Changes.OnTerminal, s.onChangeTerminal)
}

func (s *Service) fail(ctx context.Context, tx pgx.Tx, id, msg string) error {
	_, err := tx.Exec(ctx, `UPDATE dns_migrations SET status='failed', error=$2, finished_at=now() WHERE id=$1`, id, msg)
	return err
}

func (s *Service) onFailed(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.ZoneExportInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	return s.fail(ctx, tx, in.MigrationID, "export: "+class+": "+msg)
}

// mapZone turns the export into the target's record sets.
func mapZone(ex *provider.ZoneExport, in Input) *Report {
	rep := &Report{Source: ex.Source, Serial: ex.Serial, RRSets: 0, ByType: map[string]int{}, Rewritten: []Rewritten{}, UnusedRules: []string{},
		Skipped: map[string]int{}, CertNames: []string{}, Plan: []provider.ZoneRRSet{}}
	for k, v := range ex.Skipped {
		rep.Skipped[k] = v
	}
	used := map[string]bool{}
	sub := func(s string) string {
		if v, ok := in.Rewrites[s]; ok {
			used[s] = true
			return v
		}
		return s
	}
	certNames := map[string]bool{}
	for _, rs := range ex.RRSets {
		if rs.Type == "NS" && rs.Name == in.Zone {
			rep.Skipped["NS (apex)"] += len(rs.Records)
			continue
		}
		out := provider.ZoneRRSet{Name: rs.Name, Type: rs.Type, TTL: rs.TTL}
		if in.TTL > 0 {
			out.TTL = in.TTL
		}
		for _, r := range rs.Records {
			n := r
			switch rs.Type {
			case "A", "AAAA":
				if a, err := netip.ParseAddr(r); err == nil {
					n = sub(a.String())
				}
			case "CNAME", "NS", "PTR":
				n = sub(fqdn(r))
			case "MX":
				if pref, host, ok := strings.Cut(r, " "); ok {
					n = pref + " " + sub(fqdn(host))
				}
			case "SRV":
				if f := strings.Fields(r); len(f) == 4 {
					n = strings.Join(f[:3], " ") + " " + sub(fqdn(f[3]))
				}
			}
			out.Records = append(out.Records, n)
		}
		sort.Strings(out.Records)
		out.Records = slices.Compact(out.Records)
		before := append([]string(nil), rs.Records...)
		sort.Strings(before)
		if !slices.Equal(before, out.Records) {
			rep.Rewritten = append(rep.Rewritten, Rewritten{Name: rs.Name, Type: rs.Type, Before: before, After: out.Records})
		}
		if (rs.Type == "A" || rs.Type == "AAAA" || rs.Type == "CNAME") && !strings.HasPrefix(rs.Name, "*.") && !strings.HasPrefix(rs.Name, "_") {
			certNames[strings.TrimSuffix(rs.Name, ".")] = true
		}
		rep.ByType[rs.Type]++
		rep.Plan = append(rep.Plan, out)
	}
	rep.RRSets = len(rep.Plan)
	for k := range in.Rewrites {
		if !used[k] {
			rep.UnusedRules = append(rep.UnusedRules, k)
		}
	}
	sort.Strings(rep.UnusedRules)
	if c := in.Certificates; c != nil {
		if len(c.Names) > 0 {
			for _, n := range c.Names {
				rep.CertNames = append(rep.CertNames, strings.TrimSuffix(n, "."))
			}
		} else {
			for n := range certNames {
				rep.CertNames = append(rep.CertNames, n)
			}
		}
		sort.Strings(rep.CertNames)
		if len(rep.CertNames) > maxCerts {
			rep.CertNames = rep.CertNames[:maxCerts]
		}
	}
	return rep
}

func (s *Service) onExported(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var jin jobs.ZoneExportInput
	if err := json.Unmarshal(job.Input, &jin); err != nil {
		return err
	}
	var ex provider.ZoneExport
	if err := json.Unmarshal(result, &ex); err != nil {
		return err
	}
	var userID string
	if err := tx.QueryRow(ctx, `SELECT created_by_user::text FROM dns_migrations WHERE id=$1`, jin.MigrationID).Scan(&userID); err != nil {
		return err
	}
	m, err := s.Get(ctx, tx, jin.MigrationID)
	if err != nil {
		return err
	}
	rep := mapZone(&ex, m.Input)
	sum := sha256.Sum256(result)
	rep.ExportSHA256 = hex.EncodeToString(sum[:])
	if len(rep.Plan) == 0 {
		if _, err := tx.Exec(ctx, `UPDATE dns_migrations SET report=$2 WHERE id=$1`, m.ID, rep); err != nil {
			return err
		}
		return s.fail(ctx, tx, m.ID, "the source zone has no record sets to migrate")
	}
	if m.Input.DryRun {
		if _, err := tx.Exec(ctx, `UPDATE dns_migrations SET status='planned', report=$2, finished_at=now() WHERE id=$1`, m.ID, rep); err != nil {
			return err
		}
		return s.finish(ctx, tx, job.TenantID, job.CellID, m.ID, "planned")
	}
	sets := make([]any, len(rep.Plan))
	for i, rs := range rep.Plan {
		recs := make([]any, len(rs.Records))
		for j, r := range rs.Records {
			recs[j] = r
		}
		sets[i] = map[string]any{"name": rs.Name, "type": rs.Type, "ttl": rs.TTL, "records": recs}
	}
	params := map[string]any{"zone": m.Zone, "rrsets": sets, "prune": m.Input.Prune}
	if len(m.Input.Nameservers) > 0 {
		ns := make([]any, len(m.Input.Nameservers))
		for i, n := range m.Input.Nameservers {
			ns[i] = n
		}
		params["nameservers"] = ns
	}
	sp, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	c, _, err := s.Changes.Create(ctx, sp, job.TenantID, job.CellID, userID, m.CreatedBy, change.Request{ConnectionID: m.TargetConnectionID, Operation: "dns.import_zone",
		Params: params, Environment: m.Input.Environment, Title: "dns migration " + m.Name + ": import " + m.Zone, Origin: "migration",
		IdempotencyKey: "dns_migration:" + m.ID + ":import"}, "dns_migration:"+m.ID)
	if err != nil {
		_ = sp.Rollback(ctx)
		if _, uerr := tx.Exec(ctx, `UPDATE dns_migrations SET report=$2 WHERE id=$1`, m.ID, rep); uerr != nil {
			return uerr
		}
		return s.fail(ctx, tx, m.ID, "import change refused: "+err.Error())
	}
	if err := sp.Commit(ctx); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE dns_migrations SET status='importing', report=$2, import_change_id=$3 WHERE id=$1`, m.ID, rep, c.ID)
	return err
}

// onChangeTerminal advances a migration when its import or certificate changes finish.
func (s *Service) onChangeTerminal(ctx context.Context, tx pgx.Tx, tenantID, cellID, changeID, status string) error {
	var id string
	err := tx.QueryRow(ctx, `SELECT id::text FROM dns_migrations WHERE import_change_id=$1 OR $1 = ANY(cert_change_ids)`, changeID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT 1 FROM dns_migrations WHERE id=$1 FOR UPDATE`, id); err != nil {
		return err
	}
	m, err := s.Get(ctx, tx, id)
	if err != nil {
		return err
	}
	switch m.Status {
	case "importing":
		if m.ImportChangeID == nil || *m.ImportChangeID != changeID {
			return nil
		}
		if status != change.StatusSucceeded {
			if err := s.fail(ctx, tx, id, "the zone import change ended "+status); err != nil {
				return err
			}
			return s.finish(ctx, tx, tenantID, cellID, id, "failed")
		}
		if m.Input.Certificates == nil || len(m.Report.CertNames) == 0 {
			if _, err := tx.Exec(ctx, `UPDATE dns_migrations SET status='completed', finished_at=now() WHERE id=$1`, id); err != nil {
				return err
			}
			return s.finish(ctx, tx, tenantID, cellID, id, "completed")
		}
		return s.issueCertificates(ctx, tx, tenantID, cellID, m)
	case "certifying":
		var pending, failed int
		if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE NOT status = ANY($2)), count(*) FILTER (WHERE status = ANY($2) AND status<>'succeeded')
			FROM change_requests WHERE id = ANY($1::uuid[])`, m.CertChangeIDs, terminal).Scan(&pending, &failed); err != nil {
			return err
		}
		if pending > 0 {
			return nil
		}
		if failed > 0 {
			if err := s.fail(ctx, tx, id, fmt.Sprintf("%d of %d certificate changes did not succeed", failed, len(m.CertChangeIDs))); err != nil {
				return err
			}
			return s.finish(ctx, tx, tenantID, cellID, id, "failed")
		}
		if _, err := tx.Exec(ctx, `UPDATE dns_migrations SET status='completed', finished_at=now() WHERE id=$1`, id); err != nil {
			return err
		}
		return s.finish(ctx, tx, tenantID, cellID, id, "completed")
	}
	return nil
}

func (s *Service) issueCertificates(ctx context.Context, tx pgx.Tx, tenantID, cellID string, m *Migration) error {
	var userID string
	if err := tx.QueryRow(ctx, `SELECT created_by_user::text FROM dns_migrations WHERE id=$1`, m.ID).Scan(&userID); err != nil {
		return err
	}
	c := m.Input.Certificates
	var idsOut []string
	for _, n := range m.Report.CertNames {
		params := map[string]any{"role": c.Role, "common_name": n, "store_path": strings.TrimSuffix(c.StorePrefix, "/") + "/" + n}
		if c.TTL != "" {
			params["ttl"] = c.TTL
		}
		ch, _, err := s.Changes.Create(ctx, tx, tenantID, cellID, userID, m.CreatedBy, change.Request{ConnectionID: c.ConnectionID, Operation: "vaultpki.issue_certificate",
			Params: params, Environment: m.Input.Environment, Title: "dns migration " + m.Name + ": certificate " + n, Origin: "migration",
			IdempotencyKey: "dns_migration:" + m.ID + ":cert:" + n}, "dns_migration:"+m.ID)
		if err != nil {
			return s.fail(ctx, tx, m.ID, "certificate change for "+n+" refused: "+err.Error())
		}
		idsOut = append(idsOut, ch.ID)
	}
	_, err := tx.Exec(ctx, `UPDATE dns_migrations SET status='certifying', cert_change_ids=$2 WHERE id=$1`, m.ID, idsOut)
	return err
}

// finish writes the evidence bundle and the audit entry.
func (s *Service) finish(ctx context.Context, tx pgx.Tx, tenantID, cellID, id, outcome string) error {
	m, err := s.Get(ctx, tx, id)
	if err != nil {
		return err
	}
	sum := map[string]any{"zone": m.Zone, "status": m.Status, "dry_run": m.Input.DryRun}
	if m.Report != nil {
		sum["rrsets"], sum["rewritten"], sum["export_sha256"] = m.Report.RRSets, len(m.Report.Rewritten), m.Report.ExportSHA256
	}
	if m.ImportChangeID != nil {
		sum["import_change_id"] = *m.ImportChangeID
	}
	sum["certificate_change_ids"] = m.CertChangeIDs
	b := &evidence.Bundle{Subject: "dns_migration:" + id, Kind: "dns_migration", CreatedAt: time.Now().UTC(), Summary: sum}
	if m.Report != nil {
		it, err := evidence.NewItem("report", m.Report)
		if err != nil {
			return err
		}
		b.Items = append(b.Items, it)
	}
	rec, err := s.Evidence.Save(ctx, tx, tenantID, cellID, b)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE dns_migrations SET evidence_id=$2 WHERE id=$1`, id, rec.ID); err != nil {
		return err
	}
	_, err = audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: "system", ActorKind: "system", Action: "dns.migration_" + outcome, Target: "dns_migration:" + id,
		Outcome: "success", Payload: sum})
	return err
}
