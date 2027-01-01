// Package devportal is the developer portal: an API catalog of versioned OpenAPI documents with
// breaking-change detection and contract checks, task-to-code traceability from commits to
// deployments, a repository explorer, dependency intelligence from SBOMs, an architecture view,
// a personal dashboard, and a tenant export for portability.
package devportal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Error is a typed failure with an HTTP-like status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &Error{400, fmt.Sprintf(f, a...)} }
func notFound(what string) error   { return &Error{404, what + " not found"} }

// Service wires the developer portal.
type Service struct {
	DB  *db.DB
	Now func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func kindOf(actor string) string {
	switch {
	case strings.HasPrefix(actor, "system"):
		return "system"
	case strings.HasPrefix(actor, "token:"):
		return "api_token"
	}
	return "user"
}

func (s *Service) audit(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, action, target string, payload map[string]any) error {
	_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: action, Target: target, Outcome: "success", Payload: payload})
	return err
}

// ---- API catalog (CAP-DEV-015, DAT-011) ----

// API is a catalogued API.
type API struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Title         string     `json:"title"`
	ServiceID     *string    `json:"service_id,omitempty"`
	Service       *string    `json:"service,omitempty"`
	Description   string     `json:"description"`
	CreatedBy     string     `json:"created_by"`
	CreatedAt     time.Time  `json:"created_at"`
	LatestVersion *string    `json:"latest_version,omitempty"`
	Operations    *int       `json:"operations,omitempty"`
	UpdatedAt     *time.Time `json:"updated_at,omitempty"`
	LastContract  *string    `json:"last_contract,omitempty"` // passed | failed
}

// APIInput registers an API.
type APIInput struct {
	Name        string  `json:"name"`
	Title       string  `json:"title"`
	ServiceID   *string `json:"service_id"`
	Description string  `json:"description"`
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)

const apiSelect = `SELECT a.id::text, a.name, a.title, a.service_id::text, s.name, a.description, a.created_by, a.created_at,
	v.version, v.operations, v.created_at, (SELECT CASE WHEN c.failed = 0 THEN 'passed' ELSE 'failed' END FROM dp_contract_runs c WHERE c.api_id=a.id ORDER BY c.created_at DESC LIMIT 1)
	FROM dp_apis a LEFT JOIN ops_services s ON s.id=a.service_id
	LEFT JOIN LATERAL (SELECT version, operations, created_at FROM dp_api_versions WHERE api_id=a.id ORDER BY created_at DESC LIMIT 1) v ON true`

func scanAPI(r pgx.Row) (*API, error) {
	var a API
	return &a, r.Scan(&a.ID, &a.Name, &a.Title, &a.ServiceID, &a.Service, &a.Description, &a.CreatedBy, &a.CreatedAt, &a.LatestVersion, &a.Operations, &a.UpdatedAt, &a.LastContract)
}

// CreateAPI registers an API in the catalog.
func (s *Service) CreateAPI(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in APIInput) (*API, error) {
	if !nameRe.MatchString(in.Name) {
		return nil, bad("name must be lowercase letters, digits and dashes (2-63)")
	}
	if in.ServiceID != nil && !ids.Valid(*in.ServiceID) {
		return nil, bad("invalid service_id")
	}
	if in.ServiceID != nil {
		// A query sees only this organization's services, unlike the foreign key.
		var ok bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM ops_services WHERE id=$1)`, *in.ServiceID).Scan(&ok); err != nil {
			return nil, err
		} else if !ok {
			return nil, notFound("service")
		}
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO dp_apis (id, tenant_id, cell_id, name, title, service_id, description, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		id, tenantID, cellID, in.Name, in.Title, in.ServiceID, in.Description, actor); err != nil {
		if strings.Contains(err.Error(), "dp_apis_tenant_id_name_key") {
			return nil, &Error{409, "an API with this name exists"}
		}
		if strings.Contains(err.Error(), "foreign key") {
			return nil, notFound("service")
		}
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "devportal.api.create", "api:"+id, map[string]any{"name": in.Name}); err != nil {
		return nil, err
	}
	return s.GetAPI(ctx, tx, id)
}

// GetAPI returns an API by id or name.
func (s *Service) GetAPI(ctx context.Context, tx pgx.Tx, ref string) (*API, error) {
	q, arg := apiSelect+` WHERE a.name=$1`, any(ref)
	if ids.Valid(ref) {
		q = apiSelect + ` WHERE a.id=$1`
	}
	a, err := scanAPI(tx.QueryRow(ctx, q, arg))
	if err == pgx.ErrNoRows {
		return nil, notFound("API")
	}
	return a, err
}

// APIs lists the catalog, optionally for one service or matching q.
func (s *Service) APIs(ctx context.Context, tx pgx.Tx, serviceID, q string) ([]*API, error) {
	where := ` WHERE ($1='' OR a.service_id::text=$1) AND ($2='' OR a.name ILIKE '%' || $2 || '%' OR a.title ILIKE '%' || $2 || '%')`
	rows, err := tx.Query(ctx, apiSelect+where+` ORDER BY a.name LIMIT 500`, serviceID, q)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (*API, error) { return scanAPI(r) })
}

// Version is an imported version of an API's contract.
type Version struct {
	ID         string    `json:"id"`
	Version    string    `json:"version"`
	OpenAPI    string    `json:"openapi"`
	SHA256     string    `json:"document_sha256"`
	Operations int       `json:"operations"`
	Breaking   int       `json:"breaking_changes"`
	Changes    []Change  `json:"changes"`
	CreatedBy  string    `json:"created_by"`
	CreatedAt  time.Time `json:"created_at"`
}

const versionCols = `id::text, version, openapi, document_sha256, operations, breaking, changes, created_by, created_at`

func scanVersion(r pgx.Row) (*Version, error) {
	var v Version
	var ch []byte
	if err := r.Scan(&v.ID, &v.Version, &v.OpenAPI, &v.SHA256, &v.Operations, &v.Breaking, &ch, &v.CreatedBy, &v.CreatedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(ch, &v.Changes)
	if v.Changes == nil {
		v.Changes = []Change{}
	}
	return &v, nil
}

// ImportVersion stores an OpenAPI document as a new version of the API and records how it
// differs from the previous version. With failOnBreaking, a version with breaking changes is
// rejected (409) so CI can stop it.
func (s *Service) ImportVersion(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, apiRef string, doc []byte, failOnBreaking bool) (*Version, error) {
	a, err := s.GetAPI(ctx, tx, apiRef)
	if err != nil {
		return nil, err
	}
	d, err := ParseOpenAPI(doc)
	if err != nil {
		return nil, err
	}
	js := d.JSON()
	sum := sha256.Sum256(js)
	digest := hex.EncodeToString(sum[:])
	var prevDoc []byte
	var prevSHA, prevVer string
	err = tx.QueryRow(ctx, `SELECT document, document_sha256, version FROM dp_api_versions WHERE api_id=$1 ORDER BY created_at DESC LIMIT 1`, a.ID).Scan(&prevDoc, &prevSHA, &prevVer)
	if err != nil && err != pgx.ErrNoRows {
		return nil, err
	}
	changes := []Change{}
	if prevDoc != nil {
		if prevSHA == digest {
			return nil, &Error{409, "this document is identical to version " + prevVer}
		}
		if prevVer == d.Version {
			return nil, &Error{409, "version " + d.Version + " exists; bump info.version"}
		}
		pd, err := ParseOpenAPI(prevDoc)
		if err != nil {
			return nil, err
		}
		changes = Compare(pd, d)
	}
	breaking := 0
	for _, c := range changes {
		if c.Breaking {
			breaking++
		}
	}
	if failOnBreaking && breaking > 0 {
		b, _ := json.Marshal(changes)
		return nil, &Error{409, fmt.Sprintf("%d breaking change(s) against %s: %s", breaking, prevVer, string(b))}
	}
	chJ, _ := json.Marshal(changes)
	v, err := scanVersion(tx.QueryRow(ctx, `INSERT INTO dp_api_versions (id, tenant_id, cell_id, api_id, version, openapi, document, document_sha256, operations, changes, breaking, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING `+versionCols,
		ids.New(), tenantID, cellID, a.ID, d.Version, d.OpenAPI, js, digest, len(d.Operations()), chJ, breaking, actor))
	if err != nil {
		if strings.Contains(err.Error(), "dp_api_versions_api_id_version_key") {
			return nil, &Error{409, "version " + d.Version + " exists"}
		}
		return nil, err
	}
	return v, s.audit(ctx, tx, tenantID, cellID, actor, "devportal.api.version", "api:"+a.ID, map[string]any{"version": d.Version, "breaking": breaking, "sha256": digest})
}

// Versions lists an API's versions, newest first.
func (s *Service) Versions(ctx context.Context, tx pgx.Tx, apiRef string) ([]*Version, error) {
	a, err := s.GetAPI(ctx, tx, apiRef)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT `+versionCols+` FROM dp_api_versions WHERE api_id=$1 ORDER BY created_at DESC`, a.ID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (*Version, error) { return scanVersion(r) })
}

func (s *Service) doc(ctx context.Context, tx pgx.Tx, apiID, version string) (*Doc, string, error) {
	var raw []byte
	var vid string
	err := tx.QueryRow(ctx, `SELECT id::text, document FROM dp_api_versions WHERE api_id=$1 AND ($2='' OR version=$2) ORDER BY created_at DESC LIMIT 1`, apiID, version).Scan(&vid, &raw)
	if err == pgx.ErrNoRows {
		return nil, "", notFound("API version")
	}
	if err != nil {
		return nil, "", err
	}
	d, err := ParseOpenAPI(raw)
	return d, vid, err
}

// Explore returns the operations of a version (latest by default) and its raw document.
func (s *Service) Explore(ctx context.Context, tx pgx.Tx, apiRef, version string) (map[string]any, error) {
	a, err := s.GetAPI(ctx, tx, apiRef)
	if err != nil {
		return nil, err
	}
	d, _, err := s.doc(ctx, tx, a.ID, version)
	if err != nil {
		return nil, err
	}
	var schemas []string
	if c, ok := d.raw["components"].(map[string]any); ok {
		if sc, ok := c["schemas"].(map[string]any); ok {
			for k := range sc {
				schemas = append(schemas, k)
			}
			slices.Sort(schemas)
		}
	}
	return map[string]any{"api": a, "version": d.Version, "openapi": d.OpenAPI, "title": d.Title, "operations": d.Operations(), "schemas": orEmpty(schemas), "document": d.raw}, nil
}

func orEmpty[T any](v []T) []T {
	if v == nil {
		return []T{}
	}
	return v
}

// ContractRun is the result of checking recorded interactions against a contract.
type ContractRun struct {
	ID        string    `json:"id"`
	APIID     string    `json:"api_id"`
	Version   string    `json:"version"`
	CommitSHA string    `json:"commit_sha"`
	Total     int       `json:"total"`
	Passed    int       `json:"passed"`
	Failed    int       `json:"failed"`
	Results   []Result  `json:"results"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// ContractInput carries recorded interactions.
type ContractInput struct {
	Version      string        `json:"version"`
	CommitSHA    string        `json:"commit_sha"`
	Interactions []Interaction `json:"interactions"`
}

// CheckContract validates interactions recorded by a test run against a version of the
// contract and stores the result. Nothing is sent to the API: AETHERION never calls it.
func (s *Service) CheckContract(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, apiRef string, in ContractInput) (*ContractRun, error) {
	if len(in.Interactions) == 0 || len(in.Interactions) > 5000 {
		return nil, bad("send 1 to 5000 interactions")
	}
	a, err := s.GetAPI(ctx, tx, apiRef)
	if err != nil {
		return nil, err
	}
	d, vid, err := s.doc(ctx, tx, a.ID, in.Version)
	if err != nil {
		return nil, err
	}
	res := d.Check(in.Interactions)
	run := &ContractRun{ID: ids.New(), APIID: a.ID, Version: d.Version, CommitSHA: in.CommitSHA, Total: len(res), Results: res, CreatedBy: actor, CreatedAt: s.now()}
	for _, r := range res {
		if r.Passed {
			run.Passed++
		} else {
			run.Failed++
		}
	}
	rj, _ := json.Marshal(res)
	if _, err := tx.Exec(ctx, `INSERT INTO dp_contract_runs (id, tenant_id, cell_id, api_id, version_id, commit_sha, total, passed, failed, results, created_by, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		run.ID, tenantID, cellID, a.ID, vid, in.CommitSHA, run.Total, run.Passed, run.Failed, rj, actor, run.CreatedAt); err != nil {
		return nil, err
	}
	return run, s.audit(ctx, tx, tenantID, cellID, actor, "devportal.contract.check", "api:"+a.ID, map[string]any{"version": d.Version, "passed": run.Passed, "failed": run.Failed})
}

// ContractRuns lists recent contract checks of an API.
func (s *Service) ContractRuns(ctx context.Context, tx pgx.Tx, apiRef string, before string) ([]*ContractRun, error) {
	a, err := s.GetAPI(ctx, tx, apiRef)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT c.id::text, c.api_id::text, v.version, c.commit_sha, c.total, c.passed, c.failed, c.results, c.created_by, c.created_at
		FROM dp_contract_runs c JOIN dp_api_versions v ON v.id=c.version_id WHERE c.api_id=$1 AND ($2='' OR (c.created_at,c.id) < (SELECT created_at,id FROM dp_contract_runs WHERE id=nullif($2,'')::uuid)) ORDER BY c.created_at DESC, c.id DESC LIMIT 50`, a.ID, before)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (*ContractRun, error) {
		var c ContractRun
		var rj []byte
		if err := r.Scan(&c.ID, &c.APIID, &c.Version, &c.CommitSHA, &c.Total, &c.Passed, &c.Failed, &rj, &c.CreatedBy, &c.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(rj, &c.Results)
		return &c, nil
	})
}
