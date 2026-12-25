package product

// Database and API setup (CAP-S2P-008): an accepted product gets its data model as tables in
// a PostgreSQL schema and a matching OpenAPI 3.1 contract for create, read, update, list and
// delete on every entity. The model is declared, not guessed: entities, typed fields,
// required and unique flags, and references between entities. The same model always gives
// the same tables and the same contract.
//
// Tables are created by a worker through the PostgreSQL provider in one transaction; tables
// that already exist are left untouched and nothing is ever dropped. Afterwards the worker
// reads the schema back and the platform compares every expected column with what the
// database reports, so "ready" means the tables were observed, not just requested.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	connections "github.com/aetherion/aetherion/internal/discovery"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/providers"
	"github.com/aetherion/aetherion/internal/workflow"
	"github.com/aetherion/aetherion/pkg/provider"
)

// DataSetup holds what the data model setup needs beyond the product service.
type DataSetup struct {
	Engine    *workflow.Engine
	Registry  *providers.Registry
	Discovery *connections.Service
}

// Field is one typed attribute of an entity.
type Field struct {
	Name     string `json:"name"`
	Type     string `json:"type"` // string | integer | bigint | number | boolean | timestamp | date | uuid | json | reference
	Required bool   `json:"required,omitempty"`
	Unique   bool   `json:"unique,omitempty"`
	// References names another entity of the model; the field holds that entity's id.
	References string `json:"references,omitempty"`
}

// Entity is one table and one API resource.
type Entity struct {
	Name   string  `json:"name"`
	Fields []Field `json:"fields"`
}

// DataModelInput declares the product's data model and where its tables go.
type DataModelInput struct {
	ConnectionID string   `json:"connection_id"`
	Schema       string   `json:"schema,omitempty"` // default: the product name with dashes as underscores
	Entities     []Entity `json:"entities"`
	DryRun       bool     `json:"dry_run,omitempty"`
}

// DataModel is one data model version of a product.
type DataModel struct {
	ID           string          `json:"id"`
	IdeaID       string          `json:"idea_id"`
	Version      int             `json:"version"`
	ConnectionID string          `json:"connection_id"`
	Schema       string          `json:"schema"`
	Entities     []Entity        `json:"entities"`
	Digest       string          `json:"digest"`
	DDL          string          `json:"ddl"`
	OpenAPI      json.RawMessage `json:"openapi"`
	Status       string          `json:"status"` // planned | provisioning | ready | failed
	Result       json.RawMessage `json:"result,omitempty"`
	Mismatches   []string        `json:"mismatches"`
	EvidenceID   *string         `json:"evidence_id,omitempty"`
	Error        *string         `json:"error,omitempty"`
	CreatedBy    string          `json:"created_by"`
	CreatedAt    time.Time       `json:"created_at"`
	FinishedAt   *time.Time      `json:"finished_at,omitempty"`
}

var (
	identRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,40}$`)
	// pgTypes maps model types to the column type created and to what format_type reports.
	pgTypes = map[string][2]string{
		"string": {"text", "text"}, "integer": {"integer", "integer"}, "bigint": {"bigint", "bigint"},
		"number": {"numeric", "numeric"}, "boolean": {"boolean", "boolean"},
		"timestamp": {"timestamptz", "timestamp with time zone"}, "date": {"date", "date"},
		"uuid": {"uuid", "uuid"}, "json": {"jsonb", "jsonb"}, "reference": {"uuid", "uuid"},
	}
	reservedCols = []string{"id", "created_at", "updated_at"}
)

const (
	maxEntities = 40
	maxFields   = 60
	modelSchema = "aeth_model" // the pseudo source schema of the derived snapshot
)

func (in *DataModelInput) normalize(product string) error {
	if in.Schema == "" {
		in.Schema = strings.ReplaceAll(product, "-", "_")
	}
	if !identRe.MatchString(in.Schema) || strings.HasPrefix(in.Schema, "pg_") || in.Schema == "public" || in.Schema == modelSchema {
		return bad("schema must be a lowercase identifier other than public")
	}
	if len(in.Entities) == 0 || len(in.Entities) > maxEntities {
		return bad("declare between 1 and %d entities", maxEntities)
	}
	names := map[string]bool{}
	for _, e := range in.Entities {
		if !identRe.MatchString(e.Name) {
			return bad("entity name %q must be a lowercase identifier", e.Name)
		}
		if names[e.Name] {
			return bad("entity %s is declared twice", e.Name)
		}
		names[e.Name] = true
	}
	for i := range in.Entities {
		e := &in.Entities[i]
		if len(e.Fields) > maxFields {
			return bad("entity %s has more than %d fields", e.Name, maxFields)
		}
		seen := map[string]bool{}
		for j := range e.Fields {
			f := &e.Fields[j]
			if !identRe.MatchString(f.Name) || slices.Contains(reservedCols, f.Name) {
				return bad("%s.%s: field names are lowercase identifiers; id, created_at and updated_at are added for you", e.Name, f.Name)
			}
			if seen[f.Name] {
				return bad("%s.%s is declared twice", e.Name, f.Name)
			}
			seen[f.Name] = true
			if f.References != "" {
				if f.Type == "" {
					f.Type = "reference"
				}
				if !names[f.References] {
					return bad("%s.%s references %s, which is not an entity of the model", e.Name, f.Name, f.References)
				}
			}
			if _, ok := pgTypes[f.Type]; !ok {
				return bad("%s.%s: type %q is not one of string, integer, bigint, number, boolean, timestamp, date, uuid, json, reference", e.Name, f.Name, f.Type)
			}
			if f.Type == "reference" && f.References == "" {
				return bad("%s.%s is a reference without references", e.Name, f.Name)
			}
			if f.References != "" && f.Type != "reference" {
				return bad("%s.%s references an entity, so its type is reference", e.Name, f.Name)
			}
		}
	}
	return nil
}

func qid(parts ...string) string { return pgx.Identifier(parts).Sanitize() }

// snapshot derives the tables of the model in the shape the provider creates schemas from.
func snapshot(m []Entity) provider.SchemaSnapshot {
	snap := provider.SchemaSnapshot{Schema: modelSchema, Exists: true}
	for _, e := range m {
		t := provider.TableShape{Name: e.Name, PrimaryKey: []string{"id"}, Columns: []provider.ColumnShape{
			{Name: "id", Type: "uuid", Default: "gen_random_uuid()"},
			{Name: "created_at", Type: "timestamptz", Default: "now()"},
			{Name: "updated_at", Type: "timestamptz", Default: "now()"},
		}, ForeignKeys: []provider.ForeignKeyShape{}, Indexes: []string{}, Checks: []string{}}
		for _, f := range e.Fields {
			t.Columns = append(t.Columns, provider.ColumnShape{Name: f.Name, Type: pgTypes[f.Type][0], Nullable: !f.Required})
			if f.References != "" {
				t.ForeignKeys = append(t.ForeignKeys, provider.ForeignKeyShape{Name: limit(e.Name + "_" + f.Name + "_fkey"), Columns: []string{f.Name},
					RefTable: modelSchema + "." + f.References, RefColumns: []string{"id"}})
				t.Indexes = append(t.Indexes, "CREATE INDEX "+qid(limit(e.Name+"_"+f.Name+"_idx"))+" ON "+qid(modelSchema, e.Name)+" ("+qid(f.Name)+")")
			}
			if f.Unique {
				t.Indexes = append(t.Indexes, "CREATE UNIQUE INDEX "+qid(limit(e.Name+"_"+f.Name+"_key"))+" ON "+qid(modelSchema, e.Name)+" ("+qid(f.Name)+")")
			}
		}
		snap.Tables = append(snap.Tables, t)
	}
	return snap
}

func limit(s string) string {
	if len(s) <= 63 {
		return s
	}
	h := sha256.Sum256([]byte(s))
	return s[:54] + "_" + hex.EncodeToString(h[:4])
}

// renderDDL is the SQL the provider runs for the model, for review before setup.
func renderDDL(schema string, m []Entity) string {
	var b strings.Builder
	fmt.Fprintf(&b, "CREATE SCHEMA IF NOT EXISTS %s;\n", qid(schema))
	snap := snapshot(m)
	for _, t := range snap.Tables {
		defs := []string{}
		for _, c := range t.Columns {
			d := qid(c.Name) + " " + c.Type
			if c.Default != "" {
				d += " DEFAULT " + c.Default
			}
			if !c.Nullable {
				d += " NOT NULL"
			}
			defs = append(defs, d)
		}
		defs = append(defs, "PRIMARY KEY (\"id\")")
		fmt.Fprintf(&b, "\nCREATE TABLE %s (\n  %s\n);\n", qid(schema, t.Name), strings.Join(defs, ",\n  "))
	}
	for _, t := range snap.Tables {
		for _, fk := range t.ForeignKeys {
			fmt.Fprintf(&b, "ALTER TABLE %s ADD CONSTRAINT %s FOREIGN KEY (%s) REFERENCES %s (\"id\");\n", qid(schema, t.Name), qid(fk.Name),
				qid(fk.Columns[0]), qid(schema, strings.TrimPrefix(fk.RefTable, modelSchema+".")))
		}
		for _, ix := range t.Indexes {
			fmt.Fprintf(&b, "%s;\n", strings.ReplaceAll(ix, qid(modelSchema)+".", qid(schema)+"."))
		}
	}
	return b.String()
}

func jsonSchemaOf(f Field) map[string]any {
	switch f.Type {
	case "string":
		return map[string]any{"type": "string"}
	case "integer":
		return map[string]any{"type": "integer", "format": "int32"}
	case "bigint":
		return map[string]any{"type": "integer", "format": "int64"}
	case "number":
		return map[string]any{"type": "number"}
	case "boolean":
		return map[string]any{"type": "boolean"}
	case "timestamp":
		return map[string]any{"type": "string", "format": "date-time"}
	case "date":
		return map[string]any{"type": "string", "format": "date"}
	case "uuid":
		return map[string]any{"type": "string", "format": "uuid"}
	case "reference":
		return map[string]any{"type": "string", "format": "uuid", "description": "id of a " + f.References}
	default:
		return map[string]any{"description": "any JSON value"}
	}
}

func pascal(s string) string {
	var b strings.Builder
	for _, p := range strings.Split(s, "_") {
		if p != "" {
			b.WriteString(strings.ToUpper(p[:1]) + p[1:])
		}
	}
	return b.String()
}

// renderOpenAPI is the API contract of the model: list, create, read, update and delete.
func renderOpenAPI(title, version string, m []Entity) map[string]any {
	schemas := map[string]any{
		"Error": map[string]any{"type": "object", "required": []string{"code", "message"},
			"properties": map[string]any{"code": map[string]any{"type": "string"}, "message": map[string]any{"type": "string"}}},
	}
	paths := map[string]any{}
	idParam := map[string]any{"name": "id", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}
	errResp := func(d string) map[string]any {
		return map[string]any{"description": d, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/Error"}}}}
	}
	for _, e := range m {
		n := pascal(e.Name)
		props := map[string]any{
			"id":         map[string]any{"type": "string", "format": "uuid", "readOnly": true},
			"created_at": map[string]any{"type": "string", "format": "date-time", "readOnly": true},
			"updated_at": map[string]any{"type": "string", "format": "date-time", "readOnly": true},
		}
		inProps := map[string]any{}
		req := []string{}
		for _, f := range e.Fields {
			props[f.Name] = jsonSchemaOf(f)
			inProps[f.Name] = jsonSchemaOf(f)
			if f.Required {
				req = append(req, f.Name)
			}
		}
		schemas[n] = map[string]any{"type": "object", "required": append([]string{"id", "created_at", "updated_at"}, req...), "properties": props}
		schemas[n+"Input"] = map[string]any{"type": "object", "required": req, "properties": inProps, "additionalProperties": false}
		schemas[n+"Patch"] = map[string]any{"type": "object", "properties": inProps, "additionalProperties": false, "minProperties": 1}
		one := map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/" + n}}}
		body := func(s string) map[string]any {
			return map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/" + s}}}}
		}
		paths["/"+e.Name] = map[string]any{
			"get": map[string]any{"operationId": "list" + n, "tags": []string{e.Name}, "summary": "List " + e.Name,
				"parameters": []any{
					map[string]any{"name": "limit", "in": "query", "schema": map[string]any{"type": "integer", "minimum": 1, "maximum": 500, "default": 50}},
					map[string]any{"name": "after", "in": "query", "description": "return items whose id sorts after this id", "schema": map[string]any{"type": "string", "format": "uuid"}},
				},
				"responses": map[string]any{"200": map[string]any{"description": "A page of " + e.Name, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{
					"type": "object", "required": []string{"items"}, "properties": map[string]any{"items": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/" + n}}}}}}}}},
			"post": map[string]any{"operationId": "create" + n, "tags": []string{e.Name}, "summary": "Create a " + e.Name, "requestBody": body(n + "Input"),
				"responses": map[string]any{"201": map[string]any{"description": "Created", "content": one}, "400": errResp("Invalid input")}},
		}
		paths["/"+e.Name+"/{id}"] = map[string]any{
			"parameters": []any{idParam},
			"get": map[string]any{"operationId": "get" + n, "tags": []string{e.Name}, "summary": "Read a " + e.Name,
				"responses": map[string]any{"200": map[string]any{"description": "The " + e.Name, "content": one}, "404": errResp("Not found")}},
			"patch": map[string]any{"operationId": "update" + n, "tags": []string{e.Name}, "summary": "Update a " + e.Name, "requestBody": body(n + "Patch"),
				"responses": map[string]any{"200": map[string]any{"description": "Updated", "content": one}, "400": errResp("Invalid input"), "404": errResp("Not found")}},
			"delete": map[string]any{"operationId": "delete" + n, "tags": []string{e.Name}, "summary": "Delete a " + e.Name,
				"responses": map[string]any{"204": map[string]any{"description": "Deleted"}, "404": errResp("Not found"), "409": errResp("Still referenced")}},
		}
	}
	return map[string]any{"openapi": "3.1.0", "info": map[string]any{"title": title + " API", "version": version}, "paths": paths,
		"components": map[string]any{"schemas": schemas}}
}

// verifyModel compares every expected column with the schema the database reports.
func verifyModel(m []Entity, obs *provider.SchemaSnapshot) []string {
	out := []string{}
	if obs == nil || !obs.Exists {
		return []string{"schema was not found after setup"}
	}
	for _, t := range snapshot(m).Tables {
		var have *provider.TableShape
		for i := range obs.Tables {
			if obs.Tables[i].Name == t.Name {
				have = &obs.Tables[i]
			}
		}
		if have == nil {
			out = append(out, "table "+t.Name+" is missing")
			continue
		}
		if !slices.Equal(have.PrimaryKey, []string{"id"}) {
			out = append(out, fmt.Sprintf("%s: primary key is %v, expected [id]", t.Name, have.PrimaryKey))
		}
		for _, c := range t.Columns {
			hc, ok := have.Column(c.Name)
			want := c.Type
			for _, v := range pgTypes {
				if v[0] == c.Type {
					want = v[1]
				}
			}
			switch {
			case !ok:
				out = append(out, t.Name+"."+c.Name+" is missing")
			case hc.Type != want:
				out = append(out, fmt.Sprintf("%s.%s is %s, expected %s", t.Name, c.Name, hc.Type, want))
			case hc.Nullable != c.Nullable:
				out = append(out, fmt.Sprintf("%s.%s nullability differs (table existed before?)", t.Name, c.Name))
			}
		}
		if len(have.ForeignKeys) < len(t.ForeignKeys) {
			out = append(out, fmt.Sprintf("%s has %d foreign keys, expected %d", t.Name, len(have.ForeignKeys), len(t.ForeignKeys)))
		}
	}
	return out
}

// SetupData validates the model, renders its tables and API contract, and (unless dry run)
// queues the worker job that creates the tables.
func (s *Service) SetupData(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, ideaID, corrID string, in DataModelInput) (*DataModel, error) {
	if s.Data == nil {
		return nil, &Error{501, "data model setup is not configured"}
	}
	x, err := s.GetIdea(ctx, tx, ideaID)
	if err != nil {
		return nil, err
	}
	if x.Status != "accepted" || x.ProjectID == nil {
		return nil, conflict("accept an architecture first; the data layer follows the accepted architecture")
	}
	if err := in.normalize(x.Name); err != nil {
		return nil, err
	}
	conn, err := s.Data.Discovery.Get(ctx, tx, in.ConnectionID)
	if err != nil {
		return nil, bad("connection not found")
	}
	allowed := strs(x.Decision["providers"])
	if !slices.Contains(allowed, conn.Provider) {
		return nil, bad("connection %s uses %s, which the accepted architecture (%s) does not include", conn.Name, conn.Provider, strings.Join(allowed, ", "))
	}
	p, ok := s.Data.Registry.Get(conn.Provider)
	if !ok {
		return nil, bad("provider %s is not installed", conn.Provider)
	}
	if _, ok := p.(provider.SchemaProvisioner); !ok {
		return nil, bad("connection %s (%s) cannot create schemas", conn.Name, conn.Provider)
	}
	if conn.Status != "connected" {
		return nil, conflict("connection %s is %s; it must be connected", conn.Name, conn.Status)
	}
	if conn.ProjectID != nil && *conn.ProjectID != *x.ProjectID {
		return nil, bad("connection %s belongs to another project", conn.Name)
	}
	if s.Environments != nil && s.Environments.Resources != nil {
		if err := s.Environments.Resources.CheckBindings(ctx, tx, *x.ProjectID, []string{conn.ID}); err != nil {
			return nil, err
		}
	}
	ents, _ := json.Marshal(in.Entities)
	sum := sha256.Sum256(append([]byte(in.Schema+"\n"), ents...))
	digest := hex.EncodeToString(sum[:])
	var version int
	if err := tx.QueryRow(ctx, `SELECT COALESCE(max(version),0)+1 FROM product_data_models WHERE idea_id=$1`, x.ID).Scan(&version); err != nil {
		return nil, err
	}
	var running bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM product_data_models WHERE idea_id=$1 AND status='provisioning')`, x.ID).Scan(&running); err != nil {
		return nil, err
	}
	if running && !in.DryRun {
		return nil, conflict("a data model setup is already running for this product")
	}
	api, _ := json.Marshal(renderOpenAPI(x.Title, fmt.Sprintf("%d.0.0", version), in.Entities))
	status := "provisioning"
	if in.DryRun {
		status = "planned"
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO product_data_models (id,tenant_id,cell_id,idea_id,version,connection_id,schema_name,entities,digest,ddl,openapi,status,created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, id, tenantID, cellID, x.ID, version, conn.ID, in.Schema, ents, digest, renderDDL(in.Schema, in.Entities), api, status, actor); err != nil {
		return nil, err
	}
	if !in.DryRun {
		runID, err := s.Data.Engine.StartRun(ctx, tx, tenantID, cellID, "product.data_model", "product_data_model:"+id, corrID, actor)
		if err != nil {
			return nil, err
		}
		if _, err := s.Data.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolMigration, Kind: jobs.KindDataModel,
			Key: "product_data_model:" + id, Input: jobs.DataModelInput{ModelID: id, Connection: conn.Ref(), Schema: in.Schema, Model: snapshot(in.Entities)}, MaxAttempts: 3}); err != nil {
			return nil, err
		}
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "product.data_model_requested", Target: "product_idea:" + x.ID,
		Outcome: "success", Payload: map[string]any{"model_id": id, "version": version, "connection": conn.ID, "schema": in.Schema, "entities": len(in.Entities), "dry_run": in.DryRun, "digest": digest}}); err != nil {
		return nil, err
	}
	return s.DataModel(ctx, tx, x.ID, id)
}

const dmCols = `id::text,idea_id::text,version,connection_id::text,schema_name,entities,digest,ddl,openapi,status,result,mismatches,evidence_id::text,error,created_by,created_at,finished_at`

func scanDM(r pgx.CollectableRow) (DataModel, error) {
	var d DataModel
	var ents []byte
	var res []byte
	err := r.Scan(&d.ID, &d.IdeaID, &d.Version, &d.ConnectionID, &d.Schema, &ents, &d.Digest, &d.DDL, &d.OpenAPI, &d.Status, &res, &d.Mismatches,
		&d.EvidenceID, &d.Error, &d.CreatedBy, &d.CreatedAt, &d.FinishedAt)
	if err == nil {
		err = json.Unmarshal(ents, &d.Entities)
	}
	if len(res) > 0 {
		d.Result = res
	}
	if d.Mismatches == nil {
		d.Mismatches = []string{}
	}
	return d, err
}

// DataModel reads one data model of a product.
func (s *Service) DataModel(ctx context.Context, tx pgx.Tx, ideaID, id string) (*DataModel, error) {
	if !ids.Valid(id) || !ids.Valid(ideaID) {
		return nil, notFound("data model")
	}
	rows, err := tx.Query(ctx, `SELECT `+dmCols+` FROM product_data_models WHERE id=$1 AND idea_id=$2`, id, ideaID)
	if err != nil {
		return nil, err
	}
	d, err := pgx.CollectExactlyOneRow(rows, scanDM)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, notFound("data model")
	}
	return &d, err
}

// DataModels lists a product's data models, newest first.
func (s *Service) DataModels(ctx context.Context, tx pgx.Tx, ideaID string) ([]DataModel, error) {
	if !ids.Valid(ideaID) {
		return nil, notFound("idea")
	}
	rows, err := tx.Query(ctx, `SELECT `+dmCols+` FROM product_data_models WHERE idea_id=$1 ORDER BY version DESC`, ideaID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanDM)
}

// RegisterData hooks the worker job's outcome.
func (s *Service) RegisterData() {
	s.Data.Engine.Register(jobs.KindDataModel, workflow.Handler{OnSuccess: s.onDataModel, OnFailure: s.onDataModelFailed})
}

func (s *Service) onDataModelFailed(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.DataModelInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	return s.finishData(ctx, tx, job.TenantID, job.CellID, in.ModelID, "failed", nil, []string{}, class+": "+msg)
}

func (s *Service) onDataModel(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.DataModelInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var res jobs.DataModelResult
	if err := json.Unmarshal(result, &res); err != nil {
		return err
	}
	var ents []byte
	if err := tx.QueryRow(ctx, `SELECT entities FROM product_data_models WHERE id=$1`, in.ModelID).Scan(&ents); err != nil {
		return err
	}
	var m []Entity
	if err := json.Unmarshal(ents, &m); err != nil {
		return err
	}
	mis := verifyModel(m, res.Observed)
	status, msg := "ready", ""
	if len(mis) > 0 {
		status, msg = "failed", fmt.Sprintf("%d differences between the model and the database", len(mis))
	}
	return s.finishData(ctx, tx, job.TenantID, job.CellID, in.ModelID, status, result, mis, msg)
}

func (s *Service) finishData(ctx context.Context, tx pgx.Tx, tenantID, cellID, id, status string, result json.RawMessage, mis []string, msg string) error {
	var errp *string
	if msg != "" {
		errp = &msg
	}
	if _, err := tx.Exec(ctx, `UPDATE product_data_models SET status=$2, result=$3, mismatches=$4, error=$5, finished_at=now() WHERE id=$1 AND status='provisioning'`,
		id, status, result, mis, errp); err != nil {
		return err
	}
	var ideaID, digest, schema string
	var version int
	if err := tx.QueryRow(ctx, `SELECT idea_id::text,digest,schema_name,version FROM product_data_models WHERE id=$1`, id).Scan(&ideaID, &digest, &schema, &version); err != nil {
		return err
	}
	sum := map[string]any{"model_id": id, "version": version, "schema": schema, "digest": digest, "status": status, "mismatches": mis}
	b := &evidence.Bundle{Subject: "product_data_model:" + id, Kind: "product_data_model", CreatedAt: time.Now().UTC(), Summary: sum}
	if len(result) > 0 {
		it, err := evidence.NewItem("setup", json.RawMessage(result))
		if err != nil {
			return err
		}
		b.Items = append(b.Items, it)
	}
	rec, err := s.Evidence.Save(ctx, tx, tenantID, cellID, b)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE product_data_models SET evidence_id=$2 WHERE id=$1`, id, rec.ID); err != nil {
		return err
	}
	outcome := "success"
	if status != "ready" {
		outcome = "failure"
	}
	_, err = audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: "system", ActorKind: "system", Action: "product.data_model_" + status, Target: "product_idea:" + ideaID,
		Outcome: outcome, Payload: sum})
	return err
}
