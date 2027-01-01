package postgres

// Vector collections (CAP-AIC-009): pgvector tables for retrieval-augmented generation,
// created and dropped through the change pipeline. A collection is a table with an id,
// content, metadata and a fixed-dimension embedding, an approximate-nearest-neighbour index
// for its distance metric, and a table comment that marks it for discovery.

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/pkg/provider"
)

// VectorMetrics maps a metric to its pgvector operator class and distance operator.
var VectorMetrics = map[string]struct{ OpClass, Operator string }{
	"cosine":        {"vector_cosine_ops", "<=>"},
	"l2":            {"vector_l2_ops", "<->"},
	"inner_product": {"vector_ip_ops", "<#>"},
}

const vectorTag = "aetherion:vector_collection"

func vectorOps() []provider.OperationSpec {
	dbp := provider.ParamSpec{Name: "database", Type: "string", Required: true}
	sp := provider.ParamSpec{Name: "schema", Type: "string", Required: true}
	np := provider.ParamSpec{Name: "name", Type: "string", Required: true, Description: "Collection (table) name"}
	return []provider.OperationSpec{
		{Name: "postgres.create_vector_collection", Title: "Create vector collection", Support: provider.SupportedWithLimits, BaseRisk: "low", Idempotent: true, PlanExact: true,
			Description: "Enables the pgvector extension if needed and creates a collection table (id, content, metadata jsonb, embedding vector(n)) with an HNSW or IVFFlat index for the metric.",
			Rollback:    "postgres.drop_vector_collection",
			Undo:        provider.UndoBy("postgres.drop_vector_collection", "database", "schema", "name"),
			Params: []provider.ParamSpec{dbp, sp, np, {Name: "dimensions", Type: "int", Required: true, Description: "Embedding size, 1-2000 (the indexable limit)"},
				{Name: "metric", Type: "string", Default: "cosine", Enum: []string{"cosine", "l2", "inner_product"}},
				{Name: "index", Type: "string", Default: "hnsw", Enum: []string{"hnsw", "ivfflat", "none"}},
				{Name: "lists", Type: "int", Default: 100, Description: "IVFFlat lists (ignored for HNSW)"}},
			Limitations: []string{"needs the pgvector extension to be available on the server (CREATE EXTENSION needs the right privilege)",
				"an IVFFlat index built on an empty table has poor recall until it is rebuilt after loading"}},
		{Name: "postgres.drop_vector_collection", Title: "Drop vector collection", Support: provider.Supported, BaseRisk: "high", Destructive: true, Idempotent: true, PlanExact: true,
			Description: "DROP TABLE of a table marked as a vector collection.", Rollback: "none: embeddings are only recoverable from a backup or by re-embedding",
			Params: []provider.ParamSpec{dbp, sp, np}},
	}
}

func isVectorOp(op string) bool {
	return op == "postgres.create_vector_collection" || op == "postgres.drop_vector_collection"
}

type vop struct {
	database, schema, name, metric, index string
	dims, lists                           int
}

func parseVectorOp(r provider.ChangeRequest) (vop, error) {
	o := vop{database: provider.StringParam(r.Params, "database"), schema: provider.StringParam(r.Params, "schema"), name: provider.StringParam(r.Params, "name"),
		metric: provider.StringParam(r.Params, "metric"), index: provider.StringParam(r.Params, "index"),
		dims: provider.IntParam(r.Params, "dimensions", 0), lists: provider.IntParam(r.Params, "lists", 100)}
	if o.metric == "" {
		o.metric = "cosine"
	}
	if o.index == "" {
		o.index = "hnsw"
	}
	switch {
	case !validDBName(o.database):
		return o, provider.Business("parameter database is required")
	case !identRe.MatchString(o.schema) || strings.HasPrefix(o.schema, "pg_") || o.schema == "information_schema":
		return o, provider.Business("parameter schema must be a lowercase, non-system identifier")
	case !identRe.MatchString(o.name) || len(o.name) > 50:
		return o, provider.Business("parameter name must be a lowercase identifier of at most 50 characters")
	}
	if r.Operation == "postgres.create_vector_collection" {
		if _, ok := VectorMetrics[o.metric]; !ok {
			return o, provider.Business("metric must be cosine, l2 or inner_product")
		}
		if o.index != "hnsw" && o.index != "ivfflat" && o.index != "none" {
			return o, provider.Business("index must be hnsw, ivfflat or none")
		}
		if o.dims < 1 || o.dims > 2000 {
			return o, provider.Business("dimensions must be 1-2000")
		}
		if o.lists < 1 || o.lists > 32768 {
			return o, provider.Business("lists must be 1-32768")
		}
	}
	return o, nil
}

// collection reports whether schema.name is a marked collection, and its embedding type.
func collection(ctx context.Context, conn *pgx.Conn, schema, name string) (exists, marked bool, embType string, err error) {
	var comment, typ *string
	err = conn.QueryRow(ctx, `SELECT obj_description(c.oid, 'pg_class'), (SELECT format_type(a.atttypid, a.atttypmod) FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attname='embedding' AND NOT a.attisdropped)
		FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relname=$2 AND c.relkind='r'`, schema, name).Scan(&comment, &typ)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, "", nil
	}
	if err != nil {
		return false, false, "", err
	}
	if typ != nil {
		embType = *typ
	}
	return true, comment != nil && strings.HasPrefix(*comment, vectorTag), embType, nil
}

func (p *Provider) planVector(ctx context.Context, c provider.Connection, r provider.ChangeRequest) (*provider.Plan, vop, error) {
	o, err := parseVectorOp(r)
	if err != nil {
		return nil, o, err
	}
	conn, pc, err := p.connect(ctx, c, o.database)
	if err != nil {
		return nil, o, err
	}
	defer conn.Close(ctx)
	ref := serverRef(pc) + "/db/" + o.database + "/schema/" + o.schema + "/rel/" + o.name
	plan := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{}}
	var schemaOK bool
	if err := conn.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname=$1)`, o.schema).Scan(&schemaOK); err != nil {
		return nil, o, classify("inspect schema", err)
	}
	exists, marked, embType, err := collection(ctx, conn, o.schema, o.name)
	if err != nil {
		return nil, o, classify("inspect collection", err)
	}
	switch r.Operation {
	case "postgres.create_vector_collection":
		if !schemaOK {
			return nil, o, provider.Business("schema %s does not exist; create it first", o.schema)
		}
		var available, installed bool
		var version *string
		if err := conn.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_available_extensions WHERE name='vector'), EXISTS(SELECT 1 FROM pg_extension WHERE extname='vector'),
			(SELECT default_version FROM pg_available_extensions WHERE name='vector')`).Scan(&available, &installed, &version); err != nil {
			return nil, o, classify("inspect extensions", err)
		}
		if !available {
			return nil, o, provider.Business("the pgvector extension is not available on this server; install it (for example the pgvector/pgvector image or the postgresql-<version>-pgvector package)")
		}
		if version != nil {
			plan.Facts["pgvector_version"] = *version
		}
		want := fmt.Sprintf("vector(%d)", o.dims)
		if exists {
			if !marked || embType != want {
				return nil, o, provider.Business("table %s.%s exists and is not a %s collection", o.schema, o.name, want)
			}
			plan.Noop = true
			plan.Changes = []provider.PlannedChange{{Action: "noop", Type: "postgres.vector_collection", ProviderRef: ref, Detail: "collection already exists"}}
			return plan, o, nil
		}
		m := VectorMetrics[o.metric]
		if !installed {
			plan.Statements = append(plan.Statements, "CREATE EXTENSION IF NOT EXISTS vector")
			plan.Changes = append(plan.Changes, provider.PlannedChange{Action: "create", Type: "postgres.extension", ProviderRef: serverRef(pc) + "/db/" + o.database + "/ext/vector"})
		}
		rel := qi(o.schema, o.name)
		plan.Statements = append(plan.Statements,
			fmt.Sprintf("CREATE TABLE %s (id text PRIMARY KEY, content text NOT NULL, metadata jsonb NOT NULL DEFAULT '{}', embedding %s NOT NULL, created_at timestamptz NOT NULL DEFAULT now())", rel, want),
			fmt.Sprintf("COMMENT ON TABLE %s IS %s", rel, lit(fmt.Sprintf("%s metric=%s dimensions=%d", vectorTag, o.metric, o.dims))))
		switch o.index {
		case "hnsw":
			plan.Statements = append(plan.Statements, fmt.Sprintf("CREATE INDEX %s ON %s USING hnsw (embedding %s)", qi(o.name+"_embedding_idx"), rel, m.OpClass))
		case "ivfflat":
			plan.Statements = append(plan.Statements, fmt.Sprintf("CREATE INDEX %s ON %s USING ivfflat (embedding %s) WITH (lists = %d)", qi(o.name+"_embedding_idx"), rel, m.OpClass, o.lists))
			plan.Warnings = append(plan.Warnings, "IVFFlat clusters are learned from the rows present when the index is built; rebuild it (REINDEX) after the first bulk load")
		}
		plan.Statements = append(plan.Statements, fmt.Sprintf("CREATE INDEX %s ON %s USING gin (metadata)", qi(o.name+"_metadata_idx"), rel))
		plan.Changes = append(plan.Changes, provider.PlannedChange{Action: "create", Type: "postgres.vector_collection", ProviderRef: ref,
			Detail: fmt.Sprintf("%d dimensions, %s distance, %s index", o.dims, o.metric, o.index)})
	case "postgres.drop_vector_collection":
		if !exists {
			plan.Noop = true
			plan.Changes = []provider.PlannedChange{{Action: "noop", Type: "postgres.vector_collection", ProviderRef: ref, Detail: "collection does not exist"}}
			return plan, o, nil
		}
		if !marked {
			return nil, o, provider.Business("table %s.%s is not a vector collection", o.schema, o.name)
		}
		var est int64
		_ = conn.QueryRow(ctx, `SELECT GREATEST(c.reltuples::bigint, 0) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relname=$2`, o.schema, o.name).Scan(&est)
		plan.Facts["estimated_rows_lost"] = map[string]any{"value": est, "level": "estimate", "source": "pg_class.reltuples"}
		plan.Statements = []string{"DROP TABLE " + qi(o.schema, o.name) + " RESTRICT"}
		plan.Changes = []provider.PlannedChange{{Action: "delete", Type: "postgres.vector_collection", ProviderRef: ref}}
	}
	return plan, o, nil
}

func (p *Provider) applyVector(ctx context.Context, c provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	plan, o, err := p.planVector(ctx, c, r)
	if err != nil {
		return nil, err
	}
	if plan.Noop {
		return &provider.ApplyResult{Applied: false, Output: []string{"no-op: target already in desired state"}}, nil
	}
	conn, _, err := p.connect(ctx, c, o.database)
	if err != nil {
		return nil, err
	}
	defer conn.Close(ctx)
	tx, err := conn.Begin(ctx)
	if err != nil {
		return nil, classify("begin", err)
	}
	defer tx.Rollback(ctx)
	res := &provider.ApplyResult{Applied: true}
	for _, stmt := range plan.Statements {
		if _, err := tx.Exec(ctx, stmt); err != nil {
			return nil, classify("apply", err)
		}
		res.Output = append(res.Output, "executed: "+stmt)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, classify("commit", err)
	}
	return res, nil
}

func (p *Provider) verifyVector(ctx context.Context, c provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	o, err := parseVectorOp(r)
	if err != nil {
		return nil, err
	}
	conn, _, err := p.connect(ctx, c, o.database)
	if err != nil {
		return &provider.VerifyResult{Outcome: provider.Inconclusive, Checks: []provider.Check{{Name: "connect", Detail: err.Error()}}}, nil
	}
	defer conn.Close(ctx)
	exists, marked, embType, err := collection(ctx, conn, o.schema, o.name)
	if err != nil {
		return &provider.VerifyResult{Outcome: provider.Inconclusive, Checks: []provider.Check{{Name: "inspect collection", Detail: err.Error()}}}, nil
	}
	v := &provider.VerifyResult{}
	if r.Operation == "postgres.drop_vector_collection" {
		v.Checks = append(v.Checks, provider.Check{Name: "collection table absent", Passed: !exists, Detail: o.schema + "." + o.name})
	} else {
		want := "vector(" + strconv.Itoa(o.dims) + ")"
		v.Checks = append(v.Checks, provider.Check{Name: "collection table exists and is marked", Passed: exists && marked, Detail: o.schema + "." + o.name},
			provider.Check{Name: "embedding column is " + want, Passed: embType == want, Detail: embType})
		if o.index != "none" {
			var am, opc string
			var valid bool
			err := conn.QueryRow(ctx, `SELECT am.amname, opc.opcname, i.indisvalid FROM pg_index i JOIN pg_class ic ON ic.oid=i.indexrelid JOIN pg_am am ON am.oid=ic.relam
				JOIN pg_opclass opc ON opc.oid=i.indclass[0] JOIN pg_namespace n ON n.oid=ic.relnamespace WHERE n.nspname=$1 AND ic.relname=$2`, o.schema, o.name+"_embedding_idx").Scan(&am, &opc, &valid)
			want := o.index + "/" + VectorMetrics[o.metric].OpClass
			v.Checks = append(v.Checks, provider.Check{Name: "embedding index is " + want + " and valid", Passed: err == nil && am+"/"+opc == want && valid, Detail: am + "/" + opc})
		}
		// A probe: a nearest-neighbour query plans and runs against the collection.
		zero := "[" + strings.TrimSuffix(strings.Repeat("0,", o.dims), ",") + "]"
		_, qerr := conn.Exec(ctx, fmt.Sprintf("SELECT id FROM %s ORDER BY embedding %s $1::vector LIMIT 1", qi(o.schema, o.name), VectorMetrics[o.metric].Operator), zero)
		v.Checks = append(v.Checks, provider.Check{Name: "nearest-neighbour query runs", Passed: qerr == nil, Detail: errString(qerr)})
	}
	v.Outcome = provider.Verified
	for _, ch := range v.Checks {
		if !ch.Passed {
			v.Outcome = provider.VerifyFailed
		}
	}
	return v, nil
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
