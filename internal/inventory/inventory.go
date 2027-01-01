// Package inventory maintains the canonical resource graph: entities, relationships and
// temporal history (ADR-0003). Discovery observations are ingested idempotently: ingesting
// the same observation twice creates no duplicates and no new history versions.
package inventory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/pkg/provider"
)

// Entity is a canonical resource.
type Entity struct {
	ID             string         `json:"id"`
	ConnectionID   *string        `json:"connection_id,omitempty"`
	ProjectID      *string        `json:"project_id,omitempty"`
	Type           string         `json:"type"`
	Name           string         `json:"name"`
	Provider       string         `json:"provider"`
	ProviderRef    string         `json:"provider_ref"`
	OwnerRef       string         `json:"owner_ref"`
	ManagementMode string         `json:"management_mode"`
	LifecycleState string         `json:"lifecycle_state"`
	DesiredState   map[string]any `json:"desired_state,omitempty"`
	ObservedState  map[string]any `json:"observed_state"`
	Attrs          map[string]any `json:"attrs"`
	Classification string         `json:"classification"`
	ClassSource    string         `json:"classification_source"`
	Location       Location       `json:"location"`
	GovernedAt     *time.Time     `json:"governed_at,omitempty"`
	GovernedBy     *string        `json:"governed_by,omitempty"`
	Simulated      bool           `json:"simulated"`
	Version        int            `json:"version"`
	FirstSeen      time.Time      `json:"first_seen"`
	LastSeen       time.Time      `json:"last_seen"`
}

// Relationship is a graph edge.
type Relationship struct {
	ID              string     `json:"id"`
	SrcID           string     `json:"src_id"`
	DstID           string     `json:"dst_id"`
	Type            string     `json:"type"`
	Confidence      float64    `json:"confidence"`
	DiscoveryMethod string     `json:"discovery_method"`
	Source          string     `json:"source"`
	ValidFrom       time.Time  `json:"valid_from"`
	ValidTo         *time.Time `json:"valid_to,omitempty"`
	LastSeen        time.Time  `json:"last_seen"`
}

// IngestStats summarises an ingestion.
type IngestStats struct {
	EntitiesCreated       int      `json:"entities_created"`
	EntitiesChanged       int      `json:"entities_changed"`
	EntitiesUnchanged     int      `json:"entities_unchanged"`
	EntitiesMissing       int      `json:"entities_missing"`
	EntitiesNotRead       int      `json:"entities_not_read"` // not seen because that part could not be read; left as they were
	RelationshipsCreated  int      `json:"relationships_created"`
	RelationshipsRetained int      `json:"relationships_retained"`
	RelationshipsClosed   int      `json:"relationships_closed"`
	RelationshipsDangling int      `json:"relationships_dangling"`
	UnknownTypes          []string `json:"unknown_types,omitempty"`
	SchemaProblems        []string `json:"schema_problems,omitempty"`
}

// IngestOptions identify the source of an observation.
type IngestOptions struct {
	TenantID, CellID, ConnectionID, ProjectID, Provider, ManagementMode, Source string
	Simulated                                                                   bool
}

func stateHash(e provider.EntityObservation) string {
	b, _ := json.Marshal([]any{e.Type, e.Name, e.Attrs, e.ObservedState, e.Classification})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func snapshot(e provider.EntityObservation, lifecycle string) map[string]any {
	return map[string]any{"type": e.Type, "name": e.Name, "attrs": e.Attrs, "observed_state": e.ObservedState,
		"classification": e.Classification, "lifecycle_state": lifecycle}
}

type existing struct {
	id, typ, hash, lifecycle, conn string
	version                        int
}

// edgeChunk is how many relationships one statement writes.
const edgeChunk = 5000

// edgeRows collects relationships column by column, to write many with one statement.
type edgeRows struct {
	id, src, dst, typ, method []string
	conf                      []float64
}

func (e *edgeRows) add(id, src, dst, typ, method string, conf float64) {
	e.id, e.src, e.dst = append(e.id, id), append(e.src, src), append(e.dst, dst)
	e.typ, e.method, e.conf = append(e.typ, typ), append(e.method, method), append(e.conf, conf)
}

// queue writes the collected relationships and starts over. Rows are taken in a fixed order, so
// two discoveries that see the same relationships do not block each other.
func (e *edgeRows) queue(batch *pgx.Batch, o IngestOptions, now time.Time) {
	if len(e.id) == 0 {
		return
	}
	batch.Queue(`WITH x AS (SELECT * FROM unnest($1::uuid[],$2::uuid[],$3::uuid[],$4::text[],$5::text[],$6::float8[]) AS x(id,src_id,dst_id,type,method,conf)), r AS (
			INSERT INTO relationships(id,tenant_id,cell_id,src_id,dst_id,type,confidence,discovery_method,source,valid_from,last_seen)
			SELECT id,$7::uuid,$8::text,src_id,dst_id,type,conf,method,$9::text,$10::timestamptz,$10::timestamptz FROM x ORDER BY src_id,dst_id,type
			ON CONFLICT (tenant_id,src_id,dst_id,type) WHERE valid_to IS NULL DO UPDATE SET last_seen=greatest(relationships.last_seen,EXCLUDED.last_seen)
			RETURNING id,src_id,dst_id,type)
		INSERT INTO relationship_sources(relationship_id,tenant_id,source,confidence,discovery_method,last_seen)
		SELECT r.id,$7::uuid,$9::text,x.conf,x.method,$10::timestamptz FROM r JOIN x USING (src_id,dst_id,type) ORDER BY r.id
		ON CONFLICT (relationship_id,source) DO UPDATE SET confidence=EXCLUDED.confidence, discovery_method=EXCLUDED.discovery_method, last_seen=EXCLUDED.last_seen`,
		e.id, e.src, e.dst, e.typ, e.method, e.conf, o.TenantID, o.CellID, o.Source, now)
	*e = edgeRows{}
}

// Ingest merges an observation into the graph inside tx. Entities and relationships that were not
// observed count as gone, except in the parts the observation says it could not read.
func Ingest(ctx context.Context, tx pgx.Tx, o IngestOptions, obs *provider.Observation) (*IngestStats, error) {
	st := &IngestStats{}
	now := obs.ObservedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var projectID *string
	if o.ProjectID != "" {
		projectID = &o.ProjectID
	}
	unknown := map[string]bool{}
	for _, e := range obs.Entities {
		known, problems := ValidateAttrs(e.Type, e.Attrs)
		if !known && !unknown[e.Type] {
			unknown[e.Type] = true
			st.UnknownTypes = append(st.UnknownTypes, e.Type)
		}
		if len(st.SchemaProblems) < 50 {
			st.SchemaProblems = append(st.SchemaProblems, problems...)
		}
	}
	cur := map[string]existing{}
	rows, err := tx.Query(ctx, `SELECT provider_ref,type,id,state_hash,lifecycle_state,version,COALESCE(connection_id::text,'') FROM entities WHERE tenant_id=$1 AND provider=$2`, o.TenantID, o.Provider)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var ref string
		var e existing
		if err := rows.Scan(&ref, &e.typ, &e.id, &e.hash, &e.lifecycle, &e.version, &e.conn); err != nil {
			rows.Close()
			return nil, err
		}
		cur[ref] = e
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	kept := map[string]bool{} // ids of entities in parts of the target this run could not read

	refToID := map[string]string{}
	seen := map[string]bool{}
	var same []string // unchanged entities, updated together
	batch := &pgx.Batch{}
	for _, e := range obs.Entities {
		if e.ProviderRef == "" || e.Type == "" || seen[e.ProviderRef] {
			continue
		}
		seen[e.ProviderRef] = true
		if e.Classification == "" {
			e.Classification = "internal"
		}
		if e.Attrs == nil {
			e.Attrs = map[string]any{}
		}
		if e.ObservedState == nil {
			e.ObservedState = map[string]any{}
		}
		h := stateHash(e)
		snap := snapshot(e, "active")
		if ex, ok := cur[e.ProviderRef]; ok {
			refToID[e.ProviderRef] = ex.id
			if ex.hash == h && ex.lifecycle == "active" {
				st.EntitiesUnchanged++
				same = append(same, ex.id)
				continue
			}
			st.EntitiesChanged++
			nv := ex.version + 1
			batch.Queue(`UPDATE entities SET name=$2, type=$3, attrs=$4, observed_state=$5,
				classification=CASE WHEN classification_source='governed' THEN classification ELSE $6 END, state_hash=$7,
				version=$8, lifecycle_state='active', last_seen=$9 WHERE id=$1`, ex.id, e.Name, e.Type, e.Attrs, e.ObservedState, NormalizeClass(e.Classification), h, nv, now)
			batch.Queue(`UPDATE entity_history SET valid_to=$2 WHERE entity_id=$1 AND valid_to IS NULL`, ex.id, now)
			batch.Queue(`INSERT INTO entity_history(tenant_id,entity_id,version,cell_id,valid_from,snapshot,source) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
				o.TenantID, ex.id, nv, o.CellID, now, snap, o.Source)
			continue
		}
		id := ids.New()
		refToID[e.ProviderRef] = id
		st.EntitiesCreated++
		batch.Queue(`INSERT INTO entities(id,tenant_id,cell_id,connection_id,project_id,type,name,provider,provider_ref,management_mode,
			observed_state,attrs,classification,simulated,state_hash,first_seen,last_seen)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$16)`,
			id, o.TenantID, o.CellID, o.ConnectionID, projectID, e.Type, e.Name, o.Provider, e.ProviderRef, o.ManagementMode,
			e.ObservedState, e.Attrs, NormalizeClass(e.Classification), o.Simulated, h, now)
		batch.Queue(`INSERT INTO entity_history(tenant_id,entity_id,version,cell_id,valid_from,snapshot,source) VALUES ($1,$2,1,$3,$4,$5,$6)`,
			o.TenantID, id, o.CellID, now, snap, o.Source)
	}
	// Entities from this connection that were not observed are marked missing (never deleted).
	for ref, ex := range cur {
		if seen[ref] || ex.lifecycle == "missing" {
			continue
		}
		if ex.conn != o.ConnectionID {
			continue
		}
		if slices.ContainsFunc(obs.Unread, func(s provider.Scope) bool { return s.Covers(ex.typ, ref) }) {
			st.EntitiesNotRead++
			kept[ex.id] = true
			continue
		}
		st.EntitiesMissing++
		nv := ex.version + 1
		batch.Queue(`UPDATE entities SET lifecycle_state='missing', version=$2 WHERE id=$1`, ex.id, nv)
		batch.Queue(`UPDATE entity_history SET valid_to=$2 WHERE entity_id=$1 AND valid_to IS NULL`, ex.id, now)
		batch.Queue(`INSERT INTO entity_history(tenant_id,entity_id,version,cell_id,valid_from,snapshot,source)
			SELECT tenant_id,id,$2,cell_id,$3,jsonb_build_object('type',type,'name',name,'attrs',attrs,'observed_state',observed_state,
			'classification',classification,'lifecycle_state','missing'),$4 FROM entities WHERE id=$1`, ex.id, nv, now, o.Source)
	}
	if len(same) > 0 {
		batch.Queue(`UPDATE entities SET last_seen=$2, connection_id=COALESCE(connection_id,$3::uuid) WHERE id = ANY($1::uuid[])`, same, now, o.ConnectionID)
	}
	if err := tx.SendBatch(ctx, batch).Close(); err != nil {
		return nil, fmt.Errorf("ingest entities: %w", err)
	}

	// Relationships. One live row stands for an edge, whoever sees it; relationship_sources says who
	// does. A row that an older version wrote has no sources yet and belongs to its own source.
	type key struct{ s, d, t string }
	live := map[key]string{}
	rows, err = tx.Query(ctx, `SELECT r.src_id,r.dst_id,r.type,r.id FROM relationships r
		WHERE r.tenant_id=$1 AND r.valid_to IS NULL AND (EXISTS (SELECT 1 FROM relationship_sources s WHERE s.relationship_id=r.id AND s.source=$2)
			OR (r.source=$2 AND NOT EXISTS (SELECT 1 FROM relationship_sources s WHERE s.relationship_id=r.id)))`, o.TenantID, o.Source)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var k key
		var id string
		if err := rows.Scan(&k.s, &k.d, &k.t, &id); err != nil {
			rows.Close()
			return nil, err
		}
		live[k] = id
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	observed := map[key]bool{}
	batch = &pgx.Batch{}
	var edges edgeRows
	for _, r := range obs.Relationships {
		s, ok1 := refToID[r.SrcRef]
		d, ok2 := refToID[r.DstRef]
		if !ok1 || !ok2 {
			if !ok1 {
				s, ok1 = cur[r.SrcRef].id, cur[r.SrcRef].id != ""
			}
			if !ok2 {
				d, ok2 = cur[r.DstRef].id, cur[r.DstRef].id != ""
			}
			if !ok1 || !ok2 {
				st.RelationshipsDangling++
				continue
			}
		}
		k := key{s, d, r.Type}
		if observed[k] {
			continue
		}
		observed[k] = true
		method := r.Method
		switch method {
		case provider.MethodDeclared, provider.MethodObservedConfig, provider.MethodObservedRuntime, provider.MethodInferred:
		default:
			method = provider.MethodInferred
		}
		conf := min(max(r.Confidence, 0), 1)
		if _, ok := live[k]; ok {
			st.RelationshipsRetained++
		} else {
			st.RelationshipsCreated++
		}
		edges.add(ids.New(), s, d, r.Type, method, conf)
		if len(edges.id) == edgeChunk {
			edges.queue(batch, o, now)
		}
	}
	edges.queue(batch, o, now)
	gone := []string{}
	for k, id := range live {
		if !observed[k] {
			if kept[k.s] || kept[k.d] || slices.ContainsFunc(obs.Unread, func(s provider.Scope) bool { return s.Relationship != "" && s.Relationship == k.t }) {
				continue
			}
			gone = append(gone, id)
		}
	}
	if err := tx.SendBatch(ctx, batch).Close(); err != nil {
		return nil, fmt.Errorf("ingest relationships: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM relationship_sources WHERE relationship_id = ANY($1::uuid[]) AND source=$2`, gone, o.Source); err != nil {
		return nil, err
	}
	tag, err := tx.Exec(ctx, `UPDATE relationships r SET valid_to=$2 WHERE id = ANY($1::uuid[]) AND valid_to IS NULL
		AND NOT EXISTS (SELECT 1 FROM relationship_sources s WHERE s.relationship_id=r.id)`, gone, now)
	if err != nil {
		return nil, err
	}
	st.RelationshipsClosed = int(tag.RowsAffected())
	// The row shows the best that is known: the most confident source.
	if _, err := tx.Exec(ctx, `UPDATE relationships r SET confidence=b.confidence, discovery_method=b.discovery_method, source=b.source FROM (
			SELECT DISTINCT ON (relationship_id) relationship_id, confidence, discovery_method, source FROM relationship_sources
			WHERE relationship_id = ANY($2::uuid[]) OR relationship_id IN (SELECT relationship_id FROM relationship_sources WHERE tenant_id=$3 AND source=$1)
			ORDER BY relationship_id, confidence DESC, source) b
		WHERE r.id=b.relationship_id AND (r.confidence,r.discovery_method,r.source) IS DISTINCT FROM (b.confidence,b.discovery_method,b.source)`, o.Source, gone, o.TenantID); err != nil {
		return nil, err
	}
	return st, nil
}

const entityCols = `id,connection_id,project_id,type,name,provider,provider_ref,owner_ref,management_mode,lifecycle_state,desired_state,observed_state,attrs,classification,simulated,version,first_seen,last_seen,classification_source,region,zone,residency,governed_at,governed_by`

func scanEntity(r pgx.Row) (*Entity, error) {
	e := &Entity{}
	err := r.Scan(&e.ID, &e.ConnectionID, &e.ProjectID, &e.Type, &e.Name, &e.Provider, &e.ProviderRef, &e.OwnerRef, &e.ManagementMode,
		&e.LifecycleState, &e.DesiredState, &e.ObservedState, &e.Attrs, &e.Classification, &e.Simulated, &e.Version, &e.FirstSeen, &e.LastSeen,
		&e.ClassSource, &e.Location.Region, &e.Location.Zone, &e.Location.Residency, &e.GovernedAt, &e.GovernedBy)
	return e, err
}

// Filter narrows entity listings.
type Filter struct {
	Type, Query, ConnectionID, Lifecycle string
	Limit, Offset                        int
}

// List returns entities (RLS scopes to the tenant) and the total count.
func List(ctx context.Context, tx pgx.Tx, f Filter) ([]Entity, int, error) {
	where := `($1='' OR type=$1) AND ($2='' OR lower(name) LIKE '%' || lower($2) || '%' OR provider_ref ILIKE '%' || $2 || '%')
		AND ($3='' OR connection_id::text=$3) AND ($4='' OR lifecycle_state=$4)`
	var total int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM entities WHERE `+where, f.Type, f.Query, f.ConnectionID, f.Lifecycle).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := tx.Query(ctx, `SELECT `+entityCols+` FROM entities WHERE `+where+` ORDER BY type, name LIMIT $5 OFFSET $6`,
		f.Type, f.Query, f.ConnectionID, f.Lifecycle, f.Limit, f.Offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []Entity
	for rows.Next() {
		e, err := scanEntity(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *e)
	}
	return out, total, rows.Err()
}

// Get returns one entity.
func Get(ctx context.Context, tx pgx.Tx, id string) (*Entity, error) {
	e, err := scanEntity(tx.QueryRow(ctx, `SELECT `+entityCols+` FROM entities WHERE id=$1`, id))
	return e, db.NotFound(err)
}

// FindByRef returns an entity by provider and provider reference.
func FindByRef(ctx context.Context, tx pgx.Tx, prov, ref string) (*Entity, error) {
	e, err := scanEntity(tx.QueryRow(ctx, `SELECT `+entityCols+` FROM entities WHERE provider=$1 AND provider_ref=$2`, prov, ref))
	return e, db.NotFound(err)
}

// Edge is a relationship with the other endpoint's summary.
type Edge struct {
	Relationship
	Direction string `json:"direction"` // out | in
	OtherID   string `json:"other_id"`
	OtherName string `json:"other_name"`
	OtherType string `json:"other_type"`
}

// Edges returns live edges touching an entity.
func Edges(ctx context.Context, tx pgx.Tx, id string) ([]Edge, error) {
	rows, err := tx.Query(ctx, `
		SELECT r.id,r.src_id,r.dst_id,r.type,r.confidence,r.discovery_method,r.source,r.valid_from,r.valid_to,r.last_seen,
		  CASE WHEN r.src_id=$1 THEN 'out' ELSE 'in' END, o.id, o.name, o.type
		FROM relationships r JOIN entities o ON o.id = CASE WHEN r.src_id=$1 THEN r.dst_id ELSE r.src_id END
		WHERE (r.src_id=$1 OR r.dst_id=$1) AND r.valid_to IS NULL ORDER BY r.type, o.name LIMIT 500`, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Edge, error) {
		var e Edge
		var conf float32
		err := r.Scan(&e.ID, &e.SrcID, &e.DstID, &e.Type, &conf, &e.DiscoveryMethod, &e.Source, &e.ValidFrom, &e.ValidTo, &e.LastSeen,
			&e.Direction, &e.OtherID, &e.OtherName, &e.OtherType)
		e.Confidence = float64(conf)
		return e, err
	})
}

// HistoryEntry is one version of an entity.
type HistoryEntry struct {
	Version   int            `json:"version"`
	ValidFrom time.Time      `json:"valid_from"`
	ValidTo   *time.Time     `json:"valid_to,omitempty"`
	Snapshot  map[string]any `json:"snapshot"`
	Source    string         `json:"source"`
}

// History returns all versions of an entity, newest first.
func History(ctx context.Context, tx pgx.Tx, id string) ([]HistoryEntry, error) {
	rows, err := tx.Query(ctx, `SELECT version,valid_from,valid_to,snapshot,source FROM entity_history WHERE entity_id=$1 ORDER BY version DESC LIMIT 200`, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (HistoryEntry, error) {
		var h HistoryEntry
		err := r.Scan(&h.Version, &h.ValidFrom, &h.ValidTo, &h.Snapshot, &h.Source)
		return h, err
	})
}

// GraphNode and GraphEdge describe a graph snapshot for visualisation.
type GraphNode struct {
	ID             string `json:"id"`
	Type           string `json:"type"`
	Name           string `json:"name"`
	Provider       string `json:"provider"`
	LifecycleState string `json:"lifecycle_state"`
	Simulated      bool   `json:"simulated"`
}

// GraphEdge is an edge in a snapshot.
type GraphEdge struct {
	ID         string  `json:"id"`
	Src        string  `json:"src"`
	Dst        string  `json:"dst"`
	Type       string  `json:"type"`
	Confidence float64 `json:"confidence"`
	Method     string  `json:"method"`
}

// Graph is a (possibly historical) graph snapshot.
type Graph struct {
	AsOf      *time.Time  `json:"as_of,omitempty"`
	Nodes     []GraphNode `json:"nodes"`
	Edges     []GraphEdge `json:"edges"`
	Truncated bool        `json:"truncated"`
}

// Snapshot returns the live graph, or the graph as of a past instant (TIME MACHINE).
func Snapshot(ctx context.Context, tx pgx.Tx, asOf *time.Time, typePrefix string, limit int) (*Graph, error) {
	g := &Graph{AsOf: asOf, Nodes: []GraphNode{}, Edges: []GraphEdge{}}
	var rows pgx.Rows
	var err error
	if asOf == nil {
		rows, err = tx.Query(ctx, `SELECT id,type,name,provider,lifecycle_state,simulated FROM entities
			WHERE ($1='' OR type LIKE $1 || '%') AND lifecycle_state<>'missing' ORDER BY type,name LIMIT $2`, typePrefix, limit+1)
	} else {
		rows, err = tx.Query(ctx, `SELECT e.id, h.snapshot->>'type', h.snapshot->>'name', e.provider, h.snapshot->>'lifecycle_state', e.simulated
			FROM entity_history h JOIN entities e ON e.id=h.entity_id
			WHERE h.valid_from <= $3 AND (h.valid_to IS NULL OR h.valid_to > $3) AND h.snapshot->>'lifecycle_state' <> 'missing'
			  AND ($1='' OR h.snapshot->>'type' LIKE $1 || '%') ORDER BY 2,3 LIMIT $2`, typePrefix, limit+1, *asOf)
	}
	if err != nil {
		return nil, err
	}
	in := map[string]bool{}
	for rows.Next() {
		var n GraphNode
		if err := rows.Scan(&n.ID, &n.Type, &n.Name, &n.Provider, &n.LifecycleState, &n.Simulated); err != nil {
			rows.Close()
			return nil, err
		}
		if len(g.Nodes) == limit {
			g.Truncated = true
			break
		}
		g.Nodes = append(g.Nodes, n)
		in[n.ID] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	cond := `r.valid_to IS NULL`
	args := []any{}
	if asOf != nil {
		cond = `r.valid_from <= $1 AND (r.valid_to IS NULL OR r.valid_to > $1)`
		args = append(args, *asOf)
	}
	rows, err = tx.Query(ctx, `SELECT r.id,r.src_id,r.dst_id,r.type,r.confidence,r.discovery_method FROM relationships r WHERE `+cond, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var e GraphEdge
		var conf float32
		if err := rows.Scan(&e.ID, &e.Src, &e.Dst, &e.Type, &conf, &e.Method); err != nil {
			return nil, err
		}
		e.Confidence = float64(conf)
		if in[e.Src] && in[e.Dst] {
			g.Edges = append(g.Edges, e)
		}
	}
	return g, rows.Err()
}

// TypeCount is a count of entities by type.
type TypeCount struct {
	Type  string `json:"type"`
	Count int    `json:"count"`
}

// Counts returns entity counts by type.
func Counts(ctx context.Context, tx pgx.Tx) ([]TypeCount, error) {
	rows, err := tx.Query(ctx, `SELECT type, count(*) FROM entities WHERE lifecycle_state<>'missing' GROUP BY type ORDER BY 2 DESC`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (TypeCount, error) {
		var t TypeCount
		err := r.Scan(&t.Type, &t.Count)
		return t, err
	})
}
