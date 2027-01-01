// Package mongodb is the first-party MongoDB provider: discovery of the server, databases,
// collections, indexes and replica set members, and index creation and removal verified by
// listing indexes again.
package mongodb

import (
	"context"
	"errors"
	"fmt"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Name is the provider identifier.
const Name = "mongodb"

// Provider implements provider.Provider for MongoDB.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var (
	nameRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,63}$`)
	fieldRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]{0,127}$`)
	system  = map[string]bool{"admin": true, "local": true, "config": true}
)

type config struct {
	addr, user, authDB, replicaSet string
	tls                            bool
}

func parseConfig(m map[string]any) (config, error) {
	c := config{user: provider.StringParam(m, "user"), authDB: provider.StringParam(m, "auth_database"), replicaSet: provider.StringParam(m, "replica_set"),
		tls: provider.BoolParam(m, "tls", false)}
	h := provider.StringParam(m, "host")
	port := provider.IntParam(m, "port", 27017)
	var errs []error
	if h == "" || strings.ContainsAny(h, "/?#@ ") {
		errs = append(errs, errors.New("host is required"))
	}
	if port <= 0 || port > 65535 {
		errs = append(errs, errors.New("port must be 1-65535"))
	}
	if c.authDB == "" {
		c.authDB = "admin"
	}
	c.addr = net.JoinHostPort(h, strconv.Itoa(port))
	return c, errors.Join(errs...)
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	target := []provider.ParamSpec{{Name: "database", Type: "string", Required: true}, {Name: "collection", Type: "string", Required: true}}
	return provider.Capabilities{
		Name: Name, DisplayName: "MongoDB", Category: "database", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"MongoDB 7"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "host", Type: "string", Required: true}, {Name: "port", Type: "int", Default: 27017},
			{Name: "user", Type: "string"}, {Name: "auth_database", Type: "string", Default: "admin"}, {Name: "replica_set", Type: "string"}, {Name: "tls", Type: "bool", Default: false}},
		SecretHint: "The user's password, stored as a secret reference.",
		Operations: []provider.OperationSpec{
			{Name: "mongodb.create_index", Title: "Create index", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Creates an index (ascending or descending keys, optionally unique) and verifies it is listed with the same keys.",
				Rollback:    "mongodb.drop_index",
				Undo:        provider.UndoBy("mongodb.drop_index", "database", "collection", "name"),
				Params: append(target, provider.ParamSpec{Name: "name", Type: "string", Required: true},
					provider.ParamSpec{Name: "keys", Type: "string_list", Required: true, Description: "field:1 or field:-1, in order"},
					provider.ParamSpec{Name: "unique", Type: "bool", Default: false}),
				Limitations: []string{"no text, geo, hashed, partial or TTL indexes", "a unique index fails if duplicates exist"}},
			{Name: "mongodb.drop_index", Title: "Drop index", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Drops one index by name (never _id_).", Rollback: "mongodb.create_index with the keys recorded in the plan",
				Params: append(target, provider.ParamSpec{Name: "name", Type: "string", Required: true})},
		},
		Limitations: []string{"Document counts are estimates; documents are never read.", "Sharded cluster topology is not discovered.", "Tested against MongoDB 7 (standalone)."},
		CatalogIDs:  []string{"CAP-INT-052"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := parseConfig(m)
	return err
}

func open(ctx context.Context, cn provider.Connection) (*mongo.Client, config, error) {
	c, err := parseConfig(cn.Config)
	if err != nil {
		return nil, c, provider.Permanent("invalid connection configuration", err)
	}
	o := options.Client().SetHosts([]string{c.addr}).SetConnectTimeout(10 * time.Second).SetServerSelectionTimeout(10 * time.Second).SetAppName("aetherion").SetDialer(netguard.Dialer(10 * time.Second))
	if c.replicaSet == "" {
		o.SetDirect(true)
	} else {
		o.SetReplicaSet(c.replicaSet)
	}
	if c.user != "" {
		o.SetAuth(options.Credential{Username: c.user, Password: cn.Secret, AuthSource: c.authDB})
	}
	if c.tls {
		o.SetTLSConfig(nil)
	}
	cl, err := mongo.Connect(o)
	if err != nil {
		return nil, c, provider.Permanent("invalid client settings", err)
	}
	if err := cl.Ping(ctx, nil); err != nil {
		_ = cl.Disconnect(context.Background())
		return nil, c, classify(err)
	}
	return cl, c, nil
}

func classify(err error) error {
	var ce mongo.CommandError
	if errors.As(err, &ce) {
		switch ce.Code {
		case 18, 13:
			return provider.WithCode(provider.Permanent("not authorized", err), provider.CodeAuth)
		case 26, 27:
			return provider.WithCode(provider.Business("%s", ce.Message), provider.CodeNotFound)
		case 85, 86, 11000:
			return provider.WithCode(provider.Business("%s", ce.Message), provider.CodeConflict)
		}
		return provider.Business("mongodb error %d: %s", ce.Code, ce.Message)
	}
	if strings.Contains(err.Error(), "auth") {
		return provider.WithCode(provider.Permanent("authentication failed", err), provider.CodeAuth)
	}
	return provider.WithCode(provider.Transient("mongodb unreachable", err), provider.CodeUnavailable)
}

// Health pings the server.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	cl, _, err := open(ctx, cn)
	if err != nil {
		return err
	}
	return cl.Disconnect(ctx)
}

// Discover reads server, databases, collections and indexes.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	cl, c, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer cl.Disconnect(context.Background())
	ref := "mongodb://" + c.addr
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"not_inspected": []string{"documents"}}}
	rel := func(a, b, typ string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: a, DstRef: b, Type: typ, Method: provider.MethodObservedConfig, Confidence: 1})
	}
	var bi struct {
		Version string `bson:"version"`
	}
	if err := cl.Database("admin").RunCommand(ctx, bson.D{{Key: "buildInfo", Value: 1}}).Decode(&bi); err != nil {
		return nil, classify(err)
	}
	attrs := map[string]any{"version": bi.Version, "topology": "standalone"}
	var rs struct {
		Set     string `bson:"set"`
		Members []struct {
			Name     string `bson:"name"`
			StateStr string `bson:"stateStr"`
		} `bson:"members"`
	}
	if err := cl.Database("admin").RunCommand(ctx, bson.D{{Key: "replSetGetStatus", Value: 1}}).Decode(&rs); err == nil {
		attrs["topology"], attrs["replica_set"] = "replica_set", rs.Set
		for _, m := range rs.Members {
			rel(ref, "mongodb://"+m.Name, "replica_member:"+strings.ToLower(m.StateStr))
		}
	}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "mongodb.server", Name: c.addr, ProviderRef: ref, Attrs: attrs, ObservedState: map[string]any{"reachable": true}})
	dbs, err := cl.ListDatabases(ctx, bson.D{})
	if err != nil {
		return nil, classify(err)
	}
	for _, d := range dbs.Databases {
		if system[d.Name] {
			continue
		}
		dref := ref + "/" + d.Name
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "mongodb.database", Name: d.Name, ProviderRef: dref, ObservedState: map[string]any{"size_on_disk": d.SizeOnDisk}})
		rel(ref, dref, "contains")
		cols, err := cl.Database(d.Name).ListCollectionNames(ctx, bson.D{})
		if err != nil {
			o.NotRead("collections of "+d.Name+" not readable", provider.Scope{Under: dref + "/"})
			continue
		}
		for _, col := range cols {
			cref := dref + "/" + col
			n, _ := cl.Database(d.Name).Collection(col).EstimatedDocumentCount(ctx)
			idx, _ := indexes(ctx, cl.Database(d.Name).Collection(col))
			names := make([]string, 0, len(idx))
			for nm := range idx {
				names = append(names, nm)
			}
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "mongodb.collection", Name: d.Name + "." + col, ProviderRef: cref,
				Attrs: map[string]any{"database": d.Name, "indexes": names}, ObservedState: map[string]any{"documents_estimate": n}})
			rel(dref, cref, "contains")
		}
	}
	return o, nil
}

type index struct {
	keys   string // "a:1,b:-1"
	unique bool
}

func indexes(ctx context.Context, col *mongo.Collection) (map[string]index, error) {
	cur, err := col.Indexes().List(ctx)
	if err != nil {
		return nil, classify(err)
	}
	defer cur.Close(ctx)
	out := map[string]index{}
	for cur.Next(ctx) {
		var spec struct {
			Name   string `bson:"name"`
			Key    bson.D `bson:"key"`
			Unique bool   `bson:"unique"`
		}
		if err := cur.Decode(&spec); err != nil {
			return nil, err
		}
		var parts []string
		for _, e := range spec.Key {
			parts = append(parts, fmt.Sprintf("%s:%v", e.Key, e.Value))
		}
		out[spec.Name] = index{keys: strings.Join(parts, ","), unique: spec.Unique}
	}
	return out, nil
}

type params struct {
	db, col, name string
	keys          bson.D
	keyText       string
	unique        bool
}

func parse(r provider.ChangeRequest) (params, error) {
	p := params{db: provider.StringParam(r.Params, "database"), col: provider.StringParam(r.Params, "collection"), name: provider.StringParam(r.Params, "name"),
		unique: provider.BoolParam(r.Params, "unique", false)}
	if !nameRe.MatchString(p.db) || system[p.db] || !nameRe.MatchString(p.col) || !nameRe.MatchString(p.name) {
		return p, provider.Business("database, collection and name must be simple names (not system databases)")
	}
	if p.name == "_id_" {
		return p, provider.Business("the _id_ index cannot be changed")
	}
	if r.Operation == "mongodb.create_index" {
		ks := provider.StringListParam(r.Params, "keys")
		if len(ks) == 0 || len(ks) > 16 {
			return p, provider.Business("keys must list 1-16 fields")
		}
		var txt []string
		for _, k := range ks {
			f, dir, _ := strings.Cut(k, ":")
			if dir == "" {
				dir = "1"
			}
			if !fieldRe.MatchString(f) || (dir != "1" && dir != "-1") {
				return p, provider.Business("key %q must be field:1 or field:-1", k)
			}
			d, _ := strconv.Atoi(dir)
			p.keys = append(p.keys, bson.E{Key: f, Value: int32(d)})
			txt = append(txt, f+":"+dir)
		}
		p.keyText = strings.Join(txt, ",")
	}
	return p, nil
}

// Plan lists indexes and states the effect.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	ps, err := parse(r)
	if err != nil {
		return nil, err
	}
	cl, c, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer cl.Disconnect(context.Background())
	idx, err := indexes(ctx, cl.Database(ps.db).Collection(ps.col))
	if err != nil && provider.Normalize(err).Code != provider.CodeNotFound {
		return nil, err
	}
	ref := fmt.Sprintf("mongodb://%s/%s/%s#index:%s", c.addr, ps.db, ps.col, ps.name)
	cur, exists := idx[ps.name]
	pl := &provider.Plan{Exact: true, TargetRef: ref}
	switch r.Operation {
	case "mongodb.create_index":
		if exists && cur.keys == ps.keyText && cur.unique == ps.unique {
			pl.Noop = true
			pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "mongodb.index", ProviderRef: ref}}
			return pl, nil
		}
		if exists {
			return nil, provider.WithCode(provider.Business("index %s exists with different keys (%s); drop it first", ps.name, cur.keys), provider.CodeConflict)
		}
		pl.Statements = []string{fmt.Sprintf("db.%s.createIndex({%s}, {name: %q, unique: %v})", ps.col, ps.keyText, ps.name, ps.unique)}
		pl.Changes = []provider.PlannedChange{{Action: "create", Type: "mongodb.index", ProviderRef: ref, Detail: ps.keyText}}
		if ps.unique {
			pl.Warnings = append(pl.Warnings, "a unique index build fails if duplicate values exist")
		}
	case "mongodb.drop_index":
		if !exists {
			pl.Noop = true
			pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "mongodb.index", ProviderRef: ref, Detail: "already absent"}}
			return pl, nil
		}
		pl.Statements = []string{fmt.Sprintf("db.%s.dropIndex(%q)", ps.col, ps.name)}
		pl.Changes = []provider.PlannedChange{{Action: "delete", Type: "mongodb.index", ProviderRef: ref, Detail: cur.keys}}
		pl.Facts = map[string]any{"previous_keys": cur.keys, "previous_unique": cur.unique}
	default:
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	return pl, nil
}

// Apply creates or drops the index.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	ps, err := parse(r)
	if err != nil {
		return nil, err
	}
	cl, _, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer cl.Disconnect(context.Background())
	col := cl.Database(ps.db).Collection(ps.col)
	switch r.Operation {
	case "mongodb.create_index":
		_, err = col.Indexes().CreateOne(ctx, mongo.IndexModel{Keys: ps.keys, Options: options.Index().SetName(ps.name).SetUnique(ps.unique)})
	case "mongodb.drop_index":
		err = col.Indexes().DropOne(ctx, ps.name)
	default:
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	if err != nil {
		return nil, classify(err)
	}
	return &provider.ApplyResult{Applied: true, Output: []string{r.Operation + " " + ps.db + "." + ps.col + " " + ps.name}}, nil
}

// Verify lists indexes again.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	ps, err := parse(r)
	if err != nil {
		return nil, err
	}
	cl, _, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer cl.Disconnect(context.Background())
	idx, err := indexes(ctx, cl.Database(ps.db).Collection(ps.col))
	if err != nil {
		return nil, err
	}
	cur, exists := idx[ps.name]
	var ok bool
	var name, detail string
	if r.Operation == "mongodb.create_index" {
		ok = exists && cur.keys == ps.keyText && cur.unique == ps.unique
		name, detail = "index listed with the same keys", fmt.Sprintf("listed=%v keys=%s unique=%v", exists, cur.keys, cur.unique)
	} else {
		ok, name, detail = !exists, "index is gone", fmt.Sprintf("listed=%v", exists)
	}
	out := provider.Verified
	if !ok {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{{Name: name, Passed: ok, Detail: detail}}}, nil
}
