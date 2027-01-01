// Package redis is the first-party Redis / Valkey provider. It discovers the server, memory,
// persistence, replication and keyspaces with INFO, and changes a small allowlist of runtime
// settings with CONFIG SET, verified by CONFIG GET.
package redis

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Name is the provider identifier.
const Name = "redis"

// Provider implements provider.Provider for Redis and Valkey.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

// settings are the CONFIG parameters this provider may change, with value checks.
var settings = map[string]*regexp.Regexp{
	"maxmemory":               regexp.MustCompile(`^[0-9]{1,15}([kmgKMG][bB]?)?$`),
	"maxmemory-policy":        regexp.MustCompile(`^(noeviction|allkeys-lru|allkeys-lfu|allkeys-random|volatile-lru|volatile-lfu|volatile-random|volatile-ttl)$`),
	"timeout":                 regexp.MustCompile(`^[0-9]{1,7}$`),
	"slowlog-log-slower-than": regexp.MustCompile(`^-?[0-9]{1,10}$`),
	"slowlog-max-len":         regexp.MustCompile(`^[0-9]{1,7}$`),
	"notify-keyspace-events":  regexp.MustCompile(`^[KEg$lshzxeadtmnA]{0,20}$`),
	"appendonly":              regexp.MustCompile(`^(yes|no)$`),
}

type config struct {
	addr, user, serverName string
	tls                    bool
}

func parseConfig(m map[string]any) (config, error) {
	c := config{user: provider.StringParam(m, "username"), tls: provider.BoolParam(m, "tls", false)}
	h := provider.StringParam(m, "host")
	c.serverName = h
	port := provider.IntParam(m, "port", 6379)
	var errs []error
	if h == "" || strings.ContainsAny(h, "/?#@ ") {
		errs = append(errs, errors.New("host is required"))
	}
	if port <= 0 || port > 65535 {
		errs = append(errs, errors.New("port must be 1-65535"))
	}
	c.addr = net.JoinHostPort(h, strconv.Itoa(port))
	return c, errors.Join(errs...)
}

func keys() []string {
	var k []string
	for s := range settings {
		k = append(k, s)
	}
	slices.Sort(k)
	return k
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	return provider.Capabilities{
		Name: Name, DisplayName: "Redis / Valkey", Category: "cache", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Valkey 8"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "host", Type: "string", Required: true}, {Name: "port", Type: "int", Default: 6379},
			{Name: "username", Type: "string", Description: "ACL user (empty = default user)"}, {Name: "tls", Type: "bool", Default: false}},
		SecretHint: "The password (requirepass or ACL user password), stored as a secret reference.",
		Operations: []provider.OperationSpec{{Name: "redis.set_config", Title: "Change runtime setting", Support: provider.SupportedWithLimits, BaseRisk: "medium",
			Description: "CONFIG SET of one allowlisted setting; the plan shows the current value and verification reads it back with CONFIG GET.",
			Idempotent:  true, PlanExact: true, Rollback: "set the previous value recorded in the plan",
			Undo:        provider.UndoBy("redis.set_config", "setting", "value=$fact:previous"),
			Params:      []provider.ParamSpec{{Name: "setting", Type: "string", Required: true, Enum: keys()}, {Name: "value", Type: "string", Required: true}},
			Limitations: []string{"runtime only: not written to the config file (CONFIG REWRITE is not run)", "cluster mode: applies to the connected node only"}}},
		Limitations: []string{"Discovery reads INFO and DBSIZE; key names and values are never read.", "Sentinel and cluster topologies are not discovered.",
			"Tested against Valkey 8; Redis 7 speaks the same protocol but is untested here."},
		CatalogIDs: []string{"CAP-INT-053"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := parseConfig(m)
	return err
}

func open(ctx context.Context, cn provider.Connection) (*conn, config, error) {
	c, err := parseConfig(cn.Config)
	if err != nil {
		return nil, c, provider.Permanent("invalid connection configuration", err)
	}
	rc, err := dialRESP(ctx, c.addr, c.tls, c.serverName)
	if err != nil {
		return nil, c, provider.WithCode(provider.Transient("server unreachable", err), provider.CodeUnavailable)
	}
	if cn.Secret != "" {
		args := []string{"AUTH", cn.Secret}
		if c.user != "" {
			args = []string{"AUTH", c.user, cn.Secret}
		}
		if _, err := rc.do(args...); err != nil {
			rc.Close()
			return nil, c, provider.WithCode(provider.Permanent("authentication failed", nil), provider.CodeAuth)
		}
	}
	if _, err := rc.do("PING"); err != nil {
		rc.Close()
		if strings.HasPrefix(err.Error(), "NOAUTH") {
			return nil, c, provider.WithCode(provider.Permanent("the server requires a password", nil), provider.CodeAuth)
		}
		return nil, c, provider.Transient("ping failed", err)
	}
	return rc, c, nil
}

// Health connects, authenticates and pings.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	rc, _, err := open(ctx, cn)
	if err != nil {
		return err
	}
	return rc.Close()
}

// Discover reads INFO.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	rc, c, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	s, err := rc.str("INFO", "everything")
	if err != nil {
		return nil, provider.Transient("INFO failed", err)
	}
	info := parseInfo(s)
	ref := "redis://" + c.addr
	product := "redis"
	ver := info["redis_version"]
	if v := info["valkey_version"]; v != "" {
		product, ver = "valkey", v
	}
	num := func(k string) int64 { n, _ := strconv.ParseInt(info[k], 10, 64); return n }
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"source": "INFO", "not_inspected": []string{"key names", "values"}}}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "cache", Name: c.addr, ProviderRef: ref,
		Attrs: map[string]any{"engine": product + " " + ver, "mode": info["redis_mode"], "role": info["role"], "maxmemory": num("maxmemory"),
			"maxmemory_policy": info["maxmemory_policy"], "aof_enabled": info["aof_enabled"] == "1"},
		ObservedState: map[string]any{"used_memory": num("used_memory"), "connected_clients": num("connected_clients"), "uptime_seconds": num("uptime_in_seconds"),
			"rdb_last_save": num("rdb_last_save_time"), "rdb_last_bgsave_ok": info["rdb_last_bgsave_status"] == "ok", "evicted_keys": num("evicted_keys"),
			"connected_replicas": num("connected_slaves")}})
	for k, v := range info {
		if !strings.HasPrefix(k, "db") {
			continue
		}
		if _, err := strconv.Atoi(k[2:]); err != nil {
			continue
		}
		f := map[string]int64{}
		for _, kv := range strings.Split(v, ",") {
			a, b, _ := strings.Cut(kv, "=")
			f[a], _ = strconv.ParseInt(b, 10, 64)
		}
		kref := ref + "/" + k
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "cache.keyspace", Name: k, ProviderRef: kref,
			ObservedState: map[string]any{"keys": f["keys"], "expires": f["expires"]}})
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: ref, DstRef: kref, Type: "contains", Method: provider.MethodObservedRuntime, Confidence: 1})
	}
	for i := 0; i < 16; i++ { // replicas
		r := info[fmt.Sprintf("slave%d", i)]
		if r == "" {
			break
		}
		var ip, port string
		for _, kv := range strings.Split(r, ",") {
			a, b, _ := strings.Cut(kv, "=")
			switch a {
			case "ip":
				ip = b
			case "port":
				port = b
			}
		}
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: ref, DstRef: "redis://" + net.JoinHostPort(ip, port), Type: "replicates_to", Method: provider.MethodObservedRuntime, Confidence: 1})
	}
	return o, nil
}

func parse(r provider.ChangeRequest) (string, string, error) {
	if r.Operation != "redis.set_config" {
		return "", "", provider.Business("unknown operation %q", r.Operation)
	}
	k, v := provider.StringParam(r.Params, "setting"), provider.StringParam(r.Params, "value")
	re, ok := settings[k]
	if !ok {
		return "", "", provider.Business("setting %q is not one this provider changes (%s)", k, strings.Join(keys(), ", "))
	}
	if !re.MatchString(v) {
		return "", "", provider.Business("value %q is not valid for %s", v, k)
	}
	return k, v, nil
}

func current(rc *conn, k string) (string, error) {
	v, err := rc.do("CONFIG", "GET", k)
	if err != nil {
		return "", provider.Business("CONFIG GET failed: %v", err)
	}
	arr, _ := v.([]any)
	if len(arr) < 2 {
		return "", provider.Business("the server does not know %s", k)
	}
	s, _ := arr[1].(string)
	return s, nil
}

// normalize converts memory sizes to bytes as CONFIG GET reports them.
func normalize(k, v string) string {
	if k != "maxmemory" {
		return v
	}
	l := strings.ToLower(strings.TrimSuffix(strings.ToLower(v), "b"))
	mult := int64(1)
	switch {
	case strings.HasSuffix(l, "k"):
		mult, l = 1024, strings.TrimSuffix(l, "k")
	case strings.HasSuffix(l, "m"):
		mult, l = 1024*1024, strings.TrimSuffix(l, "m")
	case strings.HasSuffix(l, "g"):
		mult, l = 1024*1024*1024, strings.TrimSuffix(l, "g")
	}
	n, _ := strconv.ParseInt(l, 10, 64)
	return strconv.FormatInt(n*mult, 10)
}

// Plan reads the current value.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	k, v, err := parse(r)
	if err != nil {
		return nil, err
	}
	rc, c, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	cur, err := current(rc, k)
	if err != nil {
		return nil, err
	}
	ref := "redis://" + c.addr + "#config:" + k
	pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"previous": cur, "desired": normalize(k, v)}}
	if cur == normalize(k, v) {
		pl.Noop = true
		pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "cache.setting", ProviderRef: ref}}
		return pl, nil
	}
	pl.Statements = []string{"CONFIG SET " + k + " " + v}
	pl.Changes = []provider.PlannedChange{{Action: "update", Type: "cache.setting", ProviderRef: ref, Detail: fmt.Sprintf("%s: %s -> %s", k, cur, normalize(k, v))}}
	if k == "maxmemory-policy" && v == "noeviction" {
		pl.Warnings = append(pl.Warnings, "with noeviction, writes fail once maxmemory is reached")
	}
	if k == "maxmemory" && normalize(k, v) != "0" {
		if used, err := rc.str("INFO", "memory"); err == nil {
			if u, _ := strconv.ParseInt(parseInfo(used)["used_memory"], 10, 64); u > 0 {
				lim, _ := strconv.ParseInt(normalize(k, v), 10, 64)
				if lim < u {
					pl.Warnings = append(pl.Warnings, fmt.Sprintf("the new limit is below current usage (%d bytes): eviction or write errors start immediately", u))
				}
			}
		}
	}
	return pl, nil
}

// Apply runs CONFIG SET.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	k, v, err := parse(r)
	if err != nil {
		return nil, err
	}
	rc, _, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	if _, err := rc.do("CONFIG", "SET", k, v); err != nil {
		return nil, provider.Business("CONFIG SET refused: %v", err)
	}
	return &provider.ApplyResult{Applied: true, Output: []string{"CONFIG SET " + k + " " + v}}, nil
}

// Verify reads the value back.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	k, v, err := parse(r)
	if err != nil {
		return nil, err
	}
	rc, _, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	cur, err := current(rc, k)
	if err != nil {
		return nil, err
	}
	ok := cur == normalize(k, v)
	out := provider.Verified
	if !ok {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{{Name: "CONFIG GET " + k, Passed: ok, Detail: fmt.Sprintf("server reports %q, wanted %q", cur, normalize(k, v))}}}, nil
}
