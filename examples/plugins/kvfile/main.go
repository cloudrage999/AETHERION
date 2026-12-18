// Command kvfile is an example out-of-process provider plugin (CAP-PRV-005). It manages keys in a
// directory: each key is a file whose content is the value. The connection config names the
// directory; operations put and delete keys, and Verify re-reads the files.
//
// Build it, then list it in AETHER_PROVIDER_PLUGINS on the control plane and every worker:
//
//	go build -o /opt/aetherion/plugins/kvfile ./examples/plugins/kvfile
//	AETHER_PROVIDER_PLUGINS='[{"path":"/opt/aetherion/plugins/kvfile"}]'
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/aetherion/aetherion/pkg/plugin"
	"github.com/aetherion/aetherion/pkg/provider"
)

type kv struct{}

var keyRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)

func (kv) Describe() provider.Capabilities {
	key := provider.ParamSpec{Name: "key", Type: "string", Required: true, Description: "Key (lowercase letters, digits, . _ -)"}
	return provider.Capabilities{
		Name: "kvfile", DisplayName: "Key/value directory (example plugin)", Category: "storage", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION examples", License: "Apache-2.0",
		Discover: provider.Supported,
		Config:   []provider.ParamSpec{{Name: "dir", Type: "string", Required: true, Description: "Absolute directory that holds the keys"}},
		Operations: []provider.OperationSpec{
			{Name: "kvfile.put", Title: "Set a key", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Params: []provider.ParamSpec{key, {Name: "value", Type: "string", Required: true}}},
			{Name: "kvfile.delete", Title: "Delete a key", Support: provider.Supported, BaseRisk: "medium", Destructive: true, Idempotent: true, PlanExact: true,
				Params: []provider.ParamSpec{key}},
		},
		Limitations: []string{"example plugin: values are stored unencrypted in plain files"},
		CatalogIDs:  []string{"CAP-PRV-005"},
	}
}

func dir(cfg map[string]any) (string, error) {
	d, _ := cfg["dir"].(string)
	if d == "" || !filepath.IsAbs(d) {
		return "", provider.Permanent("dir must be an absolute directory", nil)
	}
	return d, nil
}

func (kv) ValidateConfig(cfg map[string]any) error {
	_, err := dir(cfg)
	return err
}

func (kv) Health(ctx context.Context, c provider.Connection) error {
	d, err := dir(c.Config)
	if err != nil {
		return err
	}
	if st, err := os.Stat(d); err != nil || !st.IsDir() {
		return provider.WithCode(provider.Permanent("directory "+d+" is not available", err), provider.CodeUnavailable)
	}
	return nil
}

func (k kv) Discover(ctx context.Context, c provider.Connection) (*provider.Observation, error) {
	d, err := dir(c.Config)
	if err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(d)
	if err != nil {
		return nil, provider.Transient("read "+d, err)
	}
	o := &provider.Observation{ObservedAt: time.Now().UTC()}
	names := []string{}
	for _, e := range ents {
		if e.Type().IsRegular() && keyRe.MatchString(e.Name()) {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, n := range names {
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "kvfile.key", ProviderRef: "kvfile:" + n, Name: n})
	}
	return o, nil
}

func parse(c provider.Connection, r provider.ChangeRequest) (string, string, error) {
	d, err := dir(c.Config)
	if err != nil {
		return "", "", err
	}
	key, _ := r.Params["key"].(string)
	if !keyRe.MatchString(key) {
		return "", "", provider.Business("invalid key %q", key)
	}
	return filepath.Join(d, key), key, nil
}

func (kv) Plan(ctx context.Context, c provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	p, key, err := parse(c, r)
	if err != nil {
		return nil, err
	}
	cur, err := os.ReadFile(p)
	exists := err == nil
	pl := &provider.Plan{Exact: true, TargetRef: "kvfile:" + key}
	switch r.Operation {
	case "kvfile.put":
		v, _ := r.Params["value"].(string)
		switch {
		case exists && string(cur) == v:
			pl.Noop = true
			pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "kvfile.key", ProviderRef: pl.TargetRef, Detail: "already set"}}
		case exists:
			pl.Changes = []provider.PlannedChange{{Action: "update", Type: "kvfile.key", ProviderRef: pl.TargetRef, Detail: "replace value"}}
		default:
			pl.Changes = []provider.PlannedChange{{Action: "create", Type: "kvfile.key", ProviderRef: pl.TargetRef, Detail: "new key"}}
		}
	case "kvfile.delete":
		if !exists {
			pl.Noop = true
			pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "kvfile.key", ProviderRef: pl.TargetRef, Detail: "absent"}}
		} else {
			pl.Changes = []provider.PlannedChange{{Action: "delete", Type: "kvfile.key", ProviderRef: pl.TargetRef}}
		}
	default:
		return nil, provider.Permanent("unsupported operation "+r.Operation, nil)
	}
	return pl, nil
}

func (k kv) Apply(ctx context.Context, c provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	pl, err := k.Plan(ctx, c, r)
	if err != nil {
		return nil, err
	}
	if pl.Noop {
		return &provider.ApplyResult{Output: []string{"no-op"}}, nil
	}
	p, key, _ := parse(c, r)
	if r.Operation == "kvfile.put" {
		v, _ := r.Params["value"].(string)
		tmp := p + ".tmp"
		if err := os.WriteFile(tmp, []byte(v), 0o600); err != nil {
			return nil, provider.Transient("write", err)
		}
		if err := os.Rename(tmp, p); err != nil {
			return nil, provider.Transient("rename", err)
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"set " + key}}, nil
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, provider.Transient("delete", err)
	}
	return &provider.ApplyResult{Applied: true, Output: []string{"deleted " + key}}, nil
}

func (kv) Verify(ctx context.Context, c provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	p, _, err := parse(c, r)
	if err != nil {
		return nil, err
	}
	cur, err := os.ReadFile(p)
	v := &provider.VerifyResult{Outcome: provider.Verified}
	switch r.Operation {
	case "kvfile.put":
		want, _ := r.Params["value"].(string)
		ok := err == nil && string(cur) == want
		v.Checks = []provider.Check{{Name: "value matches", Passed: ok, Detail: fmt.Sprintf("%d bytes", len(cur))}}
	case "kvfile.delete":
		ok := errors.Is(err, os.ErrNotExist)
		v.Checks = []provider.Check{{Name: "key absent", Passed: ok}}
	}
	if !v.Checks[0].Passed {
		v.Outcome = provider.VerifyFailed
	}
	return v, nil
}

func main() {
	if err := plugin.Serve(plugin.Plugins{Provider: kv{}}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
