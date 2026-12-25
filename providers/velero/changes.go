package velero

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/kubeapi"
)

type request struct {
	op, name, cron, backup, policy, selector, location string
	namespaces, exclude                                []string
	mapping                                            map[string]string
	ttlHours                                           int
	snapshots                                          bool
}

func parse(r provider.ChangeRequest, k *kubeapi.Config) (request, error) {
	q := request{op: r.Operation, name: provider.StringParam(r.Params, "name"), cron: provider.StringParam(r.Params, "cron"),
		backup: provider.StringParam(r.Params, "backup"), policy: provider.StringParam(r.Params, "existing_resource_policy"),
		selector: provider.StringParam(r.Params, "label_selector"), location: provider.StringParam(r.Params, "storage_location"),
		namespaces: provider.StringListParam(r.Params, "namespaces"), exclude: provider.StringListParam(r.Params, "exclude_resources"),
		ttlHours: provider.IntParam(r.Params, "ttl_hours", 720), snapshots: provider.BoolParam(r.Params, "snapshot_volumes", false), mapping: map[string]string{}}
	if !nameRe.MatchString(q.name) {
		return q, provider.Business("name must be a DNS label (lowercase letters, digits and -)")
	}
	if m, ok := r.Params["namespace_mapping"].(map[string]any); ok {
		for a, b := range m {
			s, _ := b.(string)
			if !nameRe.MatchString(a) || !nameRe.MatchString(s) {
				return q, provider.Business("namespace_mapping must map namespace names to namespace names")
			}
			q.mapping[a] = s
		}
	}
	checkNS := func(list []string) error {
		for _, ns := range list {
			if ns != "*" && !nameRe.MatchString(ns) {
				return provider.Business("%q is not a namespace name", ns)
			}
			if k != nil && !k.Allows(ns) {
				return provider.WithCode(provider.Business("namespace %s is outside this connection's namespaces", ns), provider.CodeAuth)
			}
		}
		return nil
	}
	switch q.op {
	case "velero.create_backup", "velero.create_schedule":
		if len(q.namespaces) == 0 {
			return q, provider.Business("namespaces is required (use [\"*\"] for every namespace)")
		}
		if err := checkNS(q.namespaces); err != nil {
			return q, err
		}
		if q.ttlHours < 1 || q.ttlHours > 24*3650 {
			return q, provider.Business("ttl_hours must be 1 to 87600")
		}
		if q.op == "velero.create_schedule" && !cronRe.MatchString(q.cron) {
			return q, provider.Business("cron must be a five-field cron expression or @hourly, @daily, @every 6h")
		}
	case "velero.restore":
		if !nameRe.MatchString(q.backup) {
			return q, provider.Business("backup is required")
		}
		if q.policy == "" {
			q.policy = "none"
		}
		if q.policy != "none" && q.policy != "update" {
			return q, provider.Business("existing_resource_policy must be none or update")
		}
		if err := checkNS(q.namespaces); err != nil {
			return q, err
		}
		var targets []string
		for _, b := range q.mapping {
			targets = append(targets, b)
		}
		if err := checkNS(targets); err != nil {
			return q, err
		}
	case "velero.delete_schedule", "velero.delete_backup":
	default:
		return q, provider.Business("unknown operation %q", q.op)
	}
	return q, nil
}

func (q request) plural() string {
	switch q.op {
	case "velero.create_schedule", "velero.delete_schedule":
		return "schedules"
	case "velero.restore":
		return "restores"
	}
	return "backups"
}

func (q request) template() map[string]any {
	t := map[string]any{"includedNamespaces": q.namespaces, "ttl": ttl(q.ttlHours), "snapshotVolumes": q.snapshots}
	if len(q.exclude) > 0 {
		t["excludedResources"] = q.exclude
	}
	if q.location != "" {
		t["storageLocation"] = q.location
	}
	if q.selector != "" {
		ml := map[string]any{}
		for _, kv := range splitSelector(q.selector) {
			ml[kv[0]] = kv[1]
		}
		t["labelSelector"] = map[string]any{"matchLabels": ml}
	}
	return t
}

func splitSelector(s string) [][2]string {
	var out [][2]string
	for _, part := range splitComma(s) {
		for i := 0; i < len(part); i++ {
			if part[i] == '=' {
				out = append(out, [2]string{part[:i], part[i+1:]})
				break
			}
		}
	}
	return out
}

func splitComma(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ',' {
			if i > start {
				out = append(out, s[start:i])
			}
			start = i + 1
		}
	}
	return out
}

func (k *conn) object(q request) map[string]any {
	meta := map[string]any{"name": q.name, "namespace": k.ns, "labels": map[string]any{"app.kubernetes.io/managed-by": "aetherion"}}
	switch q.op {
	case "velero.create_backup":
		return map[string]any{"apiVersion": gv, "kind": "Backup", "metadata": meta, "spec": q.template()}
	case "velero.create_schedule":
		return map[string]any{"apiVersion": gv, "kind": "Schedule", "metadata": meta, "spec": map[string]any{"schedule": q.cron, "template": q.template()}}
	case "velero.restore":
		spec := map[string]any{"backupName": q.backup, "existingResourcePolicy": q.policy}
		if len(q.namespaces) > 0 {
			spec["includedNamespaces"] = q.namespaces
		}
		if len(q.mapping) > 0 {
			spec["namespaceMapping"] = q.mapping
		}
		return map[string]any{"apiVersion": gv, "kind": "Restore", "metadata": meta, "spec": spec}
	case "velero.delete_backup":
		return map[string]any{"apiVersion": gv, "kind": "DeleteBackupRequest",
			"metadata": map[string]any{"generateName": q.name + "-delete-", "namespace": k.ns, "labels": map[string]any{"velero.io/backup-name": q.name, "app.kubernetes.io/managed-by": "aetherion"}},
			"spec":     map[string]any{"backupName": q.name}}
	}
	return nil
}

func (p *Provider) prepare(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*conn, request, map[string]any, error) {
	k, err := open(ctx, cn)
	if err != nil {
		return nil, request{}, nil, err
	}
	q, err := parse(r, &k.c.Cfg)
	if err != nil {
		return nil, q, nil, err
	}
	cur, err := k.c.Get(ctx, k.path(q.plural(), q.name))
	if err != nil {
		return nil, q, nil, kubeapi.Classify(err)
	}
	return k, q, cur, nil
}

// Plan reads the current object and states the step; creation is dry-run on the API server.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	k, q, cur, err := p.prepare(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	ref := "velero://" + k.c.Cfg.Server[len("https://"):] + "/" + k.ns + "/" + q.plural() + "/" + q.name
	pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"exists": cur != nil}}
	noop := func(d string) (*provider.Plan, error) {
		pl.Noop = true
		pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "velero." + q.plural(), ProviderRef: ref, Detail: d}}
		return pl, nil
	}
	if cur != nil {
		pl.Facts["phase"] = kubeapi.Str(cur, "status", "phase")
		pl.Facts["previous_spec"] = cur["spec"]
	}
	switch q.op {
	case "velero.create_backup", "velero.create_schedule", "velero.restore":
		if cur != nil {
			if kubeapi.Str(cur, "metadata", "labels", "app.kubernetes.io/managed-by") == "aetherion" {
				return noop("already created")
			}
			return nil, provider.WithCode(provider.Business("%s %s exists and was not created by AETHERION", q.plural(), q.name), provider.CodeConflict)
		}
		if q.op == "velero.restore" {
			b, err := k.c.Get(ctx, k.path("backups", q.backup))
			if err != nil {
				return nil, kubeapi.Classify(err)
			}
			if b == nil {
				return nil, provider.WithCode(provider.Business("backup %s not found", q.backup), provider.CodeNotFound)
			}
			if ph := kubeapi.Str(b, "status", "phase"); ph != "Completed" {
				return nil, provider.Business("backup %s is %s; only Completed backups are restored", q.backup, phaseOr(ph))
			}
			pl.Facts["backup_namespaces"], pl.Facts["backup_items"] = kubeapi.Field(b, "spec", "includedNamespaces"), kubeapi.Int(b, "status", "progress", "itemsBackedUp")
			if q.policy == "update" {
				pl.Warnings = append(pl.Warnings, "existing objects in the target namespaces are overwritten with the backed-up versions")
			}
			for _, b := range q.mapping {
				pl.Warnings = append(pl.Warnings, "restores into namespace "+b)
			}
		}
		if _, err := k.c.Create(ctx, k.path(q.plural(), ""), k.object(q), true); err != nil {
			return nil, kubeapi.Classify(err)
		}
		pl.Changes = []provider.PlannedChange{{Action: "create", Type: "velero." + q.plural(), ProviderRef: ref}}
		pl.Statements = []string{"POST " + k.path(q.plural(), "")}
	case "velero.delete_schedule":
		if cur == nil {
			return noop("already absent")
		}
		pl.Changes = []provider.PlannedChange{{Action: "delete", Type: "velero.schedules", ProviderRef: ref, Detail: "existing backups stay"}}
		pl.Statements = []string{"DELETE " + k.path("schedules", q.name)}
	case "velero.delete_backup":
		if cur == nil {
			return noop("already absent")
		}
		pl.Facts["items_backed_up"] = kubeapi.Int(cur, "status", "progress", "itemsBackedUp")
		pl.Changes = []provider.PlannedChange{{Action: "delete", Type: "velero.backups", ProviderRef: ref, Detail: "Velero removes the stored backup data"}}
		pl.Statements = []string{"POST " + k.path("deletebackuprequests", "")}
	}
	return pl, nil
}

func phaseOr(p string) string {
	if p == "" {
		return "not yet processed"
	}
	return p
}

// Apply re-reads and acts.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	k, q, cur, err := p.prepare(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	switch q.op {
	case "velero.create_backup", "velero.create_schedule", "velero.restore":
		if cur != nil {
			if kubeapi.Str(cur, "metadata", "labels", "app.kubernetes.io/managed-by") == "aetherion" {
				return &provider.ApplyResult{Applied: false, Output: []string{"already created"}}, nil
			}
			return nil, provider.WithCode(provider.Business("%s %s now exists and was not created by AETHERION", q.plural(), q.name), provider.CodeConflict)
		}
		if q.op == "velero.restore" {
			b, err := k.c.Get(ctx, k.path("backups", q.backup))
			if err != nil {
				return nil, kubeapi.Classify(err)
			}
			if b == nil || kubeapi.Str(b, "status", "phase") != "Completed" {
				return nil, provider.Business("backup %s is no longer Completed", q.backup)
			}
		}
		if _, err := k.c.Create(ctx, k.path(q.plural(), ""), k.object(q), false); err != nil {
			return nil, kubeapi.Classify(err)
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"created " + q.plural() + "/" + q.name}}, nil
	case "velero.delete_schedule":
		if cur == nil {
			return &provider.ApplyResult{Applied: false, Output: []string{"already absent"}}, nil
		}
		if err := k.c.Delete(ctx, k.path("schedules", q.name)); err != nil {
			return nil, kubeapi.Classify(err)
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"deleted schedule " + q.name}}, nil
	case "velero.delete_backup":
		if cur == nil {
			return &provider.ApplyResult{Applied: false, Output: []string{"already absent"}}, nil
		}
		if _, err := k.c.Create(ctx, k.path("deletebackuprequests", ""), k.object(q), false); err != nil {
			return nil, kubeapi.Classify(err)
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"requested deletion of backup " + q.name}}, nil
	}
	return nil, provider.Business("unknown operation")
}

// Verify waits for Velero's outcome.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	k, q, cur, err := p.prepare(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	poll := p.Poll
	if poll <= 0 {
		poll = 3 * time.Second
	}
	deadline := time.Now().Add(k.wait)
	done := func(phase string) bool {
		switch q.op {
		case "velero.create_schedule":
			return phase == "Enabled" || phase == "FailedValidation"
		default:
			return slices.Contains([]string{"Completed", "PartiallyFailed", "Failed", "FailedValidation"}, phase)
		}
	}
	for {
		var ch []provider.Check
		final := false
		switch q.op {
		case "velero.delete_schedule", "velero.delete_backup":
			final = cur == nil
			ch = []provider.Check{{Name: q.plural()[:len(q.plural())-1] + " is gone", Passed: cur == nil}}
		default:
			phase := ""
			if cur != nil {
				phase = kubeapi.Str(cur, "status", "phase")
			}
			final = done(phase)
			want := "Completed"
			if q.op == "velero.create_schedule" {
				want = "Enabled"
			}
			ch = []provider.Check{{Name: "Velero reports " + want, Passed: phase == want, Detail: fmt.Sprintf("phase %s", phaseOr(phase))}}
			if final && cur != nil && q.op != "velero.create_schedule" {
				e := kubeapi.Int(cur, "status", "errors")
				ch = append(ch, provider.Check{Name: "no errors", Passed: e == 0, Detail: fmt.Sprintf("%d errors, %d warnings", e, kubeapi.Int(cur, "status", "warnings"))})
				if v := kubeapi.Field(cur, "status", "validationErrors"); v != nil {
					ch[0].Detail += fmt.Sprintf("; validation: %v", v)
				}
			}
		}
		if final || time.Now().After(deadline) || ctx.Err() != nil {
			out := provider.Verified
			for _, c := range ch {
				if !c.Passed {
					out = provider.VerifyFailed
				}
			}
			if !final {
				ch = append(ch, provider.Check{Name: "finished within the wait", Passed: false, Detail: k.wait.String()})
				out = provider.VerifyFailed
			}
			return &provider.VerifyResult{Outcome: out, Checks: ch}, nil
		}
		select {
		case <-ctx.Done():
		case <-time.After(poll):
		}
		if cur, err = k.c.Get(ctx, k.path(q.plural(), q.name)); err != nil {
			return nil, kubeapi.Classify(err)
		}
	}
}
