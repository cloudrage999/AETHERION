// Package velero is the first-party Velero provider (CAP-INT-100). Velero backs up Kubernetes
// resources (and, with its node agent or snapshots, volumes) to object storage. The provider
// works through Velero's custom resources on the cluster's API server: it discovers storage
// locations, schedules, backups and restores, and through the change pipeline creates backups
// and schedules, deletes schedules and backups (through Velero's own DeleteBackupRequest, so the
// stored data is removed by Velero) and restores a completed backup, optionally into other
// namespaces. Success is Velero reporting the Completed phase, never that the object was created.
package velero

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/kubeapi"
)

// Name is the provider identifier.
const Name = "velero"

const gv = "velero.io/v1"

// Provider implements provider.Provider for Velero.
type Provider struct {
	// Poll is how often Verify re-reads a backup or restore; tests shorten it.
	Poll time.Duration
}

// New returns a provider.
func New() *Provider { return &Provider{Poll: 3 * time.Second} }

var (
	nameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	cronRe = regexp.MustCompile(`^(@(hourly|daily|weekly|monthly|yearly|every \d+[hm]))|(\S+ \S+ \S+ \S+ \S+)$`)
)

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	name := provider.ParamSpec{Name: "name", Type: "string", Required: true, Description: "Object name (DNS label)"}
	scope := []provider.ParamSpec{{Name: "namespaces", Type: "string_list", Required: true, Description: "Namespaces to include"},
		{Name: "exclude_resources", Type: "string_list", Description: "Resources to leave out, such as secrets"},
		{Name: "label_selector", Type: "string", Description: "Only objects with these labels (key=value,...)"},
		{Name: "ttl_hours", Type: "int", Description: "How long Velero keeps the backup (default 720)"},
		{Name: "storage_location", Type: "string", Description: "Backup storage location (default: Velero's default)"},
		{Name: "snapshot_volumes", Type: "bool", Description: "Take volume snapshots (needs a snapshot location)"}}
	cfg := append(slices.Clone(kubeapi.ConfigParams), provider.ParamSpec{Name: "velero_namespace", Type: "string", Default: "velero", Description: "Namespace Velero runs in"},
		provider.ParamSpec{Name: "wait_seconds", Type: "int", Default: 600, Description: "How long verification waits for Velero to finish"})
	return provider.Capabilities{
		Name: Name, DisplayName: "Velero", Category: "backup", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Velero 1.17 CRDs on k3s 1.31 (controller simulated in this repository's tests; real Velero in the CI kind job)"},
		Discover:       provider.Supported, Config: cfg, SecretHint: kubeapi.SecretHint,
		Operations: []provider.OperationSpec{
			{Name: "velero.create_backup", Title: "Back up namespaces", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Creates a Velero Backup and verifies that Velero completes it without errors.", Rollback: "velero.delete_backup",
				Undo:   provider.UndoBy("velero.delete_backup", "name"),
				Params: append([]provider.ParamSpec{name}, scope...)},
			{Name: "velero.create_schedule", Title: "Schedule backups", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Creates a Velero Schedule (cron) and verifies Velero enabled it.", Rollback: "velero.delete_schedule",
				Undo:   provider.UndoBy("velero.delete_schedule", "name"),
				Params: append([]provider.ParamSpec{name, {Name: "cron", Type: "string", Required: true, Description: "Cron expression or @daily, @every 6h"}}, scope...)},
			{Name: "velero.delete_schedule", Title: "Delete schedule", Support: provider.Supported, BaseRisk: "medium", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "Deletes a Schedule; existing backups stay.", Rollback: "velero.create_schedule with the recorded spec", Params: []provider.ParamSpec{name}},
			{Name: "velero.delete_backup", Title: "Delete backup", Support: provider.Supported, BaseRisk: "high", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "Asks Velero to delete a backup and its stored data (DeleteBackupRequest); verified when the backup is gone.", Rollback: "none: the stored data is removed",
				Params: []provider.ParamSpec{name}},
			{Name: "velero.restore", Title: "Restore a backup", Support: provider.Supported, BaseRisk: "high", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "Restores a Completed backup, optionally mapping namespaces; existing objects are left alone unless existing_resource_policy is update.",
				Rollback:    "delete the restored namespaces or objects (listed in the restore)",
				Params: []provider.ParamSpec{name, {Name: "backup", Type: "string", Required: true}, {Name: "namespaces", Type: "string_list", Description: "Only these namespaces from the backup"},
					{Name: "namespace_mapping", Type: "map", Description: "Restore namespace A into B"}, {Name: "existing_resource_policy", Type: "string", Description: "none (default) or update"}}},
		},
		Limitations: []string{"Velero itself, its storage locations and credentials are installed and managed outside AETHERION; the provider refuses to act when Velero's CRDs are absent.",
			"File-system backups (node agent) and CSI snapshot data movement are passed through as Velero options, not configured.",
			"In this repository's own test environment pods cannot start, so Velero's controller is simulated against real Velero CRDs on a real API server; the CI kind job runs real Velero against S3-compatible storage."},
		CatalogIDs: []string{"CAP-INT-100"},
	}
}

type conn struct {
	c    *kubeapi.Client
	ns   string
	wait time.Duration
}

func open(ctx context.Context, cn provider.Connection) (*conn, error) {
	c, err := kubeapi.New(cn, "velero-provider")
	if err != nil {
		return nil, err
	}
	ns := provider.StringParam(cn.Config, "velero_namespace")
	if ns == "" {
		ns = "velero"
	}
	if !nameRe.MatchString(ns) {
		return nil, provider.Permanent("velero_namespace is not a valid namespace name", nil)
	}
	ok, err := c.Served(ctx, gv)
	if err != nil {
		return nil, kubeapi.Classify(err)
	}
	if !ok {
		return nil, provider.Business("Velero is not installed on this cluster (velero.io/v1 is not served)")
	}
	w := provider.IntParam(cn.Config, "wait_seconds", 600)
	if w < 1 || w > 86400 {
		w = 600
	}
	return &conn{c: c, ns: ns, wait: time.Duration(w) * time.Second}, nil
}

func (k *conn) path(plural, name string) string { return kubeapi.Path(gv, k.ns, plural, name) }

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	if _, err := kubeapi.ParseConfig(m); err != nil {
		return provider.Permanent(err.Error(), nil)
	}
	return nil
}

// Health checks the API server, the CRDs and that a storage location is Available.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	k, err := open(ctx, cn)
	if err != nil {
		return err
	}
	bsls, err := k.c.List(ctx, k.path("backupstoragelocations", ""))
	if err != nil {
		return kubeapi.Classify(err)
	}
	for _, b := range bsls {
		if kubeapi.Str(b, "status", "phase") == "Available" {
			return nil
		}
	}
	return provider.WithCode(provider.Transient("no Velero backup storage location is Available", nil), provider.CodeUnavailable)
}

// Discover reads storage locations, schedules, backups and restores.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	k, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	host := strings.TrimPrefix(k.c.Cfg.Server, "https://")
	root := "velero://" + host + "/" + k.ns
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"not_inspected": []string{"volume snapshot locations", "pod volume backups", "backup contents"}}}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "velero.installation", Name: k.ns, ProviderRef: root, Attrs: map[string]any{"namespace": k.ns}, ObservedState: map[string]any{"crds": true}})
	rel := func(a, b, t string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: a, DstRef: b, Type: t, Method: provider.MethodObservedConfig, Confidence: 1})
	}
	kinds := []struct{ plural, typ string }{{"backupstoragelocations", "velero.storage_location"}, {"schedules", "velero.schedule"}, {"backups", "velero.backup"}, {"restores", "velero.restore"}}
	for _, kd := range kinds {
		items, err := k.c.List(ctx, k.path(kd.plural, ""))
		if err != nil {
			return nil, kubeapi.Classify(err)
		}
		for _, it := range items {
			name := kubeapi.Str(it, "metadata", "name")
			ref := root + "/" + kd.plural + "/" + name
			attrs, state := map[string]any{}, map[string]any{"phase": kubeapi.Str(it, "status", "phase")}
			switch kd.plural {
			case "backupstoragelocations":
				attrs["provider"], attrs["bucket"], attrs["default"] = kubeapi.Str(it, "spec", "provider"), kubeapi.Str(it, "spec", "objectStorage", "bucket"), kubeapi.Field(it, "spec", "default") == true
				state["last_validated"] = kubeapi.Str(it, "status", "lastValidationTime")
			case "schedules":
				attrs["cron"], attrs["namespaces"] = kubeapi.Str(it, "spec", "schedule"), kubeapi.Field(it, "spec", "template", "includedNamespaces")
				state["last_backup"] = kubeapi.Str(it, "status", "lastBackup")
			case "backups":
				attrs["namespaces"], attrs["storage_location"], attrs["ttl"] = kubeapi.Field(it, "spec", "includedNamespaces"), kubeapi.Str(it, "spec", "storageLocation"), kubeapi.Str(it, "spec", "ttl")
				state["items_backed_up"], state["errors"], state["warnings"] = kubeapi.Int(it, "status", "progress", "itemsBackedUp"), kubeapi.Int(it, "status", "errors"), kubeapi.Int(it, "status", "warnings")
				state["completed_at"], state["expires_at"] = kubeapi.Str(it, "status", "completionTimestamp"), kubeapi.Str(it, "status", "expiration")
				if l := kubeapi.Str(it, "spec", "storageLocation"); l != "" {
					rel(ref, root+"/backupstoragelocations/"+l, "stored_in")
				}
				if s, _ := kubeapi.Field(it, "metadata", "labels").(map[string]any); s != nil {
					if sch, _ := s["velero.io/schedule-name"].(string); sch != "" {
						rel(root+"/schedules/"+sch, ref, "produced")
					}
				}
			case "restores":
				attrs["backup"] = kubeapi.Str(it, "spec", "backupName")
				state["errors"], state["warnings"] = kubeapi.Int(it, "status", "errors"), kubeapi.Int(it, "status", "warnings")
				rel(ref, root+"/backups/"+kubeapi.Str(it, "spec", "backupName"), "restores_from")
			}
			o.Entities = append(o.Entities, provider.EntityObservation{Type: kd.typ, Name: name, ProviderRef: ref, Attrs: attrs, ObservedState: state})
			rel(root, ref, "contains")
		}
	}
	return o, nil
}

func ttl(h int) string { return fmt.Sprintf("%dh0m0s", h) }
