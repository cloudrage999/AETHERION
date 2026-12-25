package kubernetes

// Kubernetes workload migration (CAP-MIG-024): the namespaced definitions of applications are
// copied from one cluster (or namespace) to another in repeatable passes, compared by a hash of
// their portable form, and verified object by object. Cluster-assigned fields (uids, resource
// versions, status, cluster IPs, node ports, bound volume names) are dropped so the target
// cluster assigns its own; objects owned by controllers (ReplicaSets, Pods, Jobs of CronJobs)
// are not copied because their owners recreate them. Volume contents are not copied: claims are
// recreated empty, which the result says.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/kubeapi"
)

// MigrationKinds are the namespaced kinds copied, in dependency order.
var MigrationKinds = []struct{ API, Plural, Kind string }{
	{"/api/v1", "serviceaccounts", "ServiceAccount"},
	{"/api/v1", "configmaps", "ConfigMap"},
	{"/api/v1", "secrets", "Secret"},
	{"/api/v1", "persistentvolumeclaims", "PersistentVolumeClaim"},
	{"/apis/rbac.authorization.k8s.io/v1", "roles", "Role"},
	{"/apis/rbac.authorization.k8s.io/v1", "rolebindings", "RoleBinding"},
	{"/api/v1", "services", "Service"},
	{"/apis/apps/v1", "deployments", "Deployment"},
	{"/apis/apps/v1", "statefulsets", "StatefulSet"},
	{"/apis/apps/v1", "daemonsets", "DaemonSet"},
	{"/apis/batch/v1", "cronjobs", "CronJob"},
	{"/apis/networking.k8s.io/v1", "ingresses", "Ingress"},
	{"/apis/networking.k8s.io/v1", "networkpolicies", "NetworkPolicy"},
	{"/apis/autoscaling/v2", "horizontalpodautoscalers", "HorizontalPodAutoscaler"},
	{"/apis/policy/v1", "poddisruptionbudgets", "PodDisruptionBudget"},
}

// MigrationItem is the outcome for one object.
type MigrationItem struct {
	Namespace, TargetNamespace, Kind, Name string
	Hash, TargetHash                       string
	Status                                 string // copied | unchanged | verified | mismatch | missing_on_target | error
	Note, Error                            string
}

// MaxMigrationObjects bounds one pass.
const MaxMigrationObjects = 5000

// skip reports objects that must not be copied: controller-owned, cluster-generated defaults
// and service account tokens.
func skip(kind string, o map[string]any) bool {
	if refs, _ := kubeapi.Field(o, "metadata", "ownerReferences").([]any); len(refs) > 0 {
		return true
	}
	name := kubeapi.Str(o, "metadata", "name")
	switch kind {
	case "ServiceAccount":
		return name == "default"
	case "ConfigMap":
		return name == "kube-root-ca.crt"
	case "Secret":
		t := kubeapi.Str(o, "type")
		return t == "kubernetes.io/service-account-token" || t == "helm.sh/release.v1"
	case "Service":
		return name == "kubernetes"
	}
	return false
}

// portable returns the object without cluster-assigned fields, in the target namespace.
func portable(kind string, o map[string]any, targetNS string) map[string]any {
	b, _ := json.Marshal(o)
	var c map[string]any
	_ = json.Unmarshal(b, &c)
	delete(c, "status")
	md, _ := c["metadata"].(map[string]any)
	keep := map[string]any{"name": md["name"], "namespace": targetNS}
	if l, ok := md["labels"].(map[string]any); ok && len(l) > 0 {
		keep["labels"] = l
	}
	if a, ok := md["annotations"].(map[string]any); ok {
		for k := range a {
			if k == "kubectl.kubernetes.io/last-applied-configuration" || k == "deployment.kubernetes.io/revision" ||
				strings.HasPrefix(k, "pv.kubernetes.io/") || strings.HasPrefix(k, "volume.beta.kubernetes.io/") || strings.HasPrefix(k, "volume.kubernetes.io/") {
				delete(a, k)
			}
		}
		if len(a) > 0 {
			keep["annotations"] = a
		}
	}
	c["metadata"] = keep
	spec, _ := c["spec"].(map[string]any)
	switch kind {
	case "Service":
		for _, k := range []string{"clusterIP", "clusterIPs", "healthCheckNodePort"} {
			delete(spec, k)
		}
		if ports, ok := spec["ports"].([]any); ok {
			for _, p := range ports {
				if m, ok := p.(map[string]any); ok {
					delete(m, "nodePort")
				}
			}
		}
	case "PersistentVolumeClaim":
		delete(spec, "volumeName")
	case "RoleBinding":
		if subs, ok := c["subjects"].([]any); ok {
			for _, s := range subs {
				if m, ok := s.(map[string]any); ok && m["kind"] == "ServiceAccount" && m["namespace"] == kubeapi.Str(o, "metadata", "namespace") {
					m["namespace"] = targetNS
				}
			}
		}
	case "Deployment", "StatefulSet", "DaemonSet", "CronJob":
		if t, ok := kubeapi.Field(c, "spec", "template", "metadata").(map[string]any); ok {
			delete(t, "creationTimestamp")
		}
		if t, ok := kubeapi.Field(c, "spec", "jobTemplate", "spec", "template", "metadata").(map[string]any); ok {
			delete(t, "creationTimestamp")
		}
	}
	return c
}

// hashOf hashes the portable form without the namespace, so source and target compare.
func hashOf(c map[string]any) string {
	b, _ := json.Marshal(c)
	var x map[string]any
	_ = json.Unmarshal(b, &x)
	if md, ok := x["metadata"].(map[string]any); ok {
		delete(md, "namespace")
	}
	b, _ = json.Marshal(x) // map keys marshal sorted
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func objPath(api, ns, plural, name string) string {
	p := api + "/namespaces/" + ns + "/" + plural
	if name != "" {
		p += "/" + name
	}
	return p
}

// MigratePass copies (or, with verify, compares) the namespaces' workloads. prefix is prepended
// to each namespace name on the target ("" keeps names).
func MigratePass(ctx context.Context, src, dst provider.Connection, namespaces []string, prefix string, verify bool) ([]MigrationItem, error) {
	sc, err := kubeapi.New(src, "kubernetes-migration")
	if err != nil {
		return nil, err
	}
	dc, err := kubeapi.New(dst, "kubernetes-migration")
	if err != nil {
		return nil, err
	}
	var out []MigrationItem
	total := 0
	for _, ns := range namespaces {
		tns := prefix + ns
		if !sc.Cfg.Allows(ns) || !dc.Cfg.Allows(tns) {
			return nil, provider.WithCode(provider.Permanent(fmt.Sprintf("namespace %s or %s is outside a connection's namespaces", ns, tns), nil), provider.CodeAuth)
		}
		srcNS, err := sc.Get(ctx, "/api/v1/namespaces/"+ns)
		if err != nil {
			return nil, kubeapi.Classify(err)
		}
		if srcNS == nil {
			out = append(out, MigrationItem{Namespace: ns, TargetNamespace: tns, Kind: "Namespace", Name: ns, Status: "error", Error: "namespace not found on the source"})
			continue
		}
		tgtNS, err := dc.Get(ctx, "/api/v1/namespaces/"+tns)
		if err != nil {
			return nil, kubeapi.Classify(err)
		}
		if tgtNS == nil {
			if verify {
				out = append(out, MigrationItem{Namespace: ns, TargetNamespace: tns, Kind: "Namespace", Name: tns, Status: "missing_on_target"})
				continue
			}
			nsObj := map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": tns, "labels": kubeapi.Field(srcNS, "metadata", "labels")}}
			if _, err := dc.Create(ctx, "/api/v1/namespaces", nsObj, false); err != nil {
				return nil, kubeapi.Classify(err)
			}
		}
		for _, k := range MigrationKinds {
			items, err := sc.List(ctx, objPath(k.API, ns, k.Plural, ""))
			if err != nil {
				if kubeapi.IsNotFound(err) {
					continue // API not served on the source
				}
				return nil, kubeapi.Classify(err)
			}
			sort.Slice(items, func(i, j int) bool {
				return kubeapi.Str(items[i], "metadata", "name") < kubeapi.Str(items[j], "metadata", "name")
			})
			for _, o := range items {
				if skip(k.Kind, o) {
					continue
				}
				if total++; total > MaxMigrationObjects {
					return out, provider.Business("more than %d objects; migrate fewer namespaces per migration", MaxMigrationObjects)
				}
				name := kubeapi.Str(o, "metadata", "name")
				c := portable(k.Kind, o, tns)
				c["apiVersion"], c["kind"] = strings.TrimPrefix(strings.TrimPrefix(k.API, "/apis/"), "/api/"), k.Kind
				it := MigrationItem{Namespace: ns, TargetNamespace: tns, Kind: k.Kind, Name: name, Hash: hashOf(c)}
				if k.Kind == "PersistentVolumeClaim" {
					it.Note = "claim recreated empty: volume contents are not copied"
				}
				if k.Kind == "Secret" {
					it.Note = "secret values copied by the worker; never logged or stored by AETHERION"
				}
				cur, err := dc.Get(ctx, objPath(k.API, tns, k.Plural, name))
				if err != nil {
					it.Status, it.Error = "error", err.Error()
					out = append(out, it)
					continue
				}
				if cur != nil {
					tc := portable(k.Kind, cur, tns)
					tc["apiVersion"], tc["kind"] = c["apiVersion"], c["kind"]
					it.TargetHash = hashOf(tc)
				}
				switch {
				case verify && cur == nil:
					it.Status = "missing_on_target"
				case verify && it.TargetHash != it.Hash:
					it.Status = "mismatch"
				case verify:
					it.Status = "verified"
				case cur != nil && it.TargetHash == it.Hash:
					it.Status = "unchanged"
				default:
					body, _ := json.Marshal(c)
					if _, err := dc.Do(ctx, "PATCH", objPath(k.API, tns, k.Plural, name)+"?fieldManager=aetherion-migration&force=true", body, "application/apply-patch+yaml"); err != nil {
						it.Status, it.Error = "error", kubeapi.Classify(err).Error()
					} else {
						it.Status = "copied"
					}
				}
				out = append(out, it)
			}
		}
	}
	return out, nil
}
