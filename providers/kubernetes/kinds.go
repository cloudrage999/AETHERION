package kubernetes

import (
	"regexp"
	"strings"
)

// FieldManager is the server-side apply field manager AETHERION uses.
const FieldManager = "aetherion"

var (
	dnsLabel     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	dnsSubdomain = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)
)

// kindInfo locates a resource type in the API.
type kindInfo struct {
	Kind       string
	APIVersion string // "v1" or "group/version"
	Plural     string
	Namespaced bool
	Workload   bool   // has a rollout to wait for
	Risk       string // base risk when applied
}

func (k kindInfo) base() string {
	if !strings.Contains(k.APIVersion, "/") {
		return "/api/" + k.APIVersion
	}
	return "/apis/" + k.APIVersion
}

// path returns the collection path (name == "") or the object path.
func (k kindInfo) path(ns, name string) string {
	p := k.base()
	if k.Namespaced && ns != "" {
		p += "/namespaces/" + ns
	}
	p += "/" + k.Plural
	if name != "" {
		p += "/" + name
	}
	return p
}

// applyKinds are the kinds the apply operation accepts. Secrets are deliberately absent:
// secret values never travel in change parameters (they would land in plans and evidence).
var applyKinds = map[string]kindInfo{}

func addKind(k kindInfo) { applyKinds[k.APIVersion+"/"+k.Kind] = k }

func init() {
	for _, k := range []kindInfo{
		{Kind: "Namespace", APIVersion: "v1", Plural: "namespaces", Risk: "medium"},
		{Kind: "ConfigMap", APIVersion: "v1", Plural: "configmaps", Namespaced: true, Risk: "low"},
		{Kind: "Service", APIVersion: "v1", Plural: "services", Namespaced: true, Risk: "medium"},
		{Kind: "ServiceAccount", APIVersion: "v1", Plural: "serviceaccounts", Namespaced: true, Risk: "medium"},
		{Kind: "PersistentVolumeClaim", APIVersion: "v1", Plural: "persistentvolumeclaims", Namespaced: true, Risk: "medium"},
		{Kind: "ResourceQuota", APIVersion: "v1", Plural: "resourcequotas", Namespaced: true, Risk: "medium"},
		{Kind: "LimitRange", APIVersion: "v1", Plural: "limitranges", Namespaced: true, Risk: "low"},
		{Kind: "Deployment", APIVersion: "apps/v1", Plural: "deployments", Namespaced: true, Workload: true, Risk: "medium"},
		{Kind: "StatefulSet", APIVersion: "apps/v1", Plural: "statefulsets", Namespaced: true, Workload: true, Risk: "medium"},
		{Kind: "DaemonSet", APIVersion: "apps/v1", Plural: "daemonsets", Namespaced: true, Workload: true, Risk: "high"},
		{Kind: "Job", APIVersion: "batch/v1", Plural: "jobs", Namespaced: true, Risk: "medium"},
		{Kind: "CronJob", APIVersion: "batch/v1", Plural: "cronjobs", Namespaced: true, Risk: "medium"},
		{Kind: "Ingress", APIVersion: "networking.k8s.io/v1", Plural: "ingresses", Namespaced: true, Risk: "medium"},
		{Kind: "NetworkPolicy", APIVersion: "networking.k8s.io/v1", Plural: "networkpolicies", Namespaced: true, Risk: "high"},
		{Kind: "HorizontalPodAutoscaler", APIVersion: "autoscaling/v2", Plural: "horizontalpodautoscalers", Namespaced: true, Risk: "low"},
		{Kind: "PodDisruptionBudget", APIVersion: "policy/v1", Plural: "poddisruptionbudgets", Namespaced: true, Risk: "low"},
		{Kind: "Role", APIVersion: "rbac.authorization.k8s.io/v1", Plural: "roles", Namespaced: true, Risk: "high"},
		{Kind: "RoleBinding", APIVersion: "rbac.authorization.k8s.io/v1", Plural: "rolebindings", Namespaced: true, Risk: "high"},
	} {
		addKind(k)
	}
}

// kindByName finds an apply kind by its Kind alone (for delete and scale parameters).
func kindByName(kind string) (kindInfo, bool) {
	for _, k := range applyKinds {
		if strings.EqualFold(k.Kind, kind) {
			return k, true
		}
	}
	return kindInfo{}, false
}

var riskOrder = map[string]int{"low": 0, "medium": 1, "high": 2, "critical": 3}

func maxRisk(a, b string) string {
	if riskOrder[b] > riskOrder[a] {
		return b
	}
	return a
}
