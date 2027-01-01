package kubernetes

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

type discKind struct {
	typ, apiVersion, plural string
	namespaced              bool
}

var discoverKinds = []discKind{
	{"k8s.deployment", "apps/v1", "deployments", true},
	{"k8s.statefulset", "apps/v1", "statefulsets", true},
	{"k8s.daemonset", "apps/v1", "daemonsets", true},
	{"k8s.cronjob", "batch/v1", "cronjobs", true},
	{"k8s.service", "v1", "services", true},
	{"k8s.ingress", "networking.k8s.io/v1", "ingresses", true},
	{"k8s.networkpolicy", "networking.k8s.io/v1", "networkpolicies", true},
	{"k8s.pvc", "v1", "persistentvolumeclaims", true},
	{"k8s.configmap", "v1", "configmaps", true},
	{"k8s.resourcequota", "v1", "resourcequotas", true},
	{"k8s.hpa", "autoscaling/v2", "horizontalpodautoscalers", true},
	{"k8s.pv", "v1", "persistentvolumes", false},
	{"k8s.storageclass", "storage.k8s.io/v1", "storageclasses", false},
}

// gitopsKinds are discovered when their CRDs are installed (CAP-INF-007).
var gitopsKinds = []struct{ tool, apiVersion, plural string }{
	{"argocd", "argoproj.io/v1alpha1", "applications"},
	{"flux-kustomization", "kustomize.toolkit.fluxcd.io/v1", "kustomizations"},
	{"flux-helmrelease", "helm.toolkit.fluxcd.io/v2", "helmreleases"},
}

func apiBase(apiVersion string) string {
	if strings.Contains(apiVersion, "/") {
		return "/apis/" + apiVersion
	}
	return "/api/" + apiVersion
}

// Discover reads the cluster. It never reads Secret objects.
func (p *Provider) Discover(ctx context.Context, conn provider.Connection) (*provider.Observation, error) {
	c, err := newClient(conn)
	if err != nil {
		return nil, err
	}
	h := host(c)
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{}}
	counts := map[string]int{}
	ent := func(typ, name, ref string, attrs, state map[string]any) {
		o.Entities = append(o.Entities, provider.EntityObservation{Type: typ, Name: name, ProviderRef: ref, Attrs: attrs, ObservedState: state})
		counts[typ]++
	}
	rel := func(src, dst, typ, method string, conf float64) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: src, DstRef: dst, Type: typ, Method: method, Confidence: conf})
	}
	cl := "k8s://" + h
	ver, err := c.getJSON(ctx, "/version")
	if err != nil {
		return nil, classify(err)
	}
	gv, _ := ver["gitVersion"].(string)
	dist := "kubernetes"
	for _, d := range []string{"k3s", "eks", "gke", "aks", "rke2", "openshift"} {
		if strings.Contains(gv, d) {
			dist = d
		}
	}
	ent("k8s.cluster", h, cl, map[string]any{"version": gv, "distribution": dist, "platform": ver["platform"]}, map[string]any{"reachable": true})
	nsRef := func(ns string) string { return cl + "/namespace/" + ns }
	objRef := func(ns, kind, name string) string {
		if ns == "" {
			return cl + "/" + kind + "/" + name
		}
		return fmt.Sprintf("%s/%s/%s/%s", cl, ns, kind, name)
	}
	var skipped []string

	// GPUs requested by pods that hold them (not finished), per node, for allocation.
	gpuUsed := map[string]int{}
	if pods, err := c.list(ctx, "/api/v1/pods?fieldSelector=status.phase%21%3DSucceeded%2Cstatus.phase%21%3DFailed"); err == nil {
		for _, pod := range pods {
			spec, _ := pod["spec"].(map[string]any)
			if node, _ := spec["nodeName"].(string); node != "" {
				gpuUsed[node] += podGPUs(spec)
			}
		}
	}

	// Nodes (cluster-wide; tokens limited to namespaces usually cannot list them).
	if nodes, err := c.list(ctx, "/api/v1/nodes"); err == nil {
		for _, n := range nodes {
			_, name, labels := meta(n)
			st, _ := n["status"].(map[string]any)
			info, _ := st["nodeInfo"].(map[string]any)
			capa, _ := st["capacity"].(map[string]any)
			alloc, _ := st["allocatable"].(map[string]any)
			ready := false
			conds, _ := st["conditions"].([]any)
			for _, cd := range conds {
				if m, _ := cd.(map[string]any); m != nil && m["type"] == "Ready" {
					ready = m["status"] == "True"
				}
			}
			var roles []string
			for k := range labels {
				if r, ok := strings.CutPrefix(k, "node-role.kubernetes.io/"); ok {
					roles = append(roles, r)
				}
			}
			spec, _ := n["spec"].(map[string]any)
			unsched, _ := spec["unschedulable"].(bool)
			ref := cl + "/node/" + name
			ent("k8s.node", name, ref, map[string]any{"kubelet_version": info["kubeletVersion"], "os_image": info["osImage"], "architecture": info["architecture"],
				"container_runtime": info["containerRuntimeVersion"], "cpu": capa["cpu"], "memory": capa["memory"], "pods": capa["pods"], "roles": sortedStrings(roles),
				"gpus": gpuCount(capa), "gpu_model": gpuModel(labels), "gpu_memory_mib": labels["nvidia.com/gpu.memory"]},
				map[string]any{"ready": ready, "unschedulable": unsched, "gpus_allocatable": gpuCount(alloc), "gpus_allocated": gpuUsed[name],
					"gpus_free": max(0, gpuCount(alloc)-gpuUsed[name])})
			rel(cl, ref, "contains", provider.MethodObservedConfig, 1)
		}
	} else {
		skipped = append(skipped, "nodes: "+err.Error())
		o.NotRead("", provider.Scope{Type: "k8s.node"})
	}

	// Namespaces.
	var namespaces []string
	if len(c.cfg.namespaces) > 0 {
		namespaces = c.cfg.namespaces
	} else if items, err := c.list(ctx, "/api/v1/namespaces"); err == nil {
		for _, it := range items {
			_, name, _ := meta(it)
			namespaces = append(namespaces, name)
		}
	} else {
		return nil, classify(err)
	}
	for _, ns := range namespaces {
		ent("k8s.namespace", ns, nsRef(ns), map[string]any{}, nil)
		rel(cl, nsRef(ns), "contains", provider.MethodObservedConfig, 1)
	}

	listKind := func(apiVersion, plural string, namespaced bool) ([]map[string]any, error) {
		if !namespaced || len(c.cfg.namespaces) == 0 {
			return c.list(ctx, apiBase(apiVersion)+"/"+plural)
		}
		var all []map[string]any
		for _, ns := range c.cfg.namespaces {
			items, err := c.list(ctx, apiBase(apiVersion)+"/namespaces/"+ns+"/"+plural)
			if err != nil {
				return nil, err
			}
			all = append(all, items...)
		}
		return all, nil
	}

	type wl struct {
		ref    string
		ns     string
		labels map[string]any
		spec   map[string]any
	}
	var workloads []wl
	services := map[string]string{} // ns/name -> ref
	pvByName := map[string]string{}
	var later []func()
	for _, dk := range discoverKinds {
		items, err := listKind(dk.apiVersion, dk.plural, dk.namespaced)
		if err != nil {
			skipped = append(skipped, dk.plural+": "+err.Error())
			o.NotRead("", provider.Scope{Type: dk.typ})
			continue
		}
		kind := strings.TrimPrefix(dk.typ, "k8s.")
		for _, it := range items {
			ns, name, labels := meta(it)
			ref := objRef(ns, kind, name)
			spec, _ := it["spec"].(map[string]any)
			st, _ := it["status"].(map[string]any)
			attrs := map[string]any{"namespace": ns, "labels": labels}
			state := map[string]any{}
			switch dk.typ {
			case "k8s.deployment", "k8s.statefulset":
				ready, detail := rollout(map[string]string{"k8s.deployment": "Deployment", "k8s.statefulset": "StatefulSet"}[dk.typ], it)
				attrs["images"] = images(dig(it, "spec", "template", "spec"))
				state["replicas"], state["ready_replicas"], state["rolled_out"], state["rollout"] = spec["replicas"], st["readyReplicas"], ready, detail
				tl, _ := dig(it, "spec", "template", "metadata")["labels"].(map[string]any)
				workloads = append(workloads, wl{ref, ns, tl, dig(it, "spec", "template", "spec")})
				if g := podGPUs(dig(it, "spec", "template", "spec")); g > 0 {
					attrs["gpus_per_replica"] = g
				}
				// Model servers deployed by kubernetes.deploy_model (or labelled the same way).
				if labels["app.kubernetes.io/component"] == "model-server" {
					ann, _ := dig(it, "metadata")["annotations"].(map[string]any)
					attrs["model"] = ann["aetherion.io/model"]
					if port := firstContainerPort(dig(it, "spec", "template", "spec")); port > 0 {
						attrs["model_endpoint"] = fmt.Sprintf("http://%s.%s.svc:%d", name, ns, port)
					}
				}
			case "k8s.daemonset":
				ready, detail := rollout("DaemonSet", it)
				attrs["images"] = images(dig(it, "spec", "template", "spec"))
				state["rolled_out"], state["rollout"] = ready, detail
				tl, _ := dig(it, "spec", "template", "metadata")["labels"].(map[string]any)
				workloads = append(workloads, wl{ref, ns, tl, dig(it, "spec", "template", "spec")})
			case "k8s.cronjob":
				attrs["schedule"] = spec["schedule"]
				state["suspended"], state["last_schedule"] = spec["suspend"], st["lastScheduleTime"]
			case "k8s.service":
				attrs["service_type"], attrs["cluster_ip"], attrs["ports"] = spec["type"], spec["clusterIP"], spec["ports"]
				services[ns+"/"+name] = ref
				sel, _ := spec["selector"].(map[string]any)
				later = append(later, func() {
					if len(sel) == 0 {
						return
					}
					for _, w := range workloads {
						if w.ns == ns && subsetLabels(sel, w.labels) {
							rel(ref, w.ref, "routes_to", provider.MethodObservedConfig, 1)
						}
					}
				})
			case "k8s.ingress":
				attrs["ingress_class"], attrs["tls"] = spec["ingressClassName"], spec["tls"] != nil
				rules, _ := spec["rules"].([]any)
				var hosts []string
				for _, r := range rules {
					rm, _ := r.(map[string]any)
					if hh, _ := rm["host"].(string); hh != "" {
						hosts = append(hosts, hh)
					}
					paths, _ := dig(rm, "http")["paths"].([]any)
					for _, pp := range paths {
						pm, _ := pp.(map[string]any)
						if svc, _ := dig(pm, "backend", "service")["name"].(string); svc != "" {
							later = append(later, func() {
								if sref, ok := services[ns+"/"+svc]; ok {
									rel(ref, sref, "routes_to", provider.MethodObservedConfig, 1)
								}
							})
						}
					}
				}
				attrs["hosts"] = hosts
			case "k8s.networkpolicy":
				attrs["policy_types"] = spec["policyTypes"]
			case "k8s.pvc":
				res, _ := dig(spec, "resources", "requests")["storage"].(string)
				attrs["storage_class"], attrs["requested"], attrs["access_modes"] = spec["storageClassName"], res, spec["accessModes"]
				state["phase"] = st["phase"]
				if vol, _ := spec["volumeName"].(string); vol != "" {
					later = append(later, func() {
						if pv, ok := pvByName[vol]; ok {
							rel(ref, pv, "bound_to", provider.MethodObservedConfig, 1)
						}
					})
				}
			case "k8s.configmap":
				data, _ := it["data"].(map[string]any)
				attrs["keys"] = len(data) // contents are not copied into inventory
			case "k8s.resourcequota":
				attrs["hard"] = spec["hard"]
				state["used"] = st["used"]
			case "k8s.hpa":
				attrs["min_replicas"], attrs["max_replicas"] = spec["minReplicas"], spec["maxReplicas"]
				if t := dig(spec, "scaleTargetRef"); t != nil {
					tk, _ := t["kind"].(string)
					tn, _ := t["name"].(string)
					tref := objRef(ns, strings.ToLower(tk), tn)
					later = append(later, func() { rel(ref, tref, "scales", provider.MethodObservedConfig, 1) })
				}
			case "k8s.pv":
				attrs["capacity"], attrs["storage_class"], attrs["reclaim_policy"] = dig(spec, "capacity")["storage"], spec["storageClassName"], spec["persistentVolumeReclaimPolicy"]
				state["phase"] = st["phase"]
				pvByName[name] = ref
			case "k8s.storageclass":
				attrs["provisioner"], attrs["reclaim_policy"] = it["provisioner"], it["reclaimPolicy"]
			}
			ent(dk.typ, name, ref, attrs, state)
			if ns != "" {
				rel(nsRef(ns), ref, "contains", provider.MethodObservedConfig, 1)
			} else {
				rel(cl, ref, "contains", provider.MethodObservedConfig, 1)
			}
		}
	}
	// Workloads use claims and config maps they mount.
	for _, w := range workloads {
		vols, _ := w.spec["volumes"].([]any)
		for _, v := range vols {
			vm, _ := v.(map[string]any)
			if cn, _ := dig(vm, "persistentVolumeClaim")["claimName"].(string); cn != "" {
				rel(w.ref, objRef(w.ns, "pvc", cn), "uses", provider.MethodObservedConfig, 1)
			}
			if cn, _ := dig(vm, "configMap")["name"].(string); cn != "" {
				rel(w.ref, objRef(w.ns, "configmap", cn), "uses", provider.MethodObservedConfig, 1)
			}
		}
	}
	for _, f := range later {
		f()
	}

	// GitOps objects, when their CRDs exist.
	gitops := map[string]any{}
	for _, g := range gitopsKinds {
		items, err := listKind(g.apiVersion, g.plural, true)
		if isNotFound(err) {
			gitops[g.tool] = "not installed"
			continue
		}
		if err != nil {
			gitops[g.tool] = "not readable: " + err.Error()
			o.NotRead("", provider.Scope{Type: "gitops.application"})
			continue
		}
		gitops[g.tool] = len(items)
		for _, it := range items {
			ns, name, _ := meta(it)
			spec, _ := it["spec"].(map[string]any)
			st, _ := it["status"].(map[string]any)
			attrs := map[string]any{"tool": g.tool, "namespace": ns}
			state := map[string]any{}
			switch g.tool {
			case "argocd":
				src := dig(spec, "source")
				attrs["repo"], attrs["path"], attrs["target_revision"] = src["repoURL"], src["path"], src["targetRevision"]
				attrs["destination_namespace"] = dig(spec, "destination")["namespace"]
				state["sync"], state["health"], state["revision"] = dig(st, "sync")["status"], dig(st, "health")["status"], dig(st, "sync")["revision"]
			default:
				attrs["source"] = spec["sourceRef"]
				if attrs["source"] == nil {
					attrs["source"] = dig(spec, "chart", "spec")["sourceRef"]
				}
				state["last_applied_revision"] = st["lastAppliedRevision"]
				conds, _ := st["conditions"].([]any)
				for _, cd := range conds {
					if m, _ := cd.(map[string]any); m != nil && m["type"] == "Ready" {
						state["ready"], state["message"] = m["status"] == "True", m["message"]
					}
				}
			}
			ref := objRef(ns, "gitops-"+g.tool, name)
			ent("gitops.application", name, ref, attrs, state)
			rel(nsRef(ns), ref, "contains", provider.MethodObservedConfig, 1)
			if dn, _ := attrs["destination_namespace"].(string); dn != "" {
				rel(ref, nsRef(dn), "deploys_to", provider.MethodDeclared, 1)
			}
		}
	}
	o.Coverage["counts"] = counts
	o.Coverage["gitops"] = gitops
	o.Coverage["not_inspected"] = []string{"secrets (never read)", "pods (summarised through workloads)", "custom resources other than GitOps"}
	if len(c.cfg.namespaces) > 0 {
		o.Coverage["namespaces"] = c.cfg.namespaces
	}
	if len(skipped) > 0 {
		o.Coverage["skipped"] = skipped
		o.Warnings = append(o.Warnings, fmt.Sprintf("%d resource types could not be listed with this token", len(skipped)))
	}
	return o, nil
}

func subsetLabels(sel, labels map[string]any) bool {
	for k, v := range sel {
		if labels[k] != v {
			return false
		}
	}
	return true
}

func images(spec map[string]any) []string {
	var out []string
	cs, _ := spec["containers"].([]any)
	for _, c := range cs {
		if m, _ := c.(map[string]any); m != nil {
			if s, _ := m["image"].(string); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// gpuCount sums the extended GPU resources a node advertises (NVIDIA, AMD, Intel device
// plugins), for the canonical GPU Resource view (CAP-RES-013).
func gpuCount(capa map[string]any) int {
	n := 0
	for k, v := range capa {
		if !isGPUResource(k) {
			continue
		}
		s, _ := v.(string)
		if i, err := strconv.Atoi(s); err == nil {
			n += i
		}
	}
	return n
}

func isGPUResource(k string) bool {
	return k == "nvidia.com/gpu" || k == "amd.com/gpu" || strings.HasPrefix(k, "gpu.intel.com/")
}

// gpuModel reads the GPU product a node's feature discovery labels (NVIDIA GPU Feature
// Discovery, AMD and Intel device plugin labellers), empty when nothing labels it.
func gpuModel(labels map[string]any) string {
	for _, k := range []string{"nvidia.com/gpu.product", "amd.com/gpu.product-name", "gpu.intel.com/product"} {
		if v, ok := labels[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

// podGPUs is the number of GPUs a pod holds: the larger of its containers' sum and its largest
// init container, as the scheduler counts extended resources (limits equal requests for them).
func podGPUs(spec map[string]any) int {
	count := func(list any) (sum, peak int) {
		cs, _ := list.([]any)
		for _, c := range cs {
			cm, _ := c.(map[string]any)
			res, _ := cm["resources"].(map[string]any)
			n := 0
			for _, field := range []string{"limits", "requests"} {
				m, _ := res[field].(map[string]any)
				got := 0
				for k, v := range m {
					if isGPUResource(k) {
						i, _ := strconv.Atoi(fmt.Sprint(v))
						got += i
					}
				}
				n = max(n, got)
			}
			sum += n
			peak = max(peak, n)
		}
		return
	}
	main, _ := count(spec["containers"])
	_, initPeak := count(spec["initContainers"])
	return max(main, initPeak)
}

func firstContainerPort(spec map[string]any) int {
	cs, _ := spec["containers"].([]any)
	for _, c := range cs {
		cm, _ := c.(map[string]any)
		ps, _ := cm["ports"].([]any)
		for _, p := range ps {
			pm, _ := p.(map[string]any)
			if n := int(num(pm["containerPort"])); n > 0 {
				return n
			}
		}
	}
	return 0
}
