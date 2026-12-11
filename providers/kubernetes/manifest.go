package kubernetes

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/aetherion/aetherion/pkg/provider"
)

// MaxObjects bounds one apply.
const MaxObjects = 50

// object is one validated manifest object.
type object struct {
	kind kindInfo
	ns   string
	name string
	body map[string]any
}

func (o object) ref(host string) string {
	if o.kind.Namespaced {
		return fmt.Sprintf("k8s://%s/%s/%s/%s", host, o.ns, strings.ToLower(o.kind.Kind), o.name)
	}
	return fmt.Sprintf("k8s://%s/%s/%s", host, strings.ToLower(o.kind.Kind), o.name)
}

func (o object) String() string {
	if o.kind.Namespaced {
		return o.kind.Kind + " " + o.ns + "/" + o.name
	}
	return o.kind.Kind + " " + o.name
}

// normalizeJSON round-trips through JSON so numbers and maps have one representation.
func normalizeJSON(v any) (map[string]any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	return m, json.Unmarshal(b, &m)
}

// parseManifest validates a YAML or JSON manifest (one or more documents).
func parseManifest(src, defaultNS string, cfg config) ([]object, []string, string, error) {
	if strings.TrimSpace(src) == "" {
		return nil, nil, "", provider.Business("manifest is required")
	}
	if len(src) > 1<<20 {
		return nil, nil, "", provider.Business("manifest is larger than 1 MiB")
	}
	dec := yaml.NewDecoder(bytes.NewBufferString(src))
	var objs []object
	var warnings []string
	risk := "low"
	seen := map[string]bool{}
	for {
		var doc any
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, "", provider.Business("manifest is not valid YAML: %v", err)
		}
		if doc == nil {
			continue
		}
		m, err := normalizeJSON(doc)
		if err != nil {
			return nil, nil, "", provider.Business("each manifest document must be an object")
		}
		if len(objs) >= MaxObjects {
			return nil, nil, "", provider.Business("at most %d objects per change", MaxObjects)
		}
		av, _ := m["apiVersion"].(string)
		kd, _ := m["kind"].(string)
		if kd == "Secret" {
			return nil, nil, "", provider.Business("Secrets are not applied from manifests: secret values would be stored in the plan and evidence. Create them from the secret store")
		}
		if kd == "List" {
			return nil, nil, "", provider.Business("use separate YAML documents instead of a List")
		}
		k, ok := applyKinds[av+"/"+kd]
		if !ok {
			return nil, nil, "", provider.Business("%s %s is not supported by this provider (see the operation's limitations)", av, kd)
		}
		meta, _ := m["metadata"].(map[string]any)
		if meta == nil {
			return nil, nil, "", provider.Business("%s has no metadata", kd)
		}
		name, _ := meta["name"].(string)
		if !dnsSubdomain.MatchString(name) {
			return nil, nil, "", provider.Business("%s name %q is not a valid Kubernetes name", kd, name)
		}
		ns := ""
		if k.Namespaced {
			ns, _ = meta["namespace"].(string)
			if ns == "" {
				ns = defaultNS
			}
			if !dnsLabel.MatchString(ns) {
				return nil, nil, "", provider.Business("%s %s needs a namespace (in metadata or the namespace parameter)", kd, name)
			}
			if !cfg.allowsNamespace(ns) {
				return nil, nil, "", provider.Business("namespace %s is outside this connection's allowed namespaces", ns)
			}
			meta["namespace"] = ns
		} else {
			if !cfg.cluster {
				return nil, nil, "", provider.Business("%s is cluster-scoped; the connection does not allow cluster-scoped changes (allow_cluster_scoped)", kd)
			}
			if kd == "Namespace" && !cfg.allowsNamespace(name) {
				return nil, nil, "", provider.Business("namespace %s is outside this connection's allowed namespaces", name)
			}
			delete(meta, "namespace")
		}
		for _, f := range []string{"resourceVersion", "uid", "managedFields", "creationTimestamp", "generation", "selfLink", "deletionTimestamp"} {
			delete(meta, f)
		}
		delete(m, "status")
		key := av + "/" + kd + "/" + ns + "/" + name
		if seen[key] {
			return nil, nil, "", provider.Business("%s %s appears twice", kd, name)
		}
		seen[key] = true
		risk = maxRisk(risk, k.Risk)
		w := podWarnings(kd+" "+name, m)
		if len(w) > 0 {
			risk = maxRisk(risk, "high")
		}
		warnings = append(warnings, w...)
		objs = append(objs, object{kind: k, ns: ns, name: name, body: m})
	}
	if len(objs) == 0 {
		return nil, nil, "", provider.Business("manifest has no objects")
	}
	// Namespaces first, so objects inside them can be created in the same change.
	sort.SliceStable(objs, func(i, j int) bool { return objs[i].kind.Kind == "Namespace" && objs[j].kind.Kind != "Namespace" })
	return objs, warnings, risk, nil
}

func dig(m map[string]any, path ...string) map[string]any {
	cur := m
	for _, p := range path {
		n, _ := cur[p].(map[string]any)
		if n == nil {
			return nil
		}
		cur = n
	}
	return cur
}

// podWarnings flags privileged pod settings and unpinned images.
func podWarnings(what string, m map[string]any) []string {
	spec := dig(m, "spec", "template", "spec")
	if spec == nil {
		spec = dig(m, "spec", "jobTemplate", "spec", "template", "spec")
	}
	if spec == nil {
		return nil
	}
	var w []string
	for _, f := range []string{"hostNetwork", "hostPID", "hostIPC"} {
		if b, _ := spec[f].(bool); b {
			w = append(w, fmt.Sprintf("%s uses %s", what, f))
		}
	}
	vols, _ := spec["volumes"].([]any)
	for _, v := range vols {
		if vm, _ := v.(map[string]any); vm != nil && vm["hostPath"] != nil {
			w = append(w, fmt.Sprintf("%s mounts a hostPath volume", what))
		}
	}
	for _, list := range []string{"initContainers", "containers"} {
		cs, _ := spec[list].([]any)
		for _, c := range cs {
			cm, _ := c.(map[string]any)
			if cm == nil {
				continue
			}
			if sc := dig(cm, "securityContext"); sc != nil {
				if b, _ := sc["privileged"].(bool); b {
					w = append(w, fmt.Sprintf("%s runs privileged container %v", what, cm["name"]))
				}
			}
			img, _ := cm["image"].(string)
			if !strings.Contains(img, "@sha256:") && (!strings.Contains(img[strings.LastIndex(img, "/")+1:], ":") || strings.HasSuffix(img, ":latest")) {
				w = append(w, fmt.Sprintf("%s image %q is not pinned to a version or digest", what, img))
			}
		}
	}
	return w
}

// comparable strips server-maintained fields so two objects can be compared.
func comparable(m map[string]any) map[string]any {
	c, _ := normalizeJSON(m)
	if c == nil {
		return nil
	}
	delete(c, "status")
	if meta, _ := c["metadata"].(map[string]any); meta != nil {
		for _, f := range []string{"resourceVersion", "uid", "managedFields", "creationTimestamp", "generation", "selfLink"} {
			delete(meta, f)
		}
		if ann, _ := meta["annotations"].(map[string]any); ann != nil {
			delete(ann, "deployment.kubernetes.io/revision")
			if len(ann) == 0 {
				delete(meta, "annotations")
			}
		}
	}
	return c
}

// diffPaths lists the paths that differ between two objects.
func diffPaths(prefix string, a, b any, out *[]string) {
	if len(*out) > 50 {
		return
	}
	am, aok := a.(map[string]any)
	bm, bok := b.(map[string]any)
	if aok && bok {
		keys := map[string]bool{}
		for k := range am {
			keys[k] = true
		}
		for k := range bm {
			keys[k] = true
		}
		ks := make([]string, 0, len(keys))
		for k := range keys {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		for _, k := range ks {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			diffPaths(p, am[k], bm[k], out)
		}
		return
	}
	if !reflect.DeepEqual(a, b) {
		*out = append(*out, prefix)
	}
}
