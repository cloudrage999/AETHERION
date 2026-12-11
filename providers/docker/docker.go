// Package docker is the first-party Docker Engine provider. It talks to the Engine API over
// a Unix socket or TCP with mutual TLS, discovers containers, images, networks and volumes
// with their relationships, and runs a small set of container lifecycle operations. Running a
// container is constrained: no privileged mode, no host namespaces, no host bind mounts, no
// added capabilities, and resource limits are mandatory.
package docker

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Name is the provider identifier.
const Name = "docker"

// APIVersion is the Engine API version requested (Docker 25+ supports it).
const APIVersion = "v1.44"

// Provider implements provider.Provider for the Docker Engine.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var (
	nameRe  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	imageRe = regexp.MustCompile(`^[a-z0-9]+([._/:@-][a-zA-Z0-9_.-]+)*$`)
	envRe   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
)

// ManagedLabel marks containers AETHERION created; only those can be removed.
const ManagedLabel = "io.aetherion.managed"

type client struct {
	base string
	http *http.Client
}

// secret holds TLS client material for tcp endpoints.
type secret struct {
	CA   string `json:"ca"`
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

func newClient(cn provider.Connection) (*client, error) {
	host := provider.StringParam(cn.Config, "host")
	switch {
	case strings.HasPrefix(host, "unix://"):
		path := strings.TrimPrefix(host, "unix://")
		if !strings.HasPrefix(path, "/") {
			return nil, provider.Permanent("unix socket path must be absolute", nil)
		}
		if !provider.BoolParam(cn.Config, "allow_local_socket", false) {
			return nil, provider.Permanent("the Docker socket grants root on its host; set allow_local_socket to use it", nil)
		}
		tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", path)
		}}
		return &client{base: "http://docker/" + APIVersion, http: &http.Client{Timeout: 120 * time.Second, Transport: tr}}, nil
	case strings.HasPrefix(host, "tcp://"):
		u, err := url.Parse(host)
		if err != nil || u.Host == "" {
			return nil, provider.Permanent("host must be tcp://host:2376", err)
		}
		var s secret
		if err := json.Unmarshal([]byte(cn.Secret), &s); err != nil && cn.Secret != "" {
			return nil, provider.Permanent("secret must be JSON {ca, cert, key}", nil)
		}
		if cn.Secret == "" && cn.Config != nil && !validating(cn) {
			return nil, provider.Permanent("tcp endpoints require mutual TLS ({ca, cert, key} secret); plain tcp is never used", nil)
		}
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if s.CA != "" {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM([]byte(s.CA)) {
				return nil, provider.Permanent("ca is not PEM", nil)
			}
			cfg.RootCAs = pool
		}
		if s.Cert != "" {
			kp, err := tls.X509KeyPair([]byte(s.Cert), []byte(s.Key))
			if err != nil {
				return nil, provider.Permanent("cert/key invalid", err)
			}
			cfg.Certificates = []tls.Certificate{kp}
		}
		return &client{base: "https://" + u.Host + "/" + APIVersion, http: &http.Client{Timeout: 120 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}}, nil
	}
	return nil, provider.Permanent("host must be unix:///var/run/docker.sock or tcp://host:2376", nil)
}

// validating is true for ValidateConfig calls, which carry no secret.
func validating(cn provider.Connection) bool { return cn.ID == "" }

func (c *client) do(ctx context.Context, method, path string, body any, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, provider.WithCode(provider.Transient("docker engine unreachable", err), provider.CodeUnavailable)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	switch {
	case resp.StatusCode == 401 || resp.StatusCode == 403:
		return resp.StatusCode, provider.WithCode(provider.Permanent("not authorized", nil), provider.CodeAuth)
	case resp.StatusCode == 404:
		return 404, nil
	case resp.StatusCode == 409:
		return 409, provider.WithCode(provider.Business("conflict: %s", msg(b)), provider.CodeConflict)
	case resp.StatusCode >= 500:
		return resp.StatusCode, provider.Transient("docker engine error: "+msg(b), nil)
	case resp.StatusCode >= 400:
		return resp.StatusCode, provider.Business("docker engine %d: %s", resp.StatusCode, msg(b))
	}
	if out != nil && len(b) > 0 {
		if err := json.Unmarshal(b, out); err != nil {
			return resp.StatusCode, provider.Transient("unreadable response", err)
		}
	}
	return resp.StatusCode, nil
}

func msg(b []byte) string {
	var e struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(b, &e) == nil && e.Message != "" {
		return e.Message
	}
	return strings.TrimSpace(string(b))
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	ct := provider.ParamSpec{Name: "container", Type: "string", Required: true, Description: "Container name"}
	return provider.Capabilities{
		Name: Name, DisplayName: "Docker Engine", Category: "compute", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Docker Engine 29 (API 1.44 requested)"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "host", Type: "string", Required: true, Description: "unix:///var/run/docker.sock or tcp://host:2376 (mutual TLS)"},
			{Name: "allow_local_socket", Type: "bool", Default: false, Description: "Acknowledge that the socket grants root on the worker's host"}},
		SecretHint: "For tcp://: JSON {ca, cert, key} PEM material, stored as a secret reference.",
		Operations: []provider.OperationSpec{
			{Name: "docker.run_container", Title: "Run container", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Pulls the image if missing and runs a named, labelled container with memory and CPU limits, optional published ports on 127.0.0.1 or a given address, named volumes and a restart policy. Privileged mode, host namespaces, host bind mounts and added capabilities are refused.",
				Rollback:    "docker.remove_container",
				Params: []provider.ParamSpec{ct, {Name: "image", Type: "string", Required: true}, {Name: "env", Type: "object"}, {Name: "cmd", Type: "string_list"},
					{Name: "memory_mb", Type: "int", Required: true}, {Name: "cpus", Type: "number", Required: true},
					{Name: "ports", Type: "object", Description: "container port (\"8080/tcp\") -> host port"}, {Name: "bind_address", Type: "string", Default: "127.0.0.1"},
					{Name: "volumes", Type: "object", Description: "named volume -> container path"}, {Name: "network", Type: "string", Description: "user-defined network; \"none\" isolates the container"},
					{Name: "restart", Type: "string", Default: "unless-stopped", Enum: []string{"no", "on-failure", "unless-stopped", "always"}}}},
			{Name: "docker.stop_container", Title: "Stop container", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Stops a running container (SIGTERM, then SIGKILL after the timeout).", Rollback: "docker.start_container",
				Params: []provider.ParamSpec{ct, {Name: "timeout_seconds", Type: "int", Default: 10}}},
			{Name: "docker.start_container", Title: "Start container", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Starts a stopped container.", Rollback: "docker.stop_container", Params: []provider.ParamSpec{ct}},
			{Name: "docker.restart_container", Title: "Restart container", Support: provider.Supported, BaseRisk: "medium", Idempotent: false, PlanExact: true,
				Description: "Restarts a container; verification checks it is running again.", Rollback: "none needed", Params: []provider.ParamSpec{ct}},
			{Name: "docker.remove_container", Title: "Remove container", Support: provider.Supported, BaseRisk: "high", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "Removes a container AETHERION created (label io.aetherion.managed); running containers need force. Named volumes are kept.",
				Rollback:    "docker.run_container with the configuration recorded in the plan", Params: []provider.ParamSpec{ct, {Name: "force", Type: "bool", Default: false}}},
		},
		Limitations: []string{"Swarm services are not managed.", "Image builds are not run here.", "Only containers created by AETHERION can be removed.",
			"Registry credentials for private pulls are not supported yet."},
		CatalogIDs: []string{"CAP-INT-019"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := newClient(provider.Connection{Config: m})
	return err
}

// Health pings the engine.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := newClient(cn)
	if err != nil {
		return err
	}
	_, err = c.do(ctx, "GET", "/_ping", nil, nil)
	return err
}

type containerSummary struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	Image  string            `json:"Image"`
	State  string            `json:"State"`
	Status string            `json:"Status"`
	Labels map[string]string `json:"Labels"`
	Ports  []struct {
		IP          string `json:"IP"`
		PrivatePort int    `json:"PrivatePort"`
		PublicPort  int    `json:"PublicPort"`
		Type        string `json:"Type"`
	} `json:"Ports"`
	NetworkSettings struct {
		Networks map[string]any `json:"Networks"`
	} `json:"NetworkSettings"`
	Mounts []struct {
		Type   string `json:"Type"`
		Name   string `json:"Name"`
		Source string `json:"Source"`
	} `json:"Mounts"`
}

// Discover reads the engine, containers, images, networks and volumes.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	var info struct {
		Name              string `json:"Name"`
		ServerVersion     string `json:"ServerVersion"`
		OperatingSystem   string `json:"OperatingSystem"`
		NCPU              int    `json:"NCPU"`
		MemTotal          int64  `json:"MemTotal"`
		ContainersRunning int    `json:"ContainersRunning"`
		Driver            string `json:"Driver"`
		SecurityOptions   []string
		CgroupVersion     string `json:"CgroupVersion"`
	}
	if _, err := c.do(ctx, "GET", "/info", nil, &info); err != nil {
		return nil, err
	}
	root := "docker://" + info.Name
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"not_inspected": []string{"container filesystems", "logs", "environment values"}}}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "docker.engine", Name: info.Name, ProviderRef: root,
		Attrs: map[string]any{"version": info.ServerVersion, "os": info.OperatingSystem, "cpus": info.NCPU, "memory_bytes": info.MemTotal, "storage_driver": info.Driver,
			"security_options": info.SecurityOptions, "cgroup_version": info.CgroupVersion},
		ObservedState: map[string]any{"containers_running": info.ContainersRunning}})
	rel := func(a, b, typ string, method string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: a, DstRef: b, Type: typ, Method: method, Confidence: 1})
	}
	var nets []struct {
		Name, Driver, Scope string
		Internal            bool
	}
	if _, err := c.do(ctx, "GET", "/networks", nil, &nets); err != nil {
		return nil, err
	}
	for _, n := range nets {
		ref := root + "/network/" + n.Name
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "docker.network", Name: n.Name, ProviderRef: ref, Attrs: map[string]any{"driver": n.Driver, "internal": n.Internal}})
		rel(root, ref, "contains", provider.MethodObservedConfig)
	}
	var vols struct {
		Volumes []struct {
			Name, Driver string
			Labels       map[string]string
		}
	}
	if _, err := c.do(ctx, "GET", "/volumes", nil, &vols); err != nil {
		return nil, err
	}
	for _, v := range vols.Volumes {
		ref := root + "/volume/" + v.Name
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "docker.volume", Name: v.Name, ProviderRef: ref, Attrs: map[string]any{"driver": v.Driver, "managed": v.Labels[ManagedLabel] == "true"}})
		rel(root, ref, "contains", provider.MethodObservedConfig)
	}
	var imgs []struct {
		ID          string   `json:"Id"`
		RepoTags    []string `json:"RepoTags"`
		RepoDigests []string `json:"RepoDigests"`
		Size        int64    `json:"Size"`
		Created     int64    `json:"Created"`
	}
	if _, err := c.do(ctx, "GET", "/images/json", nil, &imgs); err != nil {
		return nil, err
	}
	for _, im := range imgs {
		name := im.ID
		if len(im.RepoTags) > 0 && im.RepoTags[0] != "<none>:<none>" {
			name = im.RepoTags[0]
		}
		ref := root + "/image/" + im.ID
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "docker.image", Name: name, ProviderRef: ref,
			Attrs: map[string]any{"id": im.ID, "tags": im.RepoTags, "digests": im.RepoDigests, "created": time.Unix(im.Created, 0).UTC()}, ObservedState: map[string]any{"size_bytes": im.Size}})
		rel(root, ref, "contains", provider.MethodObservedConfig)
	}
	var cs []containerSummary
	if _, err := c.do(ctx, "GET", "/containers/json?all=1", nil, &cs); err != nil {
		return nil, err
	}
	for _, ct := range cs {
		name := strings.TrimPrefix(firstOr(ct.Names, ct.ID[:12]), "/")
		ref := root + "/container/" + name
		ports := []string{}
		for _, pt := range ct.Ports {
			if pt.PublicPort > 0 {
				ports = append(ports, fmt.Sprintf("%s:%d->%d/%s", pt.IP, pt.PublicPort, pt.PrivatePort, pt.Type))
			}
		}
		sort.Strings(ports)
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "docker.container", Name: name, ProviderRef: ref,
			Attrs:         map[string]any{"id": ct.ID, "image": ct.Image, "ports": ports, "managed": ct.Labels[ManagedLabel] == "true", "compose_project": ct.Labels["com.docker.compose.project"]},
			ObservedState: map[string]any{"state": ct.State, "status": ct.Status}})
		rel(root, ref, "hosts", provider.MethodObservedRuntime)
		for n := range ct.NetworkSettings.Networks {
			rel(ref, root+"/network/"+n, "attached_to", provider.MethodObservedRuntime)
		}
		for _, m := range ct.Mounts {
			if m.Type == "volume" {
				rel(ref, root+"/volume/"+m.Name, "mounts", provider.MethodObservedRuntime)
			}
		}
		for _, im := range imgs {
			if len(im.RepoTags) > 0 && contains(im.RepoTags, ct.Image) || im.ID == ct.Image {
				rel(ref, root+"/image/"+im.ID, "runs", provider.MethodObservedRuntime)
			}
		}
	}
	return o, nil
}

func firstOr(s []string, d string) string {
	if len(s) > 0 {
		return s[0]
	}
	return d
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v || strings.TrimSuffix(x, ":latest") == v {
			return true
		}
	}
	return false
}

type inspect struct {
	ID    string `json:"Id"`
	Name  string `json:"Name"`
	State struct {
		Status    string `json:"Status"`
		Running   bool   `json:"Running"`
		StartedAt string `json:"StartedAt"`
		ExitCode  int    `json:"ExitCode"`
		Health    *struct {
			Status string `json:"Status"`
		} `json:"Health"`
	} `json:"State"`
	Config struct {
		Image  string            `json:"Image"`
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
	HostConfig struct {
		Privileged  bool     `json:"Privileged"`
		NetworkMode string   `json:"NetworkMode"`
		Memory      int64    `json:"Memory"`
		NanoCPUs    int64    `json:"NanoCpus"`
		CapAdd      []string `json:"CapAdd"`
	} `json:"HostConfig"`
}

func (c *client) inspect(ctx context.Context, name string) (*inspect, error) {
	var in inspect
	code, err := c.do(ctx, "GET", "/containers/"+url.PathEscape(name)+"/json", nil, &in)
	if err != nil || code == 404 {
		return nil, err
	}
	return &in, nil
}

// runSpec is the validated container request.
type runSpec struct {
	name, image, bind, network, restart string
	env                                 []string
	cmd                                 []string
	memory, nanoCPUs                    int64
	ports                               map[string]string
	volumes                             map[string]string
}

func parseRun(r provider.ChangeRequest) (*runSpec, error) {
	s := &runSpec{name: provider.StringParam(r.Params, "container"), image: provider.StringParam(r.Params, "image"),
		bind: provider.StringParam(r.Params, "bind_address"), network: provider.StringParam(r.Params, "network"), restart: provider.StringParam(r.Params, "restart"),
		cmd: provider.StringListParam(r.Params, "cmd"), ports: map[string]string{}, volumes: map[string]string{}}
	if !nameRe.MatchString(s.name) {
		return nil, provider.Business("container must be a simple name")
	}
	if !imageRe.MatchString(s.image) || len(s.image) > 300 {
		return nil, provider.Business("image must be a reference like registry/name:tag or name@sha256:...")
	}
	if s.bind == "" {
		s.bind = "127.0.0.1"
	}
	if net.ParseIP(s.bind) == nil {
		return nil, provider.Business("bind_address must be an IP address")
	}
	if s.network == "host" || strings.HasPrefix(s.network, "container:") {
		return nil, provider.Business("host and container network namespaces are refused")
	}
	if s.network != "" && !nameRe.MatchString(s.network) {
		return nil, provider.Business("network must be a name")
	}
	if s.restart == "" {
		s.restart = "unless-stopped"
	}
	switch s.restart {
	case "no", "on-failure", "unless-stopped", "always":
	default:
		return nil, provider.Business("restart must be no, on-failure, unless-stopped or always")
	}
	mem := provider.IntParam(r.Params, "memory_mb", 0)
	if mem < 16 || mem > 262144 {
		return nil, provider.Business("memory_mb is required (16..262144)")
	}
	s.memory = int64(mem) << 20
	cpus, _ := r.Params["cpus"].(float64)
	if n, ok := r.Params["cpus"].(int); ok {
		cpus = float64(n)
	}
	if cpus <= 0 || cpus > 256 {
		return nil, provider.Business("cpus is required (0 < cpus <= 256)")
	}
	s.nanoCPUs = int64(cpus * 1e9)
	if env, ok := r.Params["env"].(map[string]any); ok {
		keys := make([]string, 0, len(env))
		for k := range env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v, ok := env[k].(string)
			if !envRe.MatchString(k) || !ok {
				return nil, provider.Business("env %q must be NAME -> string", k)
			}
			s.env = append(s.env, k+"="+v)
		}
	}
	if ps, ok := r.Params["ports"].(map[string]any); ok {
		for cp, hp := range ps {
			port, proto, _ := strings.Cut(cp, "/")
			if proto == "" {
				proto = "tcp"
			}
			pn, err := strconv.Atoi(port)
			h := fmt.Sprint(hp)
			hn, err2 := strconv.Atoi(h)
			if err != nil || err2 != nil || pn < 1 || pn > 65535 || hn < 1 || hn > 65535 || (proto != "tcp" && proto != "udp") {
				return nil, provider.Business("ports must map \"8080/tcp\" to a host port")
			}
			s.ports[port+"/"+proto] = h
		}
	}
	if vs, ok := r.Params["volumes"].(map[string]any); ok {
		for v, path := range vs {
			p, _ := path.(string)
			if !nameRe.MatchString(v) || strings.Contains(v, "/") || !strings.HasPrefix(p, "/") {
				return nil, provider.Business("volumes must map a named volume to an absolute container path; host paths are refused")
			}
			s.volumes[v] = p
		}
	}
	return s, nil
}

func (s *runSpec) body() map[string]any {
	exposed := map[string]any{}
	bindings := map[string]any{}
	for cp, hp := range s.ports {
		exposed[cp] = map[string]any{}
		bindings[cp] = []any{map[string]any{"HostIp": s.bind, "HostPort": hp}}
	}
	var binds []string
	for v, p := range s.volumes {
		binds = append(binds, v+":"+p)
	}
	sort.Strings(binds)
	hc := map[string]any{"Memory": s.memory, "NanoCpus": s.nanoCPUs, "PortBindings": bindings, "Binds": binds,
		"RestartPolicy": map[string]any{"Name": s.restart}, "Privileged": false, "CapDrop": []string{"NET_RAW"},
		"SecurityOpt": []string{"no-new-privileges"}, "PidsLimit": 1024, "LogConfig": map[string]any{"Type": "json-file", "Config": map[string]string{"max-size": "10m", "max-file": "3"}}}
	if s.network != "" {
		hc["NetworkMode"] = s.network
	}
	b := map[string]any{"Image": s.image, "Env": s.env, "ExposedPorts": exposed, "HostConfig": hc,
		"Labels": map[string]string{ManagedLabel: "true"}}
	if len(s.cmd) > 0 {
		b["Cmd"] = s.cmd
	}
	return b
}

func (c *client) hasImage(ctx context.Context, image string) (bool, error) {
	code, err := c.do(ctx, "GET", "/images/"+url.PathEscape(image)+"/json", nil, nil)
	return code == 200, err
}

func (c *client) pull(ctx context.Context, image string) error {
	from, tag := image, ""
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") && !strings.Contains(image, "@") {
		from, tag = image[:i], image[i+1:]
	}
	q := url.Values{"fromImage": {from}}
	if tag != "" {
		q.Set("tag", tag)
	}
	_, err := c.do(ctx, "POST", "/images/create?"+q.Encode(), nil, nil)
	return err
}

func target(name string) string { return "docker:container/" + name }

// Plan inspects the container and states the effect.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	name := provider.StringParam(r.Params, "container")
	if !nameRe.MatchString(name) {
		return nil, provider.Business("container must be a simple name")
	}
	cur, err := c.inspect(ctx, name)
	if err != nil {
		return nil, err
	}
	ref := target(name)
	pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"exists": cur != nil}}
	if cur != nil {
		pl.Facts["state"], pl.Facts["image"], pl.Facts["managed"] = cur.State.Status, cur.Config.Image, cur.Config.Labels[ManagedLabel] == "true"
	}
	change := func(action, detail string) (*provider.Plan, error) {
		pl.Changes = []provider.PlannedChange{{Action: action, Type: "docker.container", ProviderRef: ref, Detail: detail}}
		pl.Noop = action == "noop"
		return pl, nil
	}
	switch r.Operation {
	case "docker.run_container":
		s, err := parseRun(r)
		if err != nil {
			return nil, err
		}
		if cur != nil {
			if cur.Config.Image != s.image {
				return nil, provider.WithCode(provider.Business("container %s exists with image %s; remove it first", name, cur.Config.Image), provider.CodeConflict)
			}
			if cur.State.Running {
				return change("noop", "running")
			}
			pl.Warnings = append(pl.Warnings, "the container exists but is "+cur.State.Status+"; it will be started")
			return change("update", "start existing container")
		}
		has, err := c.hasImage(ctx, s.image)
		if err != nil {
			return nil, err
		}
		pl.Facts["image_present"] = has
		if !has {
			pl.Warnings = append(pl.Warnings, "the image will be pulled from its registry")
		}
		for _, hp := range s.ports {
			if s.bind == "0.0.0.0" || s.bind == "::" {
				pl.Warnings = append(pl.Warnings, "port "+hp+" will be reachable on every interface of the host")
			}
		}
		b, _ := json.Marshal(s.body())
		pl.Facts["create_body"] = string(b)
		return change("create", fmt.Sprintf("%s (%d MiB, %.2f CPUs)", s.image, s.memory>>20, float64(s.nanoCPUs)/1e9))
	case "docker.stop_container", "docker.start_container", "docker.restart_container", "docker.remove_container":
		if cur == nil {
			if r.Operation == "docker.remove_container" {
				return change("noop", "already absent")
			}
			return nil, provider.WithCode(provider.Business("container %s does not exist", name), provider.CodeNotFound)
		}
		switch r.Operation {
		case "docker.stop_container":
			if !cur.State.Running {
				return change("noop", cur.State.Status)
			}
			return change("update", "running -> stopped")
		case "docker.start_container":
			if cur.State.Running {
				return change("noop", "running")
			}
			return change("update", cur.State.Status+" -> running")
		case "docker.restart_container":
			pl.Facts["started_at"] = cur.State.StartedAt
			return change("update", "restart")
		default:
			if cur.Config.Labels[ManagedLabel] != "true" {
				return nil, provider.Business("container %s was not created by AETHERION; refusing to remove it", name)
			}
			if cur.State.Running && !provider.BoolParam(r.Params, "force", false) {
				return nil, provider.Business("container %s is running; stop it first or set force", name)
			}
			return change("delete", cur.Config.Image)
		}
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

// Apply runs the operation.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	pl, err := p.Plan(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	if pl.Noop {
		return &provider.ApplyResult{Applied: false, Output: []string{"nothing to do"}}, nil
	}
	c, _ := newClient(cn)
	name := provider.StringParam(r.Params, "container")
	esc := url.PathEscape(name)
	switch r.Operation {
	case "docker.run_container":
		if pl.Changes[0].Action == "create" {
			s, _ := parseRun(r)
			if pl.Facts["image_present"] == false {
				if err := c.pull(ctx, s.image); err != nil {
					return nil, err
				}
			}
			var created struct {
				ID string `json:"Id"`
			}
			if _, err := c.do(ctx, "POST", "/containers/create?name="+url.QueryEscape(name), s.body(), &created); err != nil {
				return nil, err
			}
		}
		if _, err := c.do(ctx, "POST", "/containers/"+esc+"/start", nil, nil); err != nil {
			return &provider.ApplyResult{Applied: true, Output: []string{"created " + name}}, err
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"running " + name}}, nil
	case "docker.stop_container":
		t := provider.IntParam(r.Params, "timeout_seconds", 10)
		if t < 0 || t > 600 {
			return nil, provider.Business("timeout_seconds must be 0..600")
		}
		_, err = c.do(ctx, "POST", "/containers/"+esc+"/stop?t="+strconv.Itoa(t), nil, nil)
	case "docker.start_container":
		_, err = c.do(ctx, "POST", "/containers/"+esc+"/start", nil, nil)
	case "docker.restart_container":
		_, err = c.do(ctx, "POST", "/containers/"+esc+"/restart?t=10", nil, nil)
	case "docker.remove_container":
		_, err = c.do(ctx, "DELETE", "/containers/"+esc+"?force="+strconv.FormatBool(provider.BoolParam(r.Params, "force", false)), nil, nil)
	}
	if err != nil {
		return nil, err
	}
	return &provider.ApplyResult{Applied: true, Output: []string{strings.TrimPrefix(r.Operation, "docker.") + " " + name}}, nil
}

// Verify inspects the container again.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	name := provider.StringParam(r.Params, "container")
	var cur *inspect
	// A container may need a moment to settle into running (or crash) after start.
	for i := 0; i < 10; i++ {
		if cur, err = c.inspect(ctx, name); err != nil {
			return nil, err
		}
		if cur == nil || cur.State.Status != "created" && cur.State.Status != "restarting" {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	var checks []provider.Check
	switch r.Operation {
	case "docker.run_container":
		s, err := parseRun(r)
		if err != nil {
			return nil, err
		}
		checks = append(checks, provider.Check{Name: "container is running", Passed: cur != nil && cur.State.Running, Detail: stateOf(cur)})
		if cur != nil {
			checks = append(checks,
				provider.Check{Name: "limits applied", Passed: cur.HostConfig.Memory == s.memory && cur.HostConfig.NanoCPUs == s.nanoCPUs},
				provider.Check{Name: "not privileged", Passed: !cur.HostConfig.Privileged && len(cur.HostConfig.CapAdd) == 0 && cur.HostConfig.NetworkMode != "host"})
		}
	case "docker.stop_container":
		checks = append(checks, provider.Check{Name: "container is stopped", Passed: cur != nil && !cur.State.Running, Detail: stateOf(cur)})
	case "docker.start_container":
		checks = append(checks, provider.Check{Name: "container is running", Passed: cur != nil && cur.State.Running, Detail: stateOf(cur)})
	case "docker.restart_container":
		checks = append(checks, provider.Check{Name: "container is running", Passed: cur != nil && cur.State.Running, Detail: stateOf(cur)})
	case "docker.remove_container":
		checks = append(checks, provider.Check{Name: "container is gone", Passed: cur == nil})
	default:
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	out := provider.Verified
	for _, ch := range checks {
		if !ch.Passed {
			out = provider.VerifyFailed
		}
	}
	return &provider.VerifyResult{Outcome: out, Checks: checks}, nil
}

func stateOf(c *inspect) string {
	if c == nil {
		return "absent"
	}
	s := c.State.Status
	if c.State.Health != nil {
		s += " (health " + c.State.Health.Status + ")"
	}
	if !c.State.Running && c.State.ExitCode != 0 {
		s += fmt.Sprintf(" (exit %d)", c.State.ExitCode)
	}
	return s
}
