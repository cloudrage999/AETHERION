package docker

// Networks and volumes (CAP-INF-009, CAP-INF-014): user-defined bridge networks with their own
// subnets, internal networks without a route out, attaching AETHERION's containers to them for
// segmentation, and named local volumes. Only objects AETHERION created can be removed, and
// only AETHERION's containers are attached or detached.

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/aetherion/aetherion/pkg/provider"
)

var resourceOps = []string{"docker.create_network", "docker.remove_network", "docker.connect_container", "docker.disconnect_container",
	"docker.create_volume", "docker.remove_volume"}

func resourceOperations() []provider.OperationSpec {
	nw := provider.ParamSpec{Name: "network", Type: "string", Required: true, Description: "Network name"}
	ct := provider.ParamSpec{Name: "container", Type: "string", Required: true, Description: "Container name (created by AETHERION)"}
	vol := provider.ParamSpec{Name: "volume", Type: "string", Required: true, Description: "Volume name"}
	return []provider.OperationSpec{
		{Name: "docker.create_network", Title: "Create network", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
			Description: "Creates a labelled bridge network, optionally with a fixed subnet and gateway. An internal network has no route out of the host: containers on it reach only each other. The plan refuses a subnet that overlaps another network's.",
			Rollback:    "docker.remove_network",
			Undo:        provider.UndoBy("docker.remove_network", "network"),
			Params: []provider.ParamSpec{nw, {Name: "subnet", Type: "string", Description: "CIDR, for example 10.42.0.0/24"}, {Name: "gateway", Type: "string"},
				{Name: "internal", Type: "bool", Default: false, Description: "No external connectivity"}}},
		{Name: "docker.remove_network", Title: "Remove network", Support: provider.Supported, BaseRisk: "medium", Destructive: true, Idempotent: true, PlanExact: true,
			Description: "Removes a network AETHERION created that no container is attached to.", Rollback: "docker.create_network with the subnet recorded in the plan",
			Params: []provider.ParamSpec{nw}},
		{Name: "docker.connect_container", Title: "Attach container to network", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
			Description: "Attaches a container AETHERION created to a network; it can then reach the network's other containers. The plan lists them.",
			Rollback:    "docker.disconnect_container",
			Undo:        provider.UndoBy("docker.disconnect_container", "container", "network"), Params: []provider.ParamSpec{ct, nw}},
		{Name: "docker.disconnect_container", Title: "Detach container from network", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
			Description: "Detaches a container AETHERION created from a network. Detaching its last network is refused.",
			Rollback:    "docker.connect_container",
			Undo:        provider.UndoBy("docker.connect_container", "container", "network"), Params: []provider.ParamSpec{ct, nw}},
		{Name: "docker.create_volume", Title: "Create volume", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
			Description: "Creates a labelled named volume with the local driver.", Rollback: "docker.remove_volume",
			Undo: provider.UndoBy("docker.remove_volume", "volume"), Params: []provider.ParamSpec{vol}},
		{Name: "docker.remove_volume", Title: "Remove volume", Support: provider.Supported, BaseRisk: "high", Destructive: true, Idempotent: true, PlanExact: true,
			Description: "Removes a volume AETHERION created that no container uses. Its data is deleted; the plan states the size.",
			Rollback:    "none: the data is gone; back it up first", Params: []provider.ParamSpec{vol}},
	}
}

type networkInfo struct {
	ID       string            `json:"Id"`
	Name     string            `json:"Name"`
	Driver   string            `json:"Driver"`
	Internal bool              `json:"Internal"`
	Labels   map[string]string `json:"Labels"`
	IPAM     struct {
		Config []struct {
			Subnet  string `json:"Subnet"`
			Gateway string `json:"Gateway"`
		} `json:"Config"`
	} `json:"IPAM"`
	Containers map[string]struct {
		Name        string `json:"Name"`
		IPv4Address string `json:"IPv4Address"`
	} `json:"Containers"`
}

func (n *networkInfo) members() []string {
	var out []string
	for _, c := range n.Containers {
		out = append(out, c.Name)
	}
	sort.Strings(out)
	return out
}

func (n *networkInfo) subnets() []string {
	var out []string
	for _, c := range n.IPAM.Config {
		if c.Subnet != "" {
			out = append(out, c.Subnet)
		}
	}
	return out
}

func (c *client) network(ctx context.Context, name string) (*networkInfo, error) {
	var n networkInfo
	code, err := c.Do(ctx, "GET", "/networks/"+url.PathEscape(name), nil, &n)
	if err != nil || code == 404 {
		return nil, err
	}
	return &n, nil
}

type volumeInfo struct {
	Name       string            `json:"Name"`
	Driver     string            `json:"Driver"`
	Mountpoint string            `json:"Mountpoint"`
	Labels     map[string]string `json:"Labels"`
}

func (c *client) volumeInfo(ctx context.Context, name string) (*volumeInfo, error) {
	var v volumeInfo
	code, err := c.Do(ctx, "GET", "/volumes/"+url.PathEscape(name), nil, &v)
	if err != nil || code == 404 {
		return nil, err
	}
	return &v, nil
}

// volumeUsage returns size (-1 when unknown) and the containers using each volume.
func (c *client) volumeUsage(ctx context.Context) (map[string]int64, map[string][]string, error) {
	var df struct {
		Volumes []struct {
			Name      string `json:"Name"`
			UsageData *struct {
				Size int64 `json:"Size"`
			} `json:"UsageData"`
		} `json:"Volumes"`
	}
	if _, err := c.Do(ctx, "GET", "/system/df?type=volume", nil, &df); err != nil {
		return nil, nil, err
	}
	size := map[string]int64{}
	for _, v := range df.Volumes {
		size[v.Name] = -1
		if v.UsageData != nil {
			size[v.Name] = v.UsageData.Size
		}
	}
	var cs []containerSummary
	if _, err := c.Do(ctx, "GET", "/containers/json?all=1", nil, &cs); err != nil {
		return nil, nil, err
	}
	users := map[string][]string{}
	for _, ct := range cs {
		for _, m := range ct.Mounts {
			if m.Type == "volume" {
				users[m.Name] = append(users[m.Name], strings.TrimPrefix(firstOr(ct.Names, ct.ID), "/"))
			}
		}
	}
	return size, users, nil
}

type netSpec struct {
	name, subnet, gateway string
	internal              bool
	prefix                netip.Prefix
}

func parseNet(r provider.ChangeRequest) (*netSpec, error) {
	s := &netSpec{name: provider.StringParam(r.Params, "network"), subnet: provider.StringParam(r.Params, "subnet"),
		gateway: provider.StringParam(r.Params, "gateway"), internal: provider.BoolParam(r.Params, "internal", false)}
	if !nameRe.MatchString(s.name) || slices.Contains([]string{"host", "none", "bridge", "default"}, s.name) {
		return nil, provider.Business("network must be a simple name other than host, none, bridge and default")
	}
	if s.subnet != "" {
		p, err := netip.ParsePrefix(s.subnet)
		if err != nil || p != p.Masked() || p.Bits() > p.Addr().BitLen()-2 {
			return nil, provider.Business("subnet must be a network CIDR such as 10.42.0.0/24")
		}
		s.prefix = p
		if s.gateway != "" {
			g, err := netip.ParseAddr(s.gateway)
			if err != nil || !p.Contains(g) {
				return nil, provider.Business("gateway must be an address inside the subnet")
			}
		}
	} else if s.gateway != "" {
		return nil, provider.Business("a gateway needs a subnet")
	}
	return s, nil
}

func (s *netSpec) body() map[string]any {
	b := map[string]any{"Name": s.name, "Driver": "bridge", "Internal": s.internal, "CheckDuplicate": true,
		"Labels": map[string]string{ManagedLabel: "true"}}
	if s.subnet != "" {
		cfg := map[string]string{"Subnet": s.subnet}
		if s.gateway != "" {
			cfg["Gateway"] = s.gateway
		}
		b["IPAM"] = map[string]any{"Driver": "default", "Config": []any{cfg}}
	}
	return b
}

func (p *Provider) planResource(ctx context.Context, c *client, r provider.ChangeRequest) (*provider.Plan, error) {
	pl := &provider.Plan{Exact: true, Facts: map[string]any{}}
	change := func(typ, action, detail string) (*provider.Plan, error) {
		pl.Changes = []provider.PlannedChange{{Action: action, Type: typ, ProviderRef: pl.TargetRef, Detail: detail}}
		pl.Noop = action == "noop"
		return pl, nil
	}
	switch r.Operation {
	case "docker.create_network":
		s, err := parseNet(r)
		if err != nil {
			return nil, err
		}
		pl.TargetRef = c.ref(ctx, "network", s.name)
		cur, err := c.network(ctx, s.name)
		if err != nil {
			return nil, err
		}
		if cur != nil {
			if cur.Internal != s.internal || (s.subnet != "" && !slices.Contains(cur.subnets(), s.subnet)) {
				return nil, provider.WithCode(provider.Business("network %s exists with subnets %v and internal=%v; remove it first to change them", s.name, cur.subnets(), cur.Internal), provider.CodeConflict)
			}
			return change("docker.network", "noop", "exists")
		}
		if s.subnet != "" {
			var nets []networkInfo
			if _, err := c.Do(ctx, "GET", "/networks", nil, &nets); err != nil {
				return nil, err
			}
			for _, n := range nets {
				for _, sn := range n.subnets() {
					if o, err := netip.ParsePrefix(sn); err == nil && o.Overlaps(s.prefix) {
						return nil, provider.WithCode(provider.Business("subnet %s overlaps network %s (%s)", s.subnet, n.Name, sn), provider.CodeConflict)
					}
				}
			}
		}
		d := "bridge network " + or(s.subnet, "with a subnet chosen by Docker")
		if s.internal {
			d += ", internal (no route out)"
		}
		return change("docker.network", "create", d)
	case "docker.remove_network":
		s, err := parseNet(provider.ChangeRequest{Params: map[string]any{"network": r.Params["network"]}})
		if err != nil {
			return nil, err
		}
		pl.TargetRef = c.ref(ctx, "network", s.name)
		cur, err := c.network(ctx, s.name)
		if err != nil {
			return nil, err
		}
		if cur == nil {
			return change("docker.network", "noop", "already absent")
		}
		if cur.Labels[ManagedLabel] != "true" {
			return nil, provider.Business("network %s was not created by AETHERION; refusing to remove it", s.name)
		}
		if m := cur.members(); len(m) > 0 {
			return nil, provider.WithCode(provider.Business("network %s still has containers attached: %s", s.name, strings.Join(m, ", ")), provider.CodeConflict)
		}
		pl.Facts["subnets"], pl.Facts["internal"] = cur.subnets(), cur.Internal
		return change("docker.network", "delete", fmt.Sprintf("subnets %v", cur.subnets()))
	case "docker.connect_container", "docker.disconnect_container":
		name, nw := provider.StringParam(r.Params, "container"), provider.StringParam(r.Params, "network")
		if !nameRe.MatchString(name) || !nameRe.MatchString(nw) {
			return nil, provider.Business("container and network must be simple names")
		}
		pl.TargetRef = c.ref(ctx, "container", name)
		ct, err := c.inspect(ctx, name)
		if err != nil {
			return nil, err
		}
		if ct == nil {
			return nil, provider.WithCode(provider.Business("container %s does not exist", name), provider.CodeNotFound)
		}
		if ct.Config.Labels[ManagedLabel] != "true" {
			return nil, provider.Business("container %s was not created by AETHERION; refusing to change its networks", name)
		}
		if ct.HostConfig.NetworkMode == "none" || ct.HostConfig.NetworkMode == "host" {
			return nil, provider.Business("container %s uses network mode %s, which cannot be attached to networks", name, ct.HostConfig.NetworkMode)
		}
		n, err := c.network(ctx, nw)
		if err != nil {
			return nil, err
		}
		if n == nil {
			return nil, provider.WithCode(provider.Business("network %s does not exist", nw), provider.CodeNotFound)
		}
		attached := slices.Contains(n.members(), name)
		pl.Facts["networks"] = ct.networks()
		if r.Operation == "docker.connect_container" {
			if attached {
				return change("docker.container", "noop", "already attached to "+nw)
			}
			peers := n.members()
			pl.Facts["new_peers"] = peers
			d := "attach to " + nw
			if len(peers) > 0 {
				d += "; it can then reach " + strings.Join(peers, ", ")
			}
			if !n.Internal {
				pl.Warnings = append(pl.Warnings, nw+" is not internal: containers on it can reach outside the host")
			}
			return change("docker.container", "update", d)
		}
		if !attached {
			return change("docker.container", "noop", "not attached to "+nw)
		}
		if len(ct.networks()) <= 1 {
			return nil, provider.WithCode(provider.Business("%s is the only network of container %s; attach another first", nw, name), provider.CodeConflict)
		}
		return change("docker.container", "update", "detach from "+nw)
	case "docker.create_volume", "docker.remove_volume":
		name := provider.StringParam(r.Params, "volume")
		if !nameRe.MatchString(name) {
			return nil, provider.Business("volume must be a simple name")
		}
		pl.TargetRef = c.ref(ctx, "volume", name)
		v, err := c.volumeInfo(ctx, name)
		if err != nil {
			return nil, err
		}
		if r.Operation == "docker.create_volume" {
			if v != nil {
				if v.Driver != "local" {
					return nil, provider.WithCode(provider.Business("volume %s exists with driver %s", name, v.Driver), provider.CodeConflict)
				}
				return change("docker.volume", "noop", "exists")
			}
			return change("docker.volume", "create", "local volume")
		}
		if v == nil {
			return change("docker.volume", "noop", "already absent")
		}
		if v.Labels[ManagedLabel] != "true" {
			return nil, provider.Business("volume %s was not created by AETHERION; refusing to remove it", name)
		}
		size, users, err := c.volumeUsage(ctx)
		if err != nil {
			return nil, err
		}
		if u := users[name]; len(u) > 0 {
			return nil, provider.WithCode(provider.Business("volume %s is used by %s", name, strings.Join(u, ", ")), provider.CodeConflict)
		}
		pl.Facts["size_bytes"] = size[name]
		d := "delete the volume and its data"
		if size[name] >= 0 {
			d += fmt.Sprintf(" (%d bytes)", size[name])
		}
		pl.Warnings = append(pl.Warnings, "the volume's data is deleted and cannot be recovered by AETHERION")
		return change("docker.volume", "delete", d)
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

func (p *Provider) applyResource(ctx context.Context, c *client, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	pl, err := p.planResource(ctx, c, r)
	if err != nil {
		return nil, err
	}
	if pl.Noop {
		return &provider.ApplyResult{Applied: false, Output: []string{"nothing to do"}}, nil
	}
	nw := url.PathEscape(provider.StringParam(r.Params, "network"))
	switch r.Operation {
	case "docker.create_network":
		s, _ := parseNet(r)
		_, err = c.Do(ctx, "POST", "/networks/create", s.body(), nil)
	case "docker.remove_network":
		_, err = c.Do(ctx, "DELETE", "/networks/"+nw, nil, nil)
	case "docker.connect_container":
		_, err = c.Do(ctx, "POST", "/networks/"+nw+"/connect", map[string]any{"Container": provider.StringParam(r.Params, "container")}, nil)
	case "docker.disconnect_container":
		_, err = c.Do(ctx, "POST", "/networks/"+nw+"/disconnect", map[string]any{"Container": provider.StringParam(r.Params, "container"), "Force": false}, nil)
	case "docker.create_volume":
		_, err = c.Do(ctx, "POST", "/volumes/create", map[string]any{"Name": provider.StringParam(r.Params, "volume"), "Driver": "local",
			"Labels": map[string]string{ManagedLabel: "true"}}, nil)
	case "docker.remove_volume":
		_, err = c.Do(ctx, "DELETE", "/volumes/"+url.PathEscape(provider.StringParam(r.Params, "volume")), nil, nil)
	}
	if err != nil {
		return nil, err
	}
	return &provider.ApplyResult{Applied: true, Output: []string{pl.Changes[0].Detail}}, nil
}

func (p *Provider) verifyResource(ctx context.Context, c *client, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	var checks []provider.Check
	nwName := provider.StringParam(r.Params, "network")
	switch r.Operation {
	case "docker.create_network":
		s, err := parseNet(r)
		if err != nil {
			return nil, err
		}
		n, err := c.network(ctx, s.name)
		if err != nil {
			return nil, err
		}
		checks = append(checks, provider.Check{Name: "network exists", Passed: n != nil})
		if n != nil {
			checks = append(checks, provider.Check{Name: "internal flag matches", Passed: n.Internal == s.internal, Detail: fmt.Sprint("internal=", n.Internal)})
			if s.subnet != "" {
				checks = append(checks, provider.Check{Name: "subnet " + s.subnet, Passed: slices.Contains(n.subnets(), s.subnet), Detail: fmt.Sprint(n.subnets())})
			}
		}
	case "docker.remove_network":
		n, err := c.network(ctx, nwName)
		if err != nil {
			return nil, err
		}
		checks = append(checks, provider.Check{Name: "network is gone", Passed: n == nil})
	case "docker.connect_container", "docker.disconnect_container":
		name := provider.StringParam(r.Params, "container")
		ct, err := c.inspect(ctx, name)
		if err != nil {
			return nil, err
		}
		var nets []string
		if ct != nil {
			nets = ct.networks()
		}
		want := r.Operation == "docker.connect_container"
		verb := map[bool]string{true: "attached to ", false: "detached from "}[want]
		checks = append(checks, provider.Check{Name: "container " + verb + nwName, Passed: ct != nil && slices.Contains(nets, nwName) == want, Detail: strings.Join(nets, ", ")})
	case "docker.create_volume", "docker.remove_volume":
		v, err := c.volumeInfo(ctx, provider.StringParam(r.Params, "volume"))
		if err != nil {
			return nil, err
		}
		if r.Operation == "docker.create_volume" {
			checks = append(checks, provider.Check{Name: "volume exists with the local driver", Passed: v != nil && v.Driver == "local"})
		} else {
			checks = append(checks, provider.Check{Name: "volume is gone", Passed: v == nil})
		}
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

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
