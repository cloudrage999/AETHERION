package docker

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Developer workspaces (CAP-DEV-002..007, CAP-DEV-010, CAP-INT-086/087).
//
// Each workspace is an IDE container with a named home volume on its own network. Without
// egress the network is internal: Docker gives it no route out, so the workspace cannot open
// connections to anything, including other workspaces. A forwarder container (the worker
// image's "forward" command) joins that network and the default bridge and is the only thing
// that publishes a port. The workspace gets no Docker socket, no host paths, no capabilities
// and no platform secrets.

var wsNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,40}$`)

// ide describes how to run one browser IDE.
type ide struct {
	entrypoint []string
	port       int
	home       string
	args       func(token string) []string
	env        func(token string) []string
}

var ides = map[string]ide{
	// The image's own entrypoint adds --without-connection-token, so it is replaced.
	"openvscode": {port: 3000, home: "/home/workspace", entrypoint: []string{"/bin/sh", "-c", `exec "${OPENVSCODE_SERVER_ROOT}/bin/openvscode-server" "$@"`, "--"},
		args: func(t string) []string {
			return []string{"--host", "0.0.0.0", "--port", "3000", "--connection-token", t, "--disable-telemetry"}
		}},
	// The image's entrypoint carries its own --bind-addr and folder, so it is replaced too.
	"code-server": {port: 8080, home: "/home/coder", entrypoint: []string{"/usr/bin/entrypoint.sh"},
		args: func(string) []string {
			return []string{"--bind-addr", "0.0.0.0:8080", "--auth", "password", "--disable-telemetry", "--disable-update-check", "/home/coder"}
		},
		env: func(t string) []string { return []string{"PASSWORD=" + t} }},
}

type wsNames struct{ ws, fwd, home, net string }

func names(n string) wsNames {
	p := "aeth-ws-" + n
	return wsNames{ws: p, fwd: p + "-fwd", home: p + "-home", net: p + "-net"}
}

// Workspace executes one workspace action.
func (p *Provider) Workspace(ctx context.Context, cn provider.Connection, req provider.WorkspaceRequest) (*provider.WorkspaceState, error) {
	if !wsNameRe.MatchString(req.Name) {
		return nil, provider.Business("workspace name must be 3-41 lowercase letters, digits or dashes")
	}
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	n := names(req.Name)
	switch req.Action {
	case provider.WSEnsure:
		return c.wsEnsure(ctx, n, req)
	case provider.WSStop:
		for _, x := range []string{n.fwd, n.ws} {
			if _, err := c.Do(ctx, "POST", "/containers/"+x+"/stop?t=10", nil, nil); err != nil && provider.Normalize(err).Code != provider.CodeConflict {
				return nil, err
			}
		}
		return c.wsStatus(ctx, n)
	case provider.WSDelete:
		for _, x := range []string{n.fwd, n.ws} {
			if err := c.removeManaged(ctx, x); err != nil {
				return nil, err
			}
		}
		if _, err := c.Do(ctx, "DELETE", "/networks/"+n.net, nil, nil); err != nil {
			return nil, err
		}
		if _, err := c.Do(ctx, "DELETE", "/volumes/"+n.home, nil, nil); err != nil {
			return nil, err
		}
		return &provider.WorkspaceState{State: "absent"}, nil
	case provider.WSStatus:
		return c.wsStatus(ctx, n)
	case provider.WSSnapshot:
		if !wsNameRe.MatchString(req.Snapshot) {
			return nil, provider.Business("snapshot name must be 3-41 lowercase letters, digits or dashes")
		}
		st, err := c.wsStatus(ctx, n)
		if err != nil {
			return nil, err
		}
		if st.State == "running" {
			return nil, provider.Business("stop the workspace before a snapshot, so the copy is consistent")
		}
		if st.HomeVolume == "" {
			return nil, provider.WithCode(provider.Business("workspace has no home volume"), provider.CodeNotFound)
		}
		snap := n.ws + "-snap-" + req.Snapshot
		if err := c.volume(ctx, snap, req.Name); err != nil {
			return nil, err
		}
		if err := c.copyVolume(ctx, req.HelperImage, n.home, snap); err != nil {
			return nil, err
		}
		st.Snapshot = snap
		return st, nil
	case provider.WSDropSnap:
		if !wsNameRe.MatchString(req.Snapshot) {
			return nil, provider.Business("invalid snapshot name")
		}
		if _, err := c.Do(ctx, "DELETE", "/volumes/"+n.ws+"-snap-"+req.Snapshot, nil, nil); err != nil {
			return nil, err
		}
		return &provider.WorkspaceState{State: "absent"}, nil
	}
	return nil, provider.Business("unknown workspace action %q", req.Action)
}

func (c *client) removeManaged(ctx context.Context, name string) error {
	in, err := c.inspect(ctx, name)
	if err != nil || in == nil {
		return err
	}
	if in.Config.Labels[ManagedLabel] != "true" {
		return provider.Business("container %s is not managed by AETHERION", name)
	}
	_, err = c.Do(ctx, "DELETE", "/containers/"+name+"?force=true", nil, nil)
	return err
}

func (c *client) image(ctx context.Context, ref string) error {
	if !imageRe.MatchString(ref) {
		return provider.Business("invalid image %q", ref)
	}
	ok, err := c.HasImage(ctx, ref)
	if err != nil || ok {
		return err
	}
	return c.Pull(ctx, ref)
}

func (c *client) volume(ctx context.Context, name, ws string) error {
	_, err := c.Do(ctx, "POST", "/volumes/create", map[string]any{"Name": name, "Labels": map[string]string{ManagedLabel: "true", "io.aetherion.workspace": ws}}, nil)
	return err
}

// copyVolume copies one volume into another with a short-lived helper that has no network.
func (c *client) copyVolume(ctx context.Context, image, from, to string) error {
	if err := c.image(ctx, image); err != nil {
		return err
	}
	var created struct {
		ID string `json:"Id"`
	}
	body := map[string]any{"Image": image, "Cmd": []string{"sh", "-c", "cp -a /from/. /to/"}, "Labels": map[string]string{ManagedLabel: "true"},
		"HostConfig": map[string]any{"Binds": []string{from + ":/from:ro", to + ":/to"}, "NetworkMode": "none", "CapDrop": []string{"ALL"},
			"CapAdd": []string{"CHOWN", "FOWNER", "DAC_OVERRIDE"}, "SecurityOpt": []string{"no-new-privileges"}}}
	if _, err := c.Do(ctx, "POST", "/containers/create", body, &created); err != nil {
		return err
	}
	defer func() {
		_, _ = c.Do(context.WithoutCancel(ctx), "DELETE", "/containers/"+created.ID+"?force=true", nil, nil)
	}()
	if _, err := c.Do(ctx, "POST", "/containers/"+created.ID+"/start", nil, nil); err != nil {
		return err
	}
	var wait struct {
		StatusCode int `json:"StatusCode"`
	}
	if _, err := c.Do(ctx, "POST", "/containers/"+created.ID+"/wait", nil, &wait); err != nil {
		return err
	}
	if wait.StatusCode != 0 {
		return provider.Business("volume copy failed with exit code %d", wait.StatusCode)
	}
	return nil
}

func (c *client) wsEnsure(ctx context.Context, n wsNames, req provider.WorkspaceRequest) (*provider.WorkspaceState, error) {
	spec, ok := ides[req.IDE]
	if !ok {
		return nil, provider.Business("ide must be openvscode or code-server")
	}
	if len(req.Token) < 24 {
		return nil, provider.Permanent("workspace token missing", nil)
	}
	if req.CPUs <= 0 || req.CPUs > 64 || req.MemoryMB < 256 || req.MemoryMB > 262144 {
		return nil, provider.Business("cpus (0-64] and memory_mb [256, 262144] are required")
	}
	bind := req.BindAddress
	if bind == "" {
		bind = "127.0.0.1"
	}
	if net.ParseIP(bind) == nil {
		return nil, provider.Business("bind_address must be an IP address")
	}
	for _, img := range []string{req.Image, req.ForwarderImage} {
		if err := c.image(ctx, img); err != nil {
			return nil, err
		}
	}
	labels := map[string]string{ManagedLabel: "true", "io.aetherion.workspace": req.Name}
	// The network: internal (no route out) unless egress is allowed.
	var netInfo struct {
		Internal bool `json:"Internal"`
	}
	code, err := c.Do(ctx, "GET", "/networks/"+n.net, nil, &netInfo)
	if err != nil {
		return nil, err
	}
	if code == 404 {
		if _, err := c.Do(ctx, "POST", "/networks/create", map[string]any{"Name": n.net, "Driver": "bridge", "Internal": !req.AllowEgress, "Labels": labels,
			"Options": map[string]string{"com.docker.network.bridge.enable_icc": "true"}}, nil); err != nil {
			return nil, err
		}
	} else if netInfo.Internal == req.AllowEgress {
		return nil, provider.Business("the workspace network's egress setting differs; delete and recreate the workspace to change it")
	}
	// The home volume, seeded from a snapshot on first creation.
	var vol struct{ Name string }
	code, err = c.Do(ctx, "GET", "/volumes/"+n.home, nil, &vol)
	if err != nil {
		return nil, err
	}
	if code == 404 {
		if err := c.volume(ctx, n.home, req.Name); err != nil {
			return nil, err
		}
		if req.FromVolume != "" {
			if err := c.copyVolume(ctx, req.HelperImage, req.FromVolume, n.home); err != nil {
				return nil, err
			}
		}
	}
	// The IDE container.
	in, err := c.inspect(ctx, n.ws)
	if err != nil {
		return nil, err
	}
	if in == nil {
		var env []string
		if spec.env != nil {
			env = spec.env(req.Token)
		}
		body := map[string]any{"Image": req.Image, "Cmd": spec.args(req.Token), "Env": env, "Hostname": req.Name, "Labels": labels,
			"Entrypoint": spec.entrypoint,
			"HostConfig": map[string]any{"Memory": int64(req.MemoryMB) << 20, "NanoCpus": int64(req.CPUs * 1e9), "Binds": []string{n.home + ":" + spec.home},
				"NetworkMode": n.net, "CapDrop": []string{"ALL"}, "SecurityOpt": []string{"no-new-privileges"}, "PidsLimit": 2048, "Privileged": false,
				"RestartPolicy": map[string]any{"Name": "no"}, "LogConfig": map[string]any{"Type": "json-file", "Config": map[string]string{"max-size": "10m", "max-file": "2"}}}}
		if _, err := c.Do(ctx, "POST", "/containers/create?name="+n.ws, body, nil); err != nil {
			return nil, err
		}
	} else if in.Config.Labels["io.aetherion.workspace"] != req.Name {
		return nil, provider.Business("container %s exists and is not this workspace", n.ws)
	}
	// The forwarder: the only container with a published port.
	in, err = c.inspect(ctx, n.fwd)
	if err != nil {
		return nil, err
	}
	if in == nil {
		target := n.ws + ":" + strconv.Itoa(spec.port)
		body := map[string]any{"Image": req.ForwarderImage, "Cmd": []string{"forward", "0.0.0.0:3000", target}, "Labels": labels, "ExposedPorts": map[string]any{"3000/tcp": map[string]any{}},
			"HostConfig": map[string]any{"Memory": int64(64 << 20), "NanoCpus": int64(5e8), "ReadonlyRootfs": true, "CapDrop": []string{"ALL"}, "SecurityOpt": []string{"no-new-privileges"},
				"PidsLimit": 64, "NetworkMode": "bridge", "PortBindings": map[string]any{"3000/tcp": []any{map[string]any{"HostIp": bind, "HostPort": ""}}}}}
		if _, err := c.Do(ctx, "POST", "/containers/create?name="+n.fwd, body, nil); err != nil {
			return nil, err
		}
		if _, err := c.Do(ctx, "POST", "/networks/"+n.net+"/connect", map[string]any{"Container": n.fwd}, nil); err != nil {
			return nil, err
		}
	}
	for _, x := range []string{n.ws, n.fwd} {
		if _, err := c.Do(ctx, "POST", "/containers/"+x+"/start", nil, nil); err != nil {
			return nil, err
		}
	}
	// The IDE takes a moment to listen; report running once the forwarder has a port.
	var st *provider.WorkspaceState
	for i := 0; i < 20; i++ {
		if st, err = c.wsStatus(ctx, n); err != nil || st.HostPort > 0 {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	return st, err
}

func (c *client) wsStatus(ctx context.Context, n wsNames) (*provider.WorkspaceState, error) {
	st := &provider.WorkspaceState{State: "absent"}
	var vol struct{ Name string }
	if code, err := c.Do(ctx, "GET", "/volumes/"+n.home, nil, &vol); err != nil {
		return nil, err
	} else if code == 200 {
		st.HomeVolume = n.home
		st.State = "stopped"
	}
	ws, err := c.inspect(ctx, n.ws)
	if err != nil {
		return nil, err
	}
	var fwd struct {
		State struct {
			Running bool `json:"Running"`
		} `json:"State"`
		NetworkSettings struct {
			Ports map[string][]struct {
				HostPort string `json:"HostPort"`
			} `json:"Ports"`
		} `json:"NetworkSettings"`
	}
	code, err := c.Do(ctx, "GET", "/containers/"+n.fwd+"/json", nil, &fwd)
	if err != nil {
		return nil, err
	}
	if ws == nil {
		return st, nil
	}
	st.State = "stopped"
	if ws.State.Running && code == 200 && fwd.State.Running {
		st.State = "running"
		if b := fwd.NetworkSettings.Ports["3000/tcp"]; len(b) > 0 {
			st.HostPort, _ = strconv.Atoi(b[0].HostPort)
		}
		var stats struct {
			Networks map[string]struct {
				Rx int64 `json:"rx_bytes"`
				Tx int64 `json:"tx_bytes"`
			} `json:"networks"`
		}
		if _, err := c.Do(ctx, "GET", "/containers/"+n.fwd+"/stats?stream=false&one-shot=true", nil, &stats); err == nil {
			for _, x := range stats.Networks {
				st.TrafficBytes += x.Rx + x.Tx
			}
		}
	} else if ws.State.Running != (code == 200 && fwd.State.Running) {
		st.Detail = fmt.Sprintf("workspace running=%v, forwarder running=%v", ws.State.Running, fwd.State.Running)
	}
	return st, nil
}
