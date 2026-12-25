package docker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/aetherion/aetherion/pkg/egress"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

// gatePort is where the egress gate listens on the run's internal network.
const gatePort = "3128"

// AgentRun runs an agent container on an internal (route-less) network whose only other
// member is the egress gate (CAP-AIF-009). The gate, an aeth-worker container, is the only
// container also attached to the uplink network. The agent runs as an unprivileged user with
// all capabilities dropped, no-new-privileges, a read-only root file system, a small tmpfs,
// and CPU, memory and process limits; it is killed at the timeout. Everything the run
// created is removed afterwards.
func (p *Provider) AgentRun(ctx context.Context, cn provider.Connection, req provider.AgentRunRequest) (*provider.AgentRunResult, error) {
	if !wsNameRe.MatchString(req.Name) {
		return nil, provider.Business("run name must be 3-41 lowercase letters, digits or dashes")
	}
	if len(req.BrokerToken) < 24 {
		return nil, provider.Permanent("broker token missing", nil)
	}
	if req.CPUs <= 0 || req.CPUs > 16 || req.MemoryMB < 32 || req.MemoryMB > 65536 || req.Pids < 8 || req.Pids > 4096 {
		return nil, provider.Business("cpus (0-16], memory_mb [32, 65536] and pids [8, 4096] are required")
	}
	if req.Timeout <= 0 || req.Timeout > 6*time.Hour {
		return nil, provider.Business("timeout must be between 1s and 6h")
	}
	for _, a := range req.Allow {
		if a == "" || strings.ContainsAny(a, ",/: ") {
			return nil, provider.Business("invalid allowlist entry %q", a)
		}
	}
	uplink := req.UplinkNetwork
	if uplink == "" {
		uplink = "bridge"
	}
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	for _, img := range []string{req.Image, req.GateImage} {
		if err := c.image(ctx, img); err != nil {
			return nil, err
		}
	}
	cleanup := context.WithoutCancel(ctx)
	base := "aeth-agent-" + req.Name
	netName, gate, agent := base+"-net", base+"-gate", base
	labels := map[string]string{ManagedLabel: "true", "io.aetherion.agent_run": req.Name}
	if _, err := c.Do(ctx, "POST", "/networks/create", map[string]any{"Name": netName, "Driver": "bridge", "Internal": true, "Labels": labels}, nil); err != nil {
		return nil, err
	}
	defer func() {
		_, _ = c.Do(cleanup, "DELETE", "/containers/"+agent+"?force=true", nil, nil)
		_, _ = c.Do(cleanup, "DELETE", "/containers/"+gate+"?force=true", nil, nil)
		_, _ = c.Do(cleanup, "DELETE", "/networks/"+netName, nil, nil)
	}()
	secrets, _ := json.Marshal(req.Secrets)
	gateBody := map[string]any{"Image": req.GateImage, "Cmd": []string{"egress-gate", "0.0.0.0:" + gatePort}, "Labels": labels,
		"Env": []string{"AETH_GATE_ALLOW=" + strings.Join(req.Allow, ","), "AETH_GATE_TOKEN=" + req.BrokerToken, "AETH_GATE_SECRETS=" + string(secrets)},
		"HostConfig": map[string]any{"Memory": int64(64 << 20), "NanoCpus": int64(5e8), "ReadonlyRootfs": true, "CapDrop": []string{"ALL"},
			"SecurityOpt": []string{"no-new-privileges"}, "PidsLimit": 64, "NetworkMode": uplink},
	}
	if _, err := c.Do(ctx, "POST", "/containers/create?name="+gate, gateBody, nil); err != nil {
		return nil, err
	}
	if _, err := c.Do(ctx, "POST", "/networks/"+netName+"/connect", map[string]any{"Container": gate, "EndpointConfig": map[string]any{"Aliases": []string{"aeth-gate"}}}, nil); err != nil {
		return nil, err
	}
	if _, err := c.Do(ctx, "POST", "/containers/"+gate+"/start", nil, nil); err != nil {
		return nil, err
	}
	proxy := "http://aeth-gate:" + gatePort
	env := []string{"HTTP_PROXY=" + proxy, "HTTPS_PROXY=" + proxy, "http_proxy=" + proxy, "https_proxy=" + proxy, "NO_PROXY=", "no_proxy=",
		"AETH_BROKER_URL=http://aeth-broker", "AETH_BROKER_TOKEN=" + req.BrokerToken}
	if req.Input != "" {
		if len(req.Input) > 64<<10 {
			return nil, provider.Business("input is larger than 64 KiB")
		}
		env = append(env, "AETH_INPUT="+req.Input)
	}
	for k, v := range req.Env {
		if strings.HasPrefix(strings.ToUpper(k), "AETH_") || strings.Contains(strings.ToLower(k), "proxy") {
			return nil, provider.Business("env %s is reserved", k)
		}
		env = append(env, k+"="+v)
	}
	agentBody := map[string]any{"Image": req.Image, "Cmd": req.Command, "Env": env, "User": "65534:65534", "Labels": labels,
		"HostConfig": map[string]any{"Memory": int64(req.MemoryMB) << 20, "MemorySwap": int64(req.MemoryMB) << 20, "NanoCpus": int64(req.CPUs * 1e9),
			"PidsLimit": req.Pids, "ReadonlyRootfs": true, "Tmpfs": map[string]string{"/tmp": "rw,noexec,nosuid,size=64m"},
			"CapDrop": []string{"ALL"}, "SecurityOpt": []string{"no-new-privileges"}, "NetworkMode": netName, "RestartPolicy": map[string]any{"Name": "no"}},
	}
	if _, err := c.Do(ctx, "POST", "/containers/create?name="+agent, agentBody, nil); err != nil {
		return nil, err
	}
	// Wait until the gate listens, so the agent's first request does not race its start.
	if err := waitGate(ctx, c, gate); err != nil {
		return nil, err
	}
	res := &provider.AgentRunResult{}
	start := time.Now()
	if _, err := c.Do(ctx, "POST", "/containers/"+agent+"/start", nil, nil); err != nil {
		return nil, err
	}
	wctx, cancel := context.WithTimeout(ctx, req.Timeout)
	_, _, werr := c.Raw(wctx, "POST", "/containers/"+agent+"/wait", "", nil, 4096)
	cancel()
	if werr != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !errors.Is(werr, context.DeadlineExceeded) {
			return nil, werr
		}
		res.TimedOut = true
		_, _ = c.Do(cleanup, "POST", "/containers/"+agent+"/kill", nil, nil)
		_, _, _ = c.Raw(cleanup, "POST", "/containers/"+agent+"/wait", "", nil, 4096)
	}
	res.DurationMS = time.Since(start).Milliseconds()
	var st struct {
		State struct {
			ExitCode  int  `json:"ExitCode"`
			OOMKilled bool `json:"OOMKilled"`
		} `json:"State"`
	}
	if _, err := c.Do(ctx, "GET", "/containers/"+agent+"/json", nil, &st); err != nil {
		return nil, err
	}
	res.ExitCode, res.OOMKilled = st.State.ExitCode, st.State.OOMKilled
	if _, b, err := c.Raw(ctx, "GET", "/containers/"+agent+"/logs?stdout=1&stderr=1&tail=5000", "", nil, 4*maxLogBytes); err == nil {
		res.Log = demux(b)
		if len(res.Log) > maxLogBytes {
			res.Log = "[earlier output truncated]\n" + res.Log[len(res.Log)-maxLogBytes:]
		}
	}
	// The gate's decisions, one JSON line each; they carry names, never secret values.
	if _, b, err := c.Raw(ctx, "GET", "/containers/"+gate+"/logs?stdout=1&tail=5000", "", nil, 4*maxLogBytes); err == nil {
		for _, line := range strings.Split(demux(b), "\n") {
			var e provider.AgentEgressEvent
			if json.Unmarshal([]byte(line), &e) == nil && e.Kind != "" {
				res.Egress = append(res.Egress, e)
			}
		}
	}
	res.Sandbox = map[string]any{"network": "internal, gate only", "uplink": uplink, "allow": req.Allow, "user": 65534, "read_only_rootfs": true,
		"cap_drop": "ALL", "no_new_privileges": true, "memory_mb": req.MemoryMB, "swap": false, "cpus": req.CPUs, "pids": req.Pids,
		"timeout_s": int(req.Timeout.Seconds()), "tmpfs_mb": 64, "secrets_granted": len(req.Secrets)}
	return res, nil
}

// waitGate polls the gate container's stderr for its ready line (at most 60 s).
func waitGate(ctx context.Context, c *client, gate string) error {
	deadline := time.Now().Add(60 * time.Second)
	for {
		if _, b, err := c.Raw(ctx, "GET", "/containers/"+gate+"/logs?stderr=1&tail=50", "", nil, 64<<10); err == nil && bytes.Contains(b, []byte(egress.ReadyLine)) {
			return nil
		}
		var st struct{ State struct{ Running bool } }
		if _, err := c.Do(ctx, "GET", "/containers/"+gate+"/json", nil, &st); err == nil && !st.State.Running {
			return provider.Permanent("the egress gate exited before it listened", nil)
		}
		if time.Now().After(deadline) {
			return provider.Transient("the egress gate did not start listening within 60 s", nil)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}
