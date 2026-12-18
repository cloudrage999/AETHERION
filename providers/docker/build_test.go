package docker

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func tarOf(t *testing.T, files map[string]string) []byte {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for n, c := range files {
		_ = tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(c)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(c))
	}
	_ = tw.Close()
	return buf.Bytes()
}

func untar(t *testing.T, b []byte) map[string]string {
	out := map[string]string{}
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		if h.Typeflag == tar.TypeReg {
			c, _ := io.ReadAll(tr)
			out[h.Name] = string(c)
		}
	}
	return out
}

// TestLiveSandboxBuild runs hostile build scripts in the sandbox against a real Docker engine:
// each tries to reach the network, write outside its tree, escalate, or run forever.
func TestLiveSandboxBuild(t *testing.T) {
	host := providertest.Env(t, "AETHER_TEST_DOCKER_HOST", "export AETHER_TEST_DOCKER_HOST=unix:///var/run/docker.sock")
	p := New()
	cn := provider.Connection{ID: "d", Config: map[string]any{"host": host, "allow_local_socket": true}}
	ctx := context.Background()
	script := `set -u
id -u > /work/out/uid
(wget -q -T 3 -O- http://1.1.1.1/ >/dev/null 2>&1 && echo reachable || echo unreachable) > /work/out/net
(touch /etc/pwned 2>/dev/null && echo writable || echo readonly) > /work/out/rootfs
(cat /proc/self/status | grep CapEff) > /work/out/caps
cat /work/src/input.txt > /work/out/copy.txt
echo "build log line"`
	res, err := p.Build(ctx, cn, provider.BuildRequest{Image: "alpine:3.20", Command: []string{"sh", "-c", script}, OutputDir: "out",
		Source: tarOf(t, map[string]string{"input.txt": "from the repository\n"}), Timeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	out := untar(t, res.Output)
	if res.ExitCode != 0 || out["out/uid"] != "65534\n" || out["out/net"] != "unreachable\n" || out["out/rootfs"] != "readonly\n" ||
		out["out/caps"] != "CapEff:\t0000000000000000\n" || out["out/copy.txt"] != "from the repository\n" || !strings.Contains(res.Log, "build log line") {
		t.Fatalf("sandbox: exit %d %+v log %q", res.ExitCode, out, res.Log)
	}
	if res.Sandbox["network"] != "none" || res.ImageDigest == "" {
		t.Fatalf("result: %+v", res)
	}

	// A build that never ends is killed at its deadline.
	res, err = p.Build(ctx, cn, provider.BuildRequest{Image: "alpine:3.20", Command: []string{"sh", "-c", "while true; do :; done"}, OutputDir: "out", Timeout: 2 * time.Second})
	if err != nil || !res.TimedOut || res.Output != nil {
		t.Fatalf("timeout: %+v %v", res, err)
	}
	// A fork bomb hits the process limit; memory hogs are killed.
	res, err = p.Build(ctx, cn, provider.BuildRequest{Image: "alpine:3.20", Command: []string{"sh", "-c", "for i in $(seq 1 200); do sleep 5 & done; wait"}, OutputDir: "out", Pids: 32, Timeout: 30 * time.Second})
	if err != nil || res.ExitCode == 0 || !strings.Contains(strings.ToLower(res.Log), "resource temporarily unavailable") && !strings.Contains(res.Log, "can't fork") {
		t.Fatalf("pids limit: %+v %v", res, err)
	}
	res, err = p.Build(ctx, cn, provider.BuildRequest{Image: "alpine:3.20", Command: []string{"sh", "-c", "head -c 200000000 /dev/zero | tail -c 200000000 > /dev/null; echo survived"}, OutputDir: "out", MemoryMB: 64, Timeout: time.Minute})
	if err != nil || (!res.OOMKilled && res.ExitCode == 0) {
		t.Fatalf("memory limit: %+v %v", res, err)
	}
	// Links in the source tree and paths that escape it are refused before anything runs.
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = tw.WriteHeader(&tar.Header{Name: "evil", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
	_ = tw.Close()
	if _, err := p.Build(ctx, cn, provider.BuildRequest{Image: "alpine:3.20", Command: []string{"true"}, OutputDir: "out", Source: buf.Bytes()}); err == nil {
		t.Fatal("a symlink in the source was accepted")
	}
	if _, err := p.Build(ctx, cn, provider.BuildRequest{Image: "alpine:3.20", Command: []string{"true"}, OutputDir: "../etc"}); err == nil {
		t.Fatal("an escaping output dir was accepted")
	}
	// Nothing is left behind.
	c, _ := newClient(cn)
	var leftovers []map[string]any
	if _, err := c.Do(ctx, "GET", "/containers/json?all=1&filters="+url.QueryEscape(`{"label":["io.aetherion.build=true"]}`), nil, &leftovers); err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("containers left behind: %d", len(leftovers))
	}
}
