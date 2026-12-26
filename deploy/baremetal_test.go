package deploy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestBareMetalProfile checks the host install (CAP-DPL-005, and CAP-DPL-004 for VMs): the
// systemd units pass systemd-analyze and keep their hardening and credentials; install.sh
// refuses a tampered binary, installs a release built from this tree into a scratch root with
// credentials 0600 that a rerun never overwrites; and the installed aetherd starts from the
// unit's own settings (secrets read from credential files) against real PostgreSQL and reports
// ready. systemd itself is not booted here.
func TestBareMetalProfile(t *testing.T) {
	units := map[string]string{}
	for _, u := range []string{"aetherd.service", "aeth-worker@.service"} {
		b, err := os.ReadFile("baremetal/" + u)
		if err != nil {
			t.Fatal(err)
		}
		units[u] = string(b)
		for _, d := range []string{"NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "CapabilityBoundingSet=\n", "LoadCredential=worker-token:", "UMask=0077"} {
			if !strings.Contains(units[u], d) {
				t.Errorf("%s lacks %q", u, strings.TrimSpace(d))
			}
		}
		for _, l := range strings.Split(units[u], "\n") {
			if strings.HasPrefix(l, "Environment=") && (strings.Contains(l, "TOKEN=") || strings.Contains(l, "KEY=") || strings.Contains(l, "URL=postgres")) {
				t.Errorf("%s puts a secret in the environment: %s", u, l)
			}
		}
	}
	if _, err := exec.LookPath("systemd-analyze"); err == nil {
		dir := t.TempDir()
		os.WriteFile(dir+"/aetherd.service", []byte(units["aetherd.service"]), 0o644)
		os.WriteFile(dir+"/aeth-worker@1.service", []byte(units["aeth-worker@.service"]), 0o644)
		out, _ := exec.Command("systemd-analyze", "verify", "--man=no", dir+"/aetherd.service", dir+"/aeth-worker@1.service").CombinedOutput()
		for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			// Only findings about our units count: verify also loads the host's own units, and
			// the CI runner's (xfs_scrub, walinuxagent) draw warnings of their own. The binaries
			// are not on this host's path, so "is not executable" is expected.
			if l != "" && strings.Contains(l, dir) && !strings.Contains(l, "is not executable") {
				t.Errorf("systemd-analyze: %s", l)
			}
		}
	} else {
		t.Log("systemd-analyze not installed: unit syntax not verified")
	}

	// A release from this tree, as the release workflow lays it out.
	if runtime.GOOS != "linux" {
		t.Skip("the installer targets Linux")
	}
	arch := map[string]string{"amd64": "amd64", "arm64": "arm64"}[runtime.GOARCH]
	dist := t.TempDir()
	for bin, pkg := range map[string]string{"aetherd": "../cmd/aetherd", "aeth-worker": "../cmd/aeth-worker"} {
		cmd := exec.Command("go", "build", "-o", filepath.Join(dist, bin+"-linux-"+arch), pkg)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", bin, err, out)
		}
	}
	var web bytes.Buffer
	gz := gzip.NewWriter(&web)
	tw := tar.NewWriter(gz)
	page := []byte("<!doctype html><title>AETHERION</title>")
	tw.WriteHeader(&tar.Header{Name: "./index.html", Mode: 0o644, Size: int64(len(page))})
	tw.Write(page)
	tw.Close()
	gz.Close()
	os.WriteFile(filepath.Join(dist, "aetherion-web.tar.gz"), web.Bytes(), 0o644)
	sums := func() {
		var b strings.Builder
		ents, _ := os.ReadDir(dist)
		for _, e := range ents {
			if e.Name() == "SHA256SUMS" {
				continue
			}
			data, _ := os.ReadFile(filepath.Join(dist, e.Name()))
			h := sha256.Sum256(data)
			fmt.Fprintf(&b, "%s  %s\n", hex.EncodeToString(h[:]), e.Name())
		}
		os.WriteFile(filepath.Join(dist, "SHA256SUMS"), []byte(b.String()), 0o644)
	}
	sums()
	install := func(root string) (string, error) {
		out, err := exec.Command("bash", "baremetal/install.sh", "--dist", dist, "--role", "all", "--workers", "2", "--root", root).CombinedOutput()
		return string(out), err
	}

	// A binary changed after the checksums were made is refused before anything is installed.
	good, _ := os.ReadFile(filepath.Join(dist, "aeth-worker-linux-"+arch))
	os.WriteFile(filepath.Join(dist, "aeth-worker-linux-"+arch), append(append([]byte{}, good...), 0), 0o755)
	tampered := t.TempDir()
	if out, err := install(tampered); err == nil || !strings.Contains(out, "checksum mismatch") {
		t.Fatalf("tampered binary accepted: %v\n%s", err, out)
	}
	if _, err := os.Stat(tampered + "/usr/local/bin"); err == nil {
		t.Fatal("files were installed before verification")
	}
	os.WriteFile(filepath.Join(dist, "aeth-worker-linux-"+arch), good, 0o755)

	root := t.TempDir()
	if out, err := install(root); err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	for _, f := range []string{"usr/local/bin/aetherd", "usr/local/bin/aeth-worker", "usr/local/share/aetherion/web/index.html",
		"etc/systemd/system/aetherd.service", "etc/systemd/system/aeth-worker@.service", "etc/aetherion/aetherd.env", "etc/aetherion/worker.env"} {
		if _, err := os.Stat(filepath.Join(root, f)); err != nil {
			t.Fatalf("missing %s", f)
		}
	}
	creds := filepath.Join(root, "etc/aetherion/credentials")
	before := map[string]string{}
	for _, c := range []string{"master-key", "worker-token", "bootstrap-admin-password"} {
		st, err := os.Stat(filepath.Join(creds, c))
		if err != nil || st.Mode().Perm() != 0o600 || st.Size() < 16 {
			t.Fatalf("credential %s: %v %v", c, st, err)
		}
		b, _ := os.ReadFile(filepath.Join(creds, c))
		before[c] = string(b)
	}
	if st, _ := os.Stat(creds); st.Mode().Perm() != 0o700 {
		t.Fatalf("credentials directory mode %v", st.Mode().Perm())
	}
	if out, err := install(root); err != nil || strings.Contains(out, "created") {
		t.Fatalf("rerun: %v\n%s", err, out)
	}
	for c, v := range before {
		if b, _ := os.ReadFile(filepath.Join(creds, c)); string(b) != v {
			t.Fatalf("rerun overwrote %s", c)
		}
	}

	// Start the installed aetherd the way the unit does: settings from aetherd.env, secrets
	// from credential files through *_FILE.
	dsn := os.Getenv("AETHER_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("AETHER_TEST_DATABASE_URL not set: the installed aetherd is not started")
	}
	os.WriteFile(filepath.Join(creds, "database-url"), []byte(dsn+"\n"), 0o600)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + root}
	envFile, _ := os.ReadFile(filepath.Join(root, "etc/aetherion/aetherd.env"))
	for _, l := range strings.Split(string(envFile), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") && !strings.HasPrefix(l, "AETHER_LISTEN=") && !strings.HasPrefix(l, "AETHER_PUBLIC_URL=") {
			env = append(env, l)
		}
	}
	for _, l := range strings.Split(units["aetherd.service"], "\n") {
		if v, ok := strings.CutPrefix(l, "Environment="); ok {
			v = strings.ReplaceAll(v, "%d", creds)
			v = strings.ReplaceAll(v, "/var/lib/aetherion", filepath.Join(root, "var/lib/aetherion"))
			v = strings.ReplaceAll(v, "/usr/local/share", filepath.Join(root, "usr/local/share"))
			env = append(env, v)
		}
	}
	env = append(env, "AETHER_LISTEN="+addr, "AETHER_BACKUP_TICK_SECONDS=0", "AETHER_OPS_TICK_SECONDS=0")
	os.MkdirAll(filepath.Join(root, "var/lib/aetherion/blobs"), 0o700)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(root, "usr/local/bin/aetherd"))
	cmd.Env = env
	logs := &lockedBuffer{}
	cmd.Stdout, cmd.Stderr = logs, logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := false
	defer func() {
		if !stopped {
			cancel()
			cmd.Wait()
		}
	}()
	deadline := time.Now().Add(60 * time.Second)
	for {
		resp, err := http.Get("http://" + addr + "/readyz")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("installed aetherd not ready: %v\n%s", err, logs.String())
		}
		time.Sleep(300 * time.Millisecond)
	}
	// Stop it first, so the check covers everything it wrote, shutdown included.
	cancel()
	cmd.Wait()
	stopped = true
	if strings.Contains(logs.String(), before["master-key"]) || strings.Contains(logs.String(), before["bootstrap-admin-password"]) {
		t.Fatal("a credential appeared in the logs")
	}
}

// lockedBuffer collects a child process's output while the test reads it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
