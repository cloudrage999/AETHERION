package docker

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/dockerapi"
)

// Sandbox limits for Build (CAP-EXT-006, CAP-DEL-016).
const (
	maxSourceBytes = 512 << 20
	maxLogBytes    = 256 << 10
	sandboxUser    = 65534
)

func clampBuild(r *provider.BuildRequest) error {
	if !imageRe.MatchString(r.Image) {
		return provider.Business("invalid image %q", r.Image)
	}
	if len(r.Command) == 0 || len(r.Command) > 64 {
		return provider.Business("command must have 1-64 arguments")
	}
	for _, a := range r.Command {
		if len(a) > 4096 || strings.ContainsRune(a, 0) {
			return provider.Business("command arguments are at most 4096 bytes and have no NUL")
		}
	}
	for k, v := range r.Env {
		if !envRe.MatchString(k) || len(v) > 4096 {
			return provider.Business("invalid environment variable %q", k)
		}
	}
	out := path.Clean(r.OutputDir)
	if r.OutputDir == "" || path.IsAbs(out) || out == "." || out == "src" || out == "tmp" || strings.HasPrefix(out, "..") || strings.HasPrefix(out, "src/") || strings.HasPrefix(out, "tmp/") {
		return provider.Business("output_dir must be a relative directory under /work other than src and tmp")
	}
	r.OutputDir = out
	if len(r.Source) > maxSourceBytes {
		return provider.Business("source is larger than %d bytes", maxSourceBytes)
	}
	clamp := func(v, lo, hi, def float64) float64 {
		switch {
		case v == 0:
			return def
		case v < lo:
			return lo
		case v > hi:
			return hi
		}
		return v
	}
	r.Timeout = time.Duration(clamp(float64(r.Timeout), float64(time.Second), float64(2*time.Hour), float64(10*time.Minute)))
	r.MemoryMB = int(clamp(float64(r.MemoryMB), 64, 16384, 1024))
	r.CPUs = clamp(r.CPUs, 0.1, 16, 2)
	r.Pids = int(clamp(float64(r.Pids), 16, 4096, 512))
	r.MaxOutput = int64(clamp(float64(r.MaxOutput), 1<<20, 2<<30, 256<<20))
	return nil
}

// workspaceTar wraps the source tree as /work/src and adds the empty output directory and a
// scratch directory /work/tmp (on the volume, so compilers can run what they build there; /tmp
// is a noexec tmpfs), every entry owned by the sandbox user. Links and special files in the source are refused.
func workspaceTar(src []byte, outDir string) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	now := time.Now()
	dir := func(name string) error {
		return tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: name + "/", Mode: 0o755, Uid: sandboxUser, Gid: sandboxUser, ModTime: now})
	}
	if err := dir("src"); err != nil {
		return nil, err
	}
	if err := dir("tmp"); err != nil {
		return nil, err
	}
	parts := strings.Split(outDir, "/")
	for i := range parts {
		if err := dir(strings.Join(parts[:i+1], "/")); err != nil {
			return nil, err
		}
	}
	if len(src) > 0 {
		tr := tar.NewReader(bytes.NewReader(src))
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, provider.Business("source is not a tar archive: %v", err)
			}
			name := path.Clean(strings.TrimPrefix(h.Name, "./"))
			if name == "." || path.IsAbs(name) || strings.HasPrefix(name, "..") {
				return nil, provider.Business("source entry %q escapes the tree", h.Name)
			}
			nh := &tar.Header{Name: "src/" + name, Uid: sandboxUser, Gid: sandboxUser, ModTime: h.ModTime}
			switch h.Typeflag {
			case tar.TypeDir:
				nh.Typeflag, nh.Mode, nh.Name = tar.TypeDir, 0o755, nh.Name+"/"
			case tar.TypeReg:
				nh.Typeflag, nh.Mode, nh.Size = tar.TypeReg, 0o644, h.Size
				if h.Mode&0o111 != 0 {
					nh.Mode = 0o755
				}
			default:
				return nil, provider.Business("source entry %q is not a regular file or directory", h.Name)
			}
			if err := tw.WriteHeader(nh); err != nil {
				return nil, err
			}
			if nh.Typeflag == tar.TypeReg {
				if _, err := io.CopyN(tw, tr, h.Size); err != nil {
					return nil, err
				}
			}
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// demux reads Docker's multiplexed log stream (non-TTY containers).
func demux(b []byte) string {
	var out strings.Builder
	for len(b) >= 8 {
		n := int(binary.BigEndian.Uint32(b[4:8]))
		b = b[8:]
		if n > len(b) {
			n = len(b)
		}
		out.Write(b[:n])
		b = b[n:]
	}
	return out.String()
}

// Build runs one command over the source tree in a locked-down container: no network, the
// nobody user, a read-only root filesystem, all capabilities dropped, no privilege escalation,
// memory (without swap), CPU and process limits, and a deadline after which it is killed.
// The tree lives in a fresh volume that is removed afterwards with the container.
func (p *Provider) Build(ctx context.Context, cn provider.Connection, req provider.BuildRequest) (*provider.BuildResult, error) {
	if err := clampBuild(&req); err != nil {
		return nil, err
	}
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	ws, err := workspaceTar(req.Source, req.OutputDir)
	if err != nil {
		return nil, err
	}
	if err := c.image(ctx, req.Image); err != nil {
		return nil, err
	}
	var img struct {
		ID          string   `json:"Id"`
		RepoDigests []string `json:"RepoDigests"`
	}
	if _, err := c.Do(ctx, "GET", "/images/"+url.PathEscape(req.Image)+"/json", nil, &img); err != nil {
		return nil, err
	}
	res := &provider.BuildResult{ImageDigest: img.ID}
	if len(img.RepoDigests) > 0 {
		res.ImageDigest = img.RepoDigests[0]
	}
	rnd := make([]byte, 8)
	_, _ = rand.Read(rnd)
	name := "aeth-build-" + hex.EncodeToString(rnd)
	cleanup := context.WithoutCancel(ctx)
	if _, err := c.Do(ctx, "POST", "/volumes/create", map[string]any{"Name": name, "Labels": map[string]string{ManagedLabel: "true", "io.aetherion.build": "true"}}, nil); err != nil {
		return nil, err
	}
	defer func() { _, _ = c.Do(cleanup, "DELETE", "/volumes/"+name+"?force=true", nil, nil) }()
	env := []string{"HOME=/tmp", "TMPDIR=/tmp"}
	for k, v := range req.Env {
		env = append(env, k+"="+v)
	}
	mem := int64(req.MemoryMB) << 20
	host := map[string]any{"NetworkMode": "none", "ReadonlyRootfs": true, "CapDrop": []string{"ALL"}, "SecurityOpt": []string{"no-new-privileges"},
		"Memory": mem, "MemorySwap": mem, "NanoCpus": int64(req.CPUs * 1e9), "PidsLimit": req.Pids, "Privileged": false,
		"Mounts":  []map[string]any{{"Type": "volume", "Source": name, "Target": "/work"}},
		"Tmpfs":   map[string]string{"/tmp": "rw,nosuid,nodev,size=256m"},
		"Ulimits": []map[string]any{{"Name": "nofile", "Soft": 4096, "Hard": 4096}, {"Name": "core", "Soft": 0, "Hard": 0}}}
	body := map[string]any{"Image": req.Image, "Cmd": req.Command, "Env": env, "User": fmt.Sprintf("%d:%d", sandboxUser, sandboxUser), "WorkingDir": "/work/src",
		"NetworkDisabled": true, "Labels": map[string]string{ManagedLabel: "true", "io.aetherion.build": "true"}, "HostConfig": host}
	var created struct {
		ID string `json:"Id"`
	}
	if _, err := c.Do(ctx, "POST", "/containers/create?name="+name, body, &created); err != nil {
		return nil, err
	}
	defer func() { _, _ = c.Do(cleanup, "DELETE", "/containers/"+created.ID+"?force=true&v=true", nil, nil) }()
	if _, _, err := c.Raw(ctx, "PUT", "/containers/"+created.ID+"/archive?path=/work", "application/x-tar", bytes.NewReader(ws), 1<<20); err != nil {
		return nil, err
	}
	start := time.Now()
	if _, err := c.Do(ctx, "POST", "/containers/"+created.ID+"/start", nil, nil); err != nil {
		return nil, err
	}
	wctx, cancel := context.WithTimeout(ctx, req.Timeout)
	_, _, werr := c.Raw(wctx, "POST", "/containers/"+created.ID+"/wait", "", nil, 4096)
	cancel()
	if werr != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !errors.Is(werr, context.DeadlineExceeded) {
			return nil, werr
		}
		res.TimedOut = true
		_, _ = c.Do(cleanup, "POST", "/containers/"+created.ID+"/kill", nil, nil)
		_, _, _ = c.Raw(cleanup, "POST", "/containers/"+created.ID+"/wait", "", nil, 4096)
	}
	res.DurationMS = time.Since(start).Milliseconds()
	var st struct {
		State struct {
			ExitCode  int  `json:"ExitCode"`
			OOMKilled bool `json:"OOMKilled"`
		} `json:"State"`
	}
	if _, err := c.Do(ctx, "GET", "/containers/"+created.ID+"/json", nil, &st); err != nil {
		return nil, err
	}
	res.ExitCode, res.OOMKilled = st.State.ExitCode, st.State.OOMKilled
	if _, b, err := c.Raw(ctx, "GET", "/containers/"+created.ID+"/logs?stdout=1&stderr=1&tail=5000", "", nil, 4*maxLogBytes); err == nil || dockerapi.IsTooLarge(err) {
		res.Log = demux(b)
		if len(res.Log) > maxLogBytes {
			res.Log, res.LogTruncate = "[earlier output truncated]\n"+res.Log[len(res.Log)-maxLogBytes:], true
		}
	}
	if !res.TimedOut {
		_, out, err := c.Raw(ctx, "GET", "/containers/"+created.ID+"/archive?path="+url.QueryEscape("/work/"+req.OutputDir), "", nil, req.MaxOutput)
		switch {
		case dockerapi.IsTooLarge(err):
			return nil, provider.Business("build output is larger than %d bytes", req.MaxOutput)
		case err != nil:
			return nil, err
		}
		res.Output = out
	}
	res.Sandbox = map[string]any{"network": "none", "user": sandboxUser, "read_only_rootfs": true, "cap_drop": "ALL", "no_new_privileges": true,
		"memory_mb": req.MemoryMB, "swap": false, "cpus": req.CPUs, "pids": req.Pids, "timeout_s": int(req.Timeout.Seconds()), "tmpfs_mb": 256}
	return res, nil
}
