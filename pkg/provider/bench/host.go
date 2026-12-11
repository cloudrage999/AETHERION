package bench

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
)

// HostWorkload is a benchmark of the worker machine itself: no connection, no target.
type HostWorkload struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Description string `json:"description"`
}

// HostWorkloads lists the worker-host benchmarks.
var HostWorkloads = []HostWorkload{
	{Name: "cpu_sha256", Kind: "cpu", Description: "SHA-256 over a 1 MiB buffer per operation; reports MB/s hashed across all workers."},
	{Name: "memory_copy", Kind: "memory", Description: "Copies a 16 MiB buffer per operation (one buffer pair per concurrent worker); reports MB/s copied."},
	{Name: "disk_fsync", Kind: "storage", Description: "Writes 4 KiB and fsyncs it per operation in a scratch directory that is removed afterwards: durable-write latency."},
	{Name: "disk_write", Kind: "storage", Description: "Writes 1 MiB and fsyncs per operation, rewriting a 64 MiB file per worker in a scratch directory; reports MB/s."},
}

// RunHost runs a worker-host workload. dir is the scratch parent ("" for the OS default).
func RunHost(ctx context.Context, req Request, dir string) (*Result, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	var op Op
	var opBytes float64
	var cleanup func()
	switch req.Workload {
	case "cpu_sha256":
		buf := make([]byte, 1<<20)
		_, _ = rand.Read(buf)
		opBytes = float64(len(buf))
		op = func(context.Context) error {
			sha256.Sum256(buf)
			return nil
		}
	case "memory_copy":
		const size = 16 << 20
		pool := make(chan [2][]byte, req.Concurrency)
		for i := 0; i < req.Concurrency; i++ {
			pool <- [2][]byte{make([]byte, size), make([]byte, size)}
		}
		opBytes = size
		op = func(context.Context) error {
			b := <-pool
			copy(b[1], b[0])
			pool <- b
			return nil
		}
	case "disk_fsync", "disk_write":
		tmp, err := os.MkdirTemp(dir, "aetherion-bench-")
		if err != nil {
			return nil, fmt.Errorf("scratch directory: %w", err)
		}
		cleanup = func() { _ = os.RemoveAll(tmp) }
		block := 4 << 10
		span := int64(block)
		if req.Workload == "disk_write" {
			block, span = 1<<20, 64<<20
		}
		buf := make([]byte, block)
		_, _ = rand.Read(buf)
		opBytes = float64(block)
		files := make(chan *slot, req.Concurrency)
		for i := 0; i < req.Concurrency; i++ {
			f, err := os.OpenFile(filepath.Join(tmp, fmt.Sprintf("w%d", i)), os.O_CREATE|os.O_RDWR, 0o600)
			if err != nil {
				cleanup()
				return nil, err
			}
			files <- &slot{f: f}
		}
		prev := cleanup
		cleanup = func() {
			for i := 0; i < req.Concurrency; i++ {
				s := <-files
				s.f.Close()
			}
			prev()
		}
		op = func(context.Context) error {
			s := <-files
			defer func() { files <- s }()
			if _, err := s.f.WriteAt(buf, s.off); err != nil {
				return err
			}
			s.off = (s.off + int64(block)) % span
			return s.f.Sync()
		}
	default:
		return nil, fmt.Errorf("unknown host workload %q", req.Workload)
	}
	if cleanup != nil {
		defer cleanup()
	}
	h := HostInfo()
	res, err := Run(ctx, req, "worker host "+h.Hostname, h.Kernel, op)
	if err != nil {
		return nil, err
	}
	res.Metrics = map[string]float64{"mb_per_s": round(res.Throughput * opBytes / (1 << 20))}
	if req.Workload == "disk_fsync" || req.Workload == "disk_write" {
		res.Notes = append(res.Notes, "measured on the worker's scratch filesystem; container overlay and host caches affect it")
	}
	return res, nil
}

type slot struct {
	f   *os.File
	off int64
}
