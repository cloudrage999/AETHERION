// Package sandbox runs untrusted WebAssembly (WASI preview 1) modules for the execution plane.
// A module gets JSON on stdin and writes JSON to stdout. It has no file system, no network, no
// environment variables and no host functions beyond WASI; memory is capped by a page limit,
// run time by a context deadline that closes the module, and stdout and stderr by byte caps.
// Compiled modules are cached by their SHA-256 digest.
package sandbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
	"github.com/tetratelabs/wazero/sys"
)

// Limits bound one run.
type Limits struct {
	MemoryMB  int
	Timeout   time.Duration
	OutputMax int // bytes of stdout
	StderrMax int // bytes of stderr kept (the rest is dropped)
}

// Result is the outcome of a run that exited.
type Result struct {
	Stdout     []byte
	Stderr     []byte
	ExitCode   uint32
	Duration   time.Duration
	StderrCut  bool
	MemoryUsed uint32 // bytes of linear memory at exit
}

// Errors.
var (
	ErrDigest   = errors.New("module digest does not match")
	ErrTimeout  = errors.New("module exceeded its time limit")
	ErrOutput   = errors.New("module output exceeded its limit")
	ErrNotWASM  = errors.New("not a WebAssembly module")
	ErrMemLimit = errors.New("memory_mb must be between 1 and 4096")
)

// Runtime holds one wazero runtime per memory limit (the page limit is a runtime setting) and
// a shared compilation cache.
type Runtime struct {
	mu       sync.Mutex
	cache    wazero.CompilationCache
	runtimes map[int]*rt
	maxCache int
}

type rt struct {
	r        wazero.Runtime
	compiled map[string]wazero.CompiledModule
	order    []string
}

// New creates a runtime. Close releases it.
func New() *Runtime {
	return &Runtime{cache: wazero.NewCompilationCache(), runtimes: map[int]*rt{}, maxCache: 32}
}

// Close releases every runtime and compiled module.
func (s *Runtime) Close(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.runtimes {
		_ = r.r.Close(ctx)
	}
	s.runtimes = map[int]*rt{}
	return s.cache.Close(ctx)
}

func (s *Runtime) runtime(ctx context.Context, memMB int) (*rt, error) {
	if r, ok := s.runtimes[memMB]; ok {
		return r, nil
	}
	cfg := wazero.NewRuntimeConfig().
		WithCloseOnContextDone(true).
		WithMemoryLimitPages(uint32(memMB) * 16). // 64 KiB pages
		WithCompilationCache(s.cache)
	r := wazero.NewRuntimeWithConfig(ctx, cfg)
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, r); err != nil {
		_ = r.Close(ctx)
		return nil, err
	}
	x := &rt{r: r, compiled: map[string]wazero.CompiledModule{}}
	s.runtimes[memMB] = x
	return x, nil
}

func (s *Runtime) compile(ctx context.Context, memMB int, digest string, module []byte) (wazero.Runtime, wazero.CompiledModule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.runtime(ctx, memMB)
	if err != nil {
		return nil, nil, err
	}
	if c, ok := r.compiled[digest]; ok {
		return r.r, c, nil
	}
	c, err := r.r.CompileModule(ctx, module)
	if err != nil {
		return nil, nil, fmt.Errorf("compile: %w", err)
	}
	r.compiled[digest] = c
	r.order = append(r.order, digest)
	if len(r.order) > s.maxCache {
		old := r.order[0]
		r.order = r.order[1:]
		_ = r.compiled[old].Close(ctx)
		delete(r.compiled, old)
	}
	return r.r, c, nil
}

// capWriter keeps at most max bytes and records overflow.
type capWriter struct {
	buf      bytes.Buffer
	max      int
	overflow bool
}

func (w *capWriter) Write(p []byte) (int, error) {
	room := w.max - w.buf.Len()
	if room <= 0 {
		w.overflow = w.overflow || len(p) > 0
		return len(p), nil
	}
	if len(p) > room {
		w.buf.Write(p[:room])
		w.overflow = true
		return len(p), nil
	}
	return w.buf.Write(p)
}

// Digest is the hex SHA-256 of a module.
func Digest(module []byte) string {
	s := sha256.Sum256(module)
	return hex.EncodeToString(s[:])
}

// Run verifies the module against its digest, then runs its _start with stdin. It returns a
// Result when the module exited (with any exit code), or an error when it could not run, ran
// out of time, or wrote more output than allowed.
func (s *Runtime) Run(ctx context.Context, digest string, module, stdin []byte, lim Limits) (*Result, error) {
	if len(module) < 8 || string(module[:4]) != "\x00asm" {
		return nil, ErrNotWASM
	}
	if Digest(module) != digest {
		return nil, ErrDigest
	}
	if lim.MemoryMB < 1 || lim.MemoryMB > 4096 {
		return nil, ErrMemLimit
	}
	if lim.Timeout <= 0 {
		lim.Timeout = 10 * time.Second
	}
	if lim.OutputMax <= 0 {
		lim.OutputMax = 256 << 10
	}
	if lim.StderrMax <= 0 {
		lim.StderrMax = 8 << 10
	}
	r, compiled, err := s.compile(ctx, lim.MemoryMB, digest, module)
	if err != nil {
		return nil, err
	}
	stdout := &capWriter{max: lim.OutputMax}
	stderr := &capWriter{max: lim.StderrMax}
	cfg := wazero.NewModuleConfig().
		WithName(""). // anonymous: instances of the same module may run concurrently
		WithArgs("extension").
		WithStdin(bytes.NewReader(stdin)).
		WithStdout(stdout).
		WithStderr(stderr).
		WithRandSource(rand.Reader).
		WithSysWalltime().
		WithSysNanotime()
	runCtx, cancel := context.WithTimeout(ctx, lim.Timeout)
	defer cancel()
	start := time.Now()
	mod, err := r.InstantiateModule(runCtx, compiled, cfg)
	res := &Result{Duration: time.Since(start)}
	if mod != nil {
		if mem := mod.Memory(); mem != nil {
			res.MemoryUsed = mem.Size()
		}
		_ = mod.Close(ctx)
	}
	res.Stdout, res.Stderr, res.StderrCut = stdout.buf.Bytes(), stderr.buf.Bytes(), stderr.overflow
	if err != nil {
		var exit *sys.ExitError
		if errors.As(err, &exit) {
			switch exit.ExitCode() {
			case sys.ExitCodeDeadlineExceeded, sys.ExitCodeContextCanceled:
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				return res, ErrTimeout
			}
			res.ExitCode = exit.ExitCode()
		} else {
			return res, fmt.Errorf("module trapped: %w", err)
		}
	}
	if stdout.overflow {
		return res, ErrOutput
	}
	return res, nil
}
