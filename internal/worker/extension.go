package worker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/sandbox"
	"github.com/aetherion/aetherion/pkg/provider"
)

var (
	sandboxOnce sync.Once
	sandboxRT   *sandbox.Runtime
)

func wasm() *sandbox.Runtime {
	sandboxOnce.Do(func() { sandboxRT = sandbox.New() })
	return sandboxRT
}

// extensionModule fetches the module and the brokered secret configuration of the job.
func (w *Worker) extensionModule(ctx context.Context, jobID string) ([]byte, map[string]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(w.Cfg.ControlPlane, "/")+"/worker/v1/jobs/"+jobID+"/extension", bytes.NewReader([]byte("{}")))
	if err != nil {
		return nil, nil, err
	}
	if w.Cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+w.Cfg.Token)
	}
	req.Header.Set("X-Aether-Worker-ID", w.Cfg.ID)
	req.Header.Set("Content-Type", "application/json")
	resp, err := w.HTTP.Do(req)
	if err != nil {
		return nil, nil, provider.Transient("extension module", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 24<<20))
	if resp.StatusCode >= 300 {
		ae := &apiError{resp.StatusCode, string(data)}
		if resp.StatusCode >= 500 || resp.StatusCode == 429 {
			return nil, nil, provider.Transient("extension module", ae)
		}
		return nil, nil, provider.Permanent("extension module refused", ae)
	}
	var body struct {
		Module  string            `json:"module"`
		Secrets map[string]string `json:"secrets"`
	}
	if err := json.Unmarshal(data, &body); err != nil {
		return nil, nil, provider.Permanent("extension module response", err)
	}
	mod, err := base64.StdEncoding.DecodeString(body.Module)
	if err != nil {
		return nil, nil, provider.Permanent("extension module encoding", err)
	}
	return mod, body.Secrets, nil
}

// redact replaces every secret value in s.
func redact(s string, secrets map[string]string) string {
	for _, v := range secrets {
		if len(v) >= 4 {
			s = strings.ReplaceAll(s, v, "[redacted]")
		}
	}
	return s
}

// runExtension runs an extension invocation in the WebAssembly sandbox. The module is checked
// against the digest the control plane recorded; secret values reach the module only through
// stdin and are redacted from anything it returns.
func (w *Worker) runExtension(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.ExtensionInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return nil, provider.Permanent("bad input", err)
	}
	mod, secrets, err := w.extensionModule(ctx, job.ID)
	if err != nil {
		return nil, err
	}
	cfg := map[string]any{}
	for k, v := range in.Config {
		cfg[k] = v
	}
	for k, v := range secrets {
		cfg[k] = v
	}
	payload := in.Payload
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	}
	stdin, _ := json.Marshal(map[string]any{"invocation_id": in.InvocationID, "trigger": in.Trigger, "trigger_ref": in.TriggerRef,
		"extension": map[string]string{"name": in.Package, "version": in.Version}, "config": cfg, "payload": payload})
	res, err := wasm().Run(ctx, in.ModuleSHA256, mod, stdin, sandbox.Limits{MemoryMB: in.MemoryMB, Timeout: time.Duration(in.TimeoutSeconds) * time.Second,
		OutputMax: in.OutputKB << 10, StderrMax: 8 << 10})
	stderr := ""
	if res != nil {
		stderr = redact(string(res.Stderr), secrets)
	}
	switch {
	case errors.Is(err, sandbox.ErrDigest):
		return nil, provider.Permanent("module digest does not match the published version; refusing to run", err)
	case errors.Is(err, sandbox.ErrTimeout):
		return nil, provider.Permanent("extension exceeded its time limit of "+time.Duration(in.TimeoutSeconds*int(time.Second)).String(), err)
	case errors.Is(err, sandbox.ErrOutput):
		return nil, provider.Permanent("extension output exceeded its limit", err)
	case err != nil:
		if ctx.Err() != nil {
			return nil, provider.Transient("extension run interrupted", err)
		}
		return nil, provider.Permanent("extension could not run: "+redact(err.Error(), secrets)+tail(stderr), err)
	}
	if res.ExitCode != 0 {
		return nil, provider.Permanent("extension exited with status "+itoa(int(res.ExitCode))+tail(stderr), nil)
	}
	out := bytes.TrimSpace([]byte(redact(string(res.Stdout), secrets)))
	if len(out) == 0 {
		out = []byte("null")
	}
	if !json.Valid(out) {
		return nil, provider.Permanent("extension output is not JSON"+tail(stderr), nil)
	}
	return jobs.ExtensionResult{Output: out, Stderr: stderr, DurationMS: float64(res.Duration.Microseconds()) / 1000, ExitCode: res.ExitCode}, nil
}

func tail(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if len(s) > 500 {
		s = s[len(s)-500:]
	}
	return ": " + s
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
