// Package extsdk is the SDK for AETHERION extensions. An extension is a WebAssembly (WASI
// preview 1) program: build it with GOOS=wasip1 GOARCH=wasm. The platform writes one request
// as JSON to stdin and reads one JSON value from stdout; anything written to stderr is kept
// (capped) as the invocation log. There is no file system or network inside the sandbox.
//
//	func main() {
//		extsdk.Run(func(r *extsdk.Request) (any, error) {
//			return map[string]any{"hello": r.Config["name"]}, nil
//		})
//	}
package extsdk

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
)

// Request is what an extension receives.
type Request struct {
	InvocationID string          `json:"invocation_id"`
	Trigger      string          `json:"trigger"` // manual | event | webhook
	TriggerRef   string          `json:"trigger_ref,omitempty"`
	Extension    Ref             `json:"extension"`
	Config       map[string]any  `json:"config"` // secret fields carry their resolved values
	Payload      json.RawMessage `json:"payload"`
}

// Ref names the running extension.
type Ref struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Event is the payload shape of an event-triggered invocation.
type Event struct {
	Event struct {
		ID            string `json:"id"`
		Type          string `json:"type"`
		OccurredAt    string `json:"occurred_at"`
		CorrelationID string `json:"correlation_id"`
	} `json:"event"`
	Payload json.RawMessage `json:"payload"`
}

// Handler handles one request.
type Handler func(*Request) (any, error)

// Run reads the request, calls h and writes its result. A returned error is written to stderr
// and the program exits with status 1, which marks the invocation failed.
func Run(h Handler) {
	os.Exit(Serve(os.Stdin, os.Stdout, os.Stderr, h))
}

// Serve is Run with explicit streams; it returns the exit status.
func Serve(in io.Reader, out, errw io.Writer, h Handler) int {
	var req Request
	if err := json.NewDecoder(io.LimitReader(in, 4<<20)).Decode(&req); err != nil {
		fmt.Fprintln(errw, "extsdk: bad request:", err)
		return 2
	}
	res, err := h(&req)
	if err != nil {
		fmt.Fprintln(errw, err)
		return 1
	}
	if err := json.NewEncoder(out).Encode(res); err != nil {
		fmt.Fprintln(errw, "extsdk: cannot encode result:", err)
		return 1
	}
	return 0
}

// Logf writes a line to the invocation log (stderr).
func Logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
}
