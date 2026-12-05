// Command labeler is an example AETHERION extension. It labels the payload it receives: for an
// event it reports the event type and a severity label, for anything else it echoes the keys
// of the payload. Config "prefix" is prepended to every label; config "token" (a secret field)
// is never echoed, only whether it was provided.
//
// Build: GOOS=wasip1 GOARCH=wasm go build -o labeler.wasm ./examples/extensions/labeler
package main

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"

	"github.com/aetherion/aetherion/pkg/extsdk"
)

// broken is set at link time (-ldflags "-X main.broken=yes") to build a failing version for
// canary tests.
var broken string

func main() {
	extsdk.Run(handle)
}

func handle(r *extsdk.Request) (any, error) {
	if broken == "yes" {
		return nil, errors.New("labeler: this build always fails")
	}
	prefix, _ := r.Config["prefix"].(string)
	_, hasToken := r.Config["token"].(string)
	labels := []string{}
	out := map[string]any{"extension": r.Extension.Name + "@" + r.Extension.Version, "trigger": r.Trigger, "token_configured": hasToken}
	if r.Trigger == "event" {
		var ev extsdk.Event
		if err := json.Unmarshal(r.Payload, &ev); err != nil {
			return nil, err
		}
		out["event_type"] = ev.Event.Type
		labels = append(labels, prefix+"event:"+ev.Event.Type)
		if strings.HasPrefix(ev.Event.Type, "incident.") {
			labels = append(labels, prefix+"severity:attention")
		}
	} else {
		var m map[string]any
		if err := json.Unmarshal(r.Payload, &m); err != nil {
			return nil, errors.New("labeler: payload must be a JSON object")
		}
		if spin, _ := m["spin"].(bool); spin {
			for {
				// deliberately never returns, to exercise the sandbox time limit
			}
		}
		if n, _ := m["allocate_mb"].(float64); n > 0 {
			buf := make([]byte, int(n)<<20)
			for i := range buf {
				buf[i] = 1
			}
			out["allocated"] = len(buf)
		}
		for k := range m {
			labels = append(labels, prefix+"key:"+k)
		}
	}
	sort.Strings(labels)
	out["labels"] = labels
	extsdk.Logf("labeled %d item(s)", len(labels))
	return out, nil
}
