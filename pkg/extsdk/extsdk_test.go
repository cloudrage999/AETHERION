package extsdk

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestServe(t *testing.T) {
	var out, errw bytes.Buffer
	code := Serve(strings.NewReader(`{"trigger":"manual","config":{"n":2},"payload":{"x":1}}`), &out, &errw, func(r *Request) (any, error) {
		return map[string]any{"trigger": r.Trigger, "n": r.Config["n"], "payload": r.Payload}, nil
	})
	if code != 0 || strings.TrimSpace(out.String()) != `{"n":2,"payload":{"x":1},"trigger":"manual"}` {
		t.Fatalf("code %d out %q", code, out.String())
	}
	out.Reset()
	if code := Serve(strings.NewReader(`{}`), &out, &errw, func(*Request) (any, error) { return nil, errors.New("boom") }); code != 1 || !strings.Contains(errw.String(), "boom") {
		t.Fatalf("code %d err %q", code, errw.String())
	}
	if code := Serve(strings.NewReader(`not json`), &out, &errw, nil); code != 2 {
		t.Fatalf("bad input code %d", code)
	}
}
