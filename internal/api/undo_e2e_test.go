package api_test

import (
	"strings"
	"testing"
)

// TestUndoChange takes changes back: the undo is an ordinary change, newer work is not lost
// silently, and nothing is offered that would not undo anything.
func TestUndoChange(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	operator := addMember(e, tok, "operator@example.test", "operator")
	viewer := addMember(e, tok, "viewer@example.test", "viewer")
	conn := simConnection(e, tok, nil)
	done := func(id string) map[string]any {
		e.waitTerminal(tok, "acme", id)
		return e.do("GET", acme+"/changes/"+id, tok, nil, 200)
	}
	undo := func(id string) string { return acme + "/changes/" + id + "/undo" }

	first := scaleCheckout(e, operator, conn, "development", 5, nil)
	c := done(first)
	before := c["plan"].(map[string]any)["facts"].(map[string]any)["current_replicas"]
	u := e.do("GET", undo(first), viewer, nil, 200)
	if u["available"] != true || u["operation"] != "simulated.scale_deployment" || u["params"].(map[string]any)["replicas"] != before {
		t.Fatalf("undo: %v", u)
	}
	e.do("POST", undo(first), viewer, nil, 403)
	e.do("GET", undo("00000000-0000-0000-0000-000000000001"), operator, nil, 404)

	// The same target was changed again: undoing needs a clear yes.
	second := scaleCheckout(e, operator, conn, "development", 7, nil)
	done(second)
	if u = e.do("GET", undo(first), operator, nil, 200); !strings.Contains(jsonOf(u["later"]), second) {
		t.Fatalf("later: %v", u)
	}
	e.do("POST", undo(first), operator, nil, 409)

	// Undoing the newest one puts back what was there before it.
	back := e.do("POST", undo(second), operator, nil, 201)
	id := back["id"].(string)
	if back["undoes"] != second || back["origin"] != "undo" || back["status"] != "planning" {
		t.Fatalf("undo change: %v", back)
	}
	if c = done(id); c["status"] != "succeeded" || !strings.Contains(planDetail(c), "7 -> 5") {
		t.Fatalf("undone: %v %v", c["status"], c["plan"])
	}
	if u = e.do("GET", undo(second), operator, nil, 200); u["available"] != false || u["change_id"] != id {
		t.Fatalf("already undone: %v", u)
	}
	e.do("POST", undo(second), operator, nil, 409)
	if u = e.do("GET", undo(id), operator, nil, 200); u["available"] != true || u["params"].(map[string]any)["replicas"] != float64(7) {
		t.Fatalf("an undo can be undone: %v", u)
	}
	done(e.do("POST", undo(first), operator, map[string]any{"even_if_changed": true}, 201)["id"].(string))

	// A production undo waits for approval like any production change.
	prod := scaleCheckout(e, operator, conn, "production", 9, nil)
	done(prod)
	if u = e.do("GET", undo(prod), operator, nil, 200); u["available"] != false {
		t.Fatalf("not carried out yet: %v", u)
	}
	e.do("POST", acme+"/changes/"+prod+"/approve", tok, nil, 200)
	e.drive(func() bool { return e.changeStatus(tok, "acme", prod) == "succeeded" })
	id = e.do("POST", undo(prod), operator, nil, 201)["id"].(string)
	if c = done(id); c["status"] != "awaiting_approval" {
		t.Fatalf("production undo: %v", c["status"])
	}
	e.do("POST", acme+"/changes/"+id+"/reject", tok, nil, 200)
	if u = e.do("GET", undo(prod), operator, nil, 200); u["available"] != true {
		t.Fatalf("a rejected undo can be asked for again: %v", u)
	}

	// Nothing was done, so there is nothing to undo.
	noop := scaleCheckout(e, operator, conn, "development", 9, nil)
	done(noop)
	if u = e.do("GET", undo(noop), operator, nil, 200); u["available"] != false {
		t.Fatalf("no-op: %v", u)
	}
}
