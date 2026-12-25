package api_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

const uiExtra = `ui:
  pages:
    - id: suggest
      title: Label suggestions
      placement: navigation
      blocks:
        - {type: text, text: "Suggest labels for a payload."}
        - type: form
          submit: Suggest
          fields:
            - {name: team, label: Team, type: select, options: [payments, search], required: true}
            - {name: note, label: Note, type: string, max_length: 20}
            - {name: urgent, label: Urgent, type: boolean}
        - {type: result, view: list, path: labels}
        - {type: link, url: "https://example.com/labeler", label: Documentation}
    - id: deployment-labels
      title: Deployment labels
      placement: entity
      entity_kinds: [k8s.deployment]
      blocks:
        - {type: form, fields: []}
        - {type: result, view: keyvalue}
`

// TestExtensionUI contributes console pages from an extension manifest (CAP-EXT-009): the
// declaration is validated at publish, active installs list their pages, a form submission is
// checked against the declared fields and runs the extension in its sandbox, and an entity
// panel gets the entity's identity.
func TestExtensionUI(t *testing.T) {
	if testing.Short() {
		t.Skip("builds wasm modules")
	}
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	x := o + "/extensions"
	m := func(v any) map[string]any { return v.(map[string]any) }
	list := func(v any) []any { return v.([]any) }
	mod := buildWASM(t, "")
	e.do("POST", x+"/namespaces", tok, map[string]any{"name": "uikit"}, 201)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	key := e.do("POST", x+"/namespaces/uikit/keys", tok, map[string]any{"public_key": base64.StdEncoding.EncodeToString(pub)}, 201)
	p := publisher{priv, key["id"].(string)}

	for _, bad := range []string{
		strings.Replace(uiExtra, "placement: navigation", "placement: header", 1),
		strings.Replace(uiExtra, "https://example.com/labeler", "javascript:alert(1)", 1),
		strings.Replace(uiExtra, "title: Label suggestions", "title: \"<b>x</b>\"", 1),
		strings.Replace(uiExtra, "type: select, options: [payments, search]", "type: select", 1),
		strings.Replace(uiExtra, "{type: text, text: \"Suggest labels for a payload.\"}", "{type: html, text: \"<script>\"}", 1),
		strings.Replace(uiExtra, "view: list, path: labels", "view: table, path: labels", 1),
	} {
		e.publishExt(tok, "acme", p, extManifest("uikit/labeler", "1.0.0", bad), mod, extSBOM, "private", 400)
	}
	e.publishExt(tok, "acme", p, extManifest("uikit/labeler", "1.0.0", uiExtra), mod, extSBOM, "private", 201)
	if ui := list(e.do("GET", x+"/ui", tok, nil, 200)["items"]); len(ui) != 0 {
		t.Fatalf("pages before install: %v", ui)
	}
	inst := e.do("POST", x+"/installs", tok, map[string]any{"package": "uikit/labeler", "constraint": "^1.0.0"}, 201)
	id := inst["id"].(string)
	ui := list(e.do("GET", x+"/ui", tok, nil, 200)["items"])
	if len(ui) != 1 || m(ui[0])["install_id"] != id || len(list(m(ui[0])["pages"])) != 2 {
		t.Fatalf("pages: %v", ui)
	}
	sub := x + "/installs/" + id + "/ui/"
	e.do("POST", sub+"suggest/submit", tok, map[string]any{"form": map[string]any{}}, 400)                                                  // team required
	e.do("POST", sub+"suggest/submit", tok, map[string]any{"form": map[string]any{"team": "ops"}}, 400)                                     // not an option
	e.do("POST", sub+"suggest/submit", tok, map[string]any{"form": map[string]any{"team": "search", "note": strings.Repeat("x", 21)}}, 400) // too long
	e.do("POST", sub+"suggest/submit", tok, map[string]any{"form": map[string]any{"team": "search", "colour": "red"}}, 400)                 // undeclared
	e.do("POST", sub+"nope/submit", tok, map[string]any{"form": map[string]any{}}, 404)
	inv := e.do("POST", sub+"suggest/submit", tok, map[string]any{"form": map[string]any{"team": "search", "urgent": true}}, 202)
	var done map[string]any
	e.drive(func() bool {
		done = e.do("GET", x+"/invocations/"+inv["id"].(string), tok, nil, 200)
		return done["status"] != "queued" && done["status"] != "running"
	})
	out := m(done["output"])
	if done["status"] != "succeeded" || done["trigger"] != "ui" || out["trigger"] != "ui" || fmt.Sprint(out["labels"]) != "[key:form key:page]" {
		t.Fatalf("invocation: %v", done)
	}

	// Entity panel: only for its entity kinds, and only with an entity.
	sim := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated", "discover": true}, 201)["connection"])["id"].(string)
	var ent string
	e.drive(func() bool {
		items := list(e.do("GET", o+"/entities?type=k8s.deployment", tok, nil, 200)["items"])
		if len(items) > 0 {
			ent = m(items[0])["id"].(string)
		}
		return ent != ""
	})
	_ = sim
	e.do("POST", sub+"deployment-labels/submit", tok, map[string]any{"form": map[string]any{}}, 400)
	e.do("POST", sub+"suggest/submit", tok, map[string]any{"form": map[string]any{"team": "search"}, "entity_id": ent}, 400)
	inv = e.do("POST", sub+"deployment-labels/submit", tok, map[string]any{"form": map[string]any{}, "entity_id": ent}, 202)
	e.drive(func() bool {
		done = e.do("GET", x+"/invocations/"+inv["id"].(string), tok, nil, 200)
		return done["status"] != "queued" && done["status"] != "running"
	})
	if done["status"] != "succeeded" || !strings.Contains(fmt.Sprint(m(done["output"])["labels"]), "key:entity") {
		t.Fatalf("entity invocation: %v", done)
	}

	// A disabled install contributes nothing.
	e.do("POST", x+"/installs/"+id+"/disable", tok, map[string]any{"reason": "test"}, 200)
	if ui := list(e.do("GET", x+"/ui", tok, nil, 200)["items"]); len(ui) != 0 {
		t.Fatalf("pages after disable: %v", ui)
	}
	e.do("POST", sub+"suggest/submit", tok, map[string]any{"form": map[string]any{"team": "search"}}, 404)
}
