package opentofu

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

func TestModuleChecks(t *testing.T) {
	bad := map[string]string{
		"local-exec": `resource "terraform_data" "x" {
  provisioner "local-exec" { command = "id" }
}`,
		"external": `data "external" "x" { program = ["sh"] }`,
	}
	for name, src := range bad {
		if _, err := parseModule(provider.ChangeRequest{Params: map[string]any{"files": map[string]any{"main.tf": src}}}); err == nil {
			t.Errorf("%s must be refused", name)
		}
	}
	if _, err := parseModule(provider.ChangeRequest{Params: map[string]any{"files": map[string]any{"../x.tf": "x"}}}); err == nil {
		t.Error("file names with paths must be refused")
	}
	a, _ := parseModule(provider.ChangeRequest{Operation: "opentofu.apply", Params: map[string]any{"files": map[string]any{"main.tf": "a"}, "variables": map[string]any{"n": 1}}})
	b, _ := parseModule(provider.ChangeRequest{Operation: "opentofu.apply", Params: map[string]any{"files": map[string]any{"main.tf": "a"}, "variables": map[string]any{"n": 2}}})
	if a.hash == b.hash {
		t.Error("variables are part of the module hash")
	}
	lock := "# generated\nprovider \"registry.opentofu.org/hashicorp/null\" {\n  version = \"3.2.3\"\n}\n"
	if m := lockRe.FindAllStringSubmatch(lock, -1); len(m) != 1 || m[0][1] != "registry.opentofu.org/hashicorp/null" {
		t.Errorf("lock file providers: %v", m)
	}
	if _, err := parseConfig(map[string]any{"workspace": "Prod!"}); err == nil {
		t.Error("invalid workspace names must be refused")
	}
}

const mainTF = `variable "size" { type = number }
resource "terraform_data" "cluster" {
  input = { name = "shop", size = var.size }
}
resource "terraform_data" "dns" {
  triggers_replace = [terraform_data.cluster.output.name]
}
output "size" { value = terraform_data.cluster.output.size }
`

func TestApplyWithRealTofu(t *testing.T) {
	p := New()
	if _, err := exec.LookPath(p.Binary); err != nil {
		t.Skip("tofu is not installed (set AETHER_TOFU_BIN)")
	}
	p.Root = t.TempDir()
	conn := provider.Connection{ID: "c1", Config: map[string]any{"workspace": "shop"}, Secret: `{"TF_VAR_unused":"s3cr3t-value"}`}
	ctx := context.Background()
	if err := p.Health(ctx, conn); err != nil {
		t.Fatal(err)
	}
	req := func(size int, origin string) provider.ChangeRequest {
		return provider.ChangeRequest{Operation: "opentofu.apply", Params: map[string]any{"files": map[string]any{"main.tf": mainTF},
			"variables": map[string]any{"size": size}, "origin": origin}}
	}
	run := func(r provider.ChangeRequest, want string) *provider.Plan {
		t.Helper()
		pl, err := p.Plan(ctx, conn, r)
		if err != nil {
			t.Fatalf("plan: %v", err)
		}
		if _, err := p.Apply(ctx, conn, r); err != nil {
			t.Fatalf("apply: %v", err)
		}
		vr, err := p.Verify(ctx, conn, r)
		if err != nil || vr.Outcome != want {
			t.Fatalf("verify: %+v %v", vr, err)
		}
		return pl
	}
	pl := run(req(3, ""), provider.Verified)
	if s := pl.Facts["summary"].(map[string]int); s["create"] != 2 {
		t.Fatalf("first plan creates two resources: %+v", pl.Changes)
	}
	// Same module again: an exact noop.
	if pl, err := p.Plan(ctx, conn, req(3, "")); err != nil || !pl.Noop {
		t.Fatalf("noop plan: %+v %v", pl, err)
	}
	// Change an input: the cluster is replaced (terraform_data input changes force replacement).
	pl = run(req(5, ""), provider.Verified)
	if s := pl.Facts["summary"].(map[string]int); s["replace"] != 1 {
		t.Fatalf("size change: %+v", pl.Changes)
	}
	// Untrusted pull requests are planned but never applied.
	pr := req(7, "untrusted_pull_request")
	if pl, err := p.Plan(ctx, conn, pr); err != nil || len(pl.Warnings) == 0 {
		t.Fatalf("untrusted plan: %+v %v", pl, err)
	}
	if _, err := p.Apply(ctx, conn, pr); err == nil || !strings.Contains(err.Error(), "untrusted") {
		t.Fatalf("untrusted apply must be refused: %v", err)
	}
	// Discovery reads the state.
	obs, err := p.Discover(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	if len(obs.Entities) != 3 {
		t.Fatalf("workspace and two resources: %+v", obs.Entities)
	}
	// Providers outside the allowlist are refused at plan time.
	other := provider.ChangeRequest{Operation: "opentofu.apply", Params: map[string]any{"files": map[string]any{"main.tf": mainTF + `
terraform {
  required_providers {
    null = { source = "hashicorp/null" }
  }
}
resource "null_resource" "x" {}
`}, "variables": map[string]any{"size": 5}}}
	if _, err := p.Plan(ctx, conn, other); err == nil {
		t.Fatal("a provider outside the allowlist must be refused (or fail to install)")
	}
	// Destroy: the state ends empty.
	d := req(5, "")
	d.Operation = "opentofu.destroy"
	pl = run(d, provider.Verified)
	if s := pl.Facts["summary"].(map[string]int); s["delete"] != 2 {
		t.Fatalf("destroy plan: %+v", pl.Changes)
	}
	if b, _ := os.ReadFile(p.Root + "/c1/shop/terraform.tfstate"); strings.Contains(string(b), "s3cr3t-value") {
		t.Fatal("secret leaked into state")
	}
}

const randomTF = `terraform {
  required_providers {
    random = { source = "hashicorp/random", version = "3.7.2" }
  }
}
variable "length" { type = number }
resource "random_pet" "name" { length = var.length }
resource "random_integer" "port" {
  min = 20000
  max = 29999
  keepers = { pet = random_pet.name.id }
}
output "pet" { value = random_pet.name.id }
`

// TestThirdPartyProviderFromMirror runs a real third-party provider (hashicorp/random) from
// a filesystem mirror built by scripts/tofu-provider-mirror.sh, with nothing downloaded at
// plan time, and checks the allowlist against the mirror (CAP-INT-015).
func TestThirdPartyProviderFromMirror(t *testing.T) {
	p := New()
	if _, err := exec.LookPath(p.Binary); err != nil {
		t.Skip("tofu is not installed (set AETHER_TOFU_BIN)")
	}
	mirror := os.Getenv("AETHER_TEST_TOFU_MIRROR")
	if mirror == "" {
		t.Skip("AETHER_TEST_TOFU_MIRROR not set (scripts/tofu-provider-mirror.sh DIR random 3.7.2)")
	}
	p.Root = t.TempDir()
	ctx := context.Background()
	req := func(n int) provider.ChangeRequest {
		return provider.ChangeRequest{Operation: "opentofu.apply", Params: map[string]any{"files": map[string]any{"main.tf": randomTF}, "variables": map[string]any{"length": n}}}
	}
	// Not on the allowlist: refused even though the mirror has it.
	denied := provider.Connection{ID: "c2", Config: map[string]any{"workspace": "pets", "plugin_dir": mirror}}
	if _, err := p.Plan(ctx, denied, req(2)); err == nil || !strings.Contains(err.Error(), "allowed_providers") {
		t.Fatalf("a provider outside the allowlist must be refused: %v", err)
	}
	conn := provider.Connection{ID: "c3", Config: map[string]any{"workspace": "pets", "plugin_dir": mirror,
		"allowed_providers": []any{"registry.opentofu.org/hashicorp/random"}}}
	pl, err := p.Plan(ctx, conn, req(2))
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if s := pl.Facts["summary"].(map[string]int); s["create"] != 2 {
		t.Fatalf("plan: %+v", pl.Changes)
	}
	if _, err := p.Apply(ctx, conn, req(2)); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if vr, err := p.Verify(ctx, conn, req(2)); err != nil || vr.Outcome != provider.Verified {
		t.Fatalf("verify: %+v %v", vr, err)
	}
	obs, err := p.Discover(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	var types []string
	for _, e := range obs.Entities {
		types = append(types, e.Type+":"+e.Name)
	}
	if !strings.Contains(strings.Join(types, " "), "random_pet") {
		t.Fatalf("discovered: %v", types)
	}
	// Changing the input replaces the pet and, through its keeper, the port.
	pl, err = p.Plan(ctx, conn, req(3))
	if err != nil {
		t.Fatal(err)
	}
	if s := pl.Facts["summary"].(map[string]int); s["replace"] != 2 {
		t.Fatalf("replace plan: %+v", pl.Changes)
	}
	d := req(2)
	d.Operation = "opentofu.destroy"
	if _, err := p.Apply(ctx, conn, d); err != nil {
		t.Fatalf("destroy: %v", err)
	}
	// The lock file pins the mirrored build.
	lock, _ := os.ReadFile(p.Root + "/c3/pets/.terraform.lock.hcl")
	if !strings.Contains(string(lock), `"registry.opentofu.org/hashicorp/random"`) || !strings.Contains(string(lock), `"3.7.2"`) {
		t.Fatalf("lock file: %s", lock)
	}
}

// TestSharedStateAcrossWorkers runs a workspace with the pg state backend from two provider
// instances with separate directories (two workers): one plans, the other applies, the first
// verifies and the second discovers, all against one state in PostgreSQL.
func TestSharedStateAcrossWorkers(t *testing.T) {
	dsn := os.Getenv("AETHER_TEST_DATABASE_URL")
	w1, w2 := New(), New()
	if _, err := exec.LookPath(w1.Binary); err != nil || dsn == "" {
		t.Skip("needs tofu (AETHER_TOFU_BIN) and PostgreSQL (AETHER_TEST_DATABASE_URL)")
	}
	if !strings.Contains(dsn, "sslmode=") {
		dsn += map[bool]string{true: "&", false: "?"}[strings.Contains(dsn, "?")] + "sslmode=disable"
	}
	w1.Root, w2.Root = t.TempDir(), t.TempDir()
	ws := fmt.Sprintf("shared-%d", time.Now().UnixNano()%1e8)
	conn := provider.Connection{ID: "c2", Config: map[string]any{"workspace": ws, "state_backend": "pg"}, Secret: `{"PG_CONN_STR":"` + dsn + `"}`}
	ctx := context.Background()
	noSecret := conn
	noSecret.Secret = ""
	if err := w1.Health(ctx, noSecret); err == nil {
		t.Fatal("pg backend without PG_CONN_STR must be refused")
	}
	if _, err := w1.Plan(ctx, conn, provider.ChangeRequest{Operation: "opentofu.apply", Params: map[string]any{"files": map[string]any{"main.tf": `terraform {
  backend "local" {}
}`}}}); err == nil || !strings.Contains(err.Error(), "backend") {
		t.Fatalf("a module's own backend must be refused: %v", err)
	}
	r := provider.ChangeRequest{Operation: "opentofu.apply", Params: map[string]any{"files": map[string]any{"main.tf": mainTF}, "variables": map[string]any{"size": 3}}}
	if _, err := w1.Plan(ctx, conn, r); err != nil {
		t.Fatal(err)
	}
	if _, err := w2.Apply(ctx, conn, r); err != nil {
		t.Fatal(err)
	}
	if v, err := w1.Verify(ctx, conn, r); err != nil || v.Outcome != provider.Verified {
		t.Fatalf("verify on the other worker: %+v %v", v, err)
	}
	obs, err := w2.Discover(ctx, conn)
	if err != nil || len(obs.Entities) != 3 {
		t.Fatalf("discover from shared state: %+v %v", obs, err)
	}
	if _, err := os.Stat(w2.Root + "/c2/" + ws + "/terraform.tfstate"); err == nil {
		t.Fatal("state was written locally")
	}
	d := r
	d.Operation = "opentofu.destroy"
	if _, err := w1.Apply(ctx, conn, d); err != nil {
		t.Fatal(err)
	}
	if v, err := w2.Verify(ctx, conn, d); err != nil || v.Outcome != provider.Verified {
		t.Fatalf("destroy verify: %+v %v", v, err)
	}
}
