package packer

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

const template = `packer {
  required_plugins {
    docker = { source = "github.com/hashicorp/docker", version = "= 1.1.5" }
  }
}
variable "message" { type = string }
source "docker" "base" {
  image  = "alpine:3.20"
  commit = true
}
build {
  sources = ["source.docker.base"]
  provisioner "shell" { inline = ["echo ${var.message} > /etc/aeth-build"] }
  post-processor "docker-tag" {
    repository = "aetherion/packer-e2e"
    tags       = ["1"]
  }
}
`

func TestTemplateChecks(t *testing.T) {
	cfg := config{pluginDir: "/p", plugins: []string{"github.com/hashicorp/docker"}}
	req := func(src string) provider.ChangeRequest {
		return provider.ChangeRequest{Operation: "packer.build", Params: map[string]any{"name": "img", "image": "x/y:1", "files": map[string]any{"main.pkr.hcl": src}}}
	}
	for name, src := range map[string]string{
		"shell-local":   template + `build { provisioner "shell-local" { inline = ["id"] } }`,
		"file function": strings.Replace(template, `${var.message}`, `${file("/etc/passwd")}`, 1),
		"amazon":        template + `source "amazon-ebs" "x" {}`,
		"data source":   template + `data "http" "x" { url = "http://example.test" }`,
		"plugin":        strings.Replace(template, "github.com/hashicorp/docker", "github.com/evil/docker", 1),
	} {
		if _, err := parseBuild(req(src), cfg); err == nil {
			t.Errorf("%s must be refused", name)
		}
	}
	a, err := parseBuild(req(template), cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := req(template)
	r.Params["variables"] = map[string]any{"message": "x"}
	if b, _ := parseBuild(r, cfg); b.hash == a.hash {
		t.Error("variables are part of the build hash")
	}
	if _, err := parseConfig(map[string]any{"plugin_dir": "relative"}); err == nil {
		t.Error("a relative plugin_dir must be refused")
	}
}

// TestLivePackerDockerBuild builds a real image with Packer's Docker builder, verifies it
// through the Docker Engine, then checks the no-op and rebuild paths.
func TestLivePackerDockerBuild(t *testing.T) {
	p := New()
	if _, err := exec.LookPath(p.Binary); err != nil {
		t.Skip("packer is not installed (scripts/packer-plugin-mirror.sh)")
	}
	plugins := providertest.Env(t, "AETHER_TEST_PACKER_PLUGINS", "scripts/packer-plugin-mirror.sh")
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("the docker CLI is not installed")
	}
	p.Root = t.TempDir()
	ctx := context.Background()
	conn := provider.Connection{ID: "pk1", Config: map[string]any{"plugin_dir": plugins, "allowed_plugins": []any{"github.com/hashicorp/docker"}},
		Secret: `{"BUILD_TOKEN":"tok-s3cr3t-value"}`}
	if err := p.Health(ctx, conn); err != nil {
		t.Fatal(err)
	}
	req := func(msg string) provider.ChangeRequest {
		return provider.ChangeRequest{Operation: "packer.build", Params: map[string]any{"name": "base", "image": "aetherion/packer-e2e:1",
			"files": map[string]any{"main.pkr.hcl": template}, "variables": map[string]any{"message": msg}}}
	}
	_ = exec.Command("docker", "rmi", "-f", "aetherion/packer-e2e:1").Run()
	pl, v := providertest.Cycle(t, p, conn, "packer.build", req("hello").Params, provider.Verified)
	if pl.Noop || len(v.Checks) != 3 {
		t.Fatalf("first build: %+v %+v", pl, v)
	}
	out, err := exec.Command("docker", "run", "--rm", "aetherion/packer-e2e:1", "cat", "/etc/aeth-build").Output()
	if err != nil || strings.TrimSpace(string(out)) != "hello" {
		t.Fatalf("built image content: %q %v", out, err)
	}
	if again, err := p.Plan(ctx, conn, req("hello")); err != nil || !again.Noop {
		t.Fatalf("same template must be a no-op: %+v %v", again, err)
	}
	// Another message is another build; the old record no longer verifies the new request.
	if vr, _ := p.Verify(ctx, conn, req("changed")); vr.Outcome != provider.VerifyFailed {
		t.Fatalf("verify before rebuild: %+v", vr)
	}
	providertest.Cycle(t, p, conn, "packer.build", req("changed").Params, provider.Verified)
	obs, err := p.Discover(ctx, conn)
	if err != nil || len(obs.Entities) != 1 || obs.Entities[0].Attrs["image"] != "aetherion/packer-e2e:1" {
		t.Fatalf("discover: %+v %v", obs, err)
	}
	// A plugin that is installed but not allowed is refused before packer runs.
	deny := provider.Connection{ID: "pk2", Config: map[string]any{"plugin_dir": plugins}}
	if _, err := p.Plan(ctx, deny, req("x")); err == nil || !strings.Contains(err.Error(), "allowed_plugins") {
		t.Fatalf("plugin allowlist: %v", err)
	}
	_ = os.RemoveAll(p.Root)
	_ = exec.Command("docker", "rmi", "-f", "aetherion/packer-e2e:1").Run()
}
