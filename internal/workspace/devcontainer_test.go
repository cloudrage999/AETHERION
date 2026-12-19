package workspace

import "testing"

func TestParseDevContainer(t *testing.T) {
	allowed := []string{"mcr.microsoft.com/devcontainers/"}
	res, err := ParseDevContainer([]byte(`{
	// comment with "quotes" and a // inside
	"image": "mcr.microsoft.com/devcontainers/go:1", /* block */
	"containerUser": "vscode",
	"remoteEnv": {"URL": "http://example.test/a//b"},
	"postCreateCommand": "go mod download",
	"forwardPorts": [8080,],
	"customizations": {},
}`), allowed)
	if err != nil {
		t.Fatal(err)
	}
	c := res.Config
	if c.User != "vscode" || c.WorkspaceFolder != "/workspaces/project" || c.Env["URL"] != "http://example.test/a//b" || c.PostCreate != "go mod download" {
		t.Fatalf("%+v", c)
	}
	if len(res.Ignored) != 2 || res.Ignored[0] != "customizations" || res.Ignored[1] != "forwardPorts" {
		t.Fatalf("ignored: %v", res.Ignored)
	}
	for in, code := range map[string]int{
		`{"image": "docker.io/library/ubuntu:24.04"}`:                                                  403,
		`{"build": {"dockerfile": "Dockerfile"}}`:                                                      400,
		`{"image": "mcr.microsoft.com/devcontainers/go:1", "runArgs": ["--privileged"]}`:               400,
		`{"image": "mcr.microsoft.com/devcontainers/go:1", "remoteUser": "a;b"}`:                       400,
		`{"image": "mcr.microsoft.com/devcontainers/go:1", "workspaceFolder": "/w/../x"}`:              400,
		`{"image": "mcr.microsoft.com/devcontainers/go:1", "containerEnv": {"AETH_FOLDER": "/"}}`:      400,
		`{"image": "mcr.microsoft.com/devcontainers/go:1", "postCreateCommand": {"a": "x", "b": "y"}}`: 400,
	} {
		_, err := ParseDevContainer([]byte(in), allowed)
		if e, ok := err.(*Error); !ok || e.Code != code {
			t.Errorf("%s: %v", in, err)
		}
	}
}
