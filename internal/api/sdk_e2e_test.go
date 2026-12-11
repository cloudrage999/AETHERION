package api_test

// End-to-end test of the generated SDKs (CAP-KRN-021/022/023): the Go client, the
// TypeScript client run by Node with type stripping, and the Python client run by the
// system interpreter, each against a real control plane and PostgreSQL.

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aetherion/aetherion/pkg/client"
)

func TestSDKGo(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	c := client.New(e.ts.URL+"/api/v1", "")

	// Unauthenticated calls fail with a typed error.
	_, err := c.ListOrgs(ctx, nil)
	var apiErr *client.Error
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnauthorized || apiErr.Code == "" {
		t.Fatalf("unauthenticated ListOrgs: %v", err)
	}

	res, err := c.Login(ctx, nil, map[string]any{"email": adminEmail, "password": adminPass})
	if err != nil {
		t.Fatal(err)
	}
	var login struct {
		Token string `json:"token"`
	}
	if err := res.Decode(&login); err != nil || !strings.HasPrefix(login.Token, "aes_") {
		t.Fatalf("login: %v %q", err, login.Token)
	}
	c.Token = login.Token

	res, err = c.GetOrg(ctx, "acme", nil)
	if err != nil || !strings.Contains(string(res.Body), `"slug":"acme"`) {
		t.Fatalf("GetOrg: %v %s", err, res.Body)
	}
	if _, err := c.CreateProject(ctx, "acme", nil, map[string]any{"slug": "sdk", "name": "SDK"}); err != nil {
		t.Fatal(err)
	}
	res, err = c.ListProjects(ctx, "acme", nil)
	if err != nil || !strings.Contains(string(res.Body), `"sdk"`) {
		t.Fatalf("ListProjects: %v %s", err, res.Body)
	}
	// Path parameters are escaped, so a hostile slug cannot reach another route.
	_, err = c.GetOrg(ctx, "../auth/login", nil)
	if !errors.As(err, &apiErr) || apiErr.Status < 400 || apiErr.RequestID == "" {
		t.Fatalf("escaped path: %v", err)
	}
}

const sdkScriptTS = `
import { AetherionClient, AetherionError } from "./sdk/typescript/src/index.ts";
const base = process.argv[2] + "/api/v1";
const c = new AetherionClient({ baseUrl: base });
try { await c.listOrgs(); throw new Error("expected 401"); }
catch (e) { if (!(e instanceof AetherionError) || e.status !== 401) throw e; }
const login = await c.login(undefined, { email: process.argv[3], password: process.env.AETH_PASSWORD });
c.token = login.token;
const org = await c.getOrg("acme");
if (org.org.slug !== "acme") throw new Error("getOrg: " + JSON.stringify(org));
await c.createProject("acme", undefined, { slug: "ts", name: "TS" });
const ps = await c.listProjects("acme");
if (!JSON.stringify(ps).includes('"ts"')) throw new Error("listProjects: " + JSON.stringify(ps));
console.log("ok");
`

const sdkScriptPy = `
import os, sys
sys.path.insert(0, os.path.join(sys.argv[3], "sdk", "python"))
from aetherion import Client, AetherionError
c = Client(sys.argv[1] + "/api/v1")
try:
    c.list_orgs()
    raise SystemExit("expected 401")
except AetherionError as e:
    assert e.status == 401, e
c.token = c.login(body={"email": sys.argv[2], "password": os.environ["AETH_PASSWORD"]})["token"]
assert c.get_org("acme")["org"]["slug"] == "acme"
c.create_project("acme", body={"slug": "py", "name": "PY"})
assert '"py"' in __import__("json").dumps(c.list_projects("acme"))
print("ok")
`

func TestSDKScripts(t *testing.T) {
	e := setup(t)
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(), "AETH_PASSWORD="+adminPass)
	run := func(t *testing.T, name string, cmd *exec.Cmd) {
		t.Helper()
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "ok") {
			t.Fatalf("%s SDK: %v\n%s", name, err, out)
		}
	}
	t.Run("typescript", func(t *testing.T) {
		node, err := exec.LookPath("node")
		if err != nil {
			t.Skip("SKIPPED: node not installed")
		}
		script := filepath.Join(root, ".sdk-e2e-"+filepath.Base(t.TempDir())+".mts")
		if err := os.WriteFile(script, []byte(sdkScriptTS), 0o600); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(script)
		cmd := exec.Command(node, "--experimental-strip-types", "--no-warnings", script, e.ts.URL, adminEmail)
		cmd.Dir = root
		run(t, "typescript", cmd)
	})
	t.Run("python", func(t *testing.T) {
		py, err := exec.LookPath("python3")
		if err != nil {
			t.Skip("SKIPPED: python3 not installed")
		}
		cmd := exec.Command(py, "-I", "-c", sdkScriptPy, e.ts.URL, adminEmail, root)
		cmd.Dir = t.TempDir()
		run(t, "python", cmd)
	})
}
