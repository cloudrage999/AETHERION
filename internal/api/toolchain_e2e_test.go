package api_test

// End-to-end test of toolchain builds on the isolated build service (CAP-DEV-008, CAP-DEV-011,
// CAP-DEL-003, CAP-EXT-006): one real Gitea repository holds a small project for each profile
// (C/C++ with CMake, Java, .NET, Go, Python, TypeScript, Rust). A worker exports the commit and
// compiles and tests each one in a real Docker sandbox with no network; a failing test fails the
// build and keeps no artifact.

import (
	"archive/tar"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestToolchainBuilds(t *testing.T) {
	gitea, gtok := os.Getenv("AETHER_TEST_GITEA_A"), os.Getenv("AETHER_TEST_GITEA_A_TOKEN")
	dock := os.Getenv("AETHER_TEST_DOCKER_HOST")
	image := os.Getenv("AETHER_TEST_TOOLCHAIN_IMAGE")
	if gitea == "" || dock == "" || image == "" {
		t.Skip("SKIPPED: needs scripts/test-targets.sh git toolchains and AETHER_TEST_DOCKER_HOST")
	}
	repo := fmt.Sprintf("tc%d", time.Now().UnixNano()%1e8)
	giteaAPI(t, gitea, gtok, "POST", "/user/repos", map[string]any{"name": repo, "auto_init": true, "default_branch": "main", "private": true}, 201)
	files := map[string]string{
		"go/go.mod":        "module example.com/calc\n\ngo 1.22\n",
		"go/main.go":       "package main\n\nimport \"fmt\"\n\nfunc Add(a, b int) int { return a + b }\n\nfunc main() { fmt.Println(\"go\", Add(2, 3)) }\n",
		"go/main_test.go":  "package main\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tif Add(2, 3) != 5 {\n\t\tt.Fatal(\"add\")\n\t}\n}\n",
		"rust/Cargo.toml":  "[package]\nname = \"calc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
		"rust/src/main.rs": "fn add(a: i32, b: i32) -> i32 { a + b }\nfn main() { println!(\"rust {}\", add(2, 3)); }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn adds() { assert_eq!(super::add(2, 3), 5); }\n}\n",
		"cpp/CMakeLists.txt": "cmake_minimum_required(VERSION 3.16)\nproject(calc CXX)\nadd_executable(calc main.cpp)\nenable_testing()\nadd_test(NAME prints COMMAND calc)\n" +
			"set_tests_properties(prints PROPERTIES PASS_REGULAR_EXPRESSION \"cpp 5\")\ninstall(TARGETS calc DESTINATION bin)\n",
		"cpp/main.cpp":                          "#include <iostream>\nint add(int a, int b) { return a + b; }\nint main() { std::cout << \"cpp \" << add(2, 3) << std::endl; }\n",
		"java/src/main/java/demo/Calc.java":     "package demo;\npublic class Calc {\n  public static int add(int a, int b) { return a + b; }\n  public static void main(String[] a) { System.out.println(\"java \" + add(2, 3)); }\n}\n",
		"java/src/test/java/demo/CalcTest.java": "package demo;\npublic class CalcTest {\n  public static void main(String[] a) { if (Calc.add(2, 3) != 5) throw new AssertionError(\"add\"); }\n}\n",
		"dotnet/calc.csproj":                    "<Project Sdk=\"Microsoft.NET.Sdk\">\n  <PropertyGroup>\n    <OutputType>Exe</OutputType>\n    <TargetFramework>net8.0</TargetFramework>\n  </PropertyGroup>\n</Project>\n",
		"dotnet/Program.cs":                     "System.Console.WriteLine(\"dotnet \" + (2 + 3));\n",
		"python/pyproject.toml":                 "[build-system]\nrequires = [\"setuptools\"]\nbuild-backend = \"setuptools.build_meta\"\n\n[project]\nname = \"calc\"\nversion = \"0.1.0\"\n",
		"python/calc/__init__.py":               "def add(a, b):\n    return a + b\n",
		"python/tests/test_calc.py":             "from calc import add\n\n\ndef test_add():\n    assert add(2, 3) == 5\n",
		"node/package.json":                     "{\"name\": \"calc\", \"version\": \"0.1.0\", \"main\": \"dist/index.js\", \"scripts\": {\"test\": \"node test.js\"}}\n",
		"node/tsconfig.json":                    "{\"compilerOptions\": {\"target\": \"ES2020\", \"module\": \"commonjs\", \"strict\": true, \"outDir\": \"dist\"}, \"include\": [\"src\"]}\n",
		"node/src/index.ts":                     "export function add(a: number, b: number): number { return a + b; }\n",
		"node/test.js":                          "const assert = require('assert');\nassert.strictEqual(require('./dist/index.js').add(2, 3), 5);\n",
	}
	var changes []map[string]any
	for p, c := range files {
		changes = append(changes, map[string]any{"operation": "create", "path": p, "content": base64.StdEncoding.EncodeToString([]byte(c))})
	}
	giteaAPI(t, gitea, gtok, "POST", "/repos/aeth/"+repo+"/contents", map[string]any{"branch": "main", "message": "projects", "files": changes}, 201)
	// A branch whose Python test fails, and one whose TypeScript does not type-check.
	giteaAPI(t, gitea, gtok, "POST", "/repos/aeth/"+repo+"/branches", map[string]any{"new_branch_name": "broken", "old_branch_name": "main"}, 201)
	for p, c := range map[string]string{"python/calc/__init__.py": "def add(a, b):\n    return a - b\n", "node/src/index.ts": "export function add(a: number, b: number): number { return \"x\"; }\n"} {
		giteaAPI(t, gitea, gtok, "PUT", "/repos/aeth/"+repo+"/contents/"+p, map[string]any{"branch": "broken", "message": "break", "content": base64.StdEncoding.EncodeToString([]byte(c)),
			"sha": giteaAPI(t, gitea, gtok, "GET", "/repos/aeth/"+repo+"/contents/"+p+"?ref=broken", nil, 200)["sha"]}, 200)
	}

	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "gitea-token", "value": gtok}, 201)["ref"].(string)
	gitConn := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "tc-git", "provider": "git", "secret_ref": ref,
		"config": map[string]any{"url": gitea, "user": "aeth", "allow_http": true, "repositories": []string{"aeth/" + repo}}}, 201)["connection"])["id"].(string)
	builder := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "build-host", "provider": "docker",
		"config": map[string]any{"host": dock, "allow_local_socket": true}}, 201)["connection"])["id"].(string)
	base := map[string]any{"git_connection_id": gitConn, "repository": "aeth/" + repo, "builder_connection_id": builder, "image": image, "timeout_s": 600}
	e.do("POST", o+"/builds", tok, merge(base, map[string]any{"tool": "cobol"}), 400)

	run := func(extra map[string]any) map[string]any {
		b := m(e.do("POST", o+"/builds", tok, merge(base, extra), 202)["build"])
		var cur map[string]any
		deadline := time.Now().Add(5 * time.Minute)
		for time.Now().Before(deadline) {
			e.drive(func() bool {
				cur = m(e.do("GET", o+"/builds/"+b["id"].(string), tok, nil, 200)["build"])
				return true
			})
			if cur["status"] != "running" {
				return cur
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Fatalf("build did not finish: %s", toJSON(cur))
		return nil
	}
	artifact := func(id string) map[string][]byte {
		req, _ := http.NewRequest("GET", e.ts.URL+o+"/builds/"+id+"/artifact", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("artifact %s: %v %v", id, err, resp)
		}
		defer resp.Body.Close()
		gz, err := gzip.NewReader(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string][]byte{}
		tr := tar.NewReader(gz)
		for {
			h, err := tr.Next()
			if err != nil {
				break
			}
			if h.Typeflag == tar.TypeReg {
				out[h.Name], _ = io.ReadAll(tr)
			}
		}
		return out
	}
	names := func(a map[string][]byte) string {
		var k []string
		for n := range a {
			k = append(k, n)
		}
		return strings.Join(k, ",")
	}
	want := map[string]string{"go": "bin/calc", "rust": "bin/calc", "c-cpp": "bin/calc", "java": "app.jar", "dotnet": "bin/calc.dll", "python": "calc-0.1.0-py3-none-any.whl", "node": "calc-0.1.0.tgz"}
	dirs := map[string]string{"go": "go", "rust": "rust", "c-cpp": "cpp", "java": "java", "dotnet": "dotnet", "python": "python", "node": "node"}
	for _, profile := range []string{"go", "rust", "c-cpp", "java", "dotnet", "python", "node"} {
		b := run(map[string]any{"tool": profile, "path": dirs[profile]})
		if b["status"] != "succeeded" || m(b["sandbox"])["network"] != "none" || b["evidence_id"] == nil {
			t.Fatalf("%s: %s", profile, toJSON(b))
		}
		a := artifact(b["id"].(string))
		if len(a[want[profile]]) == 0 {
			t.Fatalf("%s artifact has no %s: %s\nlog:\n%s", profile, want[profile], names(a), b["log"])
		}
		t.Logf("%s: %d files, %v bytes, %v", profile, int(b["output_files"].(float64)), b["artifact_bytes"], b["artifact_sha256"])
	}
	py := run(map[string]any{"tool": "python", "path": "python", "ref": "broken"})
	if py["status"] != "failed" || !strings.Contains(py["error"].(string), "exited with code") || !strings.Contains(py["log"].(string), "assert") {
		t.Fatalf("failing test: %s", toJSON(py))
	}
	e.do("GET", o+"/builds/"+py["id"].(string)+"/artifact", tok, nil, 409)
	ts := run(map[string]any{"tool": "node", "path": "node", "ref": "broken"})
	if ts["status"] != "failed" || !strings.Contains(ts["log"].(string), "TS2322") {
		t.Fatalf("type error: %s", toJSON(ts))
	}
}
