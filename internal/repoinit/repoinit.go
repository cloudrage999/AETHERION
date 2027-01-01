// Package repoinit creates new repositories from a stack profile (CAP-S2P-006) with automated
// testing set up from the first commit (CAP-S2P-011): a runnable service skeleton with a
// passing test, a Makefile, a Dockerfile, and CI that builds, tests and reports JUnit results
// to AETHERION (the generator of CAP-S2P-010, optionally with secret, SBOM and vulnerability
// scanning). The control plane only generates text; a worker pushes the first commit, and only
// to an empty repository.
package repoinit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/delivery"
	"github.com/aetherion/aetherion/internal/discovery"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/workflow"
	"github.com/aetherion/aetherion/pkg/clip"
)

// Error is a typed failure with an HTTP status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &Error{400, fmt.Sprintf(f, a...)} }

// Spec describes the repository to create.
type Spec struct {
	ConnectionID string   `json:"connection_id"`
	Repository   string   `json:"repository"` // owner/name on the Git server
	Branch       string   `json:"branch,omitempty"`
	Language     string   `json:"language"` // go | python | node | generic
	Description  string   `json:"description,omitempty"`
	CI           string   `json:"ci,omitempty"` // github_actions | gitlab_ci
	Image        string   `json:"image,omitempty"`
	PipelineID   string   `json:"pipeline_id,omitempty"`
	Security     bool     `json:"security"`
	Owners       []string `json:"owners,omitempty"` // CODEOWNERS entries, for example @team/platform
}

// Init is one repository initialization.
type Init struct {
	ID          string     `json:"id"`
	Repository  string     `json:"repository"`
	Branch      string     `json:"branch"`
	Language    string     `json:"language"`
	Status      string     `json:"status"` // pushing | initialized | failed
	Commit      *string    `json:"commit,omitempty"`
	Files       []string   `json:"files"`
	Error       *string    `json:"error,omitempty"`
	RequestedBy string     `json:"requested_by"`
	CreatedAt   time.Time  `json:"created_at"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
}

// Service wires repository initialization.
type Service struct {
	Engine    *workflow.Engine
	Discovery *discovery.Service
}

// Register installs the job handlers.
func (s *Service) Register() {
	s.Engine.Register(jobs.KindRepoInit, workflow.Handler{OnSuccess: s.onDone, OnFailure: s.onFail})
}

var (
	repoRe   = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}(/[A-Za-z0-9_.-]{1,100}){1,3}$`)
	branchRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$`)
	ownerRe  = regexp.MustCompile(`^@[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)?$|^[^@\s]+@[^@\s]+$`)
)

func (sp *Spec) normalize() error {
	if !repoRe.MatchString(sp.Repository) || strings.Contains(sp.Repository, "..") {
		return bad("repository must be owner/name")
	}
	if sp.Branch == "" {
		sp.Branch = "main"
	}
	if !branchRe.MatchString(sp.Branch) || strings.Contains(sp.Branch, "..") {
		return bad("invalid branch name")
	}
	if sp.CI == "" {
		sp.CI = "github_actions"
	}
	if len(sp.Description) > 300 || strings.ContainsAny(sp.Description, "\n\r") {
		return bad("description is one line of at most 300 characters")
	}
	if len(sp.Owners) > 20 {
		return bad("at most 20 owners")
	}
	for _, o := range sp.Owners {
		if !ownerRe.MatchString(o) {
			return bad("owner %q must be @user, @org/team or an email", o)
		}
	}
	return nil
}

// Generate returns the files of the first commit.
func Generate(sp Spec) (map[string]string, error) {
	if err := sp.normalize(); err != nil {
		return nil, err
	}
	name := sp.Repository[strings.LastIndex(sp.Repository, "/")+1:]
	ciLang := sp.Language
	files := map[string]string{}
	var build, test, docker string
	switch sp.Language {
	case "go":
		files["go.mod"] = "module " + sp.Repository + "\n\ngo 1.26\n"
		files["main.go"] = goMain
		files["main_test.go"] = goTest
		build, test = "go build ./...", "go test ./..."
		docker = "FROM golang:1.26-alpine AS build\nWORKDIR /src\nCOPY . .\nRUN CGO_ENABLED=0 go build -trimpath -o /out/app .\n\nFROM gcr.io/distroless/static-debian12:nonroot\nCOPY --from=build /out/app /app\nUSER nonroot:nonroot\nEXPOSE 8080\nENTRYPOINT [\"/app\"]\n"
		files[".gitignore"] = "/app\n/report.xml\n"
	case "python":
		files["requirements.txt"] = "pytest==8.3.4\n"
		files["app/__init__.py"] = ""
		files["app/main.py"] = pyMain
		files["tests/test_health.py"] = pyTest
		build, test = "python -m compileall -q app", "python -m pytest -q"
		docker = "FROM python:3.13-slim\nWORKDIR /app\nCOPY requirements.txt .\nRUN pip install --no-cache-dir -r requirements.txt\nCOPY app app\nUSER 65532:65532\nEXPOSE 8080\nCMD [\"python\", \"-m\", \"app.main\"]\n"
		files[".gitignore"] = "__pycache__/\n.pytest_cache/\n.venv/\n/report.xml\n"
	case "node":
		files["package.json"] = fmt.Sprintf(nodePackage, name)
		files["src/health.js"] = nodeHealth
		files["src/index.js"] = nodeIndex
		files["test/health.test.js"] = nodeTest
		build, test = "npm ci && npm run build", "npm test"
		docker = "FROM node:22-alpine\nWORKDIR /app\nCOPY package*.json ./\nRUN npm ci --omit=dev\nCOPY src src\nUSER node\nEXPOSE 8080\nCMD [\"node\", \"src/index.js\"]\n"
		files[".gitignore"] = "node_modules/\n/report.xml\n"
	case "generic":
		files["tests/smoke.sh"] = "#!/bin/sh\n# Replace with the project's real tests.\nset -eu\ntest -f README.md\necho 'smoke test passed'\n"
		build, test = "true", "sh tests/smoke.sh"
		files[".gitignore"] = "/report.xml\n"
	default:
		return nil, bad("language must be go, python, node or generic")
	}
	files["Makefile"] = fmt.Sprintf(".PHONY: build test\nbuild:\n\t%s\ntest:\n\t%s\n", build, test)
	if docker != "" && sp.Language != "generic" {
		files["Dockerfile"] = docker
	}
	path, ci, err := delivery.Template(delivery.TemplateInput{Provider: sp.CI, Language: ciLang, Image: sp.Image, PipelineID: sp.PipelineID, Security: sp.Security})
	if err != nil {
		var de *delivery.Error
		if errors.As(err, &de) {
			return nil, bad("%s", de.Msg)
		}
		return nil, err
	}
	files[path] = ci
	files["scripts/push-image.sh"] = pushImage
	files[".editorconfig"] = "root = true\n\n[*]\nend_of_line = lf\ninsert_final_newline = true\ncharset = utf-8\nindent_style = space\nindent_size = 2\n\n[{*.go,Makefile}]\nindent_style = tab\n"
	if len(sp.Owners) > 0 {
		files["CODEOWNERS"] = "# Generated by AETHERION.\n* " + strings.Join(sp.Owners, " ") + "\n"
	}
	desc := sp.Description
	if desc == "" {
		desc = "A " + sp.Language + " service."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n%s\n\n## Build and test\n\n```sh\nmake build\nmake test\n```\n\n", name, desc)
	fmt.Fprintf(&b, "CI (`%s`) builds, runs the tests and reports results to AETHERION", path)
	if sp.Security {
		b.WriteString(", with secret scanning, an SBOM and a vulnerability scan")
	}
	b.WriteString(". Set the `AETH_URL` variable and the `AETH_TOKEN` secret in the CI settings, and replace `scripts/push-image.sh` with your registry push.\n\n_Generated by AETHERION._\n")
	files["README.md"] = b.String()
	return files, nil
}

const goMain = `package main

import (
	"log"
	"net/http"
)

func health(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(` + "`" + `{"status":"ok"}` + "`" + `))
}

func routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", health)
	return mux
}

func main() {
	log.Fatal(http.ListenAndServe(":8080", routes()))
}
`

const goTest = `package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealth(t *testing.T) {
	rec := httptest.NewRecorder()
	routes().ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != ` + "`" + `{"status":"ok"}` + "`" + ` {
		t.Fatalf("healthz: %d %s", rec.Code, rec.Body)
	}
}
`

const pyMain = `import json
from http.server import BaseHTTPRequestHandler, HTTPServer


def health():
    return {"status": "ok"}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/healthz":
            self.send_error(404)
            return
        body = json.dumps(health()).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    HTTPServer(("", 8080), Handler).serve_forever()
`

const pyTest = `from app.main import health


def test_health():
    assert health() == {"status": "ok"}
`

const nodePackage = `{
  "name": "%s",
  "version": "0.1.0",
  "private": true,
  "type": "module",
  "scripts": {
    "build": "node --check src/index.js",
    "test": "vitest run"
  },
  "devDependencies": {
    "vitest": "2.1.8"
  }
}
`

const nodeHealth = `export function health() {
  return { status: "ok" };
}
`

const nodeIndex = `import { createServer } from "node:http";
import { health } from "./health.js";

createServer((req, res) => {
  if (req.url !== "/healthz") {
    res.writeHead(404).end();
    return;
  }
  res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify(health()));
}).listen(8080);
`

const nodeTest = `import { expect, test } from "vitest";
import { health } from "../src/health.js";

test("health", () => {
  expect(health()).toEqual({ status: "ok" });
});
`

const pushImage = `#!/bin/sh
# Build and push the image, then print its digest. Replace with your registry's push.
set -eu
IMAGE="${IMAGE:?set IMAGE to registry/repository}"
docker build -q -t "$IMAGE:$(git rev-parse --short HEAD)" . >/dev/null
docker push -q "$IMAGE:$(git rev-parse --short HEAD)" >/dev/null
docker inspect --format '{{index .RepoDigests 0}}' "$IMAGE:$(git rev-parse --short HEAD)" | cut -d@ -f2
`

// Preview returns the generated files without pushing anything.
func Preview(sp Spec) (map[string]any, error) {
	files, err := Generate(sp)
	if err != nil {
		return nil, err
	}
	return map[string]any{"files": files, "paths": sortedKeys(files)}, nil
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Create generates the files and queues the first push.
func (s *Service) Create(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, sp Spec) (*Init, error) {
	files, err := Generate(sp)
	if err != nil {
		return nil, err
	}
	_ = sp.normalize()
	if !ids.Valid(sp.ConnectionID) {
		return nil, bad("connection_id is required")
	}
	c, err := s.Discovery.Get(ctx, tx, sp.ConnectionID)
	if err != nil {
		return nil, &Error{404, "connection not found"}
	}
	if c.Provider != "git" {
		return nil, bad("connection must be a git connection")
	}
	var busy int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM repo_inits WHERE connection_id=$1 AND repository=$2 AND status IN ('pushing','initialized')`, c.ID, sp.Repository).Scan(&busy); err != nil {
		return nil, err
	}
	if busy > 0 {
		return nil, &Error{409, "this repository was already initialized from AETHERION"}
	}
	id := ids.New()
	paths := sortedKeys(files)
	if _, err := tx.Exec(ctx, `INSERT INTO repo_inits (id, tenant_id, cell_id, connection_id, repository, branch, language, spec, files, status, requested_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'pushing',$10)`, id, tenantID, cellID, c.ID, sp.Repository, sp.Branch, sp.Language, sp, paths, actor); err != nil {
		return nil, err
	}
	if _, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, Pool: jobs.PoolDelivery, Kind: jobs.KindRepoInit, Key: "repo-init:" + id,
		MaxAttempts: 3, Input: jobs.RepoInitInput{InitID: id, Connection: c.Ref(), Repository: sp.Repository, Branch: sp.Branch,
			Message: "Initial commit: " + sp.Language + " service with tests and CI (generated by AETHERION)", Files: files}}); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "repository.init_requested",
		Target: sp.Repository, Outcome: "success", Payload: map[string]any{"connection_id": c.ID, "language": sp.Language, "files": len(files), "security": sp.Security}}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

const cols = `id::text, repository, branch, language, status, commit, files, error, requested_by, created_at, completed_at`

func scan(r pgx.Row) (*Init, error) {
	var i Init
	err := r.Scan(&i.ID, &i.Repository, &i.Branch, &i.Language, &i.Status, &i.Commit, &i.Files, &i.Error, &i.RequestedBy, &i.CreatedAt, &i.CompletedAt)
	return &i, err
}

// Get returns one initialization.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Init, error) {
	if !ids.Valid(id) {
		return nil, &Error{404, "not found"}
	}
	i, err := scan(tx.QueryRow(ctx, `SELECT `+cols+` FROM repo_inits WHERE id=$1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &Error{404, "not found"}
	}
	return i, err
}

// List returns recent initializations.
func (s *Service) List(ctx context.Context, tx pgx.Tx, before string) ([]Init, error) {
	rows, err := tx.Query(ctx, `SELECT `+cols+` FROM repo_inits WHERE ($1='' OR (created_at,id) < (SELECT created_at,id FROM repo_inits WHERE id=nullif($1,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT 200`, before)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Init, error) {
		i, err := scan(r)
		return *i, err
	})
}

func (s *Service) onDone(ctx context.Context, tx pgx.Tx, job *workflow.Job, raw json.RawMessage) error {
	var in jobs.RepoInitInput
	_ = json.Unmarshal(job.Input, &in)
	var res jobs.RepoInitResult
	if err := json.Unmarshal(raw, &res); err != nil || res.Commit == "" {
		return s.onFail(ctx, tx, job, "permanent", "worker returned no commit")
	}
	if _, err := tx.Exec(ctx, `UPDATE repo_inits SET status='initialized', commit=$2, completed_at=now() WHERE id=$1`, in.InitID, res.Commit); err != nil {
		return err
	}
	_, err := audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "worker", ActorKind: "worker", Action: "repository.initialized",
		Target: in.Repository, Outcome: "success", Payload: map[string]any{"commit": res.Commit, "files": res.Files}})
	return err
}

func (s *Service) onFail(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.RepoInitInput
	_ = json.Unmarshal(job.Input, &in)
	_, err := tx.Exec(ctx, `UPDATE repo_inits SET status='failed', error=$2, completed_at=now() WHERE id=$1`, in.InitID, truncate(msg, 1000))
	return err
}

func truncate(s string, n int) string {
	if len(s) > n {
		return clip.Text(s, n)
	}
	return s
}
