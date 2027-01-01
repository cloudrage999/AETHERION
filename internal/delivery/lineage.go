package delivery

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/ops"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/supplychain"
)

// ---- lineage (CAP-DEL-006) ----

// Lineage links a commit or artifact to runs, tests, artifacts, releases, deployments and
// running inventory.
type Lineage struct {
	Query       map[string]string `json:"query"`
	Commits     []string          `json:"commits"`
	Runs        []Run             `json:"runs"`
	Artifacts   []LineageArtifact `json:"artifacts"`
	Releases    []Release         `json:"releases"`
	Deployments []Deployment      `json:"deployments"`
	Runtime     []RuntimeEntity   `json:"runtime"`
	Gaps        []string          `json:"gaps"`
}

// LineageArtifact is an artifact in a lineage answer.
type LineageArtifact struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

// RuntimeEntity is an inventory entity whose observed state names an artifact digest.
type RuntimeEntity struct {
	ID        string `json:"id"`
	Type      string `json:"type"`
	Name      string `json:"name"`
	Digest    string `json:"digest"`
	Simulated bool   `json:"simulated"`
}

// LineageFor answers for a commit (prefix allowed) or an artifact (id or digest). Missing
// links are reported as gaps rather than guessed.
func (s *Service) LineageFor(ctx context.Context, tx pgx.Tx, commit, artifact string) (*Lineage, error) {
	l := &Lineage{Query: map[string]string{}, Commits: []string{}, Runs: []Run{}, Artifacts: []LineageArtifact{}, Releases: []Release{}, Deployments: []Deployment{}, Runtime: []RuntimeEntity{}, Gaps: []string{}}
	artIDs := map[string]bool{}
	runIDs := map[string]bool{}
	switch {
	case commit != "":
		if len(commit) < 7 {
			return nil, bad("commit needs at least 7 characters")
		}
		l.Query["commit"] = commit
		runs, err := s.Runs(ctx, tx, RunFilter{CommitSHA: commit, Limit: 100})
		if err != nil {
			return nil, err
		}
		for _, r := range runs {
			runIDs[r.ID] = true
			for _, a := range r.ArtifactIDs {
				artIDs[a] = true
			}
		}
		if len(runs) == 0 {
			l.Gaps = append(l.Gaps, "no pipeline run is recorded for this commit")
		}
	case artifact != "":
		l.Query["artifact"] = artifact
		var id string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM sc_artifacts WHERE id::text=$1 OR digest=lower($1) OR digest='sha256:'||lower($1)`, artifact).Scan(&id); err != nil {
			return nil, db.NotFound(err)
		}
		artIDs[id] = true
		rows, err := tx.Query(ctx, `SELECT run_id::text FROM dl_run_artifacts WHERE artifact_id=$1`, id)
		if err != nil {
			return nil, err
		}
		rs, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return nil, err
		}
		for _, r := range rs {
			runIDs[r] = true
		}
		if len(rs) == 0 {
			l.Gaps = append(l.Gaps, "no pipeline run is recorded as producing this artifact")
		}
	default:
		return nil, bad("give commit or artifact")
	}
	commits := map[string]bool{}
	for id := range runIDs {
		r, err := s.GetRun(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		r.Reports = nil
		l.Runs = append(l.Runs, *r)
		if r.CommitSHA != "" {
			commits[r.CommitSHA] = true
		}
		if r.Tests == nil {
			l.Gaps = append(l.Gaps, fmt.Sprintf("run %s has no test reports", r.ExternalID))
		}
	}
	for c := range commits {
		l.Commits = append(l.Commits, c)
	}
	sort.Strings(l.Commits)
	sort.Slice(l.Runs, func(i, j int) bool { return l.Runs[i].ID < l.Runs[j].ID })
	var digests []string
	ids := make([]string, 0, len(artIDs))
	for a := range artIDs {
		ids = append(ids, a)
	}
	sort.Strings(ids)
	for _, a := range ids {
		art, err := s.SupplyChain.GetArtifact(ctx, tx, a)
		if err != nil {
			return nil, err
		}
		l.Artifacts = append(l.Artifacts, LineageArtifact{ID: art.ID, Name: art.Name, Digest: art.Digest})
		digests = append(digests, art.Digest)
	}
	if len(ids) > 0 {
		rows, err := tx.Query(ctx, `SELECT DISTINCT release_id::text FROM dl_release_artifacts WHERE artifact_id::text = ANY($1)`, ids)
		if err != nil {
			return nil, err
		}
		rels, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return nil, err
		}
		sort.Strings(rels)
		for _, rid := range rels {
			r, err := s.GetRelease(ctx, tx, rid)
			if err != nil {
				return nil, err
			}
			l.Releases = append(l.Releases, *r)
			ds, err := tx.Query(ctx, `SELECT `+deployCols+deployFrom+` WHERE d.release_id=$1 ORDER BY d.created_at`, rid)
			if err != nil {
				return nil, err
			}
			list, err := pgx.CollectRows(ds, func(r pgx.CollectableRow) (Deployment, error) { d, err := scanDeployment(r); return *d, err })
			if err != nil {
				return nil, err
			}
			l.Deployments = append(l.Deployments, list...)
		}
		if len(rels) == 0 {
			l.Gaps = append(l.Gaps, "no release includes these artifacts")
		}
		rows, err = tx.Query(ctx, `SELECT id::text, type, name, simulated, observed_state::text || attrs::text FROM entities WHERE lifecycle_state <> 'deleted' AND (`+likeAny(len(digests))+`) LIMIT 100`, anySlice(digests)...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var e RuntimeEntity
			var blob string
			if err := rows.Scan(&e.ID, &e.Type, &e.Name, &e.Simulated, &blob); err != nil {
				return nil, err
			}
			for _, d := range digests {
				if strings.Contains(blob, d) {
					e.Digest = d
				}
			}
			l.Runtime = append(l.Runtime, e)
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
		if len(l.Runtime) == 0 {
			l.Gaps = append(l.Gaps, "no discovered inventory reports running these digests")
		}
	}
	return l, nil
}

func likeAny(n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = fmt.Sprintf("(observed_state::text || attrs::text) LIKE '%%' || $%d || '%%'", i+1)
	}
	return strings.Join(parts, " OR ")
}

func anySlice(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

// ---- service context (CAP-PRJ-002/003) ----

// ServiceContext gathers everything about one service in one answer.
type ServiceContext struct {
	Service         *ops.OpsService    `json:"service"`
	FirstResponders []string           `json:"first_responders"`
	Health          *ops.ServiceHealth `json:"health,omitempty"`
	Pipelines       []Pipeline         `json:"pipelines"`
	Releases        []Release          `json:"releases"`
	Stages          []StageNow         `json:"stages"`
	OpenIncidents   []ops.Incident     `json:"open_incidents"`
	Cost30d         map[string]float64 `json:"cost_30d"`
	CostSources     []string           `json:"cost_sources"`
}

// StageNow is what runs in a stage.
type StageNow struct {
	Stage      string      `json:"stage"`
	Current    *Deployment `json:"current,omitempty"`
	InProgress *Deployment `json:"in_progress,omitempty"`
}

// Context returns a service's unified context.
func (s *Service) Context(ctx context.Context, tx pgx.Tx, serviceID string) (*ServiceContext, error) {
	sv, err := s.Ops.GetService(ctx, tx, serviceID)
	if err != nil {
		return nil, err
	}
	c := &ServiceContext{Service: sv, Stages: []StageNow{}, Cost30d: map[string]float64{}, CostSources: []string{}}
	if c.FirstResponders, err = s.Ops.FirstResponders(ctx, tx, sv); err != nil {
		return nil, err
	}
	hs, err := s.Ops.Health(ctx, tx)
	if err != nil {
		return nil, err
	}
	for i := range hs {
		if hs[i].ServiceID == sv.ID {
			c.Health = &hs[i]
		}
	}
	if c.Pipelines, err = s.Pipelines(ctx, tx, sv.ID); err != nil {
		return nil, err
	}
	if c.Releases, err = s.Releases(ctx, tx, sv.ID, "", 10); err != nil {
		return nil, err
	}
	path, err := s.GetPath(ctx, tx, sv.ID)
	if err != nil {
		return nil, err
	}
	for _, st := range path.Stages {
		n := StageNow{Stage: st}
		if n.Current, err = s.current(ctx, tx, sv.ID, st); err != nil {
			return nil, err
		}
		d, err := scanDeployment(tx.QueryRow(ctx, `SELECT `+deployCols+deployFrom+` WHERE d.service_id=$1 AND d.stage=$2 AND d.status='in_progress'`, sv.ID, st))
		if err == nil {
			n.InProgress = d
		} else if err != pgx.ErrNoRows {
			return nil, err
		}
		c.Stages = append(c.Stages, n)
	}
	if c.OpenIncidents, err = s.Ops.Incidents(ctx, tx, ops.IncidentFilter{Open: true, ServiceID: sv.ID, Limit: 20}); err != nil {
		return nil, err
	}
	if s.FinOps != nil {
		to := s.now()
		rows, err := s.FinOps.Report(ctx, tx, "service", to.AddDate(0, 0, -30), to)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			if r.Key == sv.Name {
				c.Cost30d[r.Currency+" actual"] += r.Actual
				c.Cost30d[r.Currency+" estimate"] += r.Estimate
				c.CostSources = append(c.CostSources, r.Sources...)
			}
		}
	}
	return c, nil
}

// ---- reproducibility (CAP-DEL-014) ----

// Reproducibility reports how reproducible an artifact's build is from the facts recorded.
type Reproducibility struct {
	ArtifactID string   `json:"artifact_id"`
	Score      int      `json:"score"` // 0..100, share of checks passed
	Checks     []Gate   `json:"checks"`
	Unpinned   []string `json:"unpinned_components"`
	Guidance   []string `json:"guidance"`
}

// ReproducibilityFor checks pinned dependency versions in the SBOM, a verified SLSA provenance
// attestation with resolved, digest-pinned dependencies, and a recorded build commit.
func (s *Service) ReproducibilityFor(ctx context.Context, tx pgx.Tx, tenantID, artifactID string) (*Reproducibility, error) {
	a, err := s.SupplyChain.GetArtifact(ctx, tx, artifactID)
	if err != nil {
		return nil, err
	}
	out := &Reproducibility{ArtifactID: a.ID, Checks: []Gate{}, Unpinned: []string{}, Guidance: []string{}}
	add := func(n string, ok bool, detail, guide string) {
		st := "fail"
		if ok {
			st = "pass"
		} else if guide != "" {
			out.Guidance = append(out.Guidance, guide)
		}
		out.Checks = append(out.Checks, Gate{n, st, detail})
	}
	comps, err := s.SupplyChain.Components(ctx, tx, a.ID)
	switch {
	case err == db.ErrNotFound:
		add("pinned_dependencies", false, "no SBOM", "Upload an SBOM so dependency pinning can be checked.")
	case err != nil:
		return nil, err
	default:
		for _, c := range comps {
			v := c.Version
			if v == "" || v == "latest" || strings.ContainsAny(v, "^~*><= ") || strings.HasSuffix(v, ".x") {
				out.Unpinned = append(out.Unpinned, c.Name+"@"+v)
			}
		}
		add("pinned_dependencies", len(out.Unpinned) == 0, fmt.Sprintf("%d of %d components have an exact version", len(comps)-len(out.Unpinned), len(comps)),
			"Pin every dependency to an exact version and commit the lock file (go.sum, package-lock.json, poetry.lock, Cargo.lock).")
	}
	atts, err := s.SupplyChain.Attestations(ctx, tx, tenantID, a)
	if err != nil {
		return nil, err
	}
	var prov *supplychain.Attestation
	for i := range atts {
		if atts[i].Verified && strings.HasPrefix(atts[i].PredicateType, "https://slsa.dev/provenance/") {
			prov = &atts[i]
		}
	}
	add("provenance", prov != nil, map[bool]string{true: "verified SLSA provenance", false: "no verified SLSA provenance"}[prov != nil],
		"Attest SLSA provenance from the build (aeth artifact attest ID https://slsa.dev/provenance/v1 provenance.json).")
	resolved := false
	if prov != nil {
		full, err := s.SupplyChain.GetAttestation(ctx, tx, tenantID, a, prov.ID)
		if err != nil {
			return nil, err
		}
		if st, _, err := full.Envelope.Decode(); err == nil {
			resolved = strings.Contains(string(st.Predicate), `"resolvedDependencies"`) && strings.Contains(string(st.Predicate), `"digest"`)
		}
	}
	add("resolved_dependencies", resolved, map[bool]string{true: "provenance lists digest-pinned resolved dependencies", false: "provenance does not list digest-pinned resolved dependencies"}[resolved],
		"Record resolvedDependencies with digests (source commit, base images, toolchain) in the provenance.")
	var commit string
	_ = tx.QueryRow(ctx, `SELECT r.commit_sha FROM dl_run_artifacts ra JOIN dl_runs r ON r.id=ra.run_id WHERE ra.artifact_id=$1 AND r.commit_sha<>'' LIMIT 1`, a.ID).Scan(&commit)
	add("build_commit", commit != "", map[bool]string{true: "built from commit " + commit, false: "no build run with a commit is linked"}[commit != ""],
		"Link the artifact to the pipeline run that built it, so the source commit is known.")
	pass := 0
	for _, c := range out.Checks {
		if c.Status == "pass" {
			pass++
		}
	}
	out.Score = pass * 100 / len(out.Checks)
	return out, nil
}

// ---- pipeline templates (CAP-DEL-002, CAP-S2P-010/012) ----

// TemplateInput selects a CI configuration to generate.
type TemplateInput struct {
	Provider   string `json:"provider"` // github_actions | gitlab_ci
	Language   string `json:"language"` // go | node | python | java | generic
	Image      string `json:"image"`    // registry/repo the build pushes
	PipelineID string `json:"pipeline_id"`
	Security   bool   `json:"security"` // add secret scanning, SBOM and vulnerability scanning
}

var langSteps = map[string][2]string{ // build, test (writing JUnit XML to report.xml)
	"go":      {"go build ./...", "go run gotest.tools/gotestsum@v1.12.0 --junitfile report.xml ./..."},
	"node":    {"npm ci && npm run build", "npx vitest run --reporter=junit --outputFile=report.xml"},
	"python":  {"pip install -r requirements.txt", "pytest --junitxml=report.xml"},
	"java":    {"mvn -B -DskipTests package", "mvn -B test && cp target/surefire-reports/*.xml report.xml"},
	"generic": {"make build", "make test"},
}

// Template generates a CI configuration that builds, tests, and reports runs, tests, SBOMs and
// signatures to AETHERION with the aeth CLI. The output is a starting point to review, not a
// pipeline AETHERION runs.
func Template(in TemplateInput) (string, string, error) {
	steps, ok := langSteps[in.Language]
	if !ok {
		return "", "", bad("language must be go, node, python, java or generic")
	}
	if in.Image == "" {
		in.Image = "registry.example.com/team/app"
	}
	if strings.ContainsAny(in.Image, " \n\"'$`") || strings.ContainsAny(in.PipelineID, " \n\"'$`") {
		return "", "", bad("image and pipeline_id must not contain spaces or quotes")
	}
	pid := in.PipelineID
	if pid == "" {
		pid = "<pipeline-id>"
	}
	sec := []string{}
	if in.Security {
		sec = []string{
			"gitleaks detect --no-banner --report-format sarif --report-path gitleaks.sarif",
			"syft " + in.Image + "@$DIGEST -o cyclonedx-json > sbom.json",
			"aeth artifact sbom $ARTIFACT_ID sbom.json",
			"grype sbom:sbom.json --fail-on critical",
		}
	}
	report := []string{
		"ARTIFACT_ID=$(aeth artifact register " + in.Image + " $DIGEST --json | jq -r .id)",
		"aeth pipelines report-tests " + pid + " $RUN_ID report.xml",
		"aeth pipelines link-artifact " + pid + " $RUN_ID $ARTIFACT_ID",
	}
	report = append(report, sec...)
	report = append(report, "aeth artifact sign $ARTIFACT_ID")
	var b strings.Builder
	switch in.Provider {
	case "github_actions", "":
		b.WriteString("# Generated by AETHERION. Review before committing.\nname: build\non:\n  push:\n    branches: [main]\n  pull_request:\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-latest\n    env:\n      AETH_URL: ${{ vars.AETH_URL }}\n      AETH_TOKEN: ${{ secrets.AETH_TOKEN }}\n      RUN_ID: ${{ github.run_id }}\n    steps:\n      - uses: actions/checkout@v4\n")
		fmt.Fprintf(&b, "      - name: Build\n        run: %s\n      - name: Test\n        run: %s\n", steps[0], steps[1])
		b.WriteString("      - name: Build and push image\n        id: image\n        run: echo \"DIGEST=$(./scripts/push-image.sh)\" >> \"$GITHUB_ENV\"\n")
		b.WriteString("      - name: Report to AETHERION\n        # Only trusted branches report and sign; pull requests from forks never get the token.\n        if: github.event_name == 'push'\n        run: |\n")
		for _, l := range report {
			b.WriteString("          " + l + "\n")
		}
		return ".github/workflows/build.yml", b.String(), nil
	case "gitlab_ci":
		b.WriteString("# Generated by AETHERION. Review before committing.\nstages: [build, test, report]\nvariables:\n  RUN_ID: $CI_PIPELINE_ID\n")
		fmt.Fprintf(&b, "build:\n  stage: build\n  script:\n    - %s\n    - echo \"DIGEST=$(./scripts/push-image.sh)\" > build.env\n  artifacts:\n    reports:\n      dotenv: build.env\n", steps[0])
		fmt.Fprintf(&b, "test:\n  stage: test\n  script:\n    - %s\n  artifacts:\n    when: always\n    reports:\n      junit: report.xml\n    paths: [report.xml]\n", steps[1])
		b.WriteString("report:\n  stage: report\n  # Protected branches only, so merge requests from forks never get the token.\n  rules:\n    - if: $CI_COMMIT_REF_PROTECTED == \"true\"\n  script:\n")
		for _, l := range report {
			b.WriteString("    - " + l + "\n")
		}
		return ".gitlab-ci.yml", b.String(), nil
	}
	return "", "", bad("provider must be github_actions or gitlab_ci")
}
