package githooks

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Fake credentials are assembled at run time so this file contains no secret-shaped literal.
var (
	fakeAWS    = "AKIA" + strings.Repeat("Q7", 8)
	fakeGitHub = "ghp" + "_" + strings.Repeat("aB3", 12)
	fakeURL    = "postgres://app:" + "s3cr3t-pw" + "@db.internal:5432/app"
)

func TestScanLine(t *testing.T) {
	for line, want := range map[string]string{
		"key = \"" + fakeAWS + "\"":                      "aws_access_key",
		"token: " + fakeGitHub:                           "github_token",
		"DATABASE_URL=" + fakeURL:                        "url_password",
		"-----BEGIN OPENSSH " + "PRIVATE KEY-----":       "private_key",
		"DATABASE_URL=postgres://app:${PASSWORD}@db/app": "",
		"https://example.com/path":                       "",
		"func main() {}":                                 "",
	} {
		if got := ScanLine(line); got != want {
			t.Errorf("%q: got %q want %q", line, got, want)
		}
	}
}

// TestRealGitHooks installs the hooks with a real aeth binary into a real repository and drives
// them through git commit and git push.
func TestRealGitHooks(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("SKIPPED: git not installed")
	}
	ctx := context.Background()
	tmp := t.TempDir()
	aeth := filepath.Join(tmp, "aeth")
	_, file, _, _ := runtime.Caller(0)
	build := exec.Command("go", "build", "-o", aeth, "./cmd/aeth")
	build.Dir = filepath.Join(filepath.Dir(file), "..", "..")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build aeth: %v %s", err, out)
	}
	remote, repo := filepath.Join(tmp, "remote.git"), filepath.Join(tmp, "repo")
	env := append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.test",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.test", "HOME="+tmp)
	run := func(dir string, args ...string) (string, error) {
		cmd := exec.Command("git", args...)
		cmd.Dir, cmd.Env = dir, env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	must := func(dir string, args ...string) string {
		out, err := run(dir, args...)
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return out
	}
	must(tmp, "init", "-q", "--bare", "-b", "main", remote)
	must(tmp, "init", "-q", "-b", "main", repo)
	must(repo, "remote", "add", "origin", remote)
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(repo, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// A hook someone else wrote is kept, then moved aside with --force and restored on uninstall.
	hooksDir, err := HooksDir(ctx, repo)
	if err != nil {
		t.Fatal(err)
	}
	foreign := "#!/bin/sh\necho team hook\n"
	_ = os.MkdirAll(hooksDir, 0o755)
	_ = os.WriteFile(filepath.Join(hooksDir, "pre-commit"), []byte(foreign), 0o755)
	sts, err := Install(ctx, repo, aeth, false)
	if err != nil || sts[0].Changed != "kept" || sts[1].Changed != "installed" {
		t.Fatalf("install without force: %+v %v", sts, err)
	}
	if sts, err = Install(ctx, repo, aeth, true); err != nil || sts[0].Changed != "replaced" || !sts[0].Backup {
		t.Fatalf("install with force: %+v %v", sts, err)
	}

	// pre-commit: a clean commit passes.
	write("main.go", "package main\n\nfunc main() {}\n")
	must(repo, "add", ".")
	must(repo, "commit", "-q", "-m", "feat: first")
	must(repo, "push", "-q", "origin", "main")

	// A staged secret is refused, and the value is never printed.
	write("config.env", "DATABASE_URL="+fakeURL+"\nAWS_KEY="+fakeAWS+"\n")
	must(repo, "add", ".")
	out, err := run(repo, "commit", "-q", "-m", "feat: config")
	if err == nil || !strings.Contains(out, "config.env:1") || !strings.Contains(out, "url_password") || !strings.Contains(out, "config.env:2") || !strings.Contains(out, "aws_access_key") {
		t.Fatalf("secret commit was not refused: %v\n%s", err, out)
	}
	if strings.Contains(out, "s3cr3t-pw") || strings.Contains(out, fakeAWS) {
		t.Fatalf("hook output leaked the secret: %s", out)
	}
	// A line marked as a fake is allowed.
	write("config.env", "AWS_KEY="+fakeAWS+" # aeth:allow-secret (documentation example)\n")
	must(repo, "add", ".")
	must(repo, "commit", "-q", "-m", "docs: example key")

	// Conflict markers and oversized files.
	write("merge.txt", "a\n<<<<<<< HEAD\nb\n=======\nc\n>>>>>>> branch\n")
	must(repo, "config", "aeth.hooks.maxFileSize", "1000")
	write("big.bin", strings.Repeat("x", 2000))
	must(repo, "add", ".")
	out, err = run(repo, "commit", "-q", "-m", "chore: merge")
	if err == nil || !strings.Contains(out, "conflict_marker") || !strings.Contains(out, "large_file") || !strings.Contains(out, "big.bin") {
		t.Fatalf("conflict markers and large file: %v\n%s", err, out)
	}
	must(repo, "rm", "-q", "--cached", "merge.txt", "big.bin")

	// commit-msg: Conventional Commits when configured.
	must(repo, "config", "aeth.hooks.conventionalCommits", "true")
	write("README.md", "# demo\n")
	must(repo, "add", "README.md")
	if out, err = run(repo, "commit", "-q", "-m", "added readme"); err == nil || !strings.Contains(out, "type(scope): summary") {
		t.Fatalf("non-conventional message accepted: %v\n%s", err, out)
	}
	if out, err = run(repo, "commit", "-q", "-m", "wip(docs): readme"); err == nil || !strings.Contains(out, `type "wip"`) {
		t.Fatalf("unknown type accepted: %v\n%s", err, out)
	}
	must(repo, "commit", "-q", "-m", "docs(readme): add a title")

	// pre-push: a secret that reached history with --no-verify is caught before it leaves.
	write("leak.txt", "token="+fakeGitHub+"\n")
	must(repo, "add", "leak.txt")
	must(repo, "commit", "-q", "--no-verify", "-m", "chore: oops")
	leak := strings.TrimSpace(must(repo, "rev-parse", "HEAD"))
	out, err = run(repo, "push", "-q", "origin", "main")
	if err == nil || !strings.Contains(out, "github_token") || !strings.Contains(out, leak[:12]+" leak.txt:1") {
		t.Fatalf("push with a secret was not refused: %v\n%s", err, out)
	}
	if strings.Contains(out, fakeGitHub) {
		t.Fatalf("pre-push leaked the secret: %s", out)
	}
	// Remove it from history and push; only the new commits are scanned, so earlier allowed lines pass.
	must(repo, "reset", "-q", "--hard", "HEAD~1")
	must(repo, "push", "-q", "origin", "main")
	// A new branch carrying the secret is refused too.
	must(repo, "checkout", "-q", "-b", "topic")
	write("leak.txt", "token="+fakeGitHub+"\n")
	must(repo, "add", "leak.txt")
	must(repo, "commit", "-q", "--no-verify", "-m", "chore: oops again")
	if out, err = run(repo, "push", "-q", "origin", "topic"); err == nil || !strings.Contains(out, "github_token") {
		t.Fatalf("new branch with a secret: %v\n%s", err, out)
	}
	must(repo, "reset", "-q", "--hard", "HEAD~1")
	must(repo, "checkout", "-q", "main")

	// Protected branches refuse direct pushes.
	must(repo, "config", "aeth.hooks.protectedBranches", "main")
	write("x.txt", "x\n")
	must(repo, "add", "x.txt")
	must(repo, "commit", "-q", "-m", "fix: x")
	if out, err = run(repo, "push", "-q", "origin", "main"); err == nil || !strings.Contains(out, "protected_branch") {
		t.Fatalf("direct push to a protected branch: %v\n%s", err, out)
	}
	must(repo, "push", "-q", "origin", "main:review/x")

	// Status and uninstall: the team's hook is back exactly as it was.
	if sts, err := List(ctx, repo); err != nil || sts[0].State != "managed" || sts[2].State != "managed" {
		t.Fatalf("status: %+v %v", sts, err)
	}
	if sts, err = Uninstall(ctx, repo); err != nil || sts[0].Changed != "restored" || sts[1].Changed != "removed" {
		t.Fatalf("uninstall: %+v %v", sts, err)
	}
	if b, _ := os.ReadFile(filepath.Join(hooksDir, "pre-commit")); string(b) != foreign {
		t.Fatalf("team hook not restored: %q", b)
	}
	if _, err := os.Stat(filepath.Join(hooksDir, "pre-push")); !os.IsNotExist(err) {
		t.Fatalf("pre-push still present: %v", err)
	}
}
