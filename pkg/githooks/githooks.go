// Package githooks installs and runs AETHERION's local Git hooks (CAP-DEV-020): a pre-commit
// hook that blocks staged secrets, conflict markers and oversized files, a commit-msg hook that
// can enforce Conventional Commits, and a pre-push hook that scans every commit being pushed.
// Hooks are small shell shims that call the aeth binary; hooks written by anyone else are never
// overwritten without --force, and are kept and restored on uninstall.
package githooks

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Hooks are the hooks AETHERION manages.
var Hooks = []string{"pre-commit", "commit-msg", "pre-push"}

const marker = "# managed by aeth (AETHERION git hooks)"

// git runs git in dir and returns stdout.
func git(ctx context.Context, dir string, stdin []byte, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return out, fmt.Errorf("git %s: %v: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// HooksDir returns the directory Git reads hooks from (core.hooksPath or .git/hooks).
func HooksDir(ctx context.Context, repo string) (string, error) {
	out, err := git(ctx, repo, nil, "rev-parse", "--path-format=absolute", "--git-path", "hooks")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// Status is the state of one hook.
type Status struct {
	Hook    string `json:"hook"`
	Path    string `json:"path"`
	State   string `json:"state"` // managed | foreign | absent
	Backup  bool   `json:"backup"`
	Changed string `json:"changed,omitempty"` // installed | replaced | kept | removed | restored
}

func shim(aeth, hook string) string {
	return fmt.Sprintf("#!/bin/sh\n%s\n# Remove with: aeth hooks uninstall\nexec %s hooks run %s \"$@\"\n", marker, shellQuote(aeth), hook)
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func state(p string) (string, error) {
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return "absent", nil
	}
	if err != nil {
		return "", err
	}
	if bytes.Contains(b, []byte(marker)) {
		return "managed", nil
	}
	return "foreign", nil
}

// List reports the state of every managed hook.
func List(ctx context.Context, repo string) ([]Status, error) {
	dir, err := HooksDir(ctx, repo)
	if err != nil {
		return nil, err
	}
	out := []Status{}
	for _, h := range Hooks {
		p := filepath.Join(dir, h)
		st, err := state(p)
		if err != nil {
			return nil, err
		}
		_, berr := os.Stat(p + ".pre-aeth")
		out = append(out, Status{Hook: h, Path: p, State: st, Backup: berr == nil})
	}
	return out, nil
}

// Install writes the hook shims. aeth is the absolute path of the binary the hooks call. A hook
// someone else wrote is kept unless force is set; then it is moved to HOOK.pre-aeth.
func Install(ctx context.Context, repo, aeth string, force bool) ([]Status, error) {
	if !filepath.IsAbs(aeth) {
		return nil, fmt.Errorf("aeth path must be absolute")
	}
	sts, err := List(ctx, repo)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(sts[0].Path), 0o755); err != nil {
		return nil, err
	}
	for i := range sts {
		s := &sts[i]
		switch s.State {
		case "foreign":
			if !force {
				s.Changed = "kept"
				continue
			}
			if s.Backup {
				return nil, fmt.Errorf("%s: a backup %s.pre-aeth already exists", s.Hook, s.Path)
			}
			if err := os.Rename(s.Path, s.Path+".pre-aeth"); err != nil {
				return nil, err
			}
			s.Backup, s.Changed = true, "replaced"
		case "managed":
			s.Changed = "updated"
		default:
			s.Changed = "installed"
		}
		if err := os.WriteFile(s.Path, []byte(shim(aeth, s.Hook)), 0o755); err != nil {
			return nil, err
		}
		s.State = "managed"
	}
	return sts, nil
}

// Uninstall removes managed hooks and puts back any hook Install moved aside.
func Uninstall(ctx context.Context, repo string) ([]Status, error) {
	sts, err := List(ctx, repo)
	if err != nil {
		return nil, err
	}
	for i := range sts {
		s := &sts[i]
		if s.State != "managed" {
			continue
		}
		if err := os.Remove(s.Path); err != nil {
			return nil, err
		}
		s.State, s.Changed = "absent", "removed"
		if s.Backup {
			if err := os.Rename(s.Path+".pre-aeth", s.Path); err != nil {
				return nil, err
			}
			s.State, s.Backup, s.Changed = "foreign", false, "restored"
		}
	}
	return sts, nil
}

// ---- configuration (git config, so it can be set per repository or globally) ----

// Config is read from git config keys aeth.hooks.*.
type Config struct {
	MaxFileBytes     int64  // aeth.hooks.maxFileSize (bytes, default 5 MiB, 0 disables)
	Conventional     bool   // aeth.hooks.conventionalCommits
	ProtectedBranch  string // aeth.hooks.protectedBranches: comma-separated, direct pushes refused
	SkipSecretScan   bool   // aeth.hooks.skipSecrets (for repositories of test fixtures)
	AllowMarker      string // inline marker that allows one line: "aeth:allow-secret"
	ConventionalType []string
}

func configValue(ctx context.Context, repo, key string) string {
	out, err := git(ctx, repo, nil, "config", "--get", key)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// LoadConfig reads the hook configuration of a repository.
func LoadConfig(ctx context.Context, repo string) Config {
	c := Config{MaxFileBytes: 5 << 20, AllowMarker: "aeth:allow-secret",
		ConventionalType: []string{"feat", "fix", "docs", "style", "refactor", "perf", "test", "build", "ci", "chore", "revert"}}
	if v := configValue(ctx, repo, "aeth.hooks.maxFileSize"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
			c.MaxFileBytes = n
		}
	}
	c.Conventional = configValue(ctx, repo, "aeth.hooks.conventionalCommits") == "true"
	c.ProtectedBranch = configValue(ctx, repo, "aeth.hooks.protectedBranches")
	c.SkipSecretScan = configValue(ctx, repo, "aeth.hooks.skipSecrets") == "true"
	return c
}

// ---- checks ----

// Problem is one reason a hook refuses. Secret values are never included.
type Problem struct {
	Kind   string `json:"kind"`
	File   string `json:"file,omitempty"`
	Line   int    `json:"line,omitempty"`
	Commit string `json:"commit,omitempty"`
	Detail string `json:"detail"`
}

func (p Problem) String() string {
	loc := p.File
	if p.Line > 0 {
		loc += ":" + strconv.Itoa(p.Line)
	}
	if p.Commit != "" {
		loc = p.Commit[:min(12, len(p.Commit))] + " " + loc
	}
	return fmt.Sprintf("%-16s %s  %s", p.Kind, loc, p.Detail)
}

var secretPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"private_key", regexp.MustCompile(`-----BEGIN ((RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----`)},
	{"aws_access_key", regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"github_token", regexp.MustCompile(`\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}`)},
	{"gitlab_token", regexp.MustCompile(`\bglpat-[A-Za-z0-9_\-]{20}\b`)},
	{"slack_token", regexp.MustCompile(`\bxox[abpors]-[A-Za-z0-9-]{10,}`)},
	{"google_api_key", regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`)},
	{"stripe_key", regexp.MustCompile(`\b[rs]k_live_[0-9A-Za-z]{20,}`)},
	{"llm_api_key", regexp.MustCompile(`\bsk-(ant-|proj-)?[A-Za-z0-9_\-]{32,}`)},
	{"aetherion_token", regexp.MustCompile(`\b(aet|aes|aeth)_[A-Za-z0-9_\-]{24,}`)},
	{"url_password", regexp.MustCompile(`\b[a-z][a-z0-9+.\-]*://[^\s:/@'"]+:[^\s@/'"$%{}<>]{6,}@[A-Za-z0-9.\-]+`)},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}`)},
}

// ScanLine reports the kind of secret on a line, or "".
func ScanLine(line string) string {
	for _, p := range secretPatterns {
		if p.re.MatchString(line) {
			return p.name
		}
	}
	return ""
}

var hunkRe = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@`)

// scanDiff reads a unified diff with zero context and reports secrets and conflict markers on
// added lines.
func scanDiff(diff []byte, c Config, commit string, checkConflicts bool) []Problem {
	var out []Problem
	file, line := "", 0
	sc := bufio.NewScanner(bytes.NewReader(diff))
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	for sc.Scan() {
		l := sc.Text()
		switch {
		case strings.HasPrefix(l, "+++ "):
			file = strings.TrimPrefix(strings.TrimPrefix(l, "+++ "), "b/")
		case strings.HasPrefix(l, "@@"):
			if m := hunkRe.FindStringSubmatch(l); m != nil {
				line, _ = strconv.Atoi(m[1])
			}
		case strings.HasPrefix(l, "+"):
			text := l[1:]
			if !c.SkipSecretScan && !strings.Contains(text, c.AllowMarker) {
				if k := ScanLine(text); k != "" {
					out = append(out, Problem{Kind: "secret", File: file, Line: line, Commit: commit, Detail: k + " (value not shown; add \"" + c.AllowMarker + "\" to the line if it is a fake)"})
				}
			}
			if checkConflicts && (strings.HasPrefix(text, "<<<<<<< ") || strings.HasPrefix(text, ">>>>>>> ") || text == "=======") {
				out = append(out, Problem{Kind: "conflict_marker", File: file, Line: line, Commit: commit, Detail: "merge conflict marker"})
			}
			line++
		case strings.HasPrefix(l, " "):
			line++
		}
	}
	return out
}

// PreCommit checks the staged changes.
func PreCommit(ctx context.Context, repo string, c Config) ([]Problem, error) {
	diff, err := git(ctx, repo, nil, "diff", "--cached", "--no-color", "--no-ext-diff", "-U0", "--diff-filter=ACMR", "--text")
	if err != nil {
		return nil, err
	}
	probs := scanDiff(diff, c, "", true)
	if c.MaxFileBytes > 0 {
		out, err := git(ctx, repo, nil, "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR")
		if err != nil {
			return nil, err
		}
		for _, f := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
			if f == "" {
				continue
			}
			sz, err := git(ctx, repo, nil, "cat-file", "-s", ":"+f)
			if err != nil {
				return nil, err
			}
			if n, _ := strconv.ParseInt(strings.TrimSpace(string(sz)), 10, 64); n > c.MaxFileBytes {
				probs = append(probs, Problem{Kind: "large_file", File: f, Detail: fmt.Sprintf("%d bytes, at most %d (aeth.hooks.maxFileSize)", n, c.MaxFileBytes)})
			}
		}
	}
	return probs, nil
}

var conventionalRe = regexp.MustCompile(`^([a-z]+)(\([A-Za-z0-9._/\-]+\))?!?: \S`)

// CommitMsg checks a commit message file.
func CommitMsg(path string, c Config) ([]Problem, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var lines []string
	for _, l := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(l, "#") {
			lines = append(lines, l)
		}
	}
	subject := ""
	for _, l := range lines {
		if strings.TrimSpace(l) != "" {
			subject = strings.TrimSpace(l)
			break
		}
	}
	var probs []Problem
	if subject == "" {
		return []Problem{{Kind: "commit_message", Detail: "empty commit message"}}, nil
	}
	for i, l := range lines {
		if !c.SkipSecretScan && !strings.Contains(l, c.AllowMarker) {
			if k := ScanLine(l); k != "" {
				probs = append(probs, Problem{Kind: "secret", File: "COMMIT_EDITMSG", Line: i + 1, Detail: k + " in the commit message"})
			}
		}
	}
	if c.Conventional && !strings.HasPrefix(subject, "Merge ") && !strings.HasPrefix(subject, "Revert \"") && !strings.HasPrefix(subject, "fixup! ") && !strings.HasPrefix(subject, "squash! ") {
		m := conventionalRe.FindStringSubmatch(subject)
		switch {
		case m == nil:
			probs = append(probs, Problem{Kind: "commit_message", Detail: "subject must look like \"type(scope): summary\" (aeth.hooks.conventionalCommits)"})
		case !contains(c.ConventionalType, m[1]):
			probs = append(probs, Problem{Kind: "commit_message", Detail: fmt.Sprintf("type %q is not one of %s", m[1], strings.Join(c.ConventionalType, ", "))})
		}
		if len(subject) > 100 {
			probs = append(probs, Problem{Kind: "commit_message", Detail: fmt.Sprintf("subject is %d characters, at most 100", len(subject))})
		}
	}
	return probs, nil
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

const zeroSHA = "0000000000000000000000000000000000000000"

// PrePush checks every commit a push would add. stdin is what Git passes to pre-push:
// "<local ref> <local sha> <remote ref> <remote sha>" per line. remote is the remote's name.
func PrePush(ctx context.Context, repo, remote string, stdin []byte, c Config) ([]Problem, error) {
	var probs []Problem
	protected := map[string]bool{}
	for _, b := range strings.Split(c.ProtectedBranch, ",") {
		if b = strings.TrimSpace(b); b != "" {
			protected["refs/heads/"+b] = true
		}
	}
	for _, l := range strings.Split(strings.TrimSpace(string(stdin)), "\n") {
		f := strings.Fields(l)
		if len(f) != 4 {
			continue
		}
		local, remoteRef, remoteSHA := f[1], f[2], f[3]
		if strings.Trim(local, "0") == "" { // deletion
			if protected[remoteRef] {
				probs = append(probs, Problem{Kind: "protected_branch", Detail: "deleting " + remoteRef + " is refused (aeth.hooks.protectedBranches)"})
			}
			continue
		}
		if protected[remoteRef] {
			probs = append(probs, Problem{Kind: "protected_branch", Detail: "direct push to " + remoteRef + " is refused (aeth.hooks.protectedBranches); push a branch and open a review"})
		}
		rng := []string{local}
		if remoteSHA != zeroSHA {
			if _, err := git(ctx, repo, nil, "cat-file", "-e", remoteSHA+"^{commit}"); err == nil {
				rng = append(rng, "^"+remoteSHA)
			}
		}
		if len(rng) == 1 { // new branch: only commits not on any remote-tracking branch of this remote
			rng = append(rng, "--not", "--remotes="+remote)
		}
		out, err := git(ctx, repo, nil, append([]string{"rev-list", "--no-merges"}, rng...)...)
		if err != nil {
			return nil, err
		}
		for _, sha := range strings.Fields(string(out)) {
			diff, err := git(ctx, repo, nil, "show", "--no-color", "--no-ext-diff", "-U0", "--format=", "--diff-filter=ACMR", "--text", sha)
			if err != nil {
				return nil, err
			}
			probs = append(probs, scanDiff(diff, c, sha, true)...)
		}
	}
	return probs, nil
}
