package git

import (
	"context"
	"errors"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	gogit "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing/object"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Initialize creates the first commit of an empty repository with the given files on branch
// and pushes it (CAP-S2P-006). It refuses a repository that already has any ref, so it never
// rewrites someone's history. The pushed ref is read back and must equal the new commit.
func Initialize(ctx context.Context, cn provider.Connection, repo, branch, message string, files map[string]string, workdir string) (string, error) {
	if !ValidRepository(repo) {
		return "", provider.Permanent("invalid repository path", nil)
	}
	if branch == "" || strings.ContainsAny(branch, " ~^:?*[\\") || strings.Contains(branch, "..") {
		return "", provider.Permanent("invalid branch name", nil)
	}
	s, err := open(cn)
	if err != nil {
		return "", err
	}
	there, err := s.refs(ctx, repo, true)
	if err != nil {
		return "", err
	}
	if len(there) > 0 {
		return "", provider.Business("%s already has %d refs; initialization only writes to an empty repository", repo, len(there))
	}
	dir, err := os.MkdirTemp(workdir, "git-init-")
	if err != nil {
		return "", provider.Transient("work directory", err)
	}
	defer os.RemoveAll(dir)
	r, err := gogit.PlainInit(dir, false)
	if err != nil {
		return "", provider.Transient("init", err)
	}
	wt, err := r.Worktree()
	if err != nil {
		return "", provider.Transient("worktree", err)
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		clean := path.Clean(n)
		if clean != n || path.IsAbs(n) || strings.HasPrefix(n, "../") || n == ".." || strings.HasPrefix(n, ".git/") || n == ".git" {
			return "", provider.Permanent("invalid file path "+n, nil)
		}
		p := filepath.Join(dir, filepath.FromSlash(n))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return "", provider.Transient("write", err)
		}
		mode := os.FileMode(0o644)
		if strings.HasSuffix(n, ".sh") {
			mode = 0o755
		}
		if err := os.WriteFile(p, []byte(files[n]), mode); err != nil {
			return "", provider.Transient("write", err)
		}
		if _, err := wt.Add(n); err != nil {
			return "", provider.Transient("add", err)
		}
	}
	sig := &object.Signature{Name: "AETHERION", Email: "aetherion@localhost", When: time.Now().UTC()}
	h, err := wt.Commit(message, &gogit.CommitOptions{Author: sig, Committer: sig})
	if err != nil {
		return "", provider.Transient("commit", err)
	}
	ref := "refs/heads/" + branch
	if _, err := r.CreateRemote(&config.RemoteConfig{Name: "target", URLs: []string{s.repoURL(repo)}}); err != nil {
		return "", provider.Transient("remote", err)
	}
	head, err := r.Head()
	if err != nil {
		return "", provider.Transient("head", err)
	}
	err = r.PushContext(ctx, &gogit.PushOptions{RemoteName: "target", Auth: s.auth, RefSpecs: []config.RefSpec{config.RefSpec(head.Name().String() + ":" + ref)}})
	if err != nil && !errors.Is(err, gogit.NoErrAlreadyUpToDate) {
		return "", classify("push "+repo, err)
	}
	after, err := s.refs(ctx, repo, false)
	if err != nil {
		return "", err
	}
	if after[ref] != h.String() {
		return "", provider.Business("%s on %s points at %q after the push, expected %s", ref, repo, after[ref], h)
	}
	return h.String(), nil
}
