package git

import (
	"context"
	"errors"
	"io"
	"path"
	"strings"
	"time"

	gogit "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/storage/memory"

	"github.com/go-git/go-billy/v5/memfs"

	"github.com/aetherion/aetherion/pkg/provider"
)

// MaxFileBytes bounds a file written by git.commit_file.
const MaxFileBytes = 1 << 20

type fileChange struct{ repo, branch, path, content, message string }

func validBranch(b string) bool {
	return b != "" && len(b) <= 200 && !strings.ContainsAny(b, " ~^:?*[\\") && !strings.Contains(b, "..") && !strings.HasPrefix(b, "-") && !strings.HasSuffix(b, ".lock")
}

func validPath(n string) bool {
	clean := path.Clean(n)
	return n != "" && clean == n && !path.IsAbs(n) && !strings.HasPrefix(n, "../") && n != ".." && n != ".git" && !strings.HasPrefix(n, ".git/") && len(n) <= 400
}

func parseFileChange(r provider.ChangeRequest) (fileChange, error) {
	f := fileChange{repo: provider.StringParam(r.Params, "repository"), branch: provider.StringParam(r.Params, "branch"), path: provider.StringParam(r.Params, "path"),
		content: provider.StringParam(r.Params, "content"), message: provider.StringParam(r.Params, "message")}
	switch {
	case !ValidRepository(f.repo):
		return f, provider.Business("repository must be an owner/name path")
	case !validBranch(f.branch):
		return f, provider.Business("branch is not a valid branch name")
	case !validPath(f.path):
		return f, provider.Business("path must be a clean relative path outside .git")
	case len(f.content) > MaxFileBytes:
		return f, provider.Business("content is larger than %d bytes", MaxFileBytes)
	}
	if f.message == "" {
		f.message = "Update " + f.path
	}
	if len(f.message) > 2000 {
		return f, provider.Business("message is longer than 2000 characters")
	}
	return f, nil
}

// clone fetches one branch into memory (nothing is checked out to disk or executed).
func (s *server) clone(ctx context.Context, repo, branch string) (*gogit.Repository, error) {
	r, err := gogit.CloneContext(ctx, memory.NewStorage(), memfs.New(), &gogit.CloneOptions{URL: s.repoURL(repo), Auth: s.auth,
		ReferenceName: plumbing.NewBranchReferenceName(branch), SingleBranch: true, Tags: gogit.NoTags})
	if err != nil {
		if errors.Is(err, plumbing.ErrReferenceNotFound) || strings.Contains(err.Error(), "couldn't find remote ref") {
			return nil, provider.WithCode(provider.Business("branch %s does not exist in %s", branch, repo), provider.CodeNotFound)
		}
		return nil, classify("clone "+repo, err)
	}
	return r, nil
}

// ReadFile returns a file's content on a branch (nil when absent) and the branch head.
func ReadFile(ctx context.Context, cn provider.Connection, repo, branch, name string) (*string, string, error) {
	s, err := open(cn)
	if err != nil {
		return nil, "", err
	}
	r, err := s.clone(ctx, repo, branch)
	if err != nil {
		return nil, "", err
	}
	head, err := r.Head()
	if err != nil {
		return nil, "", provider.Transient("head", err)
	}
	c, err := r.CommitObject(head.Hash())
	if err != nil {
		return nil, "", provider.Transient("commit", err)
	}
	f, err := c.File(name)
	if errors.Is(err, object.ErrFileNotFound) {
		return nil, head.Hash().String(), nil
	}
	if err != nil {
		return nil, "", provider.Transient("read "+name, err)
	}
	rd, err := f.Reader()
	if err != nil {
		return nil, "", provider.Transient("read "+name, err)
	}
	defer rd.Close()
	b, err := io.ReadAll(io.LimitReader(rd, MaxFileBytes+1))
	if err != nil {
		return nil, "", provider.Transient("read "+name, err)
	}
	str := string(b)
	return &str, head.Hash().String(), nil
}

// CommitFile writes one file on branch as a new commit on top of its head and pushes
// fast-forward only. It reports whether anything changed.
func CommitFile(ctx context.Context, cn provider.Connection, repo, branch, name, content, message, _ string) (string, bool, error) {
	s, err := open(cn)
	if err != nil {
		return "", false, err
	}
	r, err := s.clone(ctx, repo, branch)
	if err != nil {
		return "", false, err
	}
	wt, err := r.Worktree()
	if err != nil {
		return "", false, provider.Transient("worktree", err)
	}
	if d := path.Dir(name); d != "." {
		if err := wt.Filesystem.MkdirAll(d, 0o755); err != nil {
			return "", false, provider.Transient("write", err)
		}
	}
	fh, err := wt.Filesystem.Create(name)
	if err != nil {
		return "", false, provider.Transient("write", err)
	}
	if _, err := fh.Write([]byte(content)); err != nil {
		fh.Close()
		return "", false, provider.Transient("write", err)
	}
	fh.Close()
	if _, err := wt.Add(name); err != nil {
		return "", false, provider.Transient("add", err)
	}
	st, err := wt.Status()
	if err != nil {
		return "", false, provider.Transient("status", err)
	}
	if st.IsClean() {
		head, _ := r.Head()
		return head.Hash().String(), false, nil
	}
	sig := &object.Signature{Name: "AETHERION", Email: "aetherion@localhost", When: time.Now().UTC()}
	h, err := wt.Commit(message, &gogit.CommitOptions{Author: sig, Committer: sig})
	if err != nil {
		return "", false, provider.Transient("commit", err)
	}
	ref := "refs/heads/" + branch
	// No force: a branch that moved meanwhile is rejected and the change fails for review.
	err = r.PushContext(ctx, &gogit.PushOptions{RemoteName: "origin", Auth: s.auth, RefSpecs: []config.RefSpec{config.RefSpec(ref + ":" + ref)}})
	if err != nil && !errors.Is(err, gogit.NoErrAlreadyUpToDate) {
		return "", false, classify("push "+repo, err)
	}
	after, err := s.refs(ctx, repo, false)
	if err != nil {
		return "", false, err
	}
	if after[ref] != h.String() {
		return "", false, provider.Business("%s on %s points at %q after the push, expected %s", ref, repo, after[ref], h)
	}
	return h.String(), true, nil
}
