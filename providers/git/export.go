package git

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"regexp"
	"strings"

	gogit "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/storage/memory"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Export limits.
const (
	MaxExportBytes = 256 << 20
	MaxExportFiles = 50000
)

var refRe = regexp.MustCompile(`^[A-Za-z0-9._/\-]{1,200}$`)

// Exported is a source tree taken from one commit.
type Exported struct {
	Commit  string `json:"commit"`
	Ref     string `json:"ref"`
	Files   int    `json:"files"`
	Bytes   int64  `json:"bytes"`
	Skipped int    `json:"skipped"` // symlinks and submodules, which are not exported
	Tar     []byte `json:"-"`
}

// Export fetches one branch or tag of repo (shallow, into memory) and returns the tree of its
// commit as a tar of regular files and directories. Symlinks and submodules are left out;
// nothing in the repository is executed.
func Export(ctx context.Context, cn provider.Connection, repo, ref string) (*Exported, error) {
	if !ValidRepository(repo) {
		return nil, provider.Permanent("invalid repository path", nil)
	}
	if ref == "" {
		ref = "main"
	}
	if !refRe.MatchString(ref) || strings.Contains(ref, "..") {
		return nil, provider.Permanent("invalid ref", nil)
	}
	s, err := open(cn)
	if err != nil {
		return nil, err
	}
	names := []plumbing.ReferenceName{plumbing.ReferenceName(ref)}
	if !strings.HasPrefix(ref, "refs/") {
		names = []plumbing.ReferenceName{plumbing.NewBranchReferenceName(ref), plumbing.NewTagReferenceName(ref)}
	}
	var r *gogit.Repository
	var used plumbing.ReferenceName
	for _, n := range names {
		r, err = gogit.CloneContext(ctx, memory.NewStorage(), nil, &gogit.CloneOptions{URL: s.repoURL(repo), Auth: s.auth, ReferenceName: n,
			SingleBranch: true, Depth: 1, Tags: gogit.NoTags, NoCheckout: true})
		if err == nil {
			used = n
			break
		}
		if !errors.Is(err, plumbing.ErrReferenceNotFound) && !strings.Contains(err.Error(), "couldn't find remote ref") {
			return nil, classify("fetch "+repo, err)
		}
	}
	if r == nil {
		return nil, provider.WithCode(provider.Business("%s has no branch or tag %q", repo, ref), provider.CodeNotFound)
	}
	head, err := r.Reference(used, true)
	if err != nil {
		head, err = r.Head()
		if err != nil {
			return nil, provider.Transient("resolve "+ref, err)
		}
	}
	hash := head.Hash()
	if tag, err := r.TagObject(hash); err == nil {
		c, err := tag.Commit()
		if err != nil {
			return nil, provider.Transient("tag "+ref, err)
		}
		hash = c.Hash
	}
	commit, err := r.CommitObject(hash)
	if err != nil {
		return nil, provider.Transient("commit of "+ref, err)
	}
	tree, err := commit.Tree()
	if err != nil {
		return nil, provider.Transient("tree of "+ref, err)
	}
	out := &Exported{Commit: commit.Hash.String(), Ref: used.String()}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	dirs := map[string]bool{}
	mkdir := func(p string) error {
		parts := strings.Split(p, "/")
		for i := 1; i < len(parts); i++ {
			d := strings.Join(parts[:i], "/")
			if !dirs[d] {
				dirs[d] = true
				if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: d + "/", Mode: 0o755, ModTime: commit.Committer.When}); err != nil {
					return err
				}
			}
		}
		return nil
	}
	err = tree.Files().ForEach(func(f *object.File) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if f.Mode != filemode.Regular && f.Mode != filemode.Executable {
			out.Skipped++
			return nil
		}
		out.Files++
		out.Bytes += f.Size
		if out.Files > MaxExportFiles || out.Bytes > MaxExportBytes {
			return provider.Business("%s@%s is larger than %d files or %d bytes", repo, ref, MaxExportFiles, MaxExportBytes)
		}
		if err := mkdir(f.Name); err != nil {
			return err
		}
		mode := int64(0o644)
		if f.Mode == filemode.Executable {
			mode = 0o755
		}
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: f.Name, Mode: mode, Size: f.Size, ModTime: commit.Committer.When}); err != nil {
			return err
		}
		rd, err := f.Reader()
		if err != nil {
			return err
		}
		defer rd.Close()
		_, err = io.CopyN(tw, rd, f.Size)
		return err
	})
	if err != nil {
		var pe *provider.Error
		if errors.As(err, &pe) {
			return nil, err
		}
		return nil, provider.Transient("export "+repo, err)
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	out.Tar = buf.Bytes()
	return out, nil
}
