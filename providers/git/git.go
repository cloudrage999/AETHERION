// Package git is the first-party provider for Git servers over HTTP(S) (Gitea, Forgejo,
// GitLab, GitHub and any server that speaks the smart HTTP protocol). It discovers the
// branches and tags of the configured repositories and mirrors refs between servers for
// source-control migrations (CAP-MIG-025). It never runs hooks or code from a repository:
// objects are only fetched into a bare store and pushed on.
package git

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	gogit "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/transport"
	"github.com/go-git/go-git/v5/plumbing/transport/client"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	"github.com/go-git/go-git/v5/storage/memory"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
)

// Name is the provider identifier.
const Name = "git"

// MaxRefs bounds the refs handled per repository.
const MaxRefs = 5000

// Provider implements provider.Provider for Git servers.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var repoRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}(/[A-Za-z0-9_.-]{1,100}){1,3}$`)

var installOnce sync.Once

// install routes go-git's HTTP transports through an egress-guarded client.
func install() {
	installOnce.Do(func() {
		hc := &http.Client{Timeout: 10 * time.Minute, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, DialContext: netguard.DialContext,
			TLSHandshakeTimeout: 15 * time.Second}}
		c := githttp.NewClient(hc)
		client.InstallProtocol("https", c)
		client.InstallProtocol("http", c)
	})
}

// ValidRepository reports whether repo is an owner/name path.
func ValidRepository(repo string) bool {
	return repoRe.MatchString(repo) && !strings.Contains(repo, "..")
}

type server struct {
	base *url.URL
	auth transport.AuthMethod
}

func open(cn provider.Connection) (*server, error) {
	u, err := url.Parse(strings.TrimRight(provider.StringParam(cn.Config, "url"), "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" {
		return nil, provider.Permanent("url must be the server base URL, https://git.example.com", err)
	}
	if u.Scheme == "http" && !provider.BoolParam(cn.Config, "allow_http", false) {
		return nil, provider.Permanent("plain http needs allow_http (credentials and code would travel unencrypted)", nil)
	}
	s := &server{base: u}
	if cn.Secret != "" {
		user := provider.StringParam(cn.Config, "user")
		if user == "" {
			user = "git"
		}
		s.auth = &githttp.BasicAuth{Username: user, Password: cn.Secret}
	}
	install()
	return s, nil
}

func (s *server) repoURL(repo string) string { return s.base.String() + "/" + repo + ".git" }

func classify(op string, err error) error {
	switch {
	case errors.Is(err, transport.ErrAuthenticationRequired), errors.Is(err, transport.ErrAuthorizationFailed):
		return provider.WithCode(provider.Permanent(op+": the server refused the credentials", err), provider.CodeAuth)
	case errors.Is(err, transport.ErrRepositoryNotFound):
		return provider.WithCode(provider.Permanent(op+": repository not found", err), provider.CodeNotFound)
	case errors.Is(err, transport.ErrEmptyRemoteRepository):
		return nil
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return provider.WithCode(provider.Transient(op+": server unreachable", err), provider.CodeUnavailable)
	}
	return provider.Transient(op+": "+err.Error(), err)
}

// Refs returns the branches and tags of a repository (ref name -> commit or tag object
// hash). An empty or missing repository has none when missingOK is set.
func Refs(ctx context.Context, cn provider.Connection, repo string, missingOK bool) (map[string]string, error) {
	if !ValidRepository(repo) {
		return nil, provider.Permanent("invalid repository path", nil)
	}
	s, err := open(cn)
	if err != nil {
		return nil, err
	}
	return s.refs(ctx, repo, missingOK)
}

func (s *server) refs(ctx context.Context, repo string, missingOK bool) (map[string]string, error) {
	rem := gogit.NewRemote(memory.NewStorage(), &config.RemoteConfig{Name: "origin", URLs: []string{s.repoURL(repo)}})
	list, err := rem.ListContext(ctx, &gogit.ListOptions{Auth: s.auth})
	out := map[string]string{}
	if err != nil {
		if errors.Is(err, transport.ErrEmptyRemoteRepository) || (missingOK && errors.Is(err, transport.ErrRepositoryNotFound)) {
			return out, nil
		}
		return nil, classify("list "+repo, err)
	}
	for _, r := range list {
		n := r.Name()
		if r.Type() != plumbing.HashReference || !(n.IsBranch() || n.IsTag()) {
			continue
		}
		if len(out) >= MaxRefs {
			return nil, provider.Business("%s has more than %d branches and tags", repo, MaxRefs)
		}
		out[n.String()] = r.Hash().String()
	}
	return out, nil
}

// RefResult is the outcome for one ref of a mirror pass.
type RefResult struct {
	Ref    string `json:"ref"`
	Hash   string `json:"hash"`
	Status string `json:"status"` // copied | unchanged
}

// Mirror copies every branch and tag of srcRepo on src to dstRepo on dst (force-updating refs
// that differ). Objects are fetched into a bare store under workdir and pushed; nothing in
// the repository is executed. Refs that exist only on the target are left alone.
func Mirror(ctx context.Context, src, dst provider.Connection, srcRepo, dstRepo, workdir string) ([]RefResult, error) {
	if !ValidRepository(srcRepo) || !ValidRepository(dstRepo) {
		return nil, provider.Permanent("invalid repository path", nil)
	}
	ss, err := open(src)
	if err != nil {
		return nil, err
	}
	ds, err := open(dst)
	if err != nil {
		return nil, err
	}
	have, err := ss.refs(ctx, srcRepo, false)
	if err != nil {
		return nil, err
	}
	there, err := ds.refs(ctx, dstRepo, true)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(have))
	for n := range have {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]RefResult, 0, len(names))
	var specs []config.RefSpec
	for _, n := range names {
		st := "unchanged"
		if there[n] != have[n] {
			st = "copied"
			specs = append(specs, config.RefSpec("+"+n+":"+n))
		}
		out = append(out, RefResult{Ref: n, Hash: have[n], Status: st})
	}
	if len(specs) == 0 {
		return out, nil
	}
	dir, err := os.MkdirTemp(workdir, "git-mirror-")
	if err != nil {
		return nil, provider.Transient("work directory", err)
	}
	defer os.RemoveAll(dir)
	repo, err := gogit.PlainInit(dir, true)
	if err != nil {
		return nil, provider.Transient("init bare store", err)
	}
	if _, err := repo.CreateRemote(&config.RemoteConfig{Name: "source", URLs: []string{ss.repoURL(srcRepo)}}); err != nil {
		return nil, provider.Transient("remote", err)
	}
	if _, err := repo.CreateRemote(&config.RemoteConfig{Name: "target", URLs: []string{ds.repoURL(dstRepo)}}); err != nil {
		return nil, provider.Transient("remote", err)
	}
	err = repo.FetchContext(ctx, &gogit.FetchOptions{RemoteName: "source", Auth: ss.auth, Tags: gogit.NoTags,
		RefSpecs: []config.RefSpec{"+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*"}})
	if err != nil && !errors.Is(err, gogit.NoErrAlreadyUpToDate) {
		return nil, classify("fetch "+srcRepo, err)
	}
	err = repo.PushContext(ctx, &gogit.PushOptions{RemoteName: "target", Auth: ds.auth, RefSpecs: specs, FollowTags: false})
	if err != nil && !errors.Is(err, gogit.NoErrAlreadyUpToDate) {
		return nil, classify("push "+dstRepo, err)
	}
	after, err := ds.refs(ctx, dstRepo, false)
	if err != nil {
		return nil, err
	}
	for _, r := range out {
		if after[r.Ref] != r.Hash {
			return nil, provider.Business("%s on %s points at %s after the push, expected %s", r.Ref, dstRepo, after[r.Ref], r.Hash)
		}
	}
	return out, nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	return provider.Capabilities{
		Name: Name, DisplayName: "Git (smart HTTP)", Category: "delivery", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Gitea 1.22"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "url", Type: "string", Required: true, Description: "server base URL"},
			{Name: "user", Type: "string", Description: "user for the token (default git)"},
			{Name: "repositories", Type: "list", Description: "owner/name paths to discover and migrate"},
			{Name: "allow_http", Type: "bool", Default: false}},
		SecretHint: "An access token (or password) stored as a secret reference.",
		Limitations: []string{"Ref mirroring copies branches and tags only; pull requests and CI settings are not migrated.",
			"Issues, milestones and wiki pages are exported through the Gitea/Forgejo API only (not GitLab or GitHub); attachments and reactions are left out.",
			"Git LFS objects are not copied.", "Repositories are listed explicitly; there is no server-wide catalog.",
			"At most 5,000 refs per repository."},
		Operations: []provider.OperationSpec{
			{Name: "git.commit_file", Title: "Commit a file", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Writes one file on a branch as a new commit on top of the branch head and pushes fast-forward only; a noop when the content is already there.",
				Rollback:    "commit the previous content (a revert); history is never rewritten",
				Params: []provider.ParamSpec{{Name: "repository", Type: "string", Required: true}, {Name: "branch", Type: "string", Required: true},
					{Name: "path", Type: "string", Required: true}, {Name: "content", Type: "string", Required: true}, {Name: "message", Type: "string"}}},
		},
		CatalogIDs: []string{"CAP-MIG-025", "CAP-MIG-031"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	if _, err := open(provider.Connection{Config: m}); err != nil {
		return err
	}
	for _, r := range provider.StringListParam(m, "repositories") {
		if !ValidRepository(r) {
			return provider.Permanent(fmt.Sprintf("invalid repository %q (owner/name)", r), nil)
		}
	}
	return nil
}

// Health lists the refs of the first configured repository, or reaches the server.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	repos := provider.StringListParam(cn.Config, "repositories")
	if len(repos) > 0 {
		_, err := Refs(ctx, cn, repos[0], false)
		return err
	}
	s, err := open(cn)
	if err != nil {
		return err
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", s.base.String()+"/", nil)
	resp, err := (&http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, DialContext: netguard.DialContext}}).Do(req)
	if err != nil {
		return provider.WithCode(provider.Transient("server unreachable", err), provider.CodeUnavailable)
	}
	resp.Body.Close()
	return nil
}

// Discover lists the configured repositories with their branches and tags.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	s, err := open(cn)
	if err != nil {
		return nil, err
	}
	root := "git://" + s.base.Host
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"not_inspected": []string{"file contents", "pull requests", "issues"}}}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "git.server", Name: s.base.Host, ProviderRef: root})
	for _, repo := range provider.StringListParam(cn.Config, "repositories") {
		if !ValidRepository(repo) {
			continue
		}
		refs, err := s.refs(ctx, repo, false)
		if err != nil {
			o.NotRead(repo+": "+err.Error(), provider.Scope{Type: "git.repository", Under: root + "/" + repo})
			continue
		}
		branches, tags := 0, 0
		for n := range refs {
			if strings.HasPrefix(n, "refs/heads/") {
				branches++
			} else {
				tags++
			}
		}
		rref := root + "/" + repo
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "git.repository", Name: repo, ProviderRef: rref,
			ObservedState: map[string]any{"branches": branches, "tags": tags}})
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: root, DstRef: rref, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
	}
	return o, nil
}

func readOnly() error {
	return provider.WithCode(provider.Business("the Git provider changes files only through git.commit_file; use a source-control migration for refs"), provider.CodeInvalid)
}

// Plan reads the file on the branch and states the commit (git.commit_file).
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	if r.Operation != "git.commit_file" {
		return nil, readOnly()
	}
	f, err := parseFileChange(r)
	if err != nil {
		return nil, err
	}
	cur, head, err := ReadFile(ctx, cn, f.repo, f.branch, f.path)
	if err != nil {
		return nil, err
	}
	s, _ := open(cn)
	ref := "git://" + s.base.Host + "/" + f.repo + "/" + f.path
	pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"branch": f.branch, "head": head, "exists": cur != nil, "bytes": len(f.content)}}
	if cur != nil && *cur == f.content {
		pl.Noop = true
		pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "git.file", ProviderRef: ref, Detail: "content already on " + f.branch}}
		return pl, nil
	}
	action := "create"
	if cur != nil {
		action = "update"
	}
	pl.Changes = []provider.PlannedChange{{Action: action, Type: "git.file", ProviderRef: ref, Detail: fmt.Sprintf("commit %d bytes to %s on top of %.12s", len(f.content), f.branch, head)}}
	pl.Statements = []string{fmt.Sprintf("commit %q: %s %s", f.message, action, f.path), "push refs/heads/" + f.branch + " (fast-forward only)"}
	return pl, nil
}

// Apply commits the file on top of the branch and pushes fast-forward only.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	if r.Operation != "git.commit_file" {
		return nil, readOnly()
	}
	f, err := parseFileChange(r)
	if err != nil {
		return nil, err
	}
	h, changed, err := CommitFile(ctx, cn, f.repo, f.branch, f.path, f.content, f.message, "")
	if err != nil {
		return nil, err
	}
	if !changed {
		return &provider.ApplyResult{Applied: false, Output: []string{"content already on " + f.branch}}, nil
	}
	return &provider.ApplyResult{Applied: true, Output: []string{fmt.Sprintf("%s committed to %s as %s", f.path, f.branch, h)}}, nil
}

// Verify reads the file back from the branch.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	if r.Operation != "git.commit_file" {
		return nil, readOnly()
	}
	f, err := parseFileChange(r)
	if err != nil {
		return nil, err
	}
	cur, head, err := ReadFile(ctx, cn, f.repo, f.branch, f.path)
	if err != nil {
		return nil, err
	}
	ok := cur != nil && *cur == f.content
	out := provider.Verified
	if !ok {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{{Name: "the branch holds the file content", Passed: ok, Detail: fmt.Sprintf("%s at %.12s", f.branch, head)}}}, nil
}
