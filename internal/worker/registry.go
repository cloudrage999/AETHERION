package worker

import (
	"context"
	"encoding/json"
	"path"
	"sort"

	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/providers/git"
	"github.com/aetherion/aetherion/providers/ociregistry"
)

// runRegistry runs a pass of an artifact repository migration (CAP-MIG-026): copy every tag
// of the selected repositories by content, or verify that each tag resolves to the same
// digest on both registries with every referenced blob present. Per-tag failures are reported
// in the result; only failures to reach a registry fail the job.
func (w *Worker) runRegistry(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.RegistryInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return nil, provider.Permanent("bad input", err)
	}
	sp, sconn, err := w.connection(ctx, job, in.Connection)
	if err != nil {
		return nil, err
	}
	tp, tconn, err := w.connectionAs(ctx, job, in.Target, "target")
	if err != nil {
		return nil, err
	}
	if sp.Describe().Name == git.Name && tp.Describe().Name == git.Name {
		return GitPass(ctx, job.Kind == jobs.KindRegistryVerify, sconn, tconn, in, "")
	}
	if sp.Describe().Name != ociregistry.Name || tp.Describe().Name != ociregistry.Name {
		return nil, provider.Permanent("both connections must be OCI registries, or both Git servers", nil)
	}
	src, err := ociregistry.Open(sconn)
	if err != nil {
		return nil, err
	}
	dst, err := ociregistry.Open(tconn)
	if err != nil {
		return nil, err
	}
	return Registry(ctx, job.Kind == jobs.KindRegistryVerify, src, dst, in)
}

// Registry runs one sync or verify pass between two opened registries.
func Registry(ctx context.Context, verify bool, src, dst *ociregistry.Registry, in jobs.RegistryInput) (*jobs.RegistryResult, error) {
	repos := in.Repositories
	if len(repos) == 0 {
		var err error
		if repos, err = src.Repositories(ctx, 1000); err != nil {
			return nil, err
		}
	}
	max := in.MaxTags
	if max <= 0 {
		max = 2000
	}
	res := &jobs.RegistryResult{Repositories: len(repos), Tags: []jobs.RegistryTag{}, Counts: map[string]int{}}
	for _, repo := range repos {
		if !ociregistry.ValidRepository(repo) {
			continue
		}
		target := repo
		if in.TargetPrefix != "" {
			target = in.TargetPrefix + "/" + repo
		}
		tags, err := src.Tags(ctx, repo, max-len(res.Tags)+1)
		if err != nil {
			return nil, err
		}
		for _, tag := range tags {
			if len(res.Tags) >= max {
				res.Truncated = true
				break
			}
			rt := jobs.RegistryTag{Repository: repo, Tag: tag, TargetRepository: target}
			if verify {
				tc, err := ociregistry.VerifyTag(ctx, src, dst, repo, tag, target)
				switch {
				case err != nil:
					rt.Status, rt.Error = "failed", err.Error()
				case tc.OK:
					rt.Status, rt.Digest, rt.TargetDigest = "match", tc.SourceDigest, tc.TargetDigest
				case tc.TargetDigest == tc.SourceDigest:
					rt.Status, rt.Digest, rt.TargetDigest = "missing_blobs", tc.SourceDigest, tc.TargetDigest
				default:
					rt.Status, rt.Digest, rt.TargetDigest = "mismatch", tc.SourceDigest, tc.TargetDigest
				}
			} else {
				c, err := ociregistry.CopyTag(ctx, src, dst, repo, tag, target)
				if err != nil {
					if ctx.Err() != nil {
						return nil, ctx.Err()
					}
					rt.Status, rt.Error = "failed", err.Error()
				} else {
					rt.Status, rt.Digest, rt.TargetDigest, rt.Blobs, rt.BlobsCopied, rt.BytesCopied = c.Status, c.Digest, c.Digest, c.Blobs, c.BlobsCopied, c.BytesCopied
					res.BytesCopied += c.BytesCopied
				}
			}
			res.Counts[rt.Status]++
			res.Tags = append(res.Tags, rt)
		}
	}
	bad := res.Counts["failed"] + res.Counts["mismatch"] + res.Counts["missing_blobs"]
	res.OK = bad == 0 && !res.Truncated
	return res, nil
}

// GitPass mirrors (or verifies) the branches and tags of each repository between two Git
// servers (CAP-MIG-025). Results reuse the registry shape: Tag holds the ref name and Digest
// the object hash. Refs that exist only on the target are reported but do not fail.
func GitPass(ctx context.Context, verify bool, src, dst provider.Connection, in jobs.RegistryInput, workdir string) (*jobs.RegistryResult, error) {
	res := &jobs.RegistryResult{Repositories: len(in.Repositories), Tags: []jobs.RegistryTag{}, Counts: map[string]int{}}
	for _, repo := range in.Repositories {
		target := repo
		if in.TargetPrefix != "" {
			target = in.TargetPrefix + "/" + path.Base(repo)
		}
		add := func(rt jobs.RegistryTag) {
			res.Counts[rt.Status]++
			res.Tags = append(res.Tags, rt)
		}
		if !verify {
			refs, err := git.Mirror(ctx, src, dst, repo, target, workdir)
			if err != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				add(jobs.RegistryTag{Repository: repo, TargetRepository: target, Status: "failed", Error: err.Error()})
				continue
			}
			for _, r := range refs {
				add(jobs.RegistryTag{Repository: repo, Tag: r.Ref, TargetRepository: target, Digest: r.Hash, TargetDigest: r.Hash, Status: r.Status})
			}
			continue
		}
		a, err := git.Refs(ctx, src, repo, false)
		if err != nil {
			add(jobs.RegistryTag{Repository: repo, TargetRepository: target, Status: "failed", Error: err.Error()})
			continue
		}
		b, err := git.Refs(ctx, dst, target, true)
		if err != nil {
			add(jobs.RegistryTag{Repository: repo, TargetRepository: target, Status: "failed", Error: err.Error()})
			continue
		}
		names := make([]string, 0, len(a))
		for n := range a {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			st := "match"
			if b[n] != a[n] {
				st = "mismatch"
			}
			add(jobs.RegistryTag{Repository: repo, Tag: n, TargetRepository: target, Digest: a[n], TargetDigest: b[n], Status: st})
		}
		for n, h := range b {
			if _, ok := a[n]; !ok {
				add(jobs.RegistryTag{Repository: repo, Tag: n, TargetRepository: target, TargetDigest: h, Status: "target_only"})
			}
		}
	}
	bad := res.Counts["failed"] + res.Counts["mismatch"]
	res.OK = bad == 0
	return res, nil
}
