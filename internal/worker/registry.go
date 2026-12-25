package worker

import (
	"context"
	"encoding/json"
	"github.com/aetherion/aetherion/providers/kubernetes"
	"path"
	"sort"

	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/providers/git"
	"github.com/aetherion/aetherion/providers/grafana"
	"github.com/aetherion/aetherion/providers/libvirt"
	"github.com/aetherion/aetherion/providers/ociregistry"
	"github.com/aetherion/aetherion/providers/restic"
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
	if rp, ok := sp.(*restic.Provider); ok && tp.Describe().Name == restic.Name {
		return ResticPass(ctx, job.Kind == jobs.KindRegistryVerify, rp, sconn, tconn)
	}
	if sp.Describe().Name == grafana.Name && tp.Describe().Name == grafana.Name {
		return GrafanaPass(ctx, job.Kind == jobs.KindRegistryVerify, sconn, tconn, in)
	}
	if sp.Describe().Name == libvirt.Name && tp.Describe().Name == libvirt.Name {
		return VMPass(ctx, job.Kind == jobs.KindRegistryVerify, sconn, tconn, in)
	}
	if sp.Describe().Name == kubernetes.Name && tp.Describe().Name == kubernetes.Name {
		return K8sPass(ctx, job.Kind == jobs.KindRegistryVerify, sconn, tconn, in)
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

// K8sPass copies or verifies Kubernetes workload definitions (CAP-MIG-024).
func K8sPass(ctx context.Context, verify bool, src, dst provider.Connection, in jobs.RegistryInput) (*jobs.RegistryResult, error) {
	items, err := kubernetes.MigratePass(ctx, src, dst, in.Repositories, in.TargetPrefix, verify)
	if err != nil {
		return nil, err
	}
	res := &jobs.RegistryResult{Repositories: len(in.Repositories), Tags: []jobs.RegistryTag{}, Counts: map[string]int{}, OK: true}
	for _, it := range items {
		res.Counts[it.Status]++
		msg := it.Error
		if msg == "" {
			msg = it.Note
		}
		res.Tags = append(res.Tags, jobs.RegistryTag{Repository: it.Namespace, Tag: it.Kind + "/" + it.Name, TargetRepository: it.TargetNamespace, Digest: it.Hash, TargetDigest: it.TargetHash, Status: it.Status, Error: msg})
		if it.Status == "error" || it.Status == "mismatch" || it.Status == "missing_on_target" {
			res.OK = false
		}
	}
	return res, nil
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

// GrafanaPass copies (or verifies) folders, dashboards and alert rules between two Grafana
// servers (CAP-MIG-029). Repository holds the item kind, Tag its uid and Digest its content
// hash. Data sources referenced by the content must exist on the target (they carry
// credentials and are never copied); missing ones fail verification. Contact points are
// reported as not migrated.
func GrafanaPass(ctx context.Context, verify bool, src, dst provider.Connection, in jobs.RegistryInput) (*jobs.RegistryResult, error) {
	inv, err := grafana.Content(ctx, src, in.Repositories)
	if err != nil {
		return nil, err
	}
	res := &jobs.RegistryResult{Repositories: len(in.Repositories), Tags: []jobs.RegistryTag{}, Counts: map[string]int{}}
	add := func(rt jobs.RegistryTag) {
		res.Counts[rt.Status]++
		res.Tags = append(res.Tags, rt)
	}
	if verify {
		cur, err := grafana.Content(ctx, dst, nil)
		if err != nil {
			return nil, err
		}
		have := map[string]string{}
		for _, it := range cur.Items {
			have[it.Kind+"/"+it.UID] = it.Hash
		}
		for _, it := range inv.Items {
			st := "match"
			if have[it.Kind+"/"+it.UID] != it.Hash {
				st = "mismatch"
			}
			add(jobs.RegistryTag{Repository: it.Kind, Tag: it.UID, TargetRepository: it.Kind, Digest: it.Hash, TargetDigest: have[it.Kind+"/"+it.UID], Status: st})
		}
	} else {
		copied, err := grafana.Copy(ctx, inv, dst)
		if err != nil {
			return nil, err
		}
		for _, r := range copied {
			add(jobs.RegistryTag{Repository: r.Kind, Tag: r.UID, TargetRepository: r.Kind, Digest: r.Hash, TargetDigest: r.Hash, Status: r.Status, Error: r.Error})
		}
	}
	missing, err := grafana.MissingDataSources(ctx, dst, inv.DataSources)
	if err != nil {
		return nil, err
	}
	for _, u := range missing {
		add(jobs.RegistryTag{Repository: "data_source", Tag: u, TargetRepository: "data_source", Status: "missing_on_target",
			Error: "create this data source on the target with its own credentials; data sources are never copied"})
	}
	for _, n := range inv.Contacts {
		add(jobs.RegistryTag{Repository: "contact_point", Tag: n, TargetRepository: "contact_point", Status: "not_migrated",
			Error: "contact points hold credentials; re-create them on the target"})
	}
	res.OK = res.Counts["failed"]+res.Counts["mismatch"]+res.Counts["missing_on_target"] == 0
	return res, nil
}

// ResticPass copies (or verifies) snapshots between two restic repositories (CAP-MIG-032).
// Repository holds the snapshot's host, Tag the source snapshot id and Digest its tree;
// verification also runs restic check on the target, reading 10% of the pack data.
func ResticPass(ctx context.Context, verify bool, p *restic.Provider, src, dst provider.Connection) (*jobs.RegistryResult, error) {
	var out []restic.CopyOutcome
	var err error
	if verify {
		out, err = p.VerifyCopy(ctx, src, dst, "10%")
	} else {
		out, err = p.Copy(ctx, src, dst)
	}
	if err != nil {
		return nil, err
	}
	res := &jobs.RegistryResult{Repositories: 1, Tags: []jobs.RegistryTag{}, Counts: map[string]int{}}
	for _, o := range out {
		res.Counts[o.Status]++
		res.Tags = append(res.Tags, jobs.RegistryTag{Repository: o.Host, Tag: o.ID, TargetRepository: o.Host, Digest: o.Tree, TargetDigest: o.TargetID, Status: o.Status})
	}
	res.OK = res.Counts["missing"]+res.Counts["tree_differs"] == 0
	return res, nil
}

// VMPass runs a pass of a virtual machine migration (CAP-MIG-023) between two libvirt hosts:
// each machine's volumes and definition become one entry each.
func VMPass(ctx context.Context, verify bool, src, dst provider.Connection, in jobs.RegistryInput) (*jobs.RegistryResult, error) {
	items, err := libvirt.MigratePass(ctx, src, dst, in.Repositories, verify)
	if err != nil {
		return nil, err
	}
	res := &jobs.RegistryResult{Repositories: len(in.Repositories), Tags: []jobs.RegistryTag{}, Counts: map[string]int{}, OK: true}
	for _, it := range items {
		res.Counts[it.Status]++
		res.BytesCopied += it.Bytes
		msg := it.Error
		if msg == "" {
			msg = it.Note
		}
		res.Tags = append(res.Tags, jobs.RegistryTag{Repository: it.Machine, Tag: it.Item, TargetRepository: it.Machine, Digest: it.Digest, TargetDigest: it.TargetDigest, Status: it.Status, Error: msg})
		if it.Status == "error" || it.Status == "mismatch" || it.Status == "missing_on_target" || it.Status == "source_running" {
			res.OK = false
		}
	}
	return res, nil
}
