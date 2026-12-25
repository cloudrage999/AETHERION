package ociregistry

// Manifest deletion for registry retention (CAP-DEL-005). Deleting a manifest by digest
// removes every tag that points to it; the plan lists those tags so the reviewer sees what
// disappears. Blobs are left for the registry's own garbage collection.

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/aetherion/aetherion/pkg/provider"
)

const opDelete = "oci_registry.delete_manifest"

func parseDelete(r provider.ChangeRequest) (repo, digest string, err error) {
	repo, digest = provider.StringParam(r.Params, "repository"), provider.StringParam(r.Params, "digest")
	if !repoRe.MatchString(repo) || !digestRe.MatchString(digest) {
		return "", "", provider.Business("repository and digest (sha256:...) must be valid")
	}
	return repo, digest, nil
}

// tagsOf lists the tags of repo that resolve to digest (bounded to 100 tags).
func (c *client) tagsOf(ctx context.Context, repo, digest string) ([]string, error) {
	r := &Registry{c: c}
	tags, err := r.Tags(ctx, repo, 100)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, t := range tags {
		if d, err := c.resolve(ctx, repo, t); err == nil && d == digest {
			out = append(out, t)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (p *Provider) planDelete(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	repo, digest, err := parseDelete(r)
	if err != nil {
		return nil, err
	}
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	ref := "oci://" + c.base.Host + "/" + repo + "@" + digest
	d, err := c.resolve(ctx, repo, digest)
	if err != nil {
		return nil, err
	}
	if d == "" {
		return &provider.Plan{Exact: true, Noop: true, TargetRef: ref, Changes: []provider.PlannedChange{{Action: "noop", Type: "oci.manifest", ProviderRef: ref, Detail: "already absent"}}}, nil
	}
	tags, err := c.tagsOf(ctx, repo, digest)
	if err != nil {
		return nil, err
	}
	detail := "untagged"
	if len(tags) > 0 {
		detail = "removes tags " + strings.Join(tags, ", ")
	}
	return &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"tags": tags, "digest": digest},
		Statements: []string{fmt.Sprintf("DELETE /v2/%s/manifests/%s", repo, digest)},
		Changes:    []provider.PlannedChange{{Action: "delete", Type: "oci.manifest", ProviderRef: ref, Detail: detail}}}, nil
}

func (p *Provider) applyDelete(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	repo, digest, err := parseDelete(r)
	if err != nil {
		return nil, err
	}
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	resp, b, err := c.do(ctx, "DELETE", "/v2/"+repo+"/manifests/"+digest, "repository:"+repo+":delete", "", nil, "")
	if err != nil {
		return nil, err
	}
	switch resp.StatusCode {
	case 202, 200, 404:
		return &provider.ApplyResult{Applied: resp.StatusCode != 404, Output: []string{"deleted " + repo + "@" + digest}}, nil
	case 405:
		return nil, provider.Permanent("the registry does not allow deleting manifests (for CNCF Distribution set REGISTRY_STORAGE_DELETE_ENABLED=true)", nil)
	}
	return nil, provider.Business("registry refused the delete (%d): %s", resp.StatusCode, strings.TrimSpace(string(b)))
}

func (p *Provider) verifyDelete(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	repo, digest, err := parseDelete(r)
	if err != nil {
		return nil, err
	}
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	d, err := c.resolve(ctx, repo, digest)
	if err != nil {
		return nil, err
	}
	out := provider.Verified
	if d != "" {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{{Name: "manifest is gone", Passed: d == "", Detail: repo + "@" + digest}}}, nil
}
