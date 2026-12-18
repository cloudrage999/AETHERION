package ociregistry

// Registry-to-registry copies for artifact repository migrations (CAP-MIG-026). Images are
// copied by content: blobs stream from the source to the target and are checked against
// their digest, and manifests (image indexes with every child manifest) are written with
// their exact bytes, so a tag resolves to the same digest on both registries.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Registry is an opened registry connection.
type Registry struct{ c *client }

// Open validates a connection and returns a registry client.
func Open(cn provider.Connection) (*Registry, error) {
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	return &Registry{c: c}, nil
}

func push(repo string) string { return "repository:" + repo + ":pull,push" }

// ValidRepository reports whether repo is a valid repository name.
func ValidRepository(repo string) bool { return repoRe.MatchString(repo) }

// Repositories lists repositories through the catalog API (paged, at most max).
func (r *Registry) Repositories(ctx context.Context, max int) ([]string, error) {
	out := []string{}
	last := ""
	for len(out) < max {
		path := "/v2/_catalog?n=500"
		if last != "" {
			path += "&last=" + url.QueryEscape(last)
		}
		resp, b, err := r.c.do(ctx, "GET", path, "registry:catalog:*", "", nil, "")
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != 200 {
			return nil, provider.Business("the registry does not allow listing repositories (%d); name the repositories instead", resp.StatusCode)
		}
		var cat struct {
			Repositories []string `json:"repositories"`
		}
		if err := json.Unmarshal(b, &cat); err != nil {
			return nil, provider.Transient("unreadable catalog", err)
		}
		out = append(out, cat.Repositories...)
		if len(cat.Repositories) < 500 || resp.Header.Get("Link") == "" {
			break
		}
		last = cat.Repositories[len(cat.Repositories)-1]
	}
	if len(out) > max {
		out = out[:max]
	}
	return out, nil
}

// Tags lists the tags of a repository (paged, at most max); a missing repository has none.
func (r *Registry) Tags(ctx context.Context, repo string, max int) ([]string, error) {
	out := []string{}
	last := ""
	for len(out) < max {
		path := "/v2/" + repo + "/tags/list?n=500"
		if last != "" {
			path += "&last=" + url.QueryEscape(last)
		}
		resp, b, err := r.c.do(ctx, "GET", path, pull(repo), "", nil, "")
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == 404 {
			return out, nil
		}
		if resp.StatusCode != 200 {
			return nil, provider.Business("tags of %s answered %d", repo, resp.StatusCode)
		}
		var tl struct {
			Tags []string `json:"tags"`
		}
		if err := json.Unmarshal(b, &tl); err != nil {
			return nil, provider.Transient("unreadable tag list", err)
		}
		out = append(out, tl.Tags...)
		if len(tl.Tags) < 500 || resp.Header.Get("Link") == "" {
			break
		}
		last = tl.Tags[len(tl.Tags)-1]
	}
	if len(out) > max {
		out = out[:max]
	}
	return out, nil
}

// Resolve returns the digest a tag points at ("" when absent).
func (r *Registry) Resolve(ctx context.Context, repo, ref string) (string, error) {
	return r.c.resolve(ctx, repo, ref)
}

type manifest struct {
	MediaType string `json:"mediaType"`
	Config    *struct {
		Digest string `json:"digest"`
		Size   int64  `json:"size"`
	} `json:"config"`
	Layers []struct {
		Digest string `json:"digest"`
		Size   int64  `json:"size"`
	} `json:"layers"`
	Manifests []struct {
		Digest string `json:"digest"`
	} `json:"manifests"`
}

func (r *Registry) getManifest(ctx context.Context, repo, ref string) ([]byte, string, *manifest, error) {
	resp, b, err := r.c.do(ctx, "GET", "/v2/"+repo+"/manifests/"+ref, pull(repo), manifestTypes, nil, "")
	if err != nil {
		return nil, "", nil, err
	}
	if resp.StatusCode != 200 {
		return nil, "", nil, provider.Business("manifest %s:%s answered %d", repo, ref, resp.StatusCode)
	}
	var m manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, "", nil, provider.Permanent("manifest "+repo+":"+ref+" is not JSON", err)
	}
	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		ct = m.MediaType
	}
	return b, ct, &m, nil
}

func (r *Registry) hasBlob(ctx context.Context, repo, digest, scope string) (bool, error) {
	resp, _, err := r.c.do(ctx, "HEAD", "/v2/"+repo+"/blobs/"+digest, scope, "", nil, "")
	if err != nil {
		return false, err
	}
	return resp.StatusCode == 200, nil
}

// send issues one request with the cached token for scope (the caller has already made a
// request with that scope, so the challenge has been answered).
func (c *client) send(ctx context.Context, method, rawURL, scope string, body io.Reader, size int64, ctype string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, err
	}
	if size >= 0 {
		req.ContentLength = size
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	c.mu.Lock()
	tok := c.tokens[scope]
	c.mu.Unlock()
	switch {
	case tok != "":
		req.Header.Set("Authorization", "Bearer "+tok)
	case c.user != "":
		req.SetBasicAuth(c.user, c.pass)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, provider.WithCode(provider.Transient("registry unreachable", err), provider.CodeUnavailable)
	}
	return resp, nil
}

type digestReader struct {
	r io.Reader
	h hash.Hash
	n int64
}

func (d *digestReader) Read(p []byte) (int, error) {
	n, err := d.r.Read(p)
	d.h.Write(p[:n])
	d.n += int64(n)
	return n, err
}

// copyBlob streams one blob from src to dst unless dst already has it.
func copyBlob(ctx context.Context, src, dst *Registry, srcRepo, dstRepo, digest string, size int64) (bool, int64, error) {
	if ok, err := dst.hasBlob(ctx, dstRepo, digest, push(dstRepo)); err != nil || ok {
		return false, 0, err
	}
	if _, err := src.hasBlob(ctx, srcRepo, digest, pull(srcRepo)); err != nil { // answers the token challenge
		return false, 0, err
	}
	in, err := src.c.send(ctx, "GET", src.c.base.String()+"/v2/"+srcRepo+"/blobs/"+digest, pull(srcRepo), nil, -1, "")
	if err != nil {
		return false, 0, err
	}
	defer in.Body.Close()
	if in.StatusCode != 200 {
		return false, 0, provider.Business("blob %s in %s answered %d", digest, srcRepo, in.StatusCode)
	}
	if size <= 0 {
		size = in.ContentLength
	}
	resp, _, err := dst.c.do(ctx, "POST", "/v2/"+dstRepo+"/blobs/uploads/", push(dstRepo), "", nil, "")
	if err != nil {
		return false, 0, err
	}
	if resp.StatusCode != 202 {
		return false, 0, provider.Business("target refused an upload to %s (%d)", dstRepo, resp.StatusCode)
	}
	loc, err := dst.c.base.Parse(resp.Header.Get("Location"))
	if err != nil || loc.Host != dst.c.base.Host {
		return false, 0, provider.Permanent("target returned an unusable upload location", err)
	}
	q := loc.Query()
	q.Set("digest", digest)
	loc.RawQuery = q.Encode()
	dr := &digestReader{r: io.LimitReader(in.Body, size), h: sha256.New()}
	put, err := dst.c.send(ctx, "PUT", loc.String(), push(dstRepo), dr, size, "application/octet-stream")
	if err != nil {
		return false, 0, err
	}
	put.Body.Close()
	if got := "sha256:" + hex.EncodeToString(dr.h.Sum(nil)); got != digest {
		return false, 0, provider.Transient(fmt.Sprintf("blob %s arrived with digest %s", digest, got), nil)
	}
	if put.StatusCode != 201 {
		return false, 0, provider.Business("target rejected blob %s (%d)", digest, put.StatusCode)
	}
	return true, dr.n, nil
}

// ImageCopy is the outcome of copying one tag.
type ImageCopy struct {
	Repository       string `json:"repository"`
	Tag              string `json:"tag"`
	TargetRepository string `json:"target_repository"`
	Digest           string `json:"digest"`
	Status           string `json:"status"` // copied | unchanged
	Manifests        int    `json:"manifests"`
	Blobs            int    `json:"blobs"`
	BlobsCopied      int    `json:"blobs_copied"`
	BytesCopied      int64  `json:"bytes_copied"`
}

// CopyTag copies repo:tag from src to dstRepo:tag on dst, including every manifest of an
// image index and every blob. A tag that already resolves to the same digest is unchanged.
func CopyTag(ctx context.Context, src, dst *Registry, repo, tag, dstRepo string) (*ImageCopy, error) {
	if !repoRe.MatchString(repo) || !repoRe.MatchString(dstRepo) || !tagRe.MatchString(tag) {
		return nil, provider.Permanent("invalid repository or tag", nil)
	}
	out := &ImageCopy{Repository: repo, Tag: tag, TargetRepository: dstRepo}
	d, err := src.Resolve(ctx, repo, tag)
	if err != nil {
		return nil, err
	}
	if d == "" {
		return nil, provider.Business("%s:%s no longer exists on the source", repo, tag)
	}
	out.Digest = d
	if td, err := dst.Resolve(ctx, dstRepo, tag); err != nil {
		return nil, err
	} else if td == d {
		out.Status = "unchanged"
		return out, nil
	}
	var copyManifest func(ref string, depth int) (string, error)
	copyManifest = func(ref string, depth int) (string, error) {
		if depth > 2 {
			return "", provider.Permanent("manifest nesting is too deep", nil)
		}
		raw, ct, m, err := src.getManifest(ctx, repo, ref)
		if err != nil {
			return "", err
		}
		for _, child := range m.Manifests {
			if !digestRe.MatchString(child.Digest) {
				return "", provider.Permanent("index references an invalid digest", nil)
			}
			if _, err := copyManifest(child.Digest, depth+1); err != nil {
				return "", err
			}
		}
		type blob struct {
			d string
			n int64
		}
		var blobs []blob
		if m.Config != nil && m.Config.Digest != "" {
			blobs = append(blobs, blob{m.Config.Digest, m.Config.Size})
		}
		for _, l := range m.Layers {
			blobs = append(blobs, blob{l.Digest, l.Size})
		}
		for _, b := range blobs {
			if !digestRe.MatchString(b.d) {
				return "", provider.Permanent("manifest references an invalid digest", nil)
			}
			out.Blobs++
			copied, n, err := copyBlob(ctx, src, dst, repo, dstRepo, b.d, b.n)
			if err != nil {
				return "", err
			}
			if copied {
				out.BlobsCopied++
				out.BytesCopied += n
			}
		}
		sum := sha256.Sum256(raw)
		md := "sha256:" + hex.EncodeToString(sum[:])
		target := ref
		if depth == 0 {
			target = tag
		}
		resp, b, err := dst.c.do(ctx, "PUT", "/v2/"+dstRepo+"/manifests/"+target, push(dstRepo), "", raw, ct)
		if err != nil {
			return "", err
		}
		if resp.StatusCode != 201 {
			return "", provider.Business("target rejected manifest %s:%s (%d): %s", dstRepo, target, resp.StatusCode, strings.TrimSpace(string(b[:min(len(b), 200)])))
		}
		out.Manifests++
		return md, nil
	}
	md, err := copyManifest(d, 0)
	if err != nil {
		return nil, err
	}
	if md != d {
		return nil, provider.Permanent("source manifest digest does not match its content", nil)
	}
	out.Status = "copied"
	return out, nil
}

// TagCheck is the verification of one tag.
type TagCheck struct {
	Repository       string `json:"repository"`
	Tag              string `json:"tag"`
	TargetRepository string `json:"target_repository"`
	SourceDigest     string `json:"source_digest"`
	TargetDigest     string `json:"target_digest"`
	MissingBlobs     int    `json:"missing_blobs"`
	OK               bool   `json:"ok"`
}

// VerifyTag compares a tag's digest on both registries and checks that the target holds every
// blob the manifest (or each manifest of an index) references.
func VerifyTag(ctx context.Context, src, dst *Registry, repo, tag, dstRepo string) (*TagCheck, error) {
	tc := &TagCheck{Repository: repo, Tag: tag, TargetRepository: dstRepo}
	var err error
	if tc.SourceDigest, err = src.Resolve(ctx, repo, tag); err != nil {
		return nil, err
	}
	if tc.TargetDigest, err = dst.Resolve(ctx, dstRepo, tag); err != nil {
		return nil, err
	}
	if tc.SourceDigest == "" || tc.TargetDigest != tc.SourceDigest {
		return tc, nil
	}
	var walk func(ref string, depth int) error
	walk = func(ref string, depth int) error {
		_, _, m, err := dst.getManifest(ctx, dstRepo, ref)
		if err != nil {
			return err
		}
		if depth < 2 {
			for _, c := range m.Manifests {
				if err := walk(c.Digest, depth+1); err != nil {
					return err
				}
			}
		}
		ds := []string{}
		if m.Config != nil && m.Config.Digest != "" {
			ds = append(ds, m.Config.Digest)
		}
		for _, l := range m.Layers {
			ds = append(ds, l.Digest)
		}
		for _, d := range ds {
			ok, err := dst.hasBlob(ctx, dstRepo, d, pull(dstRepo))
			if err != nil {
				return err
			}
			if !ok {
				tc.MissingBlobs++
			}
		}
		return nil
	}
	if err := walk(tc.TargetDigest, 0); err != nil {
		return nil, err
	}
	tc.OK = tc.MissingBlobs == 0
	return tc, nil
}
