package offline

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Media types of manifests and indexes.
const (
	ociIndex      = "application/vnd.oci.image.index.v1+json"
	ociManifest   = "application/vnd.oci.image.manifest.v1+json"
	dockerList    = "application/vnd.docker.distribution.manifest.list.v2+json"
	dockerImageV2 = "application/vnd.docker.distribution.manifest.v2+json"
)

type descriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
	Platform  *struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
	} `json:"platform,omitempty"`
}

type ociImage struct {
	dir       string
	digest    string
	mediaType string
	platform  string
	manifest  []byte
	blobs     []descriptor // config and layers
}

// unpackOCI extracts an OCI layout tar (as written by docker save or skopeo) into dir.
func unpackOCI(src, dir string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	tr := tar.NewReader(f)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg || !safePayloadPath(h.Name) {
			continue
		}
		p := filepath.Join(dir, filepath.FromSlash(h.Name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		out, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, io.LimitReader(tr, h.Size)); err != nil {
			out.Close()
			return err
		}
		if err := out.Close(); err != nil {
			return err
		}
	}
}

func (o *ociImage) blob(digest string) ([]byte, error) {
	hexd, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || len(hexd) != 64 {
		return nil, fmt.Errorf("unsupported digest %s", digest)
	}
	b, err := os.ReadFile(filepath.Join(o.dir, "blobs", "sha256", hexd))
	if err != nil {
		return nil, err
	}
	if s := sha256.Sum256(b); hex.EncodeToString(s[:]) != hexd {
		return nil, fmt.Errorf("blob %s does not match its digest", digest)
	}
	return b, nil
}

func (o *ociImage) has(digest string) bool {
	hexd, _ := strings.CutPrefix(digest, "sha256:")
	_, err := os.Stat(filepath.Join(o.dir, "blobs", "sha256", hexd))
	return err == nil
}

// resolve picks the single image manifest the layout holds for this platform (an exported
// multi-platform image usually carries only the local platform's blobs).
func resolveOCI(dir string) (*ociImage, error) {
	o := &ociImage{dir: dir}
	idx, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		return nil, fmt.Errorf("not an OCI layout (index.json): %w", err)
	}
	var top struct {
		Manifests []descriptor `json:"manifests"`
	}
	if err := json.Unmarshal(idx, &top); err != nil || len(top.Manifests) != 1 {
		return nil, errors.New("the OCI layout must hold exactly one image")
	}
	d := top.Manifests[0]
	for depth := 0; depth < 3; depth++ {
		b, err := o.blob(d.Digest)
		if err != nil {
			return nil, err
		}
		switch d.MediaType {
		case ociManifest, dockerImageV2:
			var m struct {
				Config descriptor   `json:"config"`
				Layers []descriptor `json:"layers"`
			}
			if err := json.Unmarshal(b, &m); err != nil {
				return nil, err
			}
			o.digest, o.mediaType, o.manifest = d.Digest, d.MediaType, b
			o.blobs = append([]descriptor{m.Config}, m.Layers...)
			for _, x := range o.blobs {
				if !o.has(x.Digest) {
					return nil, fmt.Errorf("blob %s missing from the layout", x.Digest)
				}
			}
			if o.platform == "" {
				o.platform = "unknown"
			}
			return o, nil
		case ociIndex, dockerList:
			var l struct {
				Manifests []descriptor `json:"manifests"`
			}
			if err := json.Unmarshal(b, &l); err != nil {
				return nil, err
			}
			var pick *descriptor
			for i := range l.Manifests {
				c := &l.Manifests[i]
				if !o.has(c.Digest) || c.Platform == nil || c.Platform.OS == "unknown" {
					continue
				}
				if pick == nil || (c.Platform.OS == "linux" && c.Platform.Architecture == runtime.GOARCH) {
					pick = c
				}
			}
			if pick == nil {
				return nil, errors.New("no platform image of the index is present in the layout")
			}
			o.platform = pick.Platform.OS + "/" + pick.Platform.Architecture
			d = *pick
		default:
			return nil, fmt.Errorf("unsupported media type %s", d.MediaType)
		}
	}
	return nil, errors.New("index nesting too deep")
}

// Registry is a minimal OCI distribution client for pushing to a local registry.
type Registry struct {
	Base       string // http(s)://host:port
	User, Pass string
	HTTP       *http.Client
}

func (r *Registry) do(ctx context.Context, method, u string, body []byte, hdr map[string]string) (*http.Response, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, err
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	if r.User != "" {
		req.SetBasicAuth(r.User, r.Pass)
	}
	c := r.HTTP
	if c == nil {
		c = http.DefaultClient
	}
	return c.Do(req)
}

// push uploads an image's blobs and manifest as repo:tag and checks the stored digest.
func (r *Registry) push(ctx context.Context, o *ociImage, ref string) error {
	repo, tag, _ := strings.Cut(ref, ":")
	base := strings.TrimRight(r.Base, "/") + "/v2/" + repo
	for _, d := range o.blobs {
		resp, err := r.do(ctx, http.MethodHead, base+"/blobs/"+d.Digest, nil, nil)
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode == 200 {
			continue
		}
		b, err := o.blob(d.Digest)
		if err != nil {
			return err
		}
		resp, err = r.do(ctx, http.MethodPost, base+"/blobs/uploads/", nil, nil)
		if err != nil {
			return err
		}
		resp.Body.Close()
		loc := resp.Header.Get("Location")
		if resp.StatusCode != 202 || loc == "" {
			return fmt.Errorf("registry refused the upload of %s (%d)", d.Digest, resp.StatusCode)
		}
		lu, err := url.Parse(loc)
		if err != nil {
			return err
		}
		bu, _ := url.Parse(r.Base)
		lu = bu.ResolveReference(lu)
		q := lu.Query()
		q.Set("digest", d.Digest)
		lu.RawQuery = q.Encode()
		resp, err = r.do(ctx, http.MethodPut, lu.String(), b, map[string]string{"Content-Type": "application/octet-stream"})
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode != 201 {
			return fmt.Errorf("registry did not store %s (%d)", d.Digest, resp.StatusCode)
		}
	}
	resp, err := r.do(ctx, http.MethodPut, base+"/manifests/"+tag, o.manifest, map[string]string{"Content-Type": o.mediaType})
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != 201 {
		return fmt.Errorf("registry refused the manifest of %s (%d)", ref, resp.StatusCode)
	}
	resp, err = r.do(ctx, http.MethodHead, base+"/manifests/"+tag, nil, map[string]string{"Accept": o.mediaType})
	if err != nil {
		return err
	}
	resp.Body.Close()
	if got := resp.Header.Get("Docker-Content-Digest"); got != o.digest {
		return fmt.Errorf("registry serves %s as %s, the bundle signed %s", ref, got, o.digest)
	}
	return nil
}
