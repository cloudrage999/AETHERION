// Package pkgsource is the package discovery source provider (CAP-EXT-014). One connection
// names one source: an OCI registry, a Helm chart repository, a Gitea server's releases, or a
// package directory mounted on the worker. Discovery lists what the source offers as
// package.* entities: AETHERION extension bundles (with their manifest, key and signature,
// never their code run), Helm charts, container images and releases. Nothing is installed:
// the console shows discovered extensions with their trust assessment, and publishing one
// still goes through the signed publish path.
package pkgsource

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/aetherion/aetherion/pkg/extsdk"
	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
)

// Name is the provider identifier.
const Name = "pkgsource"

// Media types of an AETHERION extension bundle stored as an OCI artifact.
const (
	ArtifactType     = "application/vnd.aetherion.extension.v1"
	ConfigMediaType  = "application/vnd.aetherion.extension.config.v1+json"
	ModuleMediaType  = "application/wasm"
	HelmConfigType   = "application/vnd.cncf.helm.config.v1+json"
	BundleFileSuffix = ".aext.json"
	// DirsEnv lists the directories a worker allows directory sources to read.
	DirsEnv = "AETHER_WORKER_PACKAGE_DIRS"
)

// Bundle is the file form of an extension package: the publish input as one JSON document.
type Bundle struct {
	Manifest  string `json:"manifest"`
	Module    string `json:"module"` // base64
	SBOM      string `json:"sbom,omitempty"`
	Signature string `json:"signature"`
	KeyID     string `json:"key_id"`
}

// OCIConfig is the config blob of an extension artifact. The module is the single layer.
type OCIConfig struct {
	Manifest  string `json:"manifest"`
	SBOM      string `json:"sbom,omitempty"`
	Signature string `json:"signature"`
	KeyID     string `json:"key_id"`
}

// Provider implements provider.Provider.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var (
	repoRe   = regexp.MustCompile(`^[a-z0-9]+([._/-][a-z0-9]+)*$`)
	ownerRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	nameRe   = regexp.MustCompile(`(?m)^name:\s*["']?([a-z0-9/-]+)["']?\s*$`)
	verRe    = regexp.MustCompile(`(?m)^version:\s*["']?([0-9A-Za-z.+-]+)["']?\s*$`)
	kinds    = []string{"oci", "helm", "gitea", "directory"}
	maxIndex = int64(8 << 20)
	// MaxBundle bounds a bundle file read during discovery.
	MaxBundle = int64(24 << 20)
)

type config struct {
	kind  string
	base  *url.URL
	dir   string
	repos []string
	user  string
}

func parseConfig(m map[string]any) (config, error) {
	c := config{kind: provider.StringParam(m, "kind"), repos: provider.StringListParam(m, "repositories"), user: provider.StringParam(m, "user")}
	if !slices.Contains(kinds, c.kind) {
		return c, fmt.Errorf("kind must be one of %s", strings.Join(kinds, ", "))
	}
	if c.kind == "directory" {
		c.dir = filepath.Clean(provider.StringParam(m, "path"))
		if !filepath.IsAbs(c.dir) {
			return c, errors.New("path must be an absolute directory on the worker")
		}
		return c, nil
	}
	u, err := url.Parse(strings.TrimRight(provider.StringParam(m, "url"), "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" {
		return c, errors.New("url must be an http(s) base URL without credentials")
	}
	if u.Scheme == "http" && !provider.BoolParam(m, "allow_http", false) {
		return c, errors.New("plain http sources need allow_http")
	}
	if c.kind == "oci" && u.Path != "" {
		return c, errors.New("an OCI source url is the registry base, without a path")
	}
	c.base = u
	for _, r := range c.repos {
		ok := repoRe.MatchString(r)
		if c.kind == "gitea" {
			ok = ownerRe.MatchString(r)
		}
		if !ok {
			return c, fmt.Errorf("invalid repository %q", r)
		}
	}
	if c.kind == "gitea" && len(c.repos) == 0 {
		return c, errors.New("a gitea source lists repositories as owner/name")
	}
	return c, nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	return provider.Capabilities{
		Name: Name, DisplayName: "Package discovery source", Category: "extensions", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Distribution registry:2", "Helm chart repository index (Helm 3 format) over HTTP", "Gitea 1.22 releases API", "worker-local directory"},
		Discover:       provider.Supported,
		Config: []provider.ParamSpec{{Name: "kind", Type: "string", Required: true, Description: "oci, helm, gitea or directory"},
			{Name: "url", Type: "string", Description: "Registry base, chart repository URL or Gitea base URL"},
			{Name: "repositories", Type: "string_list", Description: "OCI repositories (when the registry cannot list them) or Gitea owner/name repositories"},
			{Name: "path", Type: "string", Description: "Directory sources: an absolute path the worker allows in " + DirsEnv},
			{Name: "user", Type: "string", Description: "Basic auth user for OCI and Helm sources"},
			{Name: "allow_http", Type: "bool", Default: false}},
		SecretHint: "Optional: registry or chart repository password, or a Gitea token with read access to the repositories.",
		Limitations: []string{"Discovery only: nothing is installed or published from a source; publishing goes through the signed publish path.",
			"Extension code is never run or loaded during discovery; bundles are parsed for their manifest, key and signature.",
			"OCI: basic auth only (no token-service challenge), 100 tags per repository. Helm: index.yaml repositories, 20 versions per chart.",
			"Gitea: the 20 newest releases per repository. GitHub, GitLab, Forgejo, OpenTofu provider registries and MCP registries are not implemented."},
		CatalogIDs: []string{"CAP-EXT-014"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := parseConfig(m)
	return err
}

type client struct {
	c    config
	pass string
	http *http.Client
}

func newClient(cn provider.Connection) (*client, error) {
	c, err := parseConfig(cn.Config)
	if err != nil {
		return nil, provider.Permanent("invalid connection configuration", err)
	}
	return &client{c: c, pass: cn.Secret, http: &http.Client{Timeout: 60 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, DialContext: netguard.DialContext},
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) > 3 || r.URL.Host != via[0].URL.Host {
				return errors.New("redirect to another host refused")
			}
			return nil
		}}}, nil
}

// get fetches an absolute URL or a path under the base, bounded to limit bytes.
func (cl *client) get(ctx context.Context, target, accept string, limit int64) (int, http.Header, []byte, error) {
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		target = cl.c.base.String() + target
	}
	u, err := url.Parse(target)
	if err != nil || u.Host != cl.c.base.Host {
		return 0, nil, nil, provider.Business("refusing to fetch %s: not on the source host", target)
	}
	req, err := http.NewRequestWithContext(ctx, "GET", target, nil)
	if err != nil {
		return 0, nil, nil, err
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	switch {
	case cl.c.kind == "gitea" && cl.pass != "":
		req.Header.Set("Authorization", "token "+cl.pass)
	case cl.c.user != "":
		req.SetBasicAuth(cl.c.user, cl.pass)
	}
	resp, err := cl.http.Do(req)
	if err != nil {
		return 0, nil, nil, provider.WithCode(provider.Transient("source unreachable", err), provider.CodeUnavailable)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return 0, nil, nil, provider.Transient("source read failed", err)
	}
	if int64(len(b)) > limit {
		return resp.StatusCode, resp.Header, nil, provider.Business("response from %s exceeds %d bytes", u.Path, limit)
	}
	switch {
	case resp.StatusCode == 401 || resp.StatusCode == 403:
		return resp.StatusCode, resp.Header, b, provider.WithCode(provider.Permanent("the source refused the credentials", nil), provider.CodeAuth)
	case resp.StatusCode == 429:
		return resp.StatusCode, resp.Header, b, provider.RateLimited("source rate limited", 10*time.Second, nil)
	case resp.StatusCode >= 500:
		return resp.StatusCode, resp.Header, b, provider.Transient(fmt.Sprintf("source error %d", resp.StatusCode), nil)
	}
	return resp.StatusCode, resp.Header, b, nil
}

// Health checks the source answers.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	cl, err := newClient(cn)
	if err != nil {
		return err
	}
	var path string
	switch cl.c.kind {
	case "directory":
		_, err := allowedDir(cl.c.dir)
		return err
	case "oci":
		path = "/v2/"
	case "helm":
		path = "/index.yaml"
	case "gitea":
		path = "/api/v1/repos/" + cl.c.repos[0]
	}
	st, _, _, err := cl.get(ctx, path, "", maxIndex)
	if err != nil {
		return err
	}
	if st != 200 {
		return provider.WithCode(provider.Business("source answered %d for %s", st, path), provider.CodeNotFound)
	}
	return nil
}

// Discover lists the packages the source offers.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	cl, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"kind": cl.c.kind, "not_inspected": []string{"extension code (never run during discovery)"}}}
	root := "pkgsource://" + cl.c.kind + "/"
	if cl.c.base != nil {
		root += cl.c.base.Host + cl.c.base.Path
	} else {
		root += strings.TrimPrefix(cl.c.dir, "/")
	}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "package.source", Name: strings.TrimPrefix(root, "pkgsource://"), ProviderRef: root, Attrs: map[string]any{"kind": cl.c.kind}, ObservedState: map[string]any{}})
	add := func(e provider.EntityObservation) {
		o.Entities = append(o.Entities, e)
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: root, DstRef: e.ProviderRef, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
	}
	switch cl.c.kind {
	case "oci":
		err = cl.discoverOCI(ctx, root, o, add)
	case "helm":
		err = cl.discoverHelm(ctx, root, add)
	case "gitea":
		err = cl.discoverGitea(ctx, root, o, add)
	case "directory":
		err = discoverDir(cl.c.dir, root, o, add)
	}
	if err != nil {
		return nil, err
	}
	n := 0
	for _, e := range o.Entities {
		if e.Type != "package.source" {
			n++
		}
	}
	o.Entities[0].ObservedState["packages"] = n
	return o, nil
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// extensionEntity describes a bundle from its manifest text and the hashes of its parts. The
// package digest is the one publishers sign (extsdk.Digest), so the console can check the
// signature against the namespace's registered keys without the code.
func extensionEntity(ref, location, source, manifest, moduleSHA string, moduleSize int64, sbom, signature, keyID string) (provider.EntityObservation, error) {
	name, version := firstMatch(nameRe, manifest), firstMatch(verRe, manifest)
	if name == "" || version == "" || len(manifest) > 64<<10 {
		return provider.EntityObservation{}, errors.New("bundle manifest has no name and version")
	}
	h := func(s string) string { return sha([]byte(s)) }
	d := sha256.Sum256([]byte("aetherion-extension-v1\n" + h(manifest) + "\n" + moduleSHA + "\n" + h(sbom) + "\n"))
	return provider.EntityObservation{Type: "package.extension", Name: name + "@" + version, ProviderRef: ref,
		Attrs: map[string]any{"package": name, "version": version, "source": source, "location": location, "manifest": manifest,
			"module_sha256": moduleSHA, "module_size": moduleSize, "has_sbom": sbom != "", "sbom_sha256": h(sbom),
			"signature": signature, "key_id": keyID, "digest": "sha256:" + hex.EncodeToString(d[:])},
		ObservedState: map[string]any{}}, nil
}

func firstMatch(re *regexp.Regexp, s string) string {
	if m := re.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return ""
}

// bundleEntity parses a bundle file without running anything in it.
func bundleEntity(ref, location, source string, raw []byte) (provider.EntityObservation, error) {
	var b Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return provider.EntityObservation{}, fmt.Errorf("not a bundle: %w", err)
	}
	mod, err := base64.StdEncoding.DecodeString(b.Module)
	if err != nil || len(mod) < 8 || string(mod[:4]) != "\x00asm" {
		return provider.EntityObservation{}, errors.New("bundle module is not base64 WebAssembly")
	}
	return extensionEntity(ref, location, source, b.Manifest, sha(mod), int64(len(mod)), b.SBOM, b.Signature, b.KeyID)
}

// Digest is re-exported for callers checking a discovered digest.
var Digest = extsdk.Digest

func (cl *client) discoverOCI(ctx context.Context, root string, o *provider.Observation, add func(provider.EntityObservation)) error {
	repos := cl.c.repos
	if len(repos) == 0 {
		st, _, b, err := cl.get(ctx, "/v2/_catalog?n=200", "", maxIndex)
		if err != nil {
			return err
		}
		if st != 200 {
			o.NotRead("the registry does not list repositories; set repositories", provider.Scope{Under: root + "/"})
		}
		var cat struct {
			Repositories []string `json:"repositories"`
		}
		_ = json.Unmarshal(b, &cat)
		repos = cat.Repositories
	}
	accept := "application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json"
	for _, repo := range repos {
		if !repoRe.MatchString(repo) {
			continue
		}
		st, _, b, err := cl.get(ctx, "/v2/"+repo+"/tags/list?n=100", "", maxIndex)
		if err != nil || st != 200 {
			o.NotRead("tags of "+repo+" not readable", provider.Scope{Under: root + "/" + repo})
			continue
		}
		var tl struct {
			Tags []string `json:"tags"`
		}
		_ = json.Unmarshal(b, &tl)
		sort.Strings(tl.Tags)
		images := map[string]any{}
		charts := []map[string]any{}
		for i, tag := range tl.Tags {
			if i >= 100 {
				o.NotRead(repo+": first 100 tags only", provider.Scope{Under: root + "/" + repo})
				break
			}
			st, hdr, mb, err := cl.get(ctx, "/v2/"+repo+"/manifests/"+url.PathEscape(tag), accept, 4<<20)
			if err != nil || st != 200 {
				o.NotRead(repo+":"+tag+" manifest not readable", provider.Scope{Under: root + "/" + repo})
				continue
			}
			digest := hdr.Get("Docker-Content-Digest")
			if digest == "" {
				digest = "sha256:" + sha(mb)
			}
			var m struct {
				MediaType    string `json:"mediaType"`
				ArtifactType string `json:"artifactType"`
				Config       struct {
					MediaType string `json:"mediaType"`
					Digest    string `json:"digest"`
				} `json:"config"`
				Layers []struct {
					MediaType string `json:"mediaType"`
					Digest    string `json:"digest"`
					Size      int64  `json:"size"`
				} `json:"layers"`
			}
			_ = json.Unmarshal(mb, &m)
			ref := root + "/" + repo + ":" + tag
			switch {
			case m.ArtifactType == ArtifactType || m.Config.MediaType == ConfigMediaType:
				if len(m.Layers) != 1 || m.Layers[0].MediaType != ModuleMediaType || !strings.HasPrefix(m.Layers[0].Digest, "sha256:") {
					o.Warnings = append(o.Warnings, repo+":"+tag+": extension artifact must have one application/wasm layer")
					continue
				}
				st, _, cb, err := cl.get(ctx, "/v2/"+repo+"/blobs/"+m.Config.Digest, "", 1<<20)
				if err != nil || st != 200 || "sha256:"+sha(cb) != m.Config.Digest {
					o.Warnings = append(o.Warnings, repo+":"+tag+": extension config not readable or digest mismatch")
					continue
				}
				var cfg OCIConfig
				if err := json.Unmarshal(cb, &cfg); err != nil {
					o.Warnings = append(o.Warnings, repo+":"+tag+": extension config is not JSON")
					continue
				}
				e, err := extensionEntity(ref, cl.c.base.Host+"/"+repo+"@"+digest, "oci", cfg.Manifest, strings.TrimPrefix(m.Layers[0].Digest, "sha256:"), m.Layers[0].Size, cfg.SBOM, cfg.Signature, cfg.KeyID)
				if err != nil {
					o.Warnings = append(o.Warnings, repo+":"+tag+": "+err.Error())
					continue
				}
				e.Attrs["manifest_digest"] = digest
				add(e)
			case m.Config.MediaType == HelmConfigType:
				st, _, cb, err := cl.get(ctx, "/v2/"+repo+"/blobs/"+m.Config.Digest, "", 1<<20)
				var meta struct {
					Name, Version, AppVersion, Description string
				}
				if err == nil && st == 200 {
					_ = json.Unmarshal(cb, &meta)
				}
				charts = append(charts, map[string]any{"version": or(meta.Version, tag), "app_version": meta.AppVersion, "digest": digest, "description": meta.Description})
			default:
				images[tag] = digest
			}
		}
		if len(charts) > 0 {
			add(provider.EntityObservation{Type: "package.helm_chart", Name: repo, ProviderRef: root + "/" + repo + "#chart",
				Attrs: map[string]any{"source": "oci", "location": "oci://" + cl.c.base.Host + "/" + repo, "versions": charts, "latest": charts[len(charts)-1]["version"]}, ObservedState: map[string]any{"version_count": len(charts)}})
		}
		if len(images) > 0 {
			add(provider.EntityObservation{Type: "package.container_image", Name: repo, ProviderRef: root + "/" + repo,
				Attrs: map[string]any{"source": "oci", "location": cl.c.base.Host + "/" + repo, "tags": images}, ObservedState: map[string]any{"tag_count": len(images)}})
		}
	}
	return nil
}

func or(a, b string) string {
	if a == "" {
		return b
	}
	return a
}

func (cl *client) discoverHelm(ctx context.Context, root string, add func(provider.EntityObservation)) error {
	st, _, b, err := cl.get(ctx, "/index.yaml", "", maxIndex)
	if err != nil {
		return err
	}
	if st != 200 {
		return provider.WithCode(provider.Business("no index.yaml at the chart repository (status %d)", st), provider.CodeNotFound)
	}
	var idx struct {
		APIVersion string `json:"apiVersion"`
		Entries    map[string][]struct {
			Version     string    `json:"version"`
			AppVersion  string    `json:"appVersion"`
			Description string    `json:"description"`
			Digest      string    `json:"digest"`
			Created     time.Time `json:"created"`
			Deprecated  bool      `json:"deprecated"`
			URLs        []string  `json:"urls"`
		} `json:"entries"`
	}
	if err := yaml.Unmarshal(b, &idx); err != nil || idx.APIVersion != "v1" {
		return provider.Business("index.yaml is not a Helm repository index (apiVersion v1)")
	}
	names := make([]string, 0, len(idx.Entries))
	for n := range idx.Entries {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		vs := idx.Entries[n]
		sort.SliceStable(vs, func(i, j int) bool { return vs[i].Created.After(vs[j].Created) })
		var out []map[string]any
		deprecated := false
		for i, v := range vs {
			if i >= 20 {
				break
			}
			deprecated = deprecated || (i == 0 && v.Deprecated)
			out = append(out, map[string]any{"version": v.Version, "app_version": v.AppVersion, "digest": v.Digest, "created": v.Created, "urls": v.URLs})
		}
		if len(out) == 0 {
			continue
		}
		add(provider.EntityObservation{Type: "package.helm_chart", Name: n, ProviderRef: root + "/" + n,
			Attrs:         map[string]any{"source": "helm", "location": cl.c.base.String(), "description": vs[0].Description, "latest": vs[0].Version, "versions": out},
			ObservedState: map[string]any{"version_count": len(vs), "deprecated": deprecated}})
	}
	return nil
}

func (cl *client) discoverGitea(ctx context.Context, root string, o *provider.Observation, add func(provider.EntityObservation)) error {
	for _, repo := range cl.c.repos {
		st, _, b, err := cl.get(ctx, "/api/v1/repos/"+repo+"/releases?limit=20", "application/json", maxIndex)
		if err != nil {
			return err
		}
		if st != 200 {
			o.NotRead(fmt.Sprintf("releases of %s not readable (status %d)", repo, st), provider.Scope{Under: root + "/" + repo})
			continue
		}
		var rels []struct {
			TagName     string    `json:"tag_name"`
			Name        string    `json:"name"`
			Draft       bool      `json:"draft"`
			Prerelease  bool      `json:"prerelease"`
			PublishedAt time.Time `json:"published_at"`
			Assets      []struct {
				Name string `json:"name"`
				Size int64  `json:"size"`
				URL  string `json:"browser_download_url"`
			} `json:"assets"`
		}
		if err := json.Unmarshal(b, &rels); err != nil {
			return provider.Business("releases of %s are not a Gitea releases list", repo)
		}
		for _, r := range rels {
			if r.Draft {
				continue
			}
			ref := root + "/" + repo + "@" + r.TagName
			var assets []string
			for _, a := range r.Assets {
				assets = append(assets, a.Name)
				if !strings.HasSuffix(a.Name, BundleFileSuffix) {
					continue
				}
				if a.Size > MaxBundle {
					o.Warnings = append(o.Warnings, a.Name+": bundle larger than the discovery limit")
					continue
				}
				st, _, ab, err := cl.get(ctx, a.URL, "", MaxBundle)
				if err != nil || st != 200 {
					o.NotRead(a.Name+": not downloadable", provider.Scope{Under: ref + "/" + a.Name})
					continue
				}
				e, err := bundleEntity(ref+"/"+a.Name, a.URL, "gitea", ab)
				if err != nil {
					o.Warnings = append(o.Warnings, a.Name+": "+err.Error())
					continue
				}
				e.Attrs["release"] = r.TagName
				add(e)
			}
			add(provider.EntityObservation{Type: "package.release", Name: repo + "@" + r.TagName, ProviderRef: ref,
				Attrs:         map[string]any{"source": "gitea", "repository": repo, "tag": r.TagName, "title": r.Name, "assets": assets, "published_at": r.PublishedAt},
				ObservedState: map[string]any{"prerelease": r.Prerelease}})
		}
	}
	return nil
}

// allowedDir resolves dir and checks it lies inside one of the worker's package directories.
func allowedDir(dir string) (string, error) {
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", provider.WithCode(provider.Business("directory %s not found on the worker", dir), provider.CodeNotFound)
	}
	for _, a := range strings.Split(os.Getenv(DirsEnv), string(os.PathListSeparator)) {
		if a == "" {
			continue
		}
		ra, err := filepath.EvalSymlinks(a)
		if err != nil {
			continue
		}
		if rel, err := filepath.Rel(ra, real); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return real, nil
		}
	}
	return "", provider.WithCode(provider.Permanent("directory "+dir+" is not in the worker's "+DirsEnv, nil), provider.CodeInvalid)
}

func discoverDir(dir, root string, o *provider.Observation, add func(provider.EntityObservation)) error {
	real, err := allowedDir(dir)
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(real)
	if err != nil {
		return provider.Transient("directory not readable", err)
	}
	n := 0
	for _, de := range entries {
		if !de.Type().IsRegular() || !strings.HasSuffix(de.Name(), BundleFileSuffix) {
			continue
		}
		if n++; n > 500 {
			o.NotRead("first 500 bundles only", provider.Scope{Under: root + "/"})
			break
		}
		info, err := de.Info()
		if err != nil || info.Size() > MaxBundle {
			o.NotRead(de.Name()+": unreadable or larger than the discovery limit", provider.Scope{Under: root + "/" + de.Name()})
			continue
		}
		raw, err := os.ReadFile(filepath.Join(real, de.Name()))
		if err != nil {
			o.NotRead(de.Name()+": not readable", provider.Scope{Under: root + "/" + de.Name()})
			continue
		}
		e, err := bundleEntity(root+"/"+de.Name(), de.Name(), "directory", raw)
		if err != nil {
			o.Warnings = append(o.Warnings, de.Name()+": "+err.Error())
			continue
		}
		add(e)
	}
	return nil
}

// Plan, Apply and Verify: sources are read-only.
func (p *Provider) Plan(context.Context, provider.Connection, provider.ChangeRequest) (*provider.Plan, error) {
	return nil, provider.Business("package sources are read-only")
}

// Apply is not supported.
func (p *Provider) Apply(context.Context, provider.Connection, provider.ChangeRequest) (*provider.ApplyResult, error) {
	return nil, provider.Business("package sources are read-only")
}

// Verify is not supported.
func (p *Provider) Verify(context.Context, provider.Connection, provider.ChangeRequest) (*provider.VerifyResult, error) {
	return nil, provider.Business("package sources are read-only")
}
