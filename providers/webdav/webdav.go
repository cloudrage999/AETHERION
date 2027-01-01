// Package webdav is the first-party WebDAV file store (Apache mod_dav, Nextcloud, ownCloud and
// other RFC 4918 servers). It discovers the base collection, and serves range reads, streamed
// uploads, MOVE and DELETE for transfers. Plain http needs allow_http.
package webdav

import (
	"context"
	"encoding/xml"
	"fmt"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/filebackup"
)

// Name is the provider identifier.
const Name = "webdav"

// Provider implements provider.Provider and provider.FileStore for WebDAV.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

type session struct {
	base       *url.URL
	user, pass string
	http       *http.Client
}

func open(conn provider.Connection) (*session, error) {
	u, err := url.Parse(strings.TrimRight(provider.StringParam(conn.Config, "url"), "/") + "/")
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" {
		return nil, provider.Permanent("url must be the http(s) URL of a WebDAV collection", err)
	}
	if u.Scheme == "http" && !provider.BoolParam(conn.Config, "allow_http", false) {
		return nil, provider.Permanent("plain http needs allow_http (credentials and file contents would travel unencrypted)", nil)
	}
	return &session{base: u, user: provider.StringParam(conn.Config, "user"), pass: conn.Secret,
		http: &http.Client{CheckRedirect: netguard.SameHostRedirect, Timeout: 0, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, DialContext: netguard.DialContext, ResponseHeaderTimeout: 60 * time.Second}}}, nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	return provider.Capabilities{
		Name: Name, DisplayName: "WebDAV", Category: "storage", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Apache httpd 2.4 mod_dav"}, Discover: provider.SupportedWithLimits,
		Config: []provider.ParamSpec{{Name: "url", Type: "string", Required: true, Description: "Base collection, e.g. https://dav.example/files/"},
			{Name: "user", Type: "string"}, {Name: "allow_http", Type: "bool", Default: false}},
		SecretHint: "The password or app token for basic authentication, stored as a secret reference.",
		Limitations: []string{"Read-only as a provider; files are written only by transfers.", "Writes are not resumable (WebDAV has no standard append); an interrupted upload restarts.",
			"Discovery lists the base collection at depth 1 (at most 1000 entries)."},
		Backup:     filebackup.Support("in transit when the URL is https", "Listing uses Depth: 1 PROPFIND per collection; Apache must have DirectoryIndex disabled for the DAV location, or folders holding an index file cannot be listed."),
		CatalogIDs: []string{"CAP-INT-064", "CAP-BDR-007"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := open(provider.Connection{Config: m})
	return err
}

func (s *session) url(p string) string {
	u := *s.base
	u.Path = path.Join(s.base.Path, p)
	if strings.HasSuffix(p, "/") {
		u.Path += "/"
	}
	return u.String()
}

func (s *session) req(ctx context.Context, method, p string, body io.Reader, hdr map[string]string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, s.url(p), body)
	if err != nil {
		return nil, err
	}
	if s.user != "" {
		req.SetBasicAuth(s.user, s.pass)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := s.http.Do(req)
	if err != nil {
		return nil, provider.WithCode(provider.Transient("webdav server unreachable", err), provider.CodeUnavailable)
	}
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		resp.Body.Close()
		return nil, provider.WithCode(provider.Permanent("webdav server refused the credentials", nil), provider.CodeAuth)
	}
	if resp.StatusCode >= 500 {
		resp.Body.Close()
		return nil, provider.Transient(fmt.Sprintf("webdav server error %d", resp.StatusCode), nil)
	}
	return resp, nil
}

type multistatus struct {
	Responses []struct {
		Href  string `xml:"href"`
		Props []struct {
			Prop struct {
				Length       string    `xml:"getcontentlength"`
				LastModified string    `xml:"getlastmodified"`
				Collection   *struct{} `xml:"resourcetype>collection"`
			} `xml:"prop"`
			Status string `xml:"status"`
		} `xml:"propstat"`
	} `xml:"response"`
}

func (s *session) propfind(ctx context.Context, p string, depth string) (*multistatus, int, error) {
	resp, err := s.req(ctx, "PROPFIND", p, strings.NewReader(`<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:getcontentlength/><d:getlastmodified/><d:resourcetype/></d:prop></d:propfind>`),
		map[string]string{"Depth": depth, "Content-Type": "application/xml"})
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return nil, 404, nil
	}
	if resp.StatusCode != 207 {
		return nil, resp.StatusCode, provider.Business("PROPFIND %s answered %d", p, resp.StatusCode)
	}
	var ms multistatus
	if err := xml.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&ms); err != nil {
		return nil, 207, provider.Transient("unreadable PROPFIND response", err)
	}
	return &ms, 207, nil
}

// Health runs PROPFIND on the base collection.
func (p *Provider) Health(ctx context.Context, conn provider.Connection) error {
	s, err := open(conn)
	if err != nil {
		return err
	}
	_, code, err := s.propfind(ctx, "", "0")
	if err == nil && code == 404 {
		return provider.WithCode(provider.Business("the base collection does not exist"), provider.CodeNotFound)
	}
	return err
}

// Discover lists the base collection.
func (p *Provider) Discover(ctx context.Context, conn provider.Connection) (*provider.Observation, error) {
	s, err := open(conn)
	if err != nil {
		return nil, err
	}
	ms, code, err := s.propfind(ctx, "", "1")
	if err != nil {
		return nil, err
	}
	if code == 404 {
		return nil, provider.WithCode(provider.Business("the base collection does not exist"), provider.CodeNotFound)
	}
	root := "webdav://" + s.base.Host + s.base.Path
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"depth": 1}}
	var files, bytes int64
	for i, r := range ms.Responses {
		if i >= 1000 {
			o.NotRead("more than 1000 entries; discovery truncated", provider.Scope{Type: "file.directory"})
			break
		}
		href, _ := url.PathUnescape(r.Href)
		name := strings.TrimSuffix(strings.TrimPrefix(href, s.base.Path), "/")
		if u, err := url.Parse(href); err == nil && u.Host != "" {
			name = strings.TrimSuffix(strings.TrimPrefix(u.Path, s.base.Path), "/")
		}
		if name == "" || len(r.Props) == 0 {
			continue
		}
		pr := r.Props[0].Prop
		if pr.Collection != nil {
			ref := root + name + "/"
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "file.directory", Name: name, ProviderRef: ref, Attrs: map[string]any{"path": name}})
			o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: root, DstRef: ref, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
			continue
		}
		n, _ := strconv.ParseInt(pr.Length, 10, 64)
		files++
		bytes += n
	}
	o.Entities = append([]provider.EntityObservation{{Type: "file.store", Name: s.base.Host + s.base.Path, ProviderRef: root,
		Attrs: map[string]any{"protocol": "webdav", "tls": s.base.Scheme == "https"}, ObservedState: map[string]any{"top_level_files": files, "top_level_bytes": bytes}}}, o.Entities...)
	return o, nil
}

func readOnly() error {
	return provider.WithCode(provider.Business("the WebDAV provider has no change operations; use a transfer"), provider.CodeInvalid)
}

// Plan refuses: no change operations.
func (p *Provider) Plan(context.Context, provider.Connection, provider.ChangeRequest) (*provider.Plan, error) {
	return nil, readOnly()
}

// Apply refuses: no change operations.
func (p *Provider) Apply(context.Context, provider.Connection, provider.ChangeRequest) (*provider.ApplyResult, error) {
	return nil, readOnly()
}

// Verify refuses: no change operations.
func (p *Provider) Verify(context.Context, provider.Connection, provider.ChangeRequest) (*provider.VerifyResult, error) {
	return nil, readOnly()
}

// OpenFiles returns a session (HTTP is stateless; nothing is held open).
func (p *Provider) OpenFiles(ctx context.Context, conn provider.Connection) (provider.FileSession, error) {
	s, err := open(conn)
	if err != nil {
		return nil, err
	}
	return s, p.Health(ctx, conn)
}

func (s *session) Stat(ctx context.Context, p string) (provider.FileInfo, error) {
	clean, err := provider.CleanFilePath(p)
	if err != nil {
		return provider.FileInfo{}, err
	}
	ms, code, err := s.propfind(ctx, clean, "0")
	if err != nil || code == 404 {
		return provider.FileInfo{}, err
	}
	if len(ms.Responses) == 0 || len(ms.Responses[0].Props) == 0 {
		return provider.FileInfo{}, provider.Transient("empty PROPFIND response", nil)
	}
	pr := ms.Responses[0].Props[0].Prop
	if pr.Collection != nil {
		return provider.FileInfo{}, provider.Business("%s is a collection", p)
	}
	n, _ := strconv.ParseInt(pr.Length, 10, 64)
	t, _ := http.ParseTime(pr.LastModified)
	return provider.FileInfo{Exists: true, Size: n, ModTime: t}, nil
}

func (s *session) Open(ctx context.Context, p string, offset int64) (io.ReadCloser, error) {
	clean, err := provider.CleanFilePath(p)
	if err != nil {
		return nil, err
	}
	hdr := map[string]string{}
	if offset > 0 {
		hdr["Range"] = fmt.Sprintf("bytes=%d-", offset)
	}
	resp, err := s.req(ctx, "GET", clean, nil, hdr)
	if err != nil {
		return nil, err
	}
	switch {
	case resp.StatusCode == 404:
		resp.Body.Close()
		return nil, provider.WithCode(provider.Business("no such file"), provider.CodeNotFound)
	case offset > 0 && resp.StatusCode != 206:
		resp.Body.Close()
		return nil, provider.Business("the server ignored the range request (%d); cannot resume", resp.StatusCode)
	case offset == 0 && resp.StatusCode != 200:
		resp.Body.Close()
		return nil, provider.Business("GET %s answered %d", p, resp.StatusCode)
	}
	return resp.Body, nil
}

// mkcols creates the parent collections of p.
func (s *session) mkcols(ctx context.Context, p string) error {
	dir := path.Dir(p)
	if dir == "." {
		return nil
	}
	parts := strings.Split(dir, "/")
	for i := range parts {
		resp, err := s.req(ctx, "MKCOL", strings.Join(parts[:i+1], "/")+"/", nil, nil)
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode != 201 && resp.StatusCode != 405 { // 405: already exists
			return provider.Business("MKCOL %s answered %d", strings.Join(parts[:i+1], "/"), resp.StatusCode)
		}
	}
	return nil
}

type upload struct {
	pw   *io.PipeWriter
	done chan error
}

func (u *upload) Write(b []byte) (int, error) { return u.pw.Write(b) }

func (u *upload) Close() error {
	u.pw.Close()
	return <-u.done
}

func (s *session) Create(ctx context.Context, p string, offset, size int64) (io.WriteCloser, error) {
	if offset > 0 {
		return nil, provider.ErrUnsupported
	}
	clean, err := provider.CleanFilePath(p)
	if err != nil {
		return nil, err
	}
	if err := s.mkcols(ctx, clean); err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	u := &upload{pw: pw, done: make(chan error, 1)}
	req, err := http.NewRequestWithContext(ctx, "PUT", s.url(clean), pr)
	if err != nil {
		return nil, err
	}
	if size >= 0 {
		req.ContentLength = size
	}
	if s.user != "" {
		req.SetBasicAuth(s.user, s.pass)
	}
	go func() {
		resp, err := s.http.Do(req)
		if err != nil {
			pr.CloseWithError(err)
			u.done <- provider.Transient("upload failed", err)
			return
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		pr.Close()
		if resp.StatusCode != 201 && resp.StatusCode != 204 && resp.StatusCode != 200 {
			u.done <- provider.Business("PUT %s answered %d", p, resp.StatusCode)
			return
		}
		u.done <- nil
	}()
	return u, nil
}

func (s *session) Rename(ctx context.Context, from, to string) error {
	a, err := provider.CleanFilePath(from)
	if err != nil {
		return err
	}
	b, err := provider.CleanFilePath(to)
	if err != nil {
		return err
	}
	resp, err := s.req(ctx, "MOVE", a, nil, map[string]string{"Destination": s.url(b), "Overwrite": "T"})
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != 201 && resp.StatusCode != 204 {
		return provider.Business("MOVE answered %d", resp.StatusCode)
	}
	return nil
}

func (s *session) Remove(ctx context.Context, p string) error {
	clean, err := provider.CleanFilePath(p)
	if err != nil {
		return err
	}
	resp, err := s.req(ctx, "DELETE", clean, nil, nil)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode != 404 {
		return provider.Business("DELETE answered %d", resp.StatusCode)
	}
	return nil
}

func (s *session) Caps() provider.FileCaps {
	return provider.FileCaps{Append: false, Rename: true, Encrypted: s.base.Scheme == "https"}
}

func (s *session) Close() error { return nil }
