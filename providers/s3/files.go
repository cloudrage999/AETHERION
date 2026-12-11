package s3

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

// OpenFiles implements provider.FileStore. Paths are "bucket/key".
func (p *Provider) OpenFiles(ctx context.Context, conn provider.Connection) (provider.FileSession, error) {
	c, err := newClient(conn)
	if err != nil {
		return nil, err
	}
	c.http.Timeout = 0 // transfers stream for as long as they need; the job lease bounds them
	if err := p.Health(ctx, conn); err != nil {
		return nil, err
	}
	return &files{c: c}, nil
}

type files struct{ c *client }

func (f *files) split(p string) (string, string, error) {
	clean, err := provider.CleanFilePath(p)
	if err != nil {
		return "", "", err
	}
	b, k, ok := strings.Cut(clean, "/")
	if !ok || !bucketRe.MatchString(b) || k == "" {
		return "", "", provider.Business("path must be bucket/key")
	}
	return b, k, nil
}

func (f *files) objURL(bucket, key string) string {
	u := f.c.url(bucket, nil)
	return strings.TrimSuffix(u, "/") + "/" + (&url.URL{Path: key}).EscapedPath()
}

func (f *files) send(ctx context.Context, method, u string, body io.Reader, size int64, hdr map[string]string) (*http.Response, error) {
	return f.sendSigned(ctx, method, u, body, size, hdr, unsignedPayload)
}

// sendSigned is send with a known payload hash (hex SHA-256), which the store verifies.
func (f *files) sendSigned(ctx context.Context, method, u string, body io.Reader, size int64, hdr map[string]string, payload string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, err
	}
	if size >= 0 {
		req.ContentLength = size
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	if f.c.access != "" {
		signPayload(req, payload, f.c.access, f.c.secret, f.c.region, time.Now())
	}
	resp, err := f.c.http.Do(req)
	if err != nil {
		return nil, provider.WithCode(provider.Transient("object store unreachable", err), provider.CodeUnavailable)
	}
	if resp.StatusCode == 403 {
		resp.Body.Close()
		return nil, provider.WithCode(provider.Permanent("object store refused the credentials", nil), provider.CodeAuth)
	}
	if resp.StatusCode >= 500 {
		resp.Body.Close()
		return nil, provider.Transient(fmt.Sprintf("object store error %d", resp.StatusCode), nil)
	}
	return resp, nil
}

func (f *files) Stat(ctx context.Context, p string) (provider.FileInfo, error) {
	b, k, err := f.split(p)
	if err != nil {
		return provider.FileInfo{}, err
	}
	resp, err := f.send(ctx, "HEAD", f.objURL(b, k), nil, -1, nil)
	if err != nil {
		return provider.FileInfo{}, err
	}
	resp.Body.Close()
	if resp.StatusCode == 404 {
		return provider.FileInfo{}, nil
	}
	if resp.StatusCode != 200 {
		return provider.FileInfo{}, provider.Business("HEAD %s answered %d", p, resp.StatusCode)
	}
	t, _ := http.ParseTime(resp.Header.Get("Last-Modified"))
	return provider.FileInfo{Exists: true, Size: resp.ContentLength, ModTime: t}, nil
}

func (f *files) Open(ctx context.Context, p string, offset int64) (io.ReadCloser, error) {
	b, k, err := f.split(p)
	if err != nil {
		return nil, err
	}
	hdr := map[string]string{}
	if offset > 0 {
		hdr["Range"] = "bytes=" + strconv.FormatInt(offset, 10) + "-"
	}
	resp, err := f.send(ctx, "GET", f.objURL(b, k), nil, -1, hdr)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == 404 {
		resp.Body.Close()
		return nil, provider.WithCode(provider.Business("no such object"), provider.CodeNotFound)
	}
	if (offset > 0 && resp.StatusCode != 206) || (offset == 0 && resp.StatusCode != 200) {
		resp.Body.Close()
		return nil, provider.Business("GET %s answered %d", p, resp.StatusCode)
	}
	return resp.Body, nil
}

type upload struct {
	pw   *io.PipeWriter
	done chan error
}

func (u *upload) Write(b []byte) (int, error) { return u.pw.Write(b) }
func (u *upload) Close() error                { u.pw.Close(); return <-u.done }

// Create streams a single PUT (objects up to 5 GiB). Appending is not supported.
func (f *files) Create(ctx context.Context, p string, offset, size int64) (io.WriteCloser, error) {
	if offset > 0 {
		return nil, provider.ErrUnsupported
	}
	if size < 0 || size > 5<<30 {
		return nil, provider.Business("S3 uploads need a known size of at most 5 GiB (multipart upload is not implemented)")
	}
	b, k, err := f.split(p)
	if err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	u := &upload{pw: pw, done: make(chan error, 1)}
	go func() {
		resp, err := f.send(ctx, "PUT", f.objURL(b, k), pr, size, nil)
		if err != nil {
			pr.CloseWithError(err)
			u.done <- err
			return
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		pr.Close()
		if resp.StatusCode != 200 {
			u.done <- provider.Business("PUT %s answered %d", p, resp.StatusCode)
			return
		}
		u.done <- nil
	}()
	return u, nil
}

// Rename is not atomic in S3; transfers write the final key directly instead.
func (f *files) Rename(context.Context, string, string) error { return provider.ErrUnsupported }

func (f *files) Remove(ctx context.Context, p string) error {
	b, k, err := f.split(p)
	if err != nil {
		return err
	}
	resp, err := f.send(ctx, "DELETE", f.objURL(b, k), nil, -1, nil)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != 204 && resp.StatusCode != 200 && resp.StatusCode != 404 {
		return provider.Business("DELETE %s answered %d", p, resp.StatusCode)
	}
	return nil
}

func (f *files) Caps() provider.FileCaps {
	return provider.FileCaps{Append: false, Rename: false, Encrypted: f.c.endpoint.Scheme == "https"}
}

func (f *files) Close() error { return nil }
