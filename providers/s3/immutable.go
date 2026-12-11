package s3

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Object lock and versioned reads (CAP-BDR-003/004). Locked objects are written with the
// x-amz-object-lock-* headers on the PUT itself so there is no window in which the version
// exists unlocked; the payload hash is signed, so the store rejects a body that changed in
// transit, and Content-MD5 (which S3 requires for locked PUTs) is checked as well.

type lockConfig struct {
	Enabled string `xml:"ObjectLockEnabled"`
}

func (c *client) lockEnabled(ctx context.Context, bucket string) (bool, error) {
	var cfg lockConfig
	code, err := c.do(ctx, "GET", bucket, url.Values{"object-lock": {""}}, nil, &cfg)
	if err != nil {
		// Stores answer ObjectLockConfigurationNotFoundError (404 or 400) for unlocked buckets.
		if strings.Contains(err.Error(), "ObjectLockConfigurationNotFound") {
			return false, nil
		}
		return false, err
	}
	return code == 200 && cfg.Enabled == "Enabled", nil
}

func s3Mode(m string) (string, bool) {
	switch m {
	case provider.LockGovernance:
		return "GOVERNANCE", true
	case provider.LockCompliance:
		return "COMPLIANCE", true
	}
	return "", false
}

func (c *client) createBucket(ctx context.Context, b string, body []byte, lock bool) error {
	if !lock {
		_, err := c.do(ctx, "PUT", b, nil, body, nil)
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "PUT", c.url(b, nil), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("x-amz-bucket-object-lock-enabled", "true")
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/xml")
	}
	if c.access != "" {
		sign(req, body, c.access, c.secret, c.region, time.Now())
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return provider.WithCode(provider.Transient("object store unreachable", err), provider.CodeUnavailable)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode == 409 {
		return provider.WithCode(provider.Business("bucket %s already exists", b), provider.CodeConflict)
	}
	if resp.StatusCode != 200 {
		var e s3Error
		_ = xml.Unmarshal(data, &e)
		return provider.Business("create bucket %s answered %d %s: %s", b, resp.StatusCode, e.Code, e.Message)
	}
	return nil
}

// PutImmutable implements provider.ImmutableStore.
func (p *Provider) PutImmutable(ctx context.Context, conn provider.Connection, path string, body io.Reader, size int64, shaHex, md5Hex string,
	lock provider.ObjectLock) (provider.ImmutableObject, error) {
	fs, err := p.OpenFiles(ctx, conn)
	if err != nil {
		return provider.ImmutableObject{}, err
	}
	f := fs.(*files)
	b, k, err := f.split(path)
	if err != nil {
		return provider.ImmutableObject{}, err
	}
	if size < 0 || size > 5<<30 {
		return provider.ImmutableObject{}, provider.Business("immutable copies need a known size of at most 5 GiB (multipart upload is not implemented)")
	}
	md5Raw, err := hex.DecodeString(md5Hex)
	if err != nil || len(md5Raw) != 16 || len(shaHex) != 64 {
		return provider.ImmutableObject{}, provider.Permanent("PutImmutable needs hex SHA-256 and MD5 digests", nil)
	}
	hdr := map[string]string{"Content-MD5": base64.StdEncoding.EncodeToString(md5Raw), "Content-Type": "application/octet-stream"}
	if lock.Mode != provider.LockNone && lock.Mode != "" {
		mode, ok := s3Mode(lock.Mode)
		if !ok {
			return provider.ImmutableObject{}, provider.Business("lock mode must be none, governance or compliance")
		}
		if !lock.RetainUntil.After(time.Now()) {
			return provider.ImmutableObject{}, provider.Business("retain_until must be in the future")
		}
		on, err := f.c.lockEnabled(ctx, b)
		if err != nil {
			return provider.ImmutableObject{}, err
		}
		if !on {
			return provider.ImmutableObject{}, provider.WithCode(provider.Business("bucket %s does not have object lock enabled; an immutable copy cannot be written there "+
				"(object lock can only be enabled when a bucket is created)", b), provider.CodeInvalid)
		}
		hdr["x-amz-object-lock-mode"] = mode
		hdr["x-amz-object-lock-retain-until-date"] = lock.RetainUntil.UTC().Format(time.RFC3339)
	}
	resp, err := f.sendSigned(ctx, "PUT", f.objURL(b, k), body, size, hdr, shaHex)
	if err != nil {
		return provider.ImmutableObject{}, err
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode != 200 {
		var e s3Error
		_ = xml.Unmarshal(data, &e)
		return provider.ImmutableObject{}, provider.Business("PUT %s answered %d %s: %s", path, resp.StatusCode, e.Code, e.Message)
	}
	v := resp.Header.Get("X-Amz-Version-Id")
	if v == "" || v == "null" {
		return provider.ImmutableObject{}, provider.Business("bucket %s did not return a version id; immutable copies need a versioned bucket", b)
	}
	return p.StatVersion(ctx, conn, path, v)
}

// StatVersion implements provider.ImmutableStore.
func (p *Provider) StatVersion(ctx context.Context, conn provider.Connection, path, versionID string) (provider.ImmutableObject, error) {
	fs, err := p.OpenFiles(ctx, conn)
	if err != nil {
		return provider.ImmutableObject{}, err
	}
	f := fs.(*files)
	b, k, err := f.split(path)
	if err != nil {
		return provider.ImmutableObject{}, err
	}
	resp, err := f.send(ctx, "HEAD", f.objURL(b, k)+"?versionId="+url.QueryEscape(versionID), nil, -1, nil)
	if err != nil {
		return provider.ImmutableObject{}, err
	}
	resp.Body.Close()
	if resp.StatusCode == 404 {
		return provider.ImmutableObject{}, provider.WithCode(provider.Business("version %s of %s does not exist", versionID, path), provider.CodeNotFound)
	}
	if resp.StatusCode != 200 {
		return provider.ImmutableObject{}, provider.Business("HEAD %s answered %d", path, resp.StatusCode)
	}
	o := provider.ImmutableObject{VersionID: resp.Header.Get("X-Amz-Version-Id"), Size: resp.ContentLength, Mode: provider.LockNone,
		LegalHold: strings.EqualFold(resp.Header.Get("X-Amz-Object-Lock-Legal-Hold"), "ON")}
	if o.VersionID == "" {
		o.VersionID = versionID
	}
	if m := resp.Header.Get("X-Amz-Object-Lock-Mode"); m != "" {
		o.Mode = strings.ToLower(m)
		o.RetainUntil, _ = time.Parse(time.RFC3339, resp.Header.Get("X-Amz-Object-Lock-Retain-Until-Date"))
	}
	return o, nil
}

// OpenVersion implements provider.ImmutableStore.
func (p *Provider) OpenVersion(ctx context.Context, conn provider.Connection, path, versionID string) (io.ReadCloser, error) {
	fs, err := p.OpenFiles(ctx, conn)
	if err != nil {
		return nil, err
	}
	f := fs.(*files)
	b, k, err := f.split(path)
	if err != nil {
		return nil, err
	}
	resp, err := f.send(ctx, "GET", f.objURL(b, k)+"?versionId="+url.QueryEscape(versionID), nil, -1, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == 404 {
		resp.Body.Close()
		return nil, provider.WithCode(provider.Business("version %s of %s does not exist", versionID, path), provider.CodeNotFound)
	}
	if resp.StatusCode != 200 {
		resp.Body.Close()
		return nil, provider.Business("GET %s answered %d", path, resp.StatusCode)
	}
	return resp.Body, nil
}
