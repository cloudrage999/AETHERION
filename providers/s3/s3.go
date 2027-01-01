// Package s3 is the first-party provider for Amazon S3 and S3-compatible object stores. It
// signs requests with AWS Signature Version 4 itself (no SDK), discovers buckets with
// versioning and object counts, and creates buckets, sets versioning and deletes empty
// buckets with verification.
package s3

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/filebackup"
)

// Name is the provider identifier.
const Name = "s3"

// Provider implements provider.Provider for S3-compatible storage.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var bucketRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

type client struct {
	endpoint       *url.URL
	region         string
	pathStyle      bool
	access, secret string
	http           *http.Client
}

func newClient(cn provider.Connection) (*client, error) {
	ep := strings.TrimRight(provider.StringParam(cn.Config, "endpoint"), "/")
	if ep == "" {
		ep = "https://s3.amazonaws.com"
	}
	u, err := url.Parse(ep)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") {
		return nil, provider.Permanent("endpoint must be an http(s) URL without a path", err)
	}
	region := provider.StringParam(cn.Config, "region")
	if region == "" {
		region = "us-east-1"
	}
	c := &client{endpoint: u, region: region, pathStyle: provider.BoolParam(cn.Config, "path_style", true),
		http: &http.Client{CheckRedirect: netguard.SameHostRedirect, Timeout: 60 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, DialContext: netguard.DialContext}}}
	if cn.Secret != "" {
		var s struct {
			AccessKey string `json:"access_key"`
			SecretKey string `json:"secret_key"`
		}
		if err := json.Unmarshal([]byte(cn.Secret), &s); err != nil || s.AccessKey == "" || s.SecretKey == "" {
			return nil, provider.WithCode(provider.Permanent(`the secret must be {"access_key": ..., "secret_key": ...}`, nil), provider.CodeAuth)
		}
		c.access, c.secret = s.AccessKey, s.SecretKey
	}
	return c, nil
}

func (c *client) url(bucket string, q url.Values) string {
	u := *c.endpoint
	if bucket != "" {
		if c.pathStyle {
			u.Path = "/" + bucket
		} else {
			u.Host = bucket + "." + u.Host
			u.Path = "/"
		}
	} else {
		u.Path = "/"
	}
	u.RawQuery = q.Encode()
	return u.String()
}

type s3Error struct {
	Code    string `xml:"Code"`
	Message string `xml:"Message"`
}

func (c *client) do(ctx context.Context, method, bucket string, q url.Values, body []byte, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.url(bucket, q), bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/xml")
	}
	if c.access != "" {
		sign(req, body, c.access, c.secret, c.region, time.Now())
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, provider.WithCode(provider.Transient("object store unreachable", err), provider.CodeUnavailable)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode >= 300 {
		var e s3Error
		_ = xml.Unmarshal(b, &e)
		switch {
		case resp.StatusCode == 403 || e.Code == "InvalidAccessKeyId" || e.Code == "SignatureDoesNotMatch" || e.Code == "AccessDenied":
			return resp.StatusCode, provider.WithCode(provider.Permanent("access denied: "+e.Code, nil), provider.CodeAuth)
		case resp.StatusCode == 404:
			return 404, nil
		case resp.StatusCode == 409:
			return 409, provider.WithCode(provider.Business("%s: %s", e.Code, e.Message), provider.CodeConflict)
		case resp.StatusCode == 503 || resp.StatusCode == 500:
			return resp.StatusCode, provider.Transient("object store error "+e.Code, nil)
		}
		return resp.StatusCode, provider.Business("S3 %d %s: %s", resp.StatusCode, e.Code, e.Message)
	}
	if out != nil && len(b) > 0 {
		if err := xml.Unmarshal(b, out); err != nil {
			return resp.StatusCode, provider.Transient("unreadable response", err)
		}
	}
	return resp.StatusCode, nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	b := provider.ParamSpec{Name: "bucket", Type: "string", Required: true}
	return provider.Capabilities{
		Name: Name, DisplayName: "S3 and S3-compatible object storage", Category: "storage", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"SeaweedFS S3 gateway"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "endpoint", Type: "string", Default: "https://s3.amazonaws.com"}, {Name: "region", Type: "string", Default: "us-east-1"},
			{Name: "path_style", Type: "bool", Default: true, Description: "Path-style bucket addressing (most S3-compatible stores)"}},
		SecretHint: `JSON {"access_key": "...", "secret_key": "..."}, stored as a secret reference.`,
		Operations: []provider.OperationSpec{
			{Name: "s3.create_bucket", Title: "Create bucket", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Creates a bucket (in the connection's region) and verifies it with HeadBucket; with object_lock the bucket is created versioned with object lock enabled, verified with GetObjectLockConfiguration.",
				Rollback:    "s3.delete_bucket while it is empty",
				Undo:        provider.UndoBy("s3.delete_bucket", "bucket"), Params: []provider.ParamSpec{b, {Name: "object_lock", Type: "bool", Default: false,
					Description: "Enable S3 object lock (can only be chosen at creation; implies versioning)"}}},
			{Name: "s3.set_versioning", Title: "Set bucket versioning", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Enables or suspends versioning; verified with GetBucketVersioning.", Rollback: "set the previous state recorded in the plan (a bucket can never return to unversioned)",
				Params: []provider.ParamSpec{b, {Name: "status", Type: "string", Required: true, Enum: []string{"Enabled", "Suspended"}}}},
			{Name: "s3.delete_bucket", Title: "Delete empty bucket", Support: provider.Supported, BaseRisk: "high", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "Deletes a bucket only when it holds no objects; AETHERION never deletes objects.", Rollback: "s3.create_bucket (settings are not restored)", Params: []provider.ParamSpec{b}},
		},
		Limitations: []string{"Object counts stop at 10,000 per bucket and are then reported as a lower bound.", "Policies, lifecycle rules, encryption and bucket replication are not managed yet.", "Immutable (object-locked) copies are single PUTs of at most 5 GiB.",
			"Tested against the SeaweedFS S3 gateway; Amazon S3 and MinIO are not tested here."},
		Backup:     filebackup.Support("in transit when the endpoint is https", "Scopes are a bucket or bucket/prefix; object metadata, tags and versions are not kept."),
		CatalogIDs: []string{"CAP-INT-060", "CAP-BDR-003", "CAP-BDR-007"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := newClient(provider.Connection{Config: m})
	return err
}

type listBuckets struct {
	Buckets []struct {
		Name         string    `xml:"Name"`
		CreationDate time.Time `xml:"CreationDate"`
	} `xml:"Buckets>Bucket"`
}

// Health lists buckets.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := newClient(cn)
	if err != nil {
		return err
	}
	_, err = c.do(ctx, "GET", "", nil, nil, &listBuckets{})
	return err
}

func (c *client) versioning(ctx context.Context, bucket string) (string, error) {
	var v struct {
		Status string `xml:"Status"`
	}
	if _, err := c.do(ctx, "GET", bucket, url.Values{"versioning": {""}}, nil, &v); err != nil {
		return "", err
	}
	if v.Status == "" {
		return "Unversioned", nil
	}
	return v.Status, nil
}

// count lists up to 10,000 objects.
func (c *client) count(ctx context.Context, bucket string) (n int, size int64, truncated bool, err error) {
	token := ""
	for page := 0; page < 10; page++ {
		q := url.Values{"list-type": {"2"}, "max-keys": {"1000"}}
		if token != "" {
			q.Set("continuation-token", token)
		}
		var l struct {
			Contents []struct {
				Size int64 `xml:"Size"`
			} `xml:"Contents"`
			IsTruncated bool   `xml:"IsTruncated"`
			Next        string `xml:"NextContinuationToken"`
		}
		if _, err := c.do(ctx, "GET", bucket, q, nil, &l); err != nil {
			return n, size, false, err
		}
		for _, o := range l.Contents {
			n++
			size += o.Size
		}
		if !l.IsTruncated {
			return n, size, false, nil
		}
		token = l.Next
	}
	return n, size, true, nil
}

func (c *client) exists(ctx context.Context, bucket string) (bool, error) {
	code, err := c.do(ctx, "HEAD", bucket, nil, nil, nil)
	if err != nil {
		return false, err
	}
	return code != 404, nil
}

// Discover lists buckets with versioning and object counts.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	var lb listBuckets
	if _, err := c.do(ctx, "GET", "", nil, nil, &lb); err != nil {
		return nil, err
	}
	root := "s3://" + c.endpoint.Host
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"not_inspected": []string{"object contents", "bucket policies", "lifecycle rules"}}}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "s3.service", Name: c.endpoint.Host, ProviderRef: root, Attrs: map[string]any{"region": c.region}})
	for _, b := range lb.Buckets {
		ref := root + "/" + b.Name
		ver, _ := c.versioning(ctx, b.Name)
		n, size, trunc, err := c.count(ctx, b.Name)
		state := map[string]any{"objects": n, "bytes": size, "objects_is_lower_bound": trunc}
		if err != nil {
			state = map[string]any{"error": err.Error()}
		}
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "s3.bucket", Name: b.Name, ProviderRef: ref,
			Attrs: map[string]any{"versioning": ver, "created": b.CreationDate}, ObservedState: state})
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: root, DstRef: ref, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
	}
	return o, nil
}

func parse(r provider.ChangeRequest) (string, string, error) {
	b, st := provider.StringParam(r.Params, "bucket"), provider.StringParam(r.Params, "status")
	if !bucketRe.MatchString(b) || strings.Contains(b, "..") {
		return "", "", provider.Business("bucket must be 3-63 lowercase letters, digits, '.' and '-'")
	}
	switch r.Operation {
	case "s3.create_bucket", "s3.delete_bucket":
	case "s3.set_versioning":
		if st != "Enabled" && st != "Suspended" {
			return "", "", provider.Business("status must be Enabled or Suspended")
		}
	default:
		return "", "", provider.Business("unknown operation %q", r.Operation)
	}
	return b, st, nil
}

// Plan reads the bucket.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	b, st, err := parse(r)
	if err != nil {
		return nil, err
	}
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	ex, err := c.exists(ctx, b)
	if err != nil {
		return nil, err
	}
	ref := "s3://" + c.endpoint.Host + "/" + b
	pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"exists": ex}}
	noop := func(d string) (*provider.Plan, error) {
		pl.Noop = true
		pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "s3.bucket", ProviderRef: ref, Detail: d}}
		return pl, nil
	}
	switch r.Operation {
	case "s3.create_bucket":
		if ex {
			return noop("exists")
		}
		pl.Statements = []string{"PUT /" + b}
		if provider.BoolParam(r.Params, "object_lock", false) {
			pl.Statements[0] += " (x-amz-bucket-object-lock-enabled: true)"
			pl.Warnings = append(pl.Warnings, "object lock cannot be disabled later, and locked versions cannot be deleted until their retention ends")
		}
		pl.Changes = []provider.PlannedChange{{Action: "create", Type: "s3.bucket", ProviderRef: ref}}
	case "s3.set_versioning":
		if !ex {
			return nil, provider.WithCode(provider.Business("bucket %s does not exist", b), provider.CodeNotFound)
		}
		cur, err := c.versioning(ctx, b)
		if err != nil {
			return nil, err
		}
		pl.Facts["previous"] = cur
		if cur == st {
			return noop("already " + st)
		}
		pl.Statements = []string{"PUT /" + b + "?versioning " + st}
		pl.Changes = []provider.PlannedChange{{Action: "update", Type: "s3.bucket", ProviderRef: ref, Detail: "versioning " + cur + " -> " + st}}
		if st == "Enabled" && cur == "Unversioned" {
			pl.Warnings = append(pl.Warnings, "once enabled, versioning can only be suspended, never removed; old versions keep using storage")
		}
	case "s3.delete_bucket":
		if !ex {
			return noop("already absent")
		}
		n, _, trunc, err := c.count(ctx, b)
		if err != nil {
			return nil, err
		}
		if n > 0 || trunc {
			return nil, provider.Business("bucket %s holds %d objects; AETHERION only deletes empty buckets", b, n)
		}
		pl.Statements = []string{"DELETE /" + b}
		pl.Changes = []provider.PlannedChange{{Action: "delete", Type: "s3.bucket", ProviderRef: ref}}
	}
	return pl, nil
}

// Apply performs the change.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	b, st, err := parse(r)
	if err != nil {
		return nil, err
	}
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	switch r.Operation {
	case "s3.create_bucket":
		var body []byte
		if c.region != "us-east-1" {
			body = []byte(`<CreateBucketConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><LocationConstraint>` + c.region + `</LocationConstraint></CreateBucketConfiguration>`)
		}
		if err := c.createBucket(ctx, b, body, provider.BoolParam(r.Params, "object_lock", false)); err != nil && provider.Normalize(err).Code != provider.CodeConflict {
			return nil, err
		}
	case "s3.set_versioning":
		body := []byte(`<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>` + st + `</Status></VersioningConfiguration>`)
		if _, err := c.do(ctx, "PUT", b, url.Values{"versioning": {""}}, body, nil); err != nil {
			return nil, err
		}
	case "s3.delete_bucket":
		if _, err := c.do(ctx, "DELETE", b, nil, nil, nil); err != nil {
			return nil, err
		}
	}
	return &provider.ApplyResult{Applied: true, Output: []string{r.Operation + " " + b}}, nil
}

// Verify reads the bucket again.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	b, st, err := parse(r)
	if err != nil {
		return nil, err
	}
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	ex, err := c.exists(ctx, b)
	if err != nil {
		return nil, err
	}
	var ok bool
	var name, detail string
	switch r.Operation {
	case "s3.create_bucket":
		ok, name, detail = ex, "HeadBucket", fmt.Sprintf("exists=%v", ex)
		if ok && provider.BoolParam(r.Params, "object_lock", false) {
			on, err := c.lockEnabled(ctx, b)
			if err != nil {
				return nil, err
			}
			ok, name, detail = on, "GetObjectLockConfiguration", fmt.Sprintf("exists=%v object_lock=%v", ex, on)
		}
	case "s3.delete_bucket":
		ok, name, detail = !ex, "bucket is gone", fmt.Sprintf("exists=%v", ex)
	case "s3.set_versioning":
		cur, err := c.versioning(ctx, b)
		if err != nil {
			return nil, err
		}
		ok, name, detail = cur == st, "GetBucketVersioning", "status "+cur+", wanted "+st
	}
	out := provider.Verified
	if !ok {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{{Name: name, Passed: ok, Detail: detail}}}, nil
}
