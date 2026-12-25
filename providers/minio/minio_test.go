package minio

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
	"github.com/aetherion/aetherion/pkg/provider/sigv4"
)

// madminVector was produced by madmin-go v4.11.1's EncryptData (MinIO's own admin client) with
// the secret key "minio-test-secret-key"; decrypting it shows the scheme matches.
const madminVector = "680016d292d0afafde162b97e387b89463d05d868decc3086e674bf442c31ee300d72e65f6e19d66b006531bf886673eb100f66b0d3e060c0e451ae8e6c85231713ea031030c77311b05b87dc51a0505f0df5836fb483b30a0fb46cb32c9a42d1539ffbe6ca99500e6c6078b2727bac2bcf04a9a73"

func TestCryptMatchesMadmin(t *testing.T) {
	raw, _ := hex.DecodeString(madminVector)
	plain, err := decryptData("minio-test-secret-key", raw)
	if err != nil || !strings.Contains(string(plain), "aeth-reader") {
		t.Fatalf("decrypt madmin output: %v %q", err, plain)
	}
	if _, err := decryptData("wrong", raw); err == nil {
		t.Fatal("wrong key decrypted")
	}
	enc, _ := encryptData("k", []byte("hello"))
	if dec, err := decryptData("k", enc); err != nil || string(dec) != "hello" {
		t.Fatal(err)
	}
}

// fake is a SIMULATED MinIO admin API (v3) with the request and response formats madmin-go
// uses. It checks that every request is SigV4-signed for the s3 service and decrypts the
// encrypted bodies with the admin secret.
type fake struct {
	mu       sync.Mutex
	secret   string
	policies map[string]json.RawMessage
	users    map[string]*userInfo
	groups   map[string]*groupDesc
	quotas   map[string]int64
	buckets  map[string]int64 // sizes
}

func newFake() *fake {
	return &fake{secret: "minio-test-secret-key",
		policies: map[string]json.RawMessage{"readwrite": json.RawMessage(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*"],"Resource":["arn:aws:s3:::*"]}]}`),
			"consoleAdmin": json.RawMessage(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:*"]}]}`)},
		users:   map[string]*userInfo{"app-reader": {Status: "enabled"}, "ops": {Status: "enabled", PolicyName: "readwrite", MemberOf: []string{"operators"}}},
		groups:  map[string]*groupDesc{"operators": {Name: "operators", Status: "enabled", Members: []string{"ops"}}},
		quotas:  map[string]int64{},
		buckets: map[string]int64{"logs": 5000, "media": 0}}
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if a := r.Header.Get("Authorization"); !strings.Contains(a, "Credential=minioadmin/") || !strings.Contains(a, "/us-east-1/s3/aws4_request") || r.Header.Get("X-Amz-Content-Sha256") == "" {
		w.WriteHeader(403)
		io.WriteString(w, `{"Code":"AccessDenied","Message":"unsigned"}`)
		return
	}
	q := r.URL.Query()
	body, _ := io.ReadAll(r.Body)
	// Recompute the signature with the server's copy of the secret.
	at, _ := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
	chk, _ := http.NewRequest(r.Method, "http://"+r.Host+r.URL.RequestURI(), nil)
	if ct := r.Header.Get("Content-Type"); ct != "" {
		chk.Header.Set("Content-Type", ct)
	}
	sigv4.Sign(chk, body, sigv4.Credentials{AccessKey: "minioadmin", SecretKey: f.secret}, "us-east-1", "s3", at)
	if chk.Header.Get("Authorization") != r.Header.Get("Authorization") {
		w.WriteHeader(403)
		io.WriteString(w, `{"Code":"SignatureDoesNotMatch","Message":"bad signature"}`)
		return
	}
	jsonOut := func(v any) { json.NewEncoder(w).Encode(v) }
	fail := func(code int, c string) { w.WriteHeader(code); jsonOut(map[string]string{"Code": c, "Message": c}) }
	switch r.Method + " " + strings.TrimPrefix(r.URL.Path, "/minio/admin/v3") {
	case "GET /info":
		jsonOut(map[string]any{"mode": "online", "deploymentID": "d-1", "buckets": map[string]any{"count": len(f.buckets)}, "objects": map[string]any{"count": 3},
			"servers": []any{map[string]any{"state": "online", "endpoint": "127.0.0.1:9000", "version": "2025-04-22T22:12:26Z", "drives": []any{map[string]any{"state": "ok"}}}}})
	case "GET /list-users":
		plain, _ := json.Marshal(f.users)
		enc, _ := encryptData(f.secret, plain)
		w.Write(enc)
	case "GET /user-info":
		if u, ok := f.users[q.Get("accessKey")]; ok {
			jsonOut(u)
		} else {
			fail(404, "XMinioAdminNoSuchUser")
		}
	case "PUT /set-user-status":
		u, ok := f.users[q.Get("accessKey")]
		if !ok {
			fail(404, "XMinioAdminNoSuchUser")
			return
		}
		u.Status = q.Get("status")
	case "GET /groups":
		names := []string{}
		for n := range f.groups {
			names = append(names, n)
		}
		jsonOut(names)
	case "GET /group":
		if g, ok := f.groups[q.Get("group")]; ok {
			jsonOut(g)
		} else {
			fail(404, "XMinioAdminNoSuchGroup")
		}
	case "GET /list-canned-policies":
		jsonOut(f.policies)
	case "GET /info-canned-policy":
		if d, ok := f.policies[q.Get("name")]; ok {
			w.Write(d)
		} else {
			fail(404, "XMinioAdminNoSuchPolicy")
		}
	case "PUT /add-canned-policy":
		if r.Header.Get("Content-Type") != "application/json" || !json.Valid(body) {
			fail(400, "XMinioMalformedJSON")
			return
		}
		f.policies[q.Get("name")] = body
	case "DELETE /remove-canned-policy":
		delete(f.policies, q.Get("name"))
	case "POST /idp/builtin/policy/attach", "POST /idp/builtin/policy/detach":
		plain, err := decryptData(f.secret, body)
		if err != nil {
			fail(400, "XMinioAdminConfigBadJSON")
			return
		}
		var req struct {
			Policies    []string
			User, Group string
		}
		json.Unmarshal(plain, &req)
		if (req.User == "") == (req.Group == "") || len(req.Policies) != 1 {
			fail(400, "XMinioAdminInvalidArgument")
			return
		}
		var cur *string
		if req.Group != "" {
			cur = &f.groups[req.Group].Policy
		} else {
			cur = &f.users[req.User].PolicyName
		}
		ps := splitPolicies(*cur)
		if strings.HasSuffix(r.URL.Path, "attach") {
			if slices.Contains(ps, req.Policies[0]) {
				fail(400, "XMinioAdminPolicyChangeAlreadyApplied")
				return
			}
			ps = append(ps, req.Policies[0])
		} else {
			ps = slices.DeleteFunc(ps, func(s string) bool { return s == req.Policies[0] })
		}
		*cur = strings.Join(ps, ",")
		resp, _ := json.Marshal(map[string]any{"policiesAttached": req.Policies})
		enc, _ := encryptData(f.secret, resp)
		w.Write(enc)
	case "GET /get-bucket-quota":
		b := q.Get("bucket")
		if _, ok := f.buckets[b]; !ok {
			fail(404, "NoSuchBucket")
		} else if n, ok := f.quotas[b]; !ok || n == 0 {
			fail(404, "XMinioAdminNoSuchQuotaConfiguration")
		} else {
			jsonOut(map[string]any{"quota": n, "size": n, "quotatype": "hard"})
		}
	case "PUT /set-bucket-quota":
		var bq struct {
			Size int64  `json:"size"`
			Type string `json:"quotatype"`
		}
		json.Unmarshal(body, &bq)
		f.quotas[q.Get("bucket")] = bq.Size
	case "GET /datausageinfo":
		bu := map[string]any{}
		for b, n := range f.buckets {
			bu[b] = map[string]any{"size": n}
		}
		jsonOut(map[string]any{"bucketsUsageInfo": bu})
	default:
		fail(404, "XMinioAdminUnknownAPI")
	}
}

func conn(url string) provider.Connection {
	return provider.Connection{ID: "minio", Config: map[string]any{"endpoint": url, "allow_http": true}, Secret: `{"access_key":"minioadmin","secret_key":"minio-test-secret-key"}`}
}

// TestSimulatedMinIO drives every operation against the SIMULATED admin API above.
func TestSimulatedMinIO(t *testing.T) {
	f := newFake()
	srv := httptest.NewServer(f)
	defer srv.Close()
	run(t, conn(srv.URL), f)
}

// TestLiveMinIO runs the same cycle against a real MinIO (scripts/test-targets.sh minio, CI).
func TestLiveMinIO(t *testing.T) {
	ep := providertest.Env(t, "AETHER_TEST_MINIO", "scripts/test-targets.sh minio")
	c := provider.Connection{ID: "minio", Config: map[string]any{"endpoint": ep, "allow_http": true},
		Secret: `{"access_key":"` + os.Getenv("AETHER_TEST_MINIO_KEY") + `","secret_key":"` + os.Getenv("AETHER_TEST_MINIO_SECRET") + `"}`}
	run(t, c, nil)
}

func run(t *testing.T, cn provider.Connection, f *fake) {
	p := New()
	providertest.Describe(t, p)
	ctx := context.Background()
	if err := p.Health(ctx, cn); err != nil {
		t.Fatal(err)
	}
	bad := cn
	bad.Secret = `{"access_key":"minioadmin","secret_key":"wrong-secret"}`
	providertest.AuthRefused(t, p, bad)
	if f == nil {
		liveFixtures(t, cn)
	}

	doc := map[string]any{"Version": "2012-10-17", "Statement": []any{map[string]any{"Effect": "Allow", "Action": []any{"s3:GetObject"}, "Resource": []any{"arn:aws:s3:::logs/*"}}}}
	providertest.Refused(t, p, cn, "minio.put_policy", map[string]any{"name": "readwrite", "policy": doc})
	providertest.Refused(t, p, cn, "minio.put_policy", map[string]any{"name": "logs-read", "policy": map[string]any{"Statement": []any{}}})
	providertest.Cycle(t, p, cn, "minio.put_policy", map[string]any{"name": "logs-read", "policy": doc}, provider.Verified)
	if pl := providertest.Plan(t, p, cn, "minio.put_policy", map[string]any{"name": "logs-read", "policy": doc}); !pl.Noop {
		t.Fatal("same document is not a noop")
	}
	admin := map[string]any{"Version": "2012-10-17", "Statement": []any{map[string]any{"Effect": "Allow", "Action": "admin:*"}}}
	if pl := providertest.Plan(t, p, cn, "minio.put_policy", map[string]any{"name": "logs-read", "policy": admin}); len(pl.Warnings) != 1 || pl.Facts["previous_policy"] == nil {
		t.Fatalf("admin policy plan: %+v", pl)
	}

	providertest.Refused(t, p, cn, "minio.attach_policy", map[string]any{"policy": "logs-read"})
	providertest.Refused(t, p, cn, "minio.attach_policy", map[string]any{"policy": "logs-read", "user": "nobody-here"})
	providertest.Refused(t, p, cn, "minio.attach_policy", map[string]any{"policy": "missing-policy", "user": "app-reader"})
	providertest.Cycle(t, p, cn, "minio.attach_policy", map[string]any{"policy": "logs-read", "user": "app-reader"}, provider.Verified)
	providertest.Cycle(t, p, cn, "minio.attach_policy", map[string]any{"policy": "logs-read", "group": "operators"}, provider.Verified)
	if pl := providertest.Plan(t, p, cn, "minio.attach_policy", map[string]any{"policy": "consoleAdmin", "group": "operators"}); len(pl.Warnings) != 1 {
		t.Fatalf("consoleAdmin attach not flagged: %+v", pl)
	}
	// An attached policy is not deleted.
	providertest.Refused(t, p, cn, "minio.delete_policy", map[string]any{"name": "logs-read"})
	providertest.Cycle(t, p, cn, "minio.detach_policy", map[string]any{"policy": "logs-read", "user": "app-reader"}, provider.Verified)
	providertest.Cycle(t, p, cn, "minio.detach_policy", map[string]any{"policy": "logs-read", "group": "operators"}, provider.Verified)
	providertest.Cycle(t, p, cn, "minio.delete_policy", map[string]any{"name": "logs-read"}, provider.Verified)

	providertest.Refused(t, p, cn, "minio.set_user_status", map[string]any{"user": "minioadmin", "status": "disabled"})
	providertest.Cycle(t, p, cn, "minio.set_user_status", map[string]any{"user": "app-reader", "status": "disabled"}, provider.Verified)
	if f != nil && f.users["app-reader"].Status != "disabled" {
		t.Fatal("status not set on the server")
	}

	providertest.Refused(t, p, cn, "minio.set_bucket_quota", map[string]any{"bucket": "no-such-bucket", "quota_bytes": 10})
	// MinIO's scanner reports usage lazily, so only the simulated server checks the warning.
	if pl := providertest.Plan(t, p, cn, "minio.set_bucket_quota", map[string]any{"bucket": "logs", "quota_bytes": 4096}); f != nil && (len(pl.Warnings) != 1 || pl.Facts["usage_bytes"] != int64(5000)) {
		t.Fatalf("quota under usage not flagged: %+v", pl)
	}
	providertest.Cycle(t, p, cn, "minio.set_bucket_quota", map[string]any{"bucket": "media", "quota_bytes": 1 << 30}, provider.Verified)
	providertest.Cycle(t, p, cn, "minio.set_bucket_quota", map[string]any{"bucket": "media", "quota_bytes": 0}, provider.Verified)

	obs, n := providertest.Discover(t, p, cn)
	if n["minio.deployment"] != 1 || n["minio.user"] < 2 || n["minio.group"] < 1 || n["minio.policy"] < 2 {
		t.Fatalf("discovery counts %v", n)
	}
	for _, e := range obs.Entities {
		if e.Type == "minio.policy" && e.Name == "consoleAdmin" && e.Attrs["allows_admin"] != true {
			t.Fatal("consoleAdmin not marked as admin")
		}
	}
}

// liveFixtures creates what the cycle uses on a real MinIO: users app-reader and ops, group
// operators with ops in it, and buckets logs and media. These are test set-up calls, not
// provider operations (the provider never creates users).
func liveFixtures(t *testing.T, cn provider.Connection) {
	t.Helper()
	c, err := newClient(cn)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, u := range []string{"app-reader", "ops"} {
		body, _ := json.Marshal(map[string]string{"secretKey": "fixture-secret-" + u, "status": "enabled"})
		enc, _ := encryptData(c.creds.SecretKey, body)
		if _, _, err := c.call(ctx, "PUT", "/add-user", map[string][]string{"accessKey": {u}}, enc, "application/octet-stream"); err != nil {
			t.Fatalf("add-user %s: %v", u, err)
		}
	}
	gm, _ := json.Marshal(map[string]any{"group": "operators", "members": []string{"ops"}, "isRemove": false})
	if _, _, err := c.call(ctx, "PUT", "/update-group-members", nil, gm, "application/json"); err != nil {
		t.Fatalf("group: %v", err)
	}
	for _, b := range []string{"logs", "media"} {
		u := *c.base
		u.Path = "/" + b
		req, _ := http.NewRequest("PUT", u.String(), nil)
		sigv4.Sign(req, nil, c.creds, c.region, "s3", time.Now())
		resp, err := c.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 && resp.StatusCode != 409 {
			t.Fatalf("create bucket %s: %d", b, resp.StatusCode)
		}
	}
}
