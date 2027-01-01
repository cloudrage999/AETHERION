package gcp

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

const project = "aeth-demo-123"

// fake is a SIMULATED Google OAuth 2.0 token endpoint and Compute Engine v1 API. The token
// endpoint verifies the RS256 JWT bearer assertion with the service account's public key
// (RFC 7523): signature, issuer, audience, scope and expiry. It is not Google Cloud.
type fake struct {
	mu     sync.Mutex
	url    string
	pub    *rsa.PublicKey
	status map[string]string // instance -> status
	snaps  map[string]map[string]any
	ops    map[string]int
	reqIDs map[string]bool
}

func (f *fake) verify(jwt string) bool {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(f.pub, crypto.SHA256, sum[:], sig) != nil {
		return false
	}
	cb, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var c struct {
		Iss, Scope, Aud string
		Exp, Iat        int64
	}
	json.Unmarshal(cb, &c)
	return c.Iss == "aeth@"+project+".iam.gserviceaccount.com" && c.Scope == scope && c.Aud == f.url+"/token" && c.Exp > time.Now().Unix() && c.Exp-c.Iat <= 3600
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	js := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	body, _ := io.ReadAll(r.Body)
	if r.URL.Path == "/token" {
		q, _ := url.ParseQuery(string(body))
		if q.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" || !f.verify(q.Get("assertion")) {
			js(400, map[string]any{"error": "invalid_grant"})
			return
		}
		js(200, map[string]any{"access_token": "ya29.test", "expires_in": 3599, "token_type": "Bearer"})
		return
	}
	if r.Header.Get("Authorization") != "Bearer ya29.test" {
		js(401, map[string]any{"error": map[string]any{"code": 401}})
		return
	}
	base := "/compute/v1/projects/" + project
	p := strings.TrimPrefix(r.URL.Path, base)
	if !strings.HasPrefix(r.URL.Path, base) {
		js(403, map[string]any{"error": map[string]any{"code": 403}})
		return
	}
	z := "/zones/europe-west1-b"
	self := f.url + base
	opResp := func() {
		id := r.URL.Query().Get("requestId")
		if id == "" || f.reqIDs[id+r.URL.Path] {
			js(409, map[string]any{"error": map[string]any{"code": 409, "message": "duplicate or missing requestId"}})
			return
		}
		f.reqIDs[id+r.URL.Path] = true
		name := "operation-" + string(rune('a'+len(f.ops)))
		f.ops[name] = 1
		js(200, map[string]any{"kind": "compute#operation", "name": name, "status": "RUNNING"})
	}
	switch {
	case p == "":
		js(200, map[string]any{"name": project})
	case p == "/aggregated/instances":
		if r.URL.Query().Get("pageToken") == "" {
			js(200, map[string]any{"items": map[string]any{"zones/europe-west1-b": map[string]any{"instances": []any{map[string]any{"name": "web-1", "zone": self + z, "status": f.status["web-1"],
				"machineType": self + z + "/machineTypes/e2-small", "disks": []any{map[string]any{"source": self + z + "/disks/web-1"}},
				"networkInterfaces": []any{map[string]any{"network": self + "/global/networks/default", "networkIP": "10.132.0.2", "accessConfigs": []any{map[string]any{"natIP": "34.1.2.3"}}}}}}},
				"zones/us-east1-b": map[string]any{"warning": map[string]any{"code": "NO_RESULTS_ON_PAGE"}}}, "nextPageToken": "p2"})
			return
		}
		js(200, map[string]any{"items": map[string]any{"zones/europe-west1-c": map[string]any{"instances": []any{map[string]any{"name": "batch", "zone": self + "/zones/europe-west1-c", "status": "TERMINATED"}}}}})
	case p == "/aggregated/disks":
		js(200, map[string]any{"items": map[string]any{"zones/europe-west1-b": map[string]any{"disks": []any{map[string]any{"name": "web-1", "zone": self + z, "sizeGb": "10", "status": "READY"}}}}})
	case p == "/global/networks":
		js(200, map[string]any{"items": []any{map[string]any{"name": "default", "autoCreateSubnetworks": true}}})
	case p == "/global/firewalls":
		js(200, map[string]any{"items": []any{
			map[string]any{"name": "allow-ssh", "network": self + "/global/networks/default", "direction": "INGRESS", "sourceRanges": []any{"0.0.0.0/0"}, "allowed": []any{map[string]any{"IPProtocol": "tcp", "ports": []any{"22"}}}},
			map[string]any{"name": "allow-internal", "network": self + "/global/networks/default", "direction": "INGRESS", "sourceRanges": []any{"10.128.0.0/9"}, "allowed": []any{map[string]any{"IPProtocol": "all"}}}}})
	case strings.HasPrefix(p, z+"/instances/"):
		name, verb, _ := strings.Cut(strings.TrimPrefix(p, z+"/instances/"), "/")
		if _, ok := f.status[name]; !ok {
			js(404, map[string]any{"error": map[string]any{"code": 404}})
			return
		}
		switch {
		case r.Method == "GET" && verb == "":
			js(200, map[string]any{"name": name, "status": f.status[name]})
		case r.Method == "POST" && verb == "stop":
			f.status[name] = "TERMINATED"
			opResp()
		case r.Method == "POST" && verb == "start":
			f.status[name] = "RUNNING"
			opResp()
		}
	case strings.HasPrefix(p, z+"/operations/"):
		name := p[strings.LastIndex(p, "/")+1:]
		if f.ops[name] > 0 {
			f.ops[name]--
			js(200, map[string]any{"name": name, "status": "RUNNING"})
			return
		}
		js(200, map[string]any{"name": name, "status": "DONE"})
	case p == z+"/disks/web-1":
		js(200, map[string]any{"name": "web-1", "selfLink": self + z + "/disks/web-1"})
	case p == z+"/disks/web-1/createSnapshot" && r.Method == "POST":
		var req map[string]any
		json.Unmarshal(body, &req)
		n := req["name"].(string)
		f.snaps[n] = map[string]any{"name": n, "status": "READY", "sourceDisk": "https://www.googleapis.com/compute/v1/projects/" + project + z + "/disks/web-1"}
		opResp()
	case strings.HasPrefix(p, "/global/snapshots/"):
		if s, ok := f.snaps[p[strings.LastIndex(p, "/")+1:]]; ok {
			js(200, s)
			return
		}
		js(404, map[string]any{"error": map[string]any{"code": 404}})
	default:
		js(404, map[string]any{"error": map[string]any{"code": 404, "message": p}})
	}
}

// TestSimulatedGCP drives every operation against the SIMULATED Google APIs above.
func TestSimulatedGCP(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(rk)
	f := &fake{pub: &rk.PublicKey, status: map[string]string{"web-1": "RUNNING"}, snaps: map[string]map[string]any{}, ops: map[string]int{}, reqIDs: map[string]bool{}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	f.url = srv.URL
	keyJSON, _ := json.Marshal(map[string]string{"type": "service_account", "project_id": project, "private_key_id": "k1",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "client_email": "aeth@" + project + ".iam.gserviceaccount.com", "token_uri": srv.URL + "/token"})
	p := New()
	p.Poll = 5 * time.Millisecond
	cn := provider.Connection{ID: "g", Config: map[string]any{"project_id": project, "compute_endpoint": srv.URL, "allow_http": true}, Secret: string(keyJSON)}
	providertest.Describe(t, p)
	if err := p.Health(t.Context(), cn); err != nil {
		t.Fatal(err)
	}
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	der2, _ := x509.MarshalPKCS8PrivateKey(other)
	var k map[string]string
	json.Unmarshal(keyJSON, &k)
	k["private_key"] = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der2}))
	forged, _ := json.Marshal(k)
	bad := cn
	bad.Secret = string(forged)
	providertest.AuthRefused(t, p, bad)

	limited := provider.Connection{ID: "g", Config: map[string]any{"project_id": project, "compute_endpoint": srv.URL, "allow_http": true, "zones": []any{"us-east1-b"}}, Secret: string(keyJSON)}
	providertest.Refused(t, p, limited, "gcp.set_instance_state", map[string]any{"zone": "europe-west1-b", "instance": "web-1", "state": "terminated"})
	providertest.Refused(t, p, cn, "gcp.set_instance_state", map[string]any{"zone": "europe-west1-b", "instance": "nope", "state": "running"})

	pl, _ := providertest.Cycle(t, p, cn, "gcp.set_instance_state", map[string]any{"zone": "europe-west1-b", "instance": "web-1", "state": "terminated"}, provider.Verified)
	if pl.Facts["previous_state"] != "RUNNING" || len(pl.Warnings) != 1 {
		t.Fatalf("plan %+v", pl)
	}
	providertest.Cycle(t, p, cn, "gcp.set_instance_state", map[string]any{"zone": "europe-west1-b", "instance": "web-1", "state": "running"}, provider.Verified)
	// An instance that is still stopping is not a failed change: the check comes back later.
	stop := provider.ChangeRequest{Operation: "gcp.set_instance_state", Params: map[string]any{"zone": "europe-west1-b", "instance": "web-1", "state": "terminated"}}
	f.status["web-1"] = "STOPPING"
	if _, err := p.Verify(t.Context(), cn, stop); provider.Normalize(err).Class != provider.ClassTransient {
		t.Fatalf("verify while stopping: %v", err)
	}
	f.status["web-1"] = "RUNNING"
	if vr, err := p.Verify(t.Context(), cn, stop); err != nil || vr.Outcome != provider.VerifyFailed {
		t.Fatalf("verify of a settled instance in the wrong state: %v %v", vr, err)
	}
	providertest.Refused(t, p, cn, "gcp.create_snapshot", map[string]any{"zone": "europe-west1-b", "disk": "missing", "name": "s1"})
	providertest.Cycle(t, p, cn, "gcp.create_snapshot", map[string]any{"zone": "europe-west1-b", "disk": "web-1", "name": "web-1-before-patch"}, provider.Verified)
	if pl := providertest.Plan(t, p, cn, "gcp.create_snapshot", map[string]any{"zone": "europe-west1-b", "disk": "web-1", "name": "web-1-before-patch"}); !pl.Noop {
		t.Fatal("existing snapshot is not a noop")
	}

	obs, n := providertest.Discover(t, p, cn)
	if n["gcp.instance"] != 2 || n["gcp.disk"] != 1 || n["gcp.network"] != 1 || n["gcp.firewall"] != 2 {
		t.Fatalf("discovery %v (pageToken paging must find both instances)", n)
	}
	open := 0
	for _, e := range obs.Entities {
		if e.Type == "gcp.firewall" && e.Attrs["open_to_internet"] == true {
			open++
		}
	}
	if open != 1 {
		t.Fatalf("open_to_internet firewalls %d", open)
	}
}
