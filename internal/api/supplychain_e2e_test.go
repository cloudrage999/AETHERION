package api_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"github.com/aetherion/aetherion/pkg/pqc"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/attest"
)

// TestSupplyChain covers SBOM ingest and tracking (CAP-SEC-022), vulnerability matching with
// exceptions (CAP-SEC-021), artifact signing and verification (CAP-SEC-023), in-toto/DSSE
// attestations with SLSA provenance (CAP-SEC-024) and license policy (CAP-SEC-025).
func TestSupplyChain(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	list := func(v any) []any { return v.([]any) }
	digest := "sha256:" + strings.Repeat("a1", 32)
	check := func(d map[string]any, name string) string {
		for _, c := range list(d["checks"]) {
			if m(c)["name"] == name {
				return m(c)["status"].(string)
			}
		}
		return ""
	}

	// ---- artifacts ----
	e.do("POST", o+"/artifacts", tok, map[string]any{"name": "app", "digest": "sha256:xyz"}, 400)
	art := m(e.do("POST", o+"/artifacts", tok, map[string]any{"name": "registry.example/shop/api", "digest": digest}, 201)["artifact"])
	aid := art["id"].(string)
	if again := e.do("POST", o+"/artifacts", tok, map[string]any{"name": "other", "digest": strings.ToUpper(digest[7:])}, 201); again["created"] != false || m(again["artifact"])["id"] != aid {
		t.Fatalf("re-registering a digest must return the artifact: %v", again)
	}
	rtok := e.do("POST", o+"/tokens", tok, map[string]any{"name": "ro", "scopes": []string{"read"}, "ttl_days": 7}, 201)["token"].(string)
	e.do("GET", o+"/artifacts", rtok, nil, 200)
	e.do("POST", o+"/artifacts/"+aid+"/signatures", rtok, nil, 403)

	// Default policy: unsigned and without an SBOM, the artifact is refused with named reasons.
	d := m(e.do("GET", o+"/artifacts/"+aid+"/verify", rtok, nil, 200)["decision"])
	if d["allowed"] != false || check(d, "signature") != "fail" || check(d, "sbom") != "fail" || check(d, "provenance") != "warn" {
		t.Fatalf("default decision: %v", d)
	}

	// ---- SBOM ingest (CycloneDX), tracking and diff ----
	sbom1 := map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []any{
		map[string]any{"name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20", "licenses": []any{map[string]any{"license": map[string]any{"id": "MIT"}}}},
		map[string]any{"name": "log4j-core", "group": "org.apache.logging.log4j", "version": "2.14.1", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "licenses": []any{map[string]any{"license": map[string]any{"id": "Apache-2.0"}}}},
		map[string]any{"name": "mongo-thing", "version": "1.0.0", "purl": "pkg:npm/mongo-thing@1.0.0", "licenses": []any{map[string]any{"expression": "SSPL-1.0"}}},
		map[string]any{"name": "mystery", "version": "0.1.0", "purl": "pkg:npm/mystery@0.1.0"},
	}}
	e.do("POST", o+"/artifacts/"+aid+"/sbom", tok, map[string]any{"hello": "world"}, 400)
	up := e.do("POST", o+"/artifacts/"+aid+"/sbom", tok, sbom1, 201)
	if m(up["sbom"])["components"].(float64) != 4 || m(up["sbom"])["format"] != "cyclonedx" || m(up["sbom"])["evidence_id"] == nil {
		t.Fatalf("sbom: %v", up)
	}
	if len(list(m(up["diff"])["added"])) != 4 {
		t.Fatalf("first sbom diff: %v", up["diff"])
	}
	comps := list(e.do("GET", o+"/artifacts/"+aid+"/components", tok, nil, 200)["items"])
	if len(comps) != 4 {
		t.Fatalf("components: %v", comps)
	}
	if wu := list(e.do("GET", o+"/supply-chain/where-used?q=log4j", rtok, nil, 200)["items"]); len(wu) != 1 || m(wu[0])["artifact_id"] != aid {
		t.Fatalf("where used: %v", wu)
	}

	// ---- advisories (OSV) and matching ----
	osv := []any{
		map[string]any{"id": "GHSA-jfh8-c2jp-5v3q", "aliases": []string{"CVE-2021-44228"}, "summary": "Remote code injection in Log4j", "modified": "2024-01-01T00:00:00Z",
			"database_specific": map[string]any{"severity": "CRITICAL"},
			"affected": []any{map[string]any{"package": map[string]any{"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"},
				"ranges": []any{map[string]any{"type": "ECOSYSTEM", "events": []any{map[string]any{"introduced": "2.0-beta9"}, map[string]any{"fixed": "2.15.0"}}}}}}},
		map[string]any{"id": "GHSA-35jh-r3h4-6jhm", "aliases": []string{"CVE-2021-23337"}, "summary": "Command injection in lodash", "modified": "2024-01-01T00:00:00Z",
			"severity": []any{map[string]any{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}},
			"affected": []any{map[string]any{"package": map[string]any{"ecosystem": "npm", "name": "lodash"},
				"ranges": []any{map[string]any{"type": "SEMVER", "events": []any{map[string]any{"introduced": "0"}, map[string]any{"fixed": "4.17.21"}}}}}}},
		map[string]any{"id": "GHSA-old", "summary": "fixed long ago", "affected": []any{map[string]any{"package": map[string]any{"ecosystem": "npm", "name": "lodash"},
			"ranges": []any{map[string]any{"type": "SEMVER", "events": []any{map[string]any{"introduced": "0"}, map[string]any{"fixed": "3.0.0"}}}}}}},
	}
	imp := e.do("POST", o+"/advisories/import", tok, osv, 200)
	if imp["imported"].(float64) != 3 {
		t.Fatalf("import: %v", imp)
	}
	// Re-importing an older copy never rolls back.
	older := m(osv[0])
	older["modified"], older["summary"] = "2020-01-01T00:00:00Z", "stale"
	if again := e.do("POST", o+"/advisories/import", tok, []any{older}, 200); again["skipped"].(float64) != 1 {
		t.Fatalf("older import: %v", again)
	}
	vulns := list(e.do("GET", o+"/artifacts/"+aid+"/vulnerabilities", tok, nil, 200)["items"])
	if len(vulns) != 2 || m(vulns[0])["advisory_id"] != "GHSA-jfh8-c2jp-5v3q" || m(vulns[0])["severity"] != "critical" || m(vulns[0])["fixed_version"] != "2.15.0" {
		t.Fatalf("vulnerabilities: %v", vulns)
	}
	if m(vulns[1])["severity"] != "high" || m(vulns[1])["summary"] != "Command injection in lodash" { // CVSS 7.2 computed from the vector
		t.Fatalf("lodash finding: %v", vulns[1])
	}

	// ---- licenses ----
	lic := e.do("GET", o+"/artifacts/"+aid+"/licenses", tok, nil, 200)
	if c := m(lic["counts"]); c["denied"].(float64) != 1 || c["unknown"].(float64) != 1 || c["allowed"].(float64) != 2 {
		t.Fatalf("licenses: %v", lic)
	}

	// ---- signing and verification ----
	sig := m(e.do("POST", o+"/artifacts/"+aid+"/signatures", tok, nil, 201)["signature"])
	payload, _ := base64.StdEncoding.DecodeString(sig["payload"].(string))
	if !strings.Contains(string(payload), digest) || !strings.Contains(string(payload), "cosign container image signature") {
		t.Fatalf("signing payload: %s", payload)
	}
	keys := list(e.do("GET", o+"/signing-keys", tok, nil, 200)["items"])
	pubB64 := m(keys[0])["public_key"].(string)
	pub, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil {
		t.Fatal(err)
	}
	rawSig, _ := base64.StdEncoding.DecodeString(sig["signature"].(string))
	if !ed25519.Verify(pub, payload, rawSig) {
		t.Fatal("signature must verify offline with the published org key")
	}

	// ---- attestations: SLSA provenance signed by the org, verifiable offline ----
	e.do("POST", o+"/artifacts/"+aid+"/attestations", tok, map[string]any{"predicate_type": "https://slsa.dev/provenance/v1", "predicate": map[string]any{}}, 400)
	prov := m(e.do("POST", o+"/artifacts/"+aid+"/attestations", tok, map[string]any{"predicate_type": "https://slsa.dev/provenance/v1", "predicate": map[string]any{
		"buildDefinition": map[string]any{"buildType": "https://github.com/actions/workflow@v1", "externalParameters": map[string]any{"ref": "refs/heads/main"}},
		"runDetails":      map[string]any{"builder": map[string]any{"id": "https://github.com/actions/runner"}}}}, 201)["attestation"])
	if prov["verified"] != true || prov["source"] != "signed" {
		t.Fatalf("provenance: %v", prov)
	}
	full := m(e.do("GET", o+"/artifacts/"+aid+"/attestations/"+prov["id"].(string), rtok, nil, 200)["attestation"])
	envRaw, _ := json.Marshal(full["envelope"])
	var env attest.Envelope
	if err := json.Unmarshal(envRaw, &env); err != nil {
		t.Fatal(err)
	}
	st, err := attest.VerifyWithKey(&env, ed25519.PublicKey(pub))
	if err != nil || !st.Covers(digest) || st.PredicateType != attest.PredicateSLSAProvenance {
		t.Fatalf("offline DSSE verification: %v %v", st, err)
	}
	// Post-quantum (CAP-SEC-031): the envelope also carries an ML-DSA-65 signature by the
	// organization's ML-DSA key, which verifies offline on its own.
	if prov["post_quantum"] != true || len(env.Signatures) != 2 || !pqc.IsMLDSAKeyID(env.Signatures[1].KeyID) {
		t.Fatalf("post-quantum signature: %v %+v", prov, env.Signatures)
	}
	var pqPub []byte
	for _, k := range list(e.do("GET", o+"/signing-keys", tok, nil, 200)["items"]) {
		if m(k)["algorithm"] == "ml-dsa-65" && m(k)["key_id"] == env.Signatures[1].KeyID {
			pqPub, _ = base64.StdEncoding.DecodeString(m(k)["public_key"].(string))
		}
	}
	if st, err := attest.VerifyWithMLDSAKey(&env, pqPub); err != nil || !st.Covers(digest) {
		t.Fatalf("offline ML-DSA verification: %v", err)
	}
	if _, err := attest.VerifyWithMLDSAKey(&env, pub); err == nil {
		t.Fatal("an Ed25519 key verified as ML-DSA")
	}
	// An envelope stripped to the ML-DSA signature alone still verifies with the org keys;
	// one stripped to the Ed25519 signature verifies but is not post-quantum.
	pqOnly := env
	pqOnly.Signatures = env.Signatures[1:]
	if got := m(e.do("POST", o+"/artifacts/"+aid+"/attestations/import", tok, map[string]any{"envelope": pqOnly}, 201)["attestation"]); got["verified"] != true || got["post_quantum"] != true {
		t.Fatalf("ML-DSA-only envelope: %v", got)
	}
	edOnly := env
	edOnly.Signatures = env.Signatures[:1]
	if got := m(e.do("POST", o+"/artifacts/"+aid+"/attestations/import", tok, map[string]any{"envelope": edOnly}, 201)["attestation"]); got["verified"] != true || got["post_quantum"] != false {
		t.Fatalf("Ed25519-only envelope: %v", got)
	}

	// An envelope signed by an outside key is stored but never counts as verified, and one
	// that names another digest is refused.
	_, foreign, _ := ed25519.GenerateKey(rand.Reader)
	fst, _ := attest.NewStatement("x", digest, attest.PredicateSLSAProvenance, map[string]any{"buildDefinition": map[string]any{"buildType": "x"}})
	fenv, _ := attest.Sign(fst, func(msg []byte) (string, []byte, error) { return "outside", ed25519.Sign(foreign, msg), nil })
	imported := m(e.do("POST", o+"/artifacts/"+aid+"/attestations/import", tok, map[string]any{"envelope": fenv}, 201)["attestation"])
	if imported["verified"] != false || imported["source"] != "imported" {
		t.Fatalf("foreign attestation: %v", imported)
	}
	ost, _ := attest.NewStatement("x", "sha256:"+strings.Repeat("b2", 32), attest.PredicateSLSAProvenance, map[string]any{})
	oenv, _ := attest.Sign(ost, func(msg []byte) (string, []byte, error) { return "outside", ed25519.Sign(foreign, msg), nil })
	e.do("POST", o+"/artifacts/"+aid+"/attestations/import", tok, map[string]any{"envelope": oenv}, 400)

	// ---- admission: signed + SBOM, but a critical vuln and a denied license block ----
	d = m(e.do("GET", o+"/artifacts/"+aid+"/verify", tok, nil, 200)["decision"])
	if d["allowed"] != false || check(d, "signature") != "pass" || check(d, "provenance") != "pass" || check(d, "vulnerabilities") != "fail" || check(d, "licenses") != "fail" {
		t.Fatalf("decision with findings: %v", d)
	}

	// A time-boxed exception marks (not hides) the critical finding; a policy change allows SSPL.
	e.do("POST", o+"/vulnerability-exceptions", tok, map[string]any{"advisory_id": "CVE-2021-44228", "reason": "too short", "expires_at": time.Now().Add(24 * time.Hour)}, 400)
	e.do("POST", o+"/vulnerability-exceptions", tok, map[string]any{"advisory_id": "CVE-2021-44228", "reason": "Mitigated by JNDI lookups disabled", "expires_at": time.Now().AddDate(1, 0, 0)}, 400)
	e.do("POST", o+"/vulnerability-exceptions", rtok, map[string]any{"advisory_id": "CVE-2021-44228", "reason": "Mitigated by JNDI lookups disabled", "expires_at": time.Now().Add(24 * time.Hour)}, 403)
	e.do("POST", o+"/vulnerability-exceptions", tok, map[string]any{"advisory_id": "CVE-2021-44228", "artifact_id": aid, "reason": "Mitigated: formatMsgNoLookups=true set, upgrade scheduled", "expires_at": time.Now().Add(7 * 24 * time.Hour)}, 201)
	vulns = list(e.do("GET", o+"/artifacts/"+aid+"/vulnerabilities", tok, nil, 200)["items"])
	if len(vulns) != 2 || m(vulns[0])["excepted"] != true {
		t.Fatalf("excepted finding must stay listed: %v", vulns)
	}
	e.do("PUT", o+"/supply-chain/policy", tok, map[string]any{"require_signature": true, "require_provenance": true, "require_sbom": true, "block_severity": "critical",
		"license_allow": []string{"MIT"}, "license_deny": []string{"MIT"}, "unknown_license": "warn"}, 400)
	pol := m(e.do("PUT", o+"/supply-chain/policy", tok, map[string]any{"require_signature": true, "require_provenance": true, "require_sbom": true, "block_severity": "critical",
		"license_allow": []string{}, "license_deny": []string{"AGPL-3.0-only"}, "unknown_license": "warn"}, 200)["policy"])
	if pol["configured"] != true {
		t.Fatalf("policy: %v", pol)
	}
	d = m(e.do("GET", o+"/artifacts/"+aid+"/verify", tok, nil, 200)["decision"])
	if d["allowed"] != true || check(d, "vulnerabilities") != "warn" || check(d, "licenses") != "warn" || m(d["vulnerabilities"])["excepted"].(float64) != 1 {
		t.Fatalf("decision after exception and policy: %v", d)
	}

	// With require_post_quantum, provenance counts only with a verified ML-DSA-65 signature: this
	// artifact passes; one whose provenance is signed with Ed25519 alone fails.
	e.do("PUT", o+"/supply-chain/policy", tok, map[string]any{"require_signature": true, "require_provenance": true, "require_sbom": true, "block_severity": "critical",
		"license_allow": []string{}, "license_deny": []string{"AGPL-3.0-only"}, "unknown_license": "warn", "require_post_quantum": true}, 200)
	d = m(e.do("GET", o+"/artifacts/"+aid+"/verify", tok, nil, 200)["decision"])
	if check(d, "provenance") != "pass" || m(d["policy"])["require_post_quantum"] != true {
		t.Fatalf("post-quantum provenance: %v", d)
	}
	// Once the ML-DSA key is revoked, the same provenance verifies only classically and fails.
	if _, err := e.srv.DB.Pool.Exec(context.Background(), `UPDATE signing_keys SET revoked_at=now() WHERE key_id=$1`, env.Signatures[1].KeyID); err != nil {
		t.Fatal(err)
	}
	d = m(e.do("GET", o+"/artifacts/"+aid+"/verify", tok, nil, 200)["decision"])
	if check(d, "provenance") != "fail" {
		t.Fatalf("classical-only provenance passes a post-quantum policy: %v", d)
	}
	if got := m(e.do("GET", o+"/artifacts/"+aid+"/attestations/"+prov["id"].(string), tok, nil, 200)["attestation"]); got["verified"] != true || got["post_quantum"] != false {
		t.Fatalf("attestation after ML-DSA key revocation: %v", got)
	}
	e.do("PUT", o+"/supply-chain/policy", tok, map[string]any{"require_signature": true, "require_provenance": true, "require_sbom": true, "block_severity": "critical",
		"license_allow": []string{}, "license_deny": []string{"AGPL-3.0-only"}, "unknown_license": "warn"}, 200)

	// ---- a new SBOM is diffed against the previous one ----
	sbom2 := map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []any{
		map[string]any{"name": "lodash", "version": "4.17.21", "purl": "pkg:npm/lodash@4.17.21", "licenses": []any{map[string]any{"license": map[string]any{"id": "MIT"}}}},
		map[string]any{"name": "zod", "version": "3.22.0", "purl": "pkg:npm/zod@3.22.0", "licenses": []any{map[string]any{"license": map[string]any{"id": "MIT"}}}},
	}}
	diff := m(e.do("POST", o+"/artifacts/"+aid+"/sbom", tok, sbom2, 201)["diff"])
	if len(list(diff["added"])) != 1 || len(list(diff["removed"])) != 3 || len(list(diff["changed"])) != 1 {
		t.Fatalf("sbom diff: %v", diff)
	}
	if v := list(e.do("GET", o+"/artifacts/"+aid+"/vulnerabilities", tok, nil, 200)["items"]); len(v) != 0 {
		t.Fatalf("upgraded components must clear findings: %v", v)
	}
	if lastAuditSeqAction(e, tok, "artifact.attested") == 0 || lastAuditSeqAction(e, tok, "vulnerability.exception_created") == 0 {
		t.Fatal("supply-chain actions must be audited")
	}
}
