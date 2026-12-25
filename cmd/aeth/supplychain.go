package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/aetherion/aetherion/pkg/pqc"
	"os"

	"github.com/aetherion/aetherion/pkg/attest"
)

func usageArtifact() {
	fmt.Fprintln(os.Stderr, `usage:
  aeth artifact list                                       tracked artifacts
  aeth artifact register NAME DIGEST [KIND]                register by digest (sha256:...)
  aeth artifact sbom ID FILE                               upload a CycloneDX or SPDX JSON SBOM
  aeth artifact vulns ID                                   vulnerabilities from imported advisories
  aeth artifact licenses ID                                license verdicts under the policy
  aeth artifact sign ID                                    sign with the organization key
  aeth artifact attest ID PREDICATE_TYPE PREDICATE.json    sign an in-toto attestation (DSSE)
  aeth artifact verify ID                                  admission decision (exit 1 if denied)
  aeth artifact verify-envelope ENVELOPE.json PUBKEY       verify a DSSE envelope offline
  aeth advisories import FILE                              import OSV advisories (JSON)
  aeth advisories list [QUERY]`)
	os.Exit(2)
}

func readJSONFile(path string) json.RawMessage {
	b, err := os.ReadFile(path)
	check(err)
	if !json.Valid(b) {
		check(fmt.Errorf("%s is not valid JSON", path))
	}
	return json.RawMessage(b)
}

func cmdArtifact(args []string) {
	if len(args) == 0 {
		usageArtifact()
	}
	need := func(n int) {
		if len(args) < n {
			usageArtifact()
		}
	}
	var r map[string]any
	out := func(v any) bool {
		if jsonOut {
			printJSON(v)
			return true
		}
		return false
	}
	switch args[0] {
	case "list":
		check(call("GET", org()+"/artifacts", nil, &r))
		if out(r) {
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["id"]), s(m["name"]), s(m["digest"]), s(m["kind"])})
		}
		table([]string{"ID", "NAME", "DIGEST", "KIND"}, rows)
	case "register":
		need(3)
		body := map[string]any{"name": args[1], "digest": args[2]}
		if len(args) > 3 {
			body["kind"] = args[3]
		}
		check(call("POST", org()+"/artifacts", body, &r))
		a := r["artifact"].(map[string]any)
		if !out(a) {
			fmt.Printf("artifact %s (%s)\n", s(a["id"]), s(a["digest"]))
		}
	case "sbom":
		need(3)
		check(call("POST", org()+"/artifacts/"+args[1]+"/sbom", readJSONFile(args[2]), &r))
		if out(r) {
			return
		}
		b, d := r["sbom"].(map[string]any), r["diff"].(map[string]any)
		fmt.Printf("%s %s: %s components (+%d -%d ~%d)\n", s(b["format"]), s(b["spec_version"]), s(b["components"]), len(anyList(d["added"])), len(anyList(d["removed"])), len(anyList(d["changed"])))
	case "vulns":
		need(2)
		check(call("GET", org()+"/artifacts/"+args[1]+"/vulnerabilities", nil, &r))
		if out(r) {
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			ex := ""
			if m["excepted"] == true {
				ex = "until " + s(m["excepted_until"])
			}
			rows = append(rows, []string{s(m["severity"]), s(m["advisory_id"]), s(m["component"]), s(m["version"]), s(m["fixed_version"]), ex})
		}
		table([]string{"SEVERITY", "ADVISORY", "COMPONENT", "VERSION", "FIXED IN", "EXCEPTED"}, rows)
	case "licenses":
		need(2)
		check(call("GET", org()+"/artifacts/"+args[1]+"/licenses", nil, &r))
		if out(r) {
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["verdict"]), s(m["component"]), s(m["version"]), s(m["license"])})
		}
		table([]string{"VERDICT", "COMPONENT", "VERSION", "LICENSE"}, rows)
	case "sign":
		need(2)
		check(call("POST", org()+"/artifacts/"+args[1]+"/signatures", nil, &r))
		sg := r["signature"].(map[string]any)
		if !out(sg) {
			fmt.Printf("signed with %s\n", s(sg["key_id"]))
		}
	case "attest":
		need(4)
		check(call("POST", org()+"/artifacts/"+args[1]+"/attestations", map[string]any{"predicate_type": args[2], "predicate": readJSONFile(args[3])}, &r))
		a := r["attestation"].(map[string]any)
		if !out(a) {
			fmt.Printf("attestation %s (%s), verified=%s\n", s(a["id"]), s(a["predicate_type"]), s(a["verified"]))
		}
	case "verify":
		need(2)
		check(call("GET", org()+"/artifacts/"+args[1]+"/verify", nil, &r))
		d := r["decision"].(map[string]any)
		if !out(d) {
			var rows [][]string
			for _, c := range anyList(d["checks"]) {
				m := c.(map[string]any)
				rows = append(rows, []string{s(m["name"]), s(m["status"]), s(m["detail"])})
			}
			table([]string{"CHECK", "STATUS", "DETAIL"}, rows)
			fmt.Printf("allowed: %s\n", s(d["allowed"]))
		}
		if d["allowed"] != true {
			os.Exit(1)
		}
	case "verify-envelope":
		need(3)
		var env attest.Envelope
		check(json.Unmarshal(readJSONFile(args[1]), &env))
		pub, err := base64.StdEncoding.DecodeString(args[2])
		var st *attest.Statement
		switch {
		case err == nil && len(pub) == ed25519.PublicKeySize:
			st, err = attest.VerifyWithKey(&env, ed25519.PublicKey(pub))
		case err == nil && len(pub) == pqc.MLDSAPublicKeySize:
			st, err = attest.VerifyWithMLDSAKey(&env, pub) // post-quantum (CAP-SEC-031)
		default:
			err = fmt.Errorf("PUBKEY must be a base64 Ed25519 or ML-DSA-65 public key from the organization's signing keys")
		}
		check(err)
		for _, sub := range st.Subject {
			fmt.Printf("verified: %s %v (%s)\n", sub.Name, sub.Digest, st.PredicateType)
		}
	default:
		usageArtifact()
	}
}

func cmdAdvisories(args []string) {
	if len(args) == 0 {
		usageArtifact()
	}
	var r map[string]any
	switch args[0] {
	case "import":
		if len(args) < 2 {
			usageArtifact()
		}
		check(call("POST", org()+"/advisories/import", readJSONFile(args[1]), &r))
		if jsonOut {
			printJSON(r)
			return
		}
		fmt.Printf("imported %s, updated %s, skipped %s\n", s(r["imported"]), s(r["updated"]), s(r["skipped"]))
	case "list":
		q := ""
		if len(args) > 1 {
			q = "?q=" + args[1]
		}
		check(call("GET", org()+"/advisories"+q, nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["id"]), s(m["severity"]), s(m["summary"])})
		}
		table([]string{"ID", "SEVERITY", "SUMMARY"}, rows)
	default:
		usageArtifact()
	}
}
