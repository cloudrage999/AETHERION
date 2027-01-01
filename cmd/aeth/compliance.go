package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/auditexport"
)

func usageCompliance() {
	fmt.Fprintln(os.Stderr, `usage:
  aeth audit export FILE [--from SEQ] [--to SEQ]          signed JSON-lines export of the audit chain
  aeth audit verify-export FILE                            verify an export offline (hashes, links, signature)
  aeth audit anchor [PUBLISHED_REF]                        sign the verified chain head
  aeth audit anchors                                       anchors and whether they still match
  aeth audit streams [list] | add NAME URL [--sign SECRET_REF] [--auth SECRET_REF] [--from-start] | pause|resume|remove ID
  aeth compliance posture                                  live control checks
  aeth compliance assess                                   run and evidence an assessment
  aeth compliance frameworks [FRAMEWORK]                   requirement coverage (iso27001, soc2, nist-csf, nist-800-53, cis, slsa, owasp-samm)
  aeth compliance retention [AUDIT_DAYS EVIDENCE_DAYS]     show or set retention
  aeth compliance apply-retention`)
	os.Exit(2)
}

func rawGet(path string) []byte {
	req, err := http.NewRequest("GET", strings.TrimRight(cfg.URL, "/")+path, nil)
	check(err)
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	resp, err := (&http.Client{Timeout: 10 * time.Minute}).Do(req)
	check(err)
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	check(err)
	if resp.StatusCode >= 300 {
		check(fmt.Errorf("%s: %s", resp.Status, bytes.TrimSpace(b)))
	}
	return b
}

// cmdAuditExtra handles audit export, verification and anchors; reports whether it did.
func cmdAuditExtra(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "streams":
		auditStreams(args[1:])
	case "export":
		if len(args) < 2 {
			usageCompliance()
		}
		q := ""
		for i := 2; i+1 < len(args); i += 2 {
			switch args[i] {
			case "--from":
				q += "&from_seq=" + args[i+1]
			case "--to":
				q += "&to_seq=" + args[i+1]
			}
		}
		data := rawGet(org() + "/audit/export?" + strings.TrimPrefix(q, "&"))
		check(os.WriteFile(args[1], data, 0o600))
		r, err := auditexport.Verify(bytes.NewReader(data), nil)
		check(err)
		fmt.Printf("wrote %s: %d entries (seq %d-%d), signed by %s\n", args[1], r.Entries, r.FirstSeq, r.LastSeq, r.KeyID)
	case "verify-export":
		if len(args) < 2 {
			usageCompliance()
		}
		f, err := os.Open(args[1])
		check(err)
		defer f.Close()
		r, err := auditexport.Verify(f, nil)
		check(err)
		if jsonOut {
			printJSON(r)
		} else if r.Valid {
			fmt.Printf("valid: %d entries (seq %d-%d), head %s, signature by %s\n", r.Entries, r.FirstSeq, r.LastSeq, r.HeadHash[:16], r.KeyID)
		} else {
			fmt.Println("INVALID:")
			for _, p := range r.Problems {
				fmt.Println("  -", p)
			}
		}
		if !r.Valid {
			os.Exit(3)
		}
	case "anchor":
		var r map[string]any
		check(call("POST", org()+"/audit/anchors", map[string]any{"published_ref": strings.Join(args[1:], " ")}, &r))
		a := r["anchor"].(map[string]any)
		fmt.Printf("anchored seq %s (%s); publish this statement outside AETHERION:\n", s(a["seq"]), short(a["entry_hash"]))
		printJSON(map[string]any{"statement": a["statement"], "key_id": a["key_id"], "signature": a["signature"]})
	case "anchors":
		var r map[string]any
		check(call("GET", org()+"/audit/anchors/verify", nil, &r))
		if jsonOut {
			printJSON(r)
			return true
		}
		var rows [][]string
		for _, it := range anyList(r["anchors"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["anchor_id"]), s(m["seq"]), s(m["status"]), s(m["signature_valid"])})
		}
		table([]string{"ANCHOR", "SEQ", "STATUS", "SIGNATURE"}, rows)
	default:
		return false
	}
	return true
}

// cmdCompliance covers posture, assessments, frameworks and retention.
func cmdCompliance(args []string) {
	if len(args) == 0 {
		usageCompliance()
	}
	var r map[string]any
	results := func(rs []any) {
		var rows [][]string
		for _, it := range rs {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["control"]), s(m["status"]), s(m["title"]), s(m["detail"])})
		}
		table([]string{"CONTROL", "STATUS", "TITLE", "DETAIL"}, rows)
	}
	switch args[0] {
	case "posture":
		check(call("GET", org()+"/compliance/posture", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		results(anyList(r["results"]))
		sm := r["summary"].(map[string]any)
		fmt.Printf("score %s%% (%s pass, %s fail, %s n/a)\n", s(sm["score"]), s(sm["pass"]), s(sm["fail"]), s(sm["not_applicable"]))
	case "assess":
		check(call("POST", org()+"/compliance/assessments", nil, &r))
		a := r["assessment"].(map[string]any)
		if jsonOut {
			printJSON(a)
			return
		}
		results(anyList(a["results"]))
		fmt.Printf("assessment %s recorded with evidence %s\n", s(a["id"]), s(a["evidence_id"]))
	case "frameworks":
		check(call("GET", org()+"/compliance/frameworks", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, f := range anyList(r["frameworks"]) {
			fm := f.(map[string]any)
			if len(args) > 1 && fm["id"] != args[1] {
				continue
			}
			for _, c := range anyList(fm["clauses"]) {
				cm := c.(map[string]any)
				rows = append(rows, []string{s(fm["id"]), s(cm["clause"]), s(cm["status"]), s(cm["title"])})
			}
		}
		table([]string{"FRAMEWORK", "CLAUSE", "STATUS", "REQUIREMENT"}, rows)
		fmt.Println("Coverage shows supporting evidence from AETHERION, not certification.")
	case "retention":
		if len(args) == 3 {
			check(call("PUT", org()+"/compliance/retention", map[string]any{"audit_days": atoi(args[1]), "evidence_days": atoi(args[2])}, &r))
		} else {
			check(call("GET", org()+"/compliance/retention", nil, &r))
		}
		printJSON(r["settings"])
	case "apply-retention":
		check(call("POST", org()+"/compliance/retention/apply", nil, &r))
		printJSON(r["result"])
	default:
		usageCompliance()
	}
}

func atoi(v string) int {
	var n int
	_, err := fmt.Sscanf(v, "%d", &n)
	check(err)
	return n
}
