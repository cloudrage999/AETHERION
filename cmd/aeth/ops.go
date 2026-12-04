package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

// cmdDiagnostics downloads the organisation's support bundle.
func cmdDiagnostics(args []string) {
	fs := flag.NewFlagSet("diagnostics", flag.ExitOnError)
	out := fs.String("o", "", "output file (default aetherion-diagnostics-<org>-<time>.json)")
	_ = fs.Parse(args)
	var raw []byte
	check(call("GET", org()+"/diagnostics", nil, &raw))
	if *out == "" {
		*out = fmt.Sprintf("aetherion-diagnostics-%s-%s.json", cfg.Org, time.Now().UTC().Format("20060102T150405Z"))
	}
	check(os.WriteFile(*out, raw, 0o600))
	fmt.Printf("wrote %s (%d bytes); it contains no secrets but does describe your systems, share it deliberately\n", *out, len(raw))
}

// cmdDeadLetters lists and replays dead letters.
func cmdDeadLetters(args []string) {
	if len(args) >= 3 && args[0] == "replay" {
		var r map[string]any
		check(call("POST", org()+"/dead-letters/"+args[1]+"/replay", map[string]any{"reason": strings.Join(args[2:], " ")}, &r))
		fmt.Printf("replay queued as job %s\n", s(r["job_id"]))
		return
	}
	if len(args) >= 1 && args[0] == "replay" {
		die("usage: aeth deadletters replay JOB_ID REASON...")
	}
	var r map[string]any
	check(call("GET", org()+"/dead-letters", nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	var rows [][]string
	for _, it := range r["items"].([]any) {
		m := it.(map[string]any)
		rp := "no"
		if m["replayable"] == true {
			rp = "yes"
		}
		e := s(m["error"])
		if len(e) > 70 {
			e = e[:70] + "…"
		}
		rows = append(rows, []string{s(m["id"]), s(m["kind"]), s(m["error_class"]), rp, e})
	}
	table([]string{"JOB", "KIND", "CLASS", "REPLAYABLE", "ERROR"}, rows)
}

// cmdLedger shows or verifies the change ledger.
func cmdLedger(args []string) {
	if len(args) > 0 && args[0] == "verify" {
		var r map[string]any
		check(call("GET", org()+"/change-ledger/verify", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		if r["valid"] != true {
			fmt.Printf("ledger BROKEN at entry %s: %s\n", s(r["broken_at_seq"]), s(r["problem"]))
			os.Exit(2)
		}
		fmt.Printf("ledger valid: %s entries, head %s\n", s(r["entries"]), s(r["head_hash"]))
		return
	}
	var r map[string]any
	check(call("GET", org()+"/change-ledger?limit=50", nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	var rows [][]string
	for _, it := range r["items"].([]any) {
		m := it.(map[string]any)
		rows = append(rows, []string{s(m["seq"]), short(m["change_id"]), s(m["from"]) + " -> " + s(m["to"]), s(m["actor"]), s(m["at"])})
	}
	table([]string{"SEQ", "CHANGE", "TRANSITION", "ACTOR", "AT"}, rows)
}
