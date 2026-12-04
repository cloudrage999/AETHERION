package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
)

func usageBackups() {
	fmt.Fprintln(os.Stderr, `usage:
  aeth backups [list]                                    recent backups
  aeth backups show ID                                   manifest, checksums and restore runs
  aeth backups run (POLICY_ID | --connection ID --schemas a,b) [--no-verify] [--retention DAYS]
  aeth backups verify ID                                 isolated restore test
  aeth backups restore ID --map src=dst[,src=dst] --reason TEXT [--target CONN_ID] [--allow-unverified]
  aeth backups policies                                  backup policies
  aeth backups policy create NAME --connection ID --schemas a,b [--every H] [--retention D] [--keep N] [--rpo MIN] [--rto MIN] [--no-verify]
  aeth backups policy enable|disable ID
  aeth backups report                                    RPO/RTO posture
  aeth backups coverage                                  protection and limitations per connection`)
	os.Exit(2)
}

func kb(v any) string {
	f, ok := v.(float64)
	if !ok {
		return "-"
	}
	switch {
	case f >= 1<<30:
		return fmt.Sprintf("%.1f GiB", f/(1<<30))
	case f >= 1<<20:
		return fmt.Sprintf("%.1f MiB", f/(1<<20))
	}
	return fmt.Sprintf("%.1f KiB", f/1024)
}

func joinAny(v any) string {
	var out []string
	for _, x := range anyList(v) {
		out = append(out, s(x))
	}
	return strings.Join(out, ",")
}

func anyList(v any) []any {
	l, _ := v.([]any)
	return l
}

// cmdBackups covers database backups, restore tests, restores and reporting.
func cmdBackups(args []string) {
	sub := "list"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "list":
		var r map[string]any
		check(call("GET", org()+"/backups", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["id"]), s(m["status"]), s(m["connection"]), joinAny(m["schemas"]), s(m["trigger"]), kb(m["size_bytes"]), s(m["started_at"])})
		}
		table([]string{"ID", "STATUS", "CONNECTION", "SCHEMAS", "TRIGGER", "SIZE", "STARTED"}, rows)
	case "show":
		if len(args) != 1 {
			usageBackups()
		}
		var r map[string]any
		check(call("GET", org()+"/backups/"+args[0], nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		b := r["backup"].(map[string]any)
		fmt.Printf("Backup %s: %s (%s)\n  connection %s, schemas %s, %s\n  consistency %s, encryption %s (%s)\n  sha256 %s\n",
			s(b["id"]), s(b["status"]), s(b["trigger"]), s(b["connection"]), joinAny(b["schemas"]), kb(b["size_bytes"]),
			s(b["consistency"]), s(b["encryption"]), s(b["key_id"]), s(b["sha256"]))
		if m, ok := b["manifest"].(map[string]any); ok {
			var rows [][]string
			for _, t := range anyList(m["tables"]) {
				tm := t.(map[string]any)
				rows = append(rows, []string{s(tm["schema"]) + "." + s(tm["name"]), s(tm["rows"]), short(tm["sha256"])})
			}
			table([]string{"TABLE", "ROWS", "SHA256"}, rows)
		}
		for _, x := range anyList(b["restores"]) {
			rm := x.(map[string]any)
			fmt.Printf("  restore %s %s: %s (%v ms)\n", s(rm["purpose"]), s(rm["id"]), s(rm["status"]), s(rm["duration_ms"]))
		}
	case "run":
		fs := flag.NewFlagSet("backups run", flag.ExitOnError)
		conn := fs.String("connection", "", "connection id (manual backup)")
		schemas := fs.String("schemas", "", "comma-separated schemas")
		noVerify := fs.Bool("no-verify", false, "skip the automatic restore test")
		retention := fs.Int("retention", 0, "retention days for a manual backup")
		pos := parseInterspersed(fs, args)
		body := map[string]any{}
		switch {
		case len(pos) == 1:
			body["policy_id"] = pos[0]
		case *conn != "" && *schemas != "":
			body["connection_id"], body["schemas"] = *conn, strings.Split(*schemas, ",")
			if *noVerify {
				body["verify"] = false
			}
			if *retention > 0 {
				body["retention_days"] = *retention
			}
		default:
			usageBackups()
		}
		var r map[string]any
		check(call("POST", org()+"/backups", body, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		b := r["backup"].(map[string]any)
		fmt.Printf("backup %s %s\n", s(b["id"]), s(b["status"]))
	case "verify":
		if len(args) != 1 {
			usageBackups()
		}
		var r map[string]any
		check(call("POST", org()+"/backups/"+args[0]+"/verify", nil, &r))
		fmt.Printf("restore test %s started\n", s(r["restore"].(map[string]any)["id"]))
	case "restore":
		fs := flag.NewFlagSet("backups restore", flag.ExitOnError)
		mp := fs.String("map", "", "src=dst schema mapping, comma-separated")
		reason := fs.String("reason", "", "why this restore is needed")
		target := fs.String("target", "", "target connection id (default: the backup's connection)")
		allow := fs.Bool("allow-unverified", false, "restore a backup that has not passed a restore test")
		pos := parseInterspersed(fs, args)
		if len(pos) != 1 || *mp == "" {
			usageBackups()
		}
		m := map[string]string{}
		for _, kv := range strings.Split(*mp, ",") {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				usageBackups()
			}
			m[k] = v
		}
		var r map[string]any
		check(call("POST", org()+"/backups/"+pos[0]+"/restore", map[string]any{"schemas": m, "reason": *reason, "target_connection_id": *target, "allow_unverified": *allow}, &r))
		fmt.Printf("restore %s started\n", s(r["restore"].(map[string]any)["id"]))
	case "policies":
		var r map[string]any
		check(call("GET", org()+"/backup-policies", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["id"]), s(m["name"]), s(m["connection"]), joinAny(m["schemas"]), s(m["interval_hours"]) + "h",
				s(m["retention_days"]) + "d/keep " + s(m["keep_last"]), s(m["enabled"]), s(m["next_run_at"])})
		}
		table([]string{"ID", "NAME", "CONNECTION", "SCHEMAS", "EVERY", "RETENTION", "ENABLED", "NEXT RUN"}, rows)
	case "policy":
		if len(args) < 2 {
			usageBackups()
		}
		switch args[0] {
		case "create":
			fs := flag.NewFlagSet("backups policy create", flag.ExitOnError)
			conn := fs.String("connection", "", "connection id")
			schemas := fs.String("schemas", "", "comma-separated schemas")
			every := fs.Int("every", 24, "interval hours")
			ret := fs.Int("retention", 14, "retention days")
			keep := fs.Int("keep", 3, "always keep the newest N good backups")
			rpo := fs.Int("rpo", 0, "RPO target minutes")
			rto := fs.Int("rto", 0, "RTO target minutes")
			noVerify := fs.Bool("no-verify", false, "do not run restore tests")
			pos := parseInterspersed(fs, args[1:])
			if len(pos) != 1 || *conn == "" || *schemas == "" {
				usageBackups()
			}
			body := map[string]any{"name": pos[0], "connection_id": *conn, "schemas": strings.Split(*schemas, ","), "interval_hours": *every,
				"retention_days": *ret, "keep_last": *keep, "verify": !*noVerify}
			if *rpo > 0 {
				body["rpo_minutes"] = *rpo
			}
			if *rto > 0 {
				body["rto_minutes"] = *rto
			}
			var r map[string]any
			check(call("POST", org()+"/backup-policies", body, &r))
			if jsonOut {
				printJSON(r)
				return
			}
			fmt.Printf("policy %s created\n", s(r["policy"].(map[string]any)["id"]))
		case "enable", "disable":
			check(call("PATCH", org()+"/backup-policies/"+args[1], map[string]any{"enabled": args[0] == "enable"}, nil))
			fmt.Printf("policy %sd\n", args[0])
		default:
			usageBackups()
		}
	case "report":
		var r map[string]any
		check(call("GET", org()+"/backup-report", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["policies"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["name"]), s(m["status"]), s(m["current_rpo_exposure_minutes"]) + "/" + s(m["rpo_target_minutes"]),
				s(m["last_restore_test_ms"]) + "ms/" + s(m["rto_target_minutes"]) + "m", s(m["last_verified_backup_at"])})
		}
		table([]string{"POLICY", "STATUS", "RPO EXPOSURE/TARGET (MIN)", "RESTORE TEST/RTO", "LAST VERIFIED"}, rows)
	case "coverage":
		var r map[string]any
		check(call("GET", org()+"/backup-coverage", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["connections"]) {
			m := it.(map[string]any)
			method := "-"
			if sup, ok := m["backup_support"].(map[string]any); ok {
				method = s(sup["consistency"])
			}
			rows = append(rows, []string{s(m["connection"]), s(m["provider"]), s(m["status"]), method, s(m["enabled_policies"])})
		}
		table([]string{"CONNECTION", "PROVIDER", "STATUS", "CONSISTENCY", "POLICIES"}, rows)
	default:
		usageBackups()
	}
}

