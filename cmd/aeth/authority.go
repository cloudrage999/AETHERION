package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

func usageAuthority() {
	fmt.Fprintln(os.Stderr, `usage:
  aeth standin [list]                                      who decides in whose place
  aeth standin add USER_ID --until TIME --reason TEXT [--from TIME] [--for change:approve,...]
  aeth standin end ID
  aeth emergency [list]                                    uses of emergency access and open requests
  aeth emergency take --reason TEXT [--role ROLE] [--minutes N]
  aeth emergency show ID | end ID
  aeth emergency approve|deny ID [NOTE...]
  aeth emergency review ID justified|unjustified NOTE...
  aeth emergency members | allow USER_ID ROLE MAX_MINUTES | disallow USER_ID
  aeth windows [list]                                      when approved changes may start
  aeth windows weekly NAME --env a,b --days sun,sat --at HH:MM --minutes N [--tz Europe/Berlin]
  aeth windows once NAME --env a,b --at TIME --minutes N
  aeth windows end ID REASON...
TIME is RFC 3339, such as 2027-01-31T18:00:00Z, or a length from now, such as 36h`)
	os.Exit(2)
}

// when reads a time, or a length from now.
func when(v string) string {
	if d, err := time.ParseDuration(v); err == nil {
		return time.Now().Add(d).UTC().Format(time.RFC3339)
	}
	if _, err := time.Parse(time.RFC3339, v); err != nil {
		usageAuthority()
	}
	return v
}

func items(path string) []map[string]any {
	var r map[string]any
	check(call("GET", org()+path, nil, &r))
	if jsonOut {
		printJSON(r)
		os.Exit(0)
	}
	var out []map[string]any
	for _, x := range anyList(r["items"]) {
		out = append(out, x.(map[string]any))
	}
	return out
}

func cmdStandIn(args []string) {
	if len(args) == 0 || args[0] == "list" {
		var rows [][]string
		for _, m := range items("/stand-ins") {
			rows = append(rows, []string{s(m["id"]), s(m["from_email"]), s(m["to_email"]), joined(m["permissions"]), s(m["starts_at"]), s(m["ends_at"]), s(m["state"])})
		}
		table([]string{"ID", "AWAY", "STAND-IN", "FOR", "FROM", "UNTIL", "STATE"}, rows)
		return
	}
	f, pos := flagMap(args[1:])
	var r map[string]any
	switch {
	case args[0] == "add" && len(pos) == 1 && f["until"] != "":
		body := map[string]any{"to_user": pos[0], "ends_at": when(f["until"]), "reason": f["reason"]}
		if f["from"] != "" {
			body["starts_at"] = when(f["from"])
		}
		if f["for"] != "" {
			body["permissions"] = strings.Split(f["for"], ",")
		}
		check(call("POST", org()+"/stand-ins", body, &r))
		fmt.Printf("%s decides in your place from %s until %s, except on what you asked for\n", s(r["to_email"]), s(r["starts_at"]), s(r["ends_at"]))
	case args[0] == "end" && len(pos) == 1:
		check(call("POST", org()+"/stand-ins/"+pos[0]+"/end", nil, &r))
		fmt.Println("stand-in ended")
	default:
		usageAuthority()
	}
}

func cmdEmergency(args []string) {
	if len(args) == 0 || args[0] == "list" {
		var rows [][]string
		for _, m := range items("/emergency-access") {
			st := s(m["state"])
			if m["needs_review"] == true {
				st += ", to review"
			}
			rows = append(rows, []string{s(m["id"]), s(m["email"]), s(m["role"]), s(m["minutes"]), s(m["requested_at"]), st, s(m["reason"])})
		}
		table([]string{"ID", "WHO", "AS", "MINUTES", "ASKED", "STATE", "REASON"}, rows)
		return
	}
	if args[0] == "members" {
		var rows [][]string
		for _, m := range items("/emergency-members") {
			rows = append(rows, []string{s(m["user_id"]), s(m["email"]), s(m["role"]), s(m["max_minutes"]), s(m["added_by"])})
		}
		table([]string{"USER", "EMAIL", "ROLE", "MAX MINUTES", "ADDED BY"}, rows)
		return
	}
	f, pos := flagMap(args[1:])
	var r map[string]any
	path := org() + "/emergency-access"
	done := func() {
		if jsonOut {
			printJSON(r)
			return
		}
		fmt.Printf("emergency access %s: %s", s(r["id"]), s(r["state"]))
		if r["state"] == "active" {
			fmt.Printf(" as %s until %s", s(r["role"]), s(r["expires_at"]))
		}
		fmt.Println()
	}
	switch {
	case args[0] == "take" && len(pos) == 0:
		body := map[string]any{"reason": f["reason"], "role": f["role"]}
		if f["minutes"] != "" {
			body["minutes"] = atoiOr(f["minutes"])
		}
		check(call("POST", path, body, &r))
		done()
	case args[0] == "show" && len(pos) == 1:
		check(call("GET", path+"/"+pos[0], nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		done()
		var rows [][]string
		for _, x := range anyList(r["actions"]) {
			m := x.(map[string]any)
			rows = append(rows, []string{s(m["at"]), s(m["action"]), s(m["target"]), s(m["outcome"])})
		}
		table([]string{"TIME", "ACTION", "TARGET", "OUTCOME"}, rows)
	case args[0] == "end" && len(pos) == 1:
		check(call("POST", path+"/"+pos[0]+"/end", nil, &r))
		done()
	case (args[0] == "approve" || args[0] == "deny") && len(pos) >= 1:
		check(call("POST", path+"/"+pos[0]+"/decide", map[string]any{"approve": args[0] == "approve", "note": strings.Join(pos[1:], " ")}, &r))
		done()
	case args[0] == "review" && len(pos) >= 3 && (pos[1] == "justified" || pos[1] == "unjustified"):
		check(call("POST", path+"/"+pos[0]+"/review", map[string]any{"justified": pos[1] == "justified", "note": strings.Join(pos[2:], " ")}, &r))
		fmt.Println("review recorded, evidence", s(r["evidence_id"]))
	case args[0] == "allow" && len(pos) == 3:
		check(call("PUT", org()+"/emergency-members/"+pos[0], map[string]any{"role": pos[1], "max_minutes": atoiOr(pos[2])}, &r))
		fmt.Printf("%s may act as %s for up to %s minutes at once\n", s(r["email"]), s(r["role"]), s(r["max_minutes"]))
	case args[0] == "disallow" && len(pos) == 1:
		check(call("DELETE", org()+"/emergency-members/"+pos[0], nil, nil))
		fmt.Println("removed from the list")
	default:
		usageAuthority()
	}
}

func atoiOr(v string) int {
	n, err := strconv.Atoi(v)
	if err != nil {
		usageAuthority()
	}
	return n
}

var weekdays = []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

func joined(v any) string {
	var out []string
	for _, x := range anyList(v) {
		out = append(out, s(x))
	}
	return strings.Join(out, ",")
}

func cmdWindows(args []string) {
	if len(args) == 0 || args[0] == "list" {
		var rows [][]string
		for _, m := range items("/maintenance-windows") {
			days := ""
			for _, d := range anyList(m["days"]) {
				if n, ok := d.(float64); ok && n >= 0 && n < 7 {
					days += weekdays[int(n)] + " "
				}
			}
			at := s(m["starts_at"])
			if m["kind"] == "weekly" {
				at = days + s(m["start_time"]) + " " + s(m["timezone"])
			}
			rows = append(rows, []string{s(m["id"]), s(m["name"]), joined(m["environments"]), at, s(m["minutes"]), s(m["state"]), s(m["opens_at"])})
		}
		table([]string{"ID", "NAME", "ENVIRONMENTS", "WHEN", "MINUTES", "STATE", "OPENS"}, rows)
		return
	}
	f, pos := flagMap(args[1:])
	var r map[string]any
	switch {
	case (args[0] == "weekly" || args[0] == "once") && len(pos) == 1 && f["env"] != "" && f["at"] != "":
		body := map[string]any{"name": pos[0], "kind": args[0], "environments": strings.Split(f["env"], ","), "minutes": atoiOr(f["minutes"])}
		if args[0] == "once" {
			body["starts_at"] = when(f["at"])
		} else {
			var days []int
			for _, d := range strings.Split(strings.ToLower(f["days"]), ",") {
				n := -1
				for i, w := range weekdays {
					if strings.HasPrefix(d, w) {
						n = i
					}
				}
				if n < 0 {
					usageAuthority()
				}
				days = append(days, n)
			}
			body["days"], body["start_time"], body["timezone"] = days, f["at"], f["tz"]
		}
		check(call("POST", org()+"/maintenance-windows", body, &r))
		fmt.Printf("window %s: %s, opens %s\n", s(r["id"]), s(r["state"]), s(r["opens_at"]))
	case args[0] == "end" && len(pos) >= 2:
		check(call("POST", org()+"/maintenance-windows/"+pos[0]+"/end", map[string]any{"reason": strings.Join(pos[1:], " ")}, &r))
		fmt.Println("window ended")
	default:
		usageAuthority()
	}
}

func usagePolicies() {
	fmt.Fprintln(os.Stderr, `usage:
  aeth policies replay FILE.rego [--days N]                what a draft would have done to past changes`)
	os.Exit(2)
}

func cmdPolicies(args []string) {
	if len(args) < 2 || args[0] != "replay" {
		usagePolicies()
	}
	f, pos := flagMap(args[1:])
	if len(pos) != 1 {
		usagePolicies()
	}
	src, err := os.ReadFile(pos[0])
	check(err)
	body := map[string]any{"module": string(src)}
	if n, err := strconv.Atoi(f["days"]); err == nil {
		body["days"] = n
	}
	var r map[string]any
	check(call("POST", org()+"/change-policies/replay", body, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	var rows [][]string
	for _, x := range anyList(r["changes"]) {
		m := x.(map[string]any)
		rows = append(rows, []string{s(m["id"]), s(m["operation"]), s(m["environment"]), s(m["status"]), s(m["was"]), s(m["would"]), joined(m["messages"])})
	}
	table([]string{"CHANGE", "OPERATION", "ENV", "ENDED", "WAS", "WOULD BE", "WHY"}, rows)
	fmt.Printf("%s changes of the last %s days: %s denied (%s of them had succeeded), %s would need more approval, %s as before\n",
		s(r["evaluated"]), s(r["days"]), s(r["denied"]), s(r["denied_good"]), s(r["need_approval"]), s(r["unaffected"]))
	if n, _ := r["failed"].(float64); n > 0 {
		fmt.Printf("the draft failed on %s of them: %s\n", s(r["failed"]), s(r["first_error"]))
	}
	if n, _ := r["without_record"].(float64); n > 0 {
		fmt.Printf("%s older changes carry no record of the facts and were left out\n", s(r["without_record"]))
	}
	if r["truncated"] == true {
		fmt.Println("only the newest changes of that time were evaluated")
	}
}

func auditStreams(args []string) {
	if len(args) == 0 || args[0] == "list" {
		var rows [][]string
		for _, m := range items("/audit/streams") {
			st := "sending"
			if m["enabled"] != true {
				st = "paused"
			} else if n, _ := m["failures"].(float64); n > 0 {
				st = "failing"
			}
			rows = append(rows, []string{s(m["id"]), s(m["name"]), s(m["url"]), st, s(m["behind"]), s(m["last_sent_at"]), s(m["last_error"])})
		}
		table([]string{"ID", "NAME", "URL", "STATE", "BEHIND", "LAST SENT", "ERROR"}, rows)
		return
	}
	f, pos := flagMap(args[1:], "from-start")
	var r map[string]any
	switch {
	case args[0] == "add" && len(pos) == 2:
		check(call("POST", org()+"/audit/streams", map[string]any{"name": pos[0], "url": pos[1], "signing_secret_ref": f["sign"], "authorization_ref": f["auth"], "from_start": f["from-start"] != ""}, &r))
		fmt.Println("stream", s(r["id"]), "added")
	case (args[0] == "pause" || args[0] == "resume") && len(pos) == 1:
		check(call("PATCH", org()+"/audit/streams/"+pos[0], map[string]any{"enabled": args[0] == "resume"}, &r))
		fmt.Println("stream", args[0]+"d")
	case args[0] == "remove" && len(pos) == 1:
		check(call("DELETE", org()+"/audit/streams/"+pos[0], nil, nil))
		fmt.Println("stream removed")
	default:
		usageCompliance()
	}
}
