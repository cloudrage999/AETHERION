package main

import (
	"flag"
	"fmt"
	"strings"
)

// cmdSettings shows or changes organisation settings.
func cmdSettings(args []string) {
	if len(args) == 0 {
		var r map[string]any
		check(call("GET", org()+"/settings", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		st := r["settings"].(map[string]any)
		allowed := "all installed"
		if a, _ := st["allowed_providers"].([]any); len(a) > 0 {
			allowed = fmt.Sprint(a)
		}
		fmt.Printf("allowed providers:          %s\nmax token TTL (days):       %s\ndefault environment TTL(h): %s\nrequire project on changes: %s\n",
			allowed, s(st["max_token_ttl_days"]), s(st["default_environment_ttl_hours"]), s(st["require_project_for_changes"]))
		return
	}
	fs := flag.NewFlagSet("settings set", flag.ExitOnError)
	providers := fs.String("providers", "", "comma-separated allowed providers (empty: all)")
	ttl := fs.Int("max-token-ttl", 90, "maximum API/service-account token TTL in days")
	envTTL := fs.Int("default-env-ttl", 0, "default environment TTL in hours (0: none)")
	reqProj := fs.Bool("require-project", false, "every change must name a project")
	if args[0] != "set" {
		die("usage: aeth settings [set --providers a,b --max-token-ttl N --default-env-ttl H --require-project]")
	}
	_ = fs.Parse(args[1:])
	ps := []string{}
	for _, p := range strings.Split(*providers, ",") {
		if p = strings.TrimSpace(p); p != "" {
			ps = append(ps, p)
		}
	}
	var r map[string]any
	check(call("PUT", org()+"/settings", map[string]any{"allowed_providers": ps, "max_token_ttl_days": *ttl,
		"default_environment_ttl_hours": *envTTL, "require_project_for_changes": *reqProj}, &r))
	fmt.Println("settings saved")
}

// cmdMembers administers members.
func cmdMembers(args []string) {
	if len(args) == 0 {
		var r map[string]any
		check(call("GET", org()+"/members", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range r["items"].([]any) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["user_id"]), s(m["email"]), s(m["role"])})
		}
		table([]string{"USER", "EMAIL", "ROLE"}, rows)
		return
	}
	switch args[0] {
	case "role":
		need(args, 3, "aeth members role USER_ID ROLE")
		check(call("PATCH", org()+"/members/"+args[1], map[string]any{"role": args[2]}, nil))
		fmt.Println("role changed")
	case "remove":
		need(args, 2, "aeth members remove USER_ID")
		check(call("DELETE", org()+"/members/"+args[1], nil, nil))
		fmt.Println("member removed; their tokens are revoked")
	case "signout":
		need(args, 2, "aeth members signout USER_ID [REASON...]")
		var r map[string]any
		check(call("POST", org()+"/members/"+args[1]+"/revoke-sessions", map[string]any{"reason": strings.Join(args[2:], " ")}, &r))
		fmt.Printf("%s sessions revoked\n", s(r["revoked"]))
	case "offboard":
		need(args, 4, "aeth members offboard USER_ID TRANSFER_TO_USER_ID REASON...")
		var r map[string]any
		check(call("POST", org()+"/members/"+args[1]+"/offboard", map[string]any{"transfer_to": args[2], "reason": strings.Join(args[3:], " ")}, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		fmt.Printf("offboarded %s (was %s): %s tokens revoked, reassigned %v, sessions revoked: %v, evidence %s\n",
			s(r["email"]), s(r["previous_role"]), s(r["tokens_revoked"]), r["reassigned"], r["sessions_revoked"], s(r["evidence_id"]))
	default:
		die("usage: aeth members [role|remove|signout|offboard] ...")
	}
}

// cmdServiceAccounts administers service accounts.
func cmdServiceAccounts(args []string) {
	if len(args) == 0 {
		var r map[string]any
		check(call("GET", org()+"/service-accounts", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range r["items"].([]any) {
			m := it.(map[string]any)
			state := "active"
			if m["disabled_at"] != nil {
				state = "disabled"
			}
			toks, _ := m["tokens"].([]any)
			rows = append(rows, []string{s(m["id"]), s(m["name"]), s(m["role"]), state, fmt.Sprint(len(toks)), s(m["owner_email"])})
		}
		table([]string{"ID", "NAME", "ROLE", "STATE", "TOKENS", "OWNER"}, rows)
		return
	}
	switch args[0] {
	case "create":
		need(args, 2, "aeth sa create NAME [ROLE] [DESCRIPTION...]")
		role := "viewer"
		if len(args) > 2 {
			role = args[2]
		}
		var r map[string]any
		check(call("POST", org()+"/service-accounts", map[string]any{"name": args[1], "role": role, "description": strings.Join(args[min(3, len(args)):], " ")}, &r))
		fmt.Printf("service account %s created (%s)\n", s(r["id"]), role)
	case "token":
		need(args, 4, "aeth sa token ACCOUNT_ID NAME SCOPES [TTL_DAYS]")
		body := map[string]any{"name": args[2], "scopes": strings.Split(args[3], ",")}
		if len(args) > 4 {
			var d int
			fmt.Sscan(args[4], &d)
			body["ttl_days"] = d
		}
		var r map[string]any
		check(call("POST", org()+"/service-accounts/"+args[1]+"/tokens", body, &r))
		fmt.Printf("%s\n(store it now; it is not shown again)\n", s(r["token"]))
	case "disable":
		need(args, 2, "aeth sa disable ACCOUNT_ID [REASON...]")
		check(call("POST", org()+"/service-accounts/"+args[1]+"/disable", map[string]any{"reason": strings.Join(args[2:], " ")}, nil))
		fmt.Println("service account disabled; its tokens are revoked")
	default:
		die("usage: aeth sa [create|token|disable] ...")
	}
}

// cmdSessions lists or revokes your own sessions.
func cmdSessions(args []string) {
	if len(args) > 0 && args[0] == "revoke-others" {
		var r map[string]any
		check(call("POST", "/api/v1/me/sessions/revoke-others", nil, &r))
		fmt.Printf("%s other sessions revoked\n", s(r["revoked"]))
		return
	}
	if len(args) > 1 && args[0] == "revoke" {
		check(call("DELETE", "/api/v1/me/sessions/"+args[1], nil, nil))
		fmt.Println("session revoked")
		return
	}
	var r map[string]any
	check(call("GET", "/api/v1/me/sessions", nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	var rows [][]string
	for _, it := range r["items"].([]any) {
		m := it.(map[string]any)
		state := "active"
		if m["revoked_at"] != nil {
			state = "revoked"
		}
		if m["current"] == true {
			state += " (this)"
		}
		rows = append(rows, []string{s(m["id"]), s(m["created_at"]), s(m["last_seen_at"]), state})
	}
	table([]string{"SESSION", "CREATED", "LAST SEEN", "STATE"}, rows)
}

// cmdDelegate mints a short-lived delegated token.
func cmdDelegate(args []string) {
	fs := flag.NewFlagSet("delegate", flag.ExitOnError)
	ttl := fs.Int("ttl", 900, "lifetime in seconds (max 3600)")
	_ = fs.Parse(args)
	a := fs.Args()
	need(a, 2, "aeth delegate [--ttl SECONDS] SCOPES PURPOSE...")
	var r map[string]any
	check(call("POST", org()+"/tokens/delegate", map[string]any{"scopes": strings.Split(a[0], ","), "purpose": strings.Join(a[1:], " "), "ttl_seconds": *ttl}, &r))
	fmt.Println(s(r["token"]))
}

// cmdInbox shows notifications.
func cmdInbox(args []string) {
	if len(args) > 0 && args[0] == "read" {
		check(call("POST", org()+"/notifications/read-all", nil, nil))
		fmt.Println("all notifications marked read")
		return
	}
	var r map[string]any
	check(call("GET", org()+"/notifications", nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	var rows [][]string
	for _, it := range r["items"].([]any) {
		m := it.(map[string]any)
		mark := "•"
		if m["read_at"] != nil {
			mark = " "
		}
		rows = append(rows, []string{mark, s(m["created_at"]), s(m["title"]), s(m["link"])})
	}
	table([]string{"", "WHEN", "TITLE", "LINK"}, rows)
	fmt.Printf("%s unread\n", s(r["unread"]))
}

// cmdReviews runs access reviews.
func cmdReviews(args []string) {
	if len(args) == 0 {
		var r map[string]any
		check(call("GET", org()+"/access-reviews", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range r["items"].([]any) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["id"]), s(m["name"]), s(m["status"]), fmt.Sprintf("%s/%s", s(m["decided"]), s(m["total"])), s(m["revoke"])})
		}
		table([]string{"ID", "NAME", "STATUS", "DECIDED", "REVOKE"}, rows)
		return
	}
	switch args[0] {
	case "start":
		need(args, 2, "aeth reviews start NAME...")
		var r map[string]any
		check(call("POST", org()+"/access-reviews", map[string]any{"name": strings.Join(args[1:], " "), "due_days": 14}, &r))
		fmt.Printf("review %s started with %s items\n", s(r["id"]), s(r["total"]))
	case "show":
		need(args, 2, "aeth reviews show ID")
		var r map[string]any
		check(call("GET", org()+"/access-reviews/"+args[1], nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range r["items"].([]any) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["id"]), s(m["subject_kind"]), s(m["label"]), s(m["access"]), s(m["decision"])})
		}
		table([]string{"ITEM", "KIND", "SUBJECT", "ACCESS", "DECISION"}, rows)
	case "keep", "revoke":
		need(args, 3, "aeth reviews keep|revoke REVIEW_ID ITEM_ID [NOTE...]")
		check(call("POST", org()+"/access-reviews/"+args[1]+"/items/"+args[2]+"/decide", map[string]any{"decision": args[0], "note": strings.Join(args[3:], " ")}, nil))
		fmt.Println("decision recorded")
	case "complete":
		need(args, 2, "aeth reviews complete ID")
		var r map[string]any
		check(call("POST", org()+"/access-reviews/"+args[1]+"/complete", nil, &r))
		fmt.Printf("review completed: %s revoked, evidence %s\n", s(r["revoke"]), s(r["evidence_id"]))
	default:
		die("usage: aeth reviews [start|show|keep|revoke|complete] ...")
	}
}
