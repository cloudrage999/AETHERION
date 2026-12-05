package main

import (
	"fmt"
	"os"
	"strings"
)

func usageAI() {
	fmt.Fprintln(os.Stderr, `usage:
  aeth ai chat MODEL "PROMPT" [--system TEXT] [--classification internal] [--max-tokens N]
  aeth ai endpoints · aeth ai models · aeth ai aliases · aeth ai policy
  aeth ai usage [--group model|model_version|principal|endpoint|agent|day] [--days 30]
  aeth ai requests [--status refused] · aeth ai request ID
  aeth ai agents · aeth ai agent ID · aeth ai revoke AGENT_ID --reason TEXT
  aeth ai tool-calls [--status pending] · aeth ai approve|reject CALL_ID [--note TEXT]
  aeth ai kill-switch on --reason TEXT · aeth ai kill-switch off
  aeth ai scan "TEXT"                                    prompt-injection scan`)
	os.Exit(2)
}

func cmdAI(args []string) {
	if len(args) == 0 {
		usageAI()
	}
	f, pos := ffFlags(args[1:])
	a := org() + "/ai"
	var r map[string]any
	list := func(path string, cols []string, keys []string) {
		check(call("GET", a+path, nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			row := make([]string, len(keys))
			for i, k := range keys {
				row[i] = s(m[k])
			}
			rows = append(rows, row)
		}
		table(cols, rows)
	}
	switch args[0] {
	case "chat":
		need(pos, 2, "aeth ai chat MODEL PROMPT")
		msgs := []any{}
		if f["system"] != "" {
			msgs = append(msgs, map[string]any{"role": "system", "content": f["system"]})
		}
		msgs = append(msgs, map[string]any{"role": "user", "content": pos[1]})
		b := map[string]any{"model": pos[0], "messages": msgs, "classification": f["classification"]}
		if f["max-tokens"] != "" {
			b["max_tokens"] = numArg(f["max-tokens"])
		}
		check(call("POST", a+"/chat", b, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		fmt.Println(s(r["content"]))
		fmt.Fprintf(os.Stderr, "\n[%s@%s via %s · %v in / %v out tokens · cost %v · request %s]\n", s(r["model"]), s(r["model_version"]), s(r["endpoint"]),
			r["input_tokens"], r["output_tokens"], r["cost"], s(r["id"]))
	case "endpoints":
		list("/endpoints", []string{"NAME", "PROVIDER", "KIND", "REGION", "MAX DATA", "HEALTHY"}, []string{"name", "provider", "deployment_kind", "region", "max_classification", "healthy"})
	case "models":
		list("/models", []string{"NAME", "VERSION", "ENDPOINT", "UPSTREAM", "IN $/M", "OUT $/M", "STATUS"}, []string{"name", "version", "endpoint", "upstream_model", "price_in_per_mtok", "price_out_per_mtok", "status"})
	case "aliases":
		check(call("GET", a+"/aliases", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			var ts []string
			for _, x := range anyList(m["models"]) {
				mm := x.(map[string]any)
				ts = append(ts, s(mm["name"])+"@"+s(mm["version"]))
			}
			rows = append(rows, []string{s(m["alias"]), strings.Join(ts, " → "), s(m["agents_allowed"])})
		}
		table([]string{"ALIAS", "ROUTE (FALLBACK ORDER)", "AGENTS"}, rows)
	case "policy":
		check(call("GET", a+"/policy", nil, &r))
		printJSON(r)
	case "usage":
		g := f["group"]
		if g == "" {
			g = "model"
		}
		days := f["days"]
		if days == "" {
			days = "30"
		}
		list("/usage?group="+g+"&days="+days, []string{strings.ToUpper(g), "REQUESTS", "REFUSED", "FAILED", "IN TOKENS", "OUT TOKENS", "COST"},
			[]string{"key", "requests", "refused", "failed", "input_tokens", "output_tokens", "cost"})
	case "requests":
		list("/requests?status="+f["status"], []string{"ID", "AT", "PRINCIPAL", "MODEL", "STATUS", "TOKENS IN", "COST", "REFUSAL"},
			[]string{"id", "created_at", "principal", "model", "status", "input_tokens", "cost", "refusal"})
	case "request":
		need(pos, 1, "aeth ai request ID")
		check(call("GET", a+"/requests/"+pos[0], nil, &r))
		printJSON(r)
	case "agents":
		list("/agents", []string{"ID", "NAME", "MODE", "ROLE", "MAX RISK", "STATUS", "EXPIRES"}, []string{"id", "name", "mode", "role", "max_risk", "status", "expires_at"})
	case "agent":
		need(pos, 1, "aeth ai agent ID")
		check(call("GET", a+"/agents/"+pos[0], nil, &r))
		printJSON(r)
	case "revoke":
		need(pos, 1, "aeth ai revoke AGENT_ID --reason TEXT")
		check(call("POST", a+"/agents/"+pos[0]+"/revoke", map[string]any{"reason": f["reason"]}, &r))
		fmt.Println("revoked", s(r["name"]))
	case "tool-calls":
		list("/tool-calls?status="+f["status"], []string{"ID", "AGENT", "TOOL", "RISK", "DECISION", "STATUS", "REASONS"},
			[]string{"id", "agent", "tool", "risk", "decision", "status", "reasons"})
	case "approve", "reject":
		need(pos, 1, "aeth ai "+args[0]+" CALL_ID")
		check(call("POST", a+"/tool-calls/"+pos[0]+"/"+args[0], map[string]any{"note": f["note"]}, &r))
		fmt.Println(s(r["tool"]), "→", s(r["status"]))
	case "kill-switch":
		need(pos, 1, "aeth ai kill-switch on|off")
		check(call("PUT", a+"/kill-switch", map[string]any{"engaged": pos[0] == "on", "reason": f["reason"]}, &r))
		fmt.Println("kill switch engaged:", s(r["kill_switch"]))
	case "scan":
		need(pos, 1, "aeth ai scan TEXT")
		check(call("POST", a+"/scan", map[string]any{"content": pos[0], "source": "cli"}, &r))
		printJSON(r)
	default:
		usageAI()
	}
}
