package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

func usageSelfService() {
	fmt.Fprintln(os.Stderr, `usage:
  aeth actions                                       self-service actions you may run
  aeth run ACTION [field=value ...] [--note TEXT]    run an action (values are typed by its form)
  aeth requests [--status S] · aeth requests show RUN_ID
  aeth requests approve RUN_ID [--note TEXT] · aeth requests reject RUN_ID [--note TEXT]`)
	os.Exit(2)
}

// cmdActions lists self-service actions (CAP-DEV-013).
func cmdActions(args []string) {
	var r map[string]any
	check(call("GET", org()+"/self-service/actions", nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	var rows [][]string
	for _, it := range anyList(r["items"]) {
		m := it.(map[string]any)
		var fields []string
		for _, f := range anyList(m["fields"]) {
			fm := f.(map[string]any)
			n := s(fm["name"])
			if fm["required"] == true {
				n += "*"
			}
			fields = append(fields, n)
		}
		approval := "no"
		if m["requires_approval"] == true {
			approval = "yes"
		}
		rows = append(rows, []string{s(m["name"]), s(m["title"]), s(m["kind"]), strings.Join(fields, ","), approval})
	}
	table([]string{"ACTION", "TITLE", "KIND", "INPUTS", "APPROVAL"}, rows)
}

// cmdRun runs an action; each field=value is typed by the action's form.
func cmdRun(args []string) {
	f, pos := ffFlags(args)
	if len(pos) < 1 {
		usageSelfService()
	}
	var a map[string]any
	check(call("GET", org()+"/self-service/actions/"+pos[0], nil, &a))
	types := map[string]string{}
	for _, fl := range anyList(a["action"].(map[string]any)["fields"]) {
		fm := fl.(map[string]any)
		types[s(fm["name"])] = s(fm["type"])
	}
	inputs := map[string]any{}
	for _, kv := range pos[1:] {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			usageSelfService()
		}
		switch types[k] {
		case "integer":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				check(fmt.Errorf("%s must be a whole number", k))
			}
			inputs[k] = n
		case "boolean":
			b, err := strconv.ParseBool(v)
			if err != nil {
				check(fmt.Errorf("%s must be true or false", k))
			}
			inputs[k] = b
		default:
			inputs[k] = v
		}
	}
	var r map[string]any
	check(call("POST", org()+"/self-service/actions/"+pos[0]+"/runs", map[string]any{"inputs": inputs, "note": f["note"]}, &r))
	printRun(r["run"].(map[string]any))
}

func printRun(m map[string]any) {
	if jsonOut {
		printJSON(m)
		return
	}
	fmt.Printf("run %s: %s\n", s(m["id"]), s(m["status"]))
	if m["result_id"] != nil {
		fmt.Printf("%s %s: %s\n", s(m["result_kind"]), s(m["result_id"]), s(m["result_status"]))
	}
	if m["error"] != nil {
		fmt.Println("error:", s(m["error"]))
	}
}

// cmdRuns lists, shows and decides self-service runs.
func cmdRuns(args []string) {
	f, pos := ffFlags(args)
	var r map[string]any
	if len(pos) == 2 {
		switch pos[0] {
		case "show":
			check(call("GET", org()+"/self-service/runs/"+pos[1], nil, &r))
		case "approve", "reject":
			check(call("POST", org()+"/self-service/runs/"+pos[1]+"/decision", map[string]any{"approve": pos[0] == "approve", "note": f["note"]}, &r))
		default:
			usageSelfService()
		}
		printRun(r["run"].(map[string]any))
		return
	}
	if len(pos) != 0 {
		usageSelfService()
	}
	q := ""
	if f["status"] != "" {
		q = "?status=" + f["status"]
	}
	check(call("GET", org()+"/self-service/runs"+q, nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	var rows [][]string
	for _, it := range anyList(r["items"]) {
		m := it.(map[string]any)
		rows = append(rows, []string{s(m["id"]), s(m["action"]), s(m["status"]), s(m["requester"]), s(m["result_kind"]), s(m["result_status"])})
	}
	table([]string{"RUN", "ACTION", "STATUS", "REQUESTER", "RESULT", "RESULT STATUS"}, rows)
}
