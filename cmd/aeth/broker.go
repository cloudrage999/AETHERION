package main

import (
	"fmt"
	"os"
)

func usageBroker() {
	fmt.Fprintln(os.Stderr, `usage:
  aeth broker offerings [--category gpu]               the offering catalog
  aeth broker put FILE.json · aeth broker import FILE.json   ({"offerings":[...]})
  aeth broker retire OFFERING_ID
  aeth broker compare FILE.json                         requirements; shows ranked eligible offerings
  aeth broker requests [--status submitted] · aeth broker request ID
  aeth broker ask OFFERING_ID --justification TEXT [--project ID] [--quantity N] [--hours N]
  aeth broker approve|reject ID [--note TEXT]
  aeth broker order ID --po PO --vendor-ref REF
  aeth broker fulfil ID --external-ref REF --evidence TEXT [--account-ref REF] [--resource ID]
  aeth broker cancel ID [--reason TEXT]
AETHERION never buys anything: people act, and record what they did.`)
	os.Exit(2)
}

func cmdBroker(args []string) {
	if len(args) == 0 {
		usageBroker()
	}
	f, pos := ffFlags(args[1:])
	b := org() + "/brokerage"
	var r map[string]any
	show := func() {
		if jsonOut {
			printJSON(r)
			return
		}
		fmt.Printf("%s  %s  %s (%s)\n  who acts: %s\n  %s\n", s(r["id"]), s(r["offering"]), s(r["status"]), s(r["method"]), s(r["who_acts"]), s(r["what_happens"]))
	}
	switch args[0] {
	case "offerings":
		check(call("GET", b+"/offerings?category="+f["category"], nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["id"]), s(m["name"]), s(m["provider_name"]), s(m["category"]), s(m["source"]),
				fmt.Sprintf("%v %s/%s", m["price"], s(m["currency"]), s(m["unit"])), s(m["price_source"])})
		}
		table([]string{"ID", "NAME", "PROVIDER", "CATEGORY", "SOURCE", "PRICE", "PRICE SOURCE"}, rows)
	case "put":
		need(pos, 1, "aeth broker put FILE.json")
		check(call("PUT", b+"/offerings", readJSONFile(pos[0]), &r))
		fmt.Println("saved", s(r["name"]), s(r["id"]))
	case "import":
		need(pos, 1, "aeth broker import FILE.json")
		check(call("POST", b+"/offerings/import", readJSONFile(pos[0]), &r))
		fmt.Println("imported", s(r["imported"]))
	case "retire":
		need(pos, 1, "aeth broker retire OFFERING_ID")
		check(call("POST", b+"/offerings/"+pos[0]+"/retire", nil, &r))
		fmt.Println("retired", s(r["name"]))
	case "compare":
		need(pos, 1, "aeth broker compare FILE.json")
		check(call("POST", b+"/compare", readJSONFile(pos[0]), &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["rows"]) {
			m := it.(map[string]any)
			o, _ := m["offering"].(map[string]any)
			sc, _ := m["scores"].(map[string]any)
			el := "yes"
			if m["eligible"] != true {
				el = "no"
				if v := anyList(m["violations"]); len(v) > 0 {
					el = "no: " + s(v[0])
				}
			}
			rows = append(rows, []string{s(m["rank"]), s(o["name"]), s(m["monthly_estimate"]), s(m["tco"]), s(sc["total"]), el})
		}
		table([]string{"RANK", "OFFERING", "MONTHLY", "TCO", "SCORE", "ELIGIBLE"}, rows)
		fmt.Println(s(r["note"]))
	case "requests":
		check(call("GET", b+"/requests?status="+f["status"], nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["id"]), s(m["offering"]), s(m["method"]), s(m["status"]), fmt.Sprintf("%v %s", m["estimated_monthly"], s(m["currency"])), s(m["who_acts"])})
		}
		table([]string{"ID", "OFFERING", "METHOD", "STATUS", "MONTHLY", "WHO ACTS"}, rows)
	case "request":
		need(pos, 1, "aeth broker request ID")
		check(call("GET", b+"/requests/"+pos[0], nil, &r))
		show()
	case "ask":
		need(pos, 1, "aeth broker ask OFFERING_ID --justification TEXT")
		body := map[string]any{"offering_id": pos[0], "justification": f["justification"], "project_id": f["project"]}
		if f["quantity"] != "" {
			body["quantity"] = numArg(f["quantity"])
		}
		if f["hours"] != "" {
			body["hours_per_month"] = numArg(f["hours"])
		}
		check(call("POST", b+"/requests", body, &r))
		show()
	case "approve", "reject":
		need(pos, 1, "aeth broker "+args[0]+" ID")
		check(call("POST", b+"/requests/"+pos[0]+"/"+args[0], map[string]any{"note": f["note"]}, &r))
		show()
	case "order":
		need(pos, 1, "aeth broker order ID --po PO --vendor-ref REF")
		check(call("POST", b+"/requests/"+pos[0]+"/order", map[string]any{"po_number": f["po"], "vendor_reference": f["vendor-ref"]}, &r))
		show()
	case "fulfil":
		need(pos, 1, "aeth broker fulfil ID --external-ref REF --evidence TEXT")
		check(call("POST", b+"/requests/"+pos[0]+"/fulfil", map[string]any{"external_reference": f["external-ref"], "evidence": f["evidence"],
			"account_reference": f["account-ref"], "resource_id": f["resource"]}, &r))
		show()
	case "cancel":
		need(pos, 1, "aeth broker cancel ID")
		check(call("POST", b+"/requests/"+pos[0]+"/cancel", map[string]any{"reason": f["reason"]}, &r))
		show()
	default:
		usageBroker()
	}
}
