package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

func usageUpdates() {
	fmt.Fprintln(os.Stderr, `usage (platform administrators):
  aeth updates [list]                                      updates of this installation
  aeth updates show ID                                     checks before, and result after
  aeth updates request VERSION --note TEXT [--package REF]
  aeth updates backup ID manifest.json                     the backup to go back to (scripts/backup.sh)
  aeth updates approve ID                                  a second administrator
  aeth updates start ID [--reason TEXT]                    you install it now; new changes wait
  aeth updates cancel ID --reason TEXT
AETHERION installs nothing itself. See docs/guides/controlled-updates.md`)
	os.Exit(2)
}

func showUpdate(u map[string]any) {
	if jsonOut {
		printJSON(u)
		return
	}
	fmt.Printf("%s  %s to %s  %s\n", s(u["id"]), s(u["from_version"]), s(u["to_version"]), s(u["status"]))
	for _, k := range []string{"checks", "start_checks", "result"} {
		list := anyList(u[k])
		if len(list) == 0 || (k == "start_checks" && u["result"] != nil) {
			continue
		}
		var rows [][]string
		for _, c := range list {
			m := c.(map[string]any)
			rows = append(rows, []string{s(m["title"]), s(m["state"]), s(m["detail"])})
		}
		table([]string{"CHECK", "STATE", "DETAIL"}, rows)
	}
}

func cmdUpdates(args []string) {
	const path = "/api/v1/platform/updates"
	if len(args) == 0 || args[0] == "list" {
		var r map[string]any
		check(call("GET", path, nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		fmt.Println("running:", s(r["version"]))
		var rows [][]string
		for _, x := range anyList(r["items"]) {
			m := x.(map[string]any)
			rows = append(rows, []string{s(m["id"]), s(m["from_version"]), s(m["to_version"]), s(m["status"]), s(m["requested_by"]), s(m["approved_by"]), s(m["requested_at"])})
		}
		table([]string{"ID", "FROM", "TO", "STATUS", "ASKED BY", "APPROVED BY", "ASKED AT"}, rows)
		return
	}
	f, pos := flagMap(args[1:])
	var u map[string]any
	switch {
	case args[0] == "show" && len(pos) == 1:
		check(call("GET", path+"/"+pos[0], nil, &u))
	case args[0] == "request" && len(pos) == 1:
		check(call("POST", path, map[string]any{"to_version": pos[0], "note": f["note"], "package": f["package"]}, &u))
	case args[0] == "backup" && len(pos) == 2:
		b, err := os.ReadFile(pos[1])
		check(err)
		var m map[string]any
		check(json.Unmarshal(b, &m))
		check(call("PUT", path+"/"+pos[0]+"/backup", m, &u))
	case args[0] == "approve" && len(pos) == 1:
		check(call("POST", path+"/"+pos[0]+"/approve", nil, &u))
	case (args[0] == "start" || args[0] == "cancel") && len(pos) == 1:
		check(call("POST", path+"/"+pos[0]+"/"+args[0], map[string]any{"reason": strings.TrimSpace(f["reason"])}, &u))
	default:
		usageUpdates()
	}
	showUpdate(u)
}
