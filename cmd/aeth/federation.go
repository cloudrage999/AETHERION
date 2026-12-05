package main

import (
	"encoding/json"
	"fmt"
	"os"
)

func cmdSSO(args []string) {
	var r map[string]any
	switch {
	case len(args) == 2 && args[0] == "set":
		raw, err := os.ReadFile(args[1])
		check(err)
		var body map[string]any
		check(json.Unmarshal(raw, &body))
		check(call("PUT", org()+"/sso", body, &r))
	case len(args) == 0 || args[0] == "show":
		check(call("GET", org()+"/sso", nil, &r))
	default:
		fmt.Fprintln(os.Stderr, "usage: aeth sso [show | set FILE.json]   OIDC single sign-on (register callback_url at your provider)")
		os.Exit(2)
	}
	printJSON(r)
}

func cmdScim(args []string) {
	var r map[string]any
	switch {
	case len(args) == 2 && args[0] == "create":
		check(call("POST", org()+"/scim-tokens", map[string]any{"name": args[1]}, &r))
		fmt.Printf("SCIM base URL: %s\ntoken (shown once): %s\n", s(r["scim_base_url"]), s(r["token"]))
	case len(args) == 2 && args[0] == "revoke":
		check(call("DELETE", org()+"/scim-tokens/"+args[1], nil, nil))
		fmt.Println("revoked")
	case len(args) == 0 || args[0] == "list":
		check(call("GET", org()+"/scim-tokens", nil, &r))
		printJSON(r)
	default:
		fmt.Fprintln(os.Stderr, "usage: aeth scim [list | create NAME | revoke ID]")
		os.Exit(2)
	}
}
