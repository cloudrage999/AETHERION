package main

import (
	"flag"
	"fmt"
	"os"
	"time"
)

func cmdBlueprints(args []string) {
	if len(args) == 0 || args[0] == "list" {
		var r map[string]any
		check(call("GET", org()+"/blueprints", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range r["items"].([]any) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["id"]), s(m["name"]), s(m["version"]), s(m["status"]), s(m["resources"]), s(m["key_id"])})
		}
		table([]string{"ID", "NAME", "VERSION", "STATUS", "RESOURCES", "SIGNED BY"}, rows)
		return
	}
	switch args[0] {
	case "validate", "push":
		need(args, 2, "aeth blueprints "+args[0]+" FILE.yaml")
		src, err := os.ReadFile(args[1])
		check(err)
		var r map[string]any
		if args[0] == "validate" {
			check(call("POST", org()+"/blueprints/validate", map[string]any{"source": string(src)}, &r))
			if jsonOut {
				printJSON(r)
				return
			}
			if r["valid"] == true {
				fmt.Printf("valid  %s\napply order: %v\n", s(r["digest"]), r["order"])
				return
			}
			for _, p := range r["problems"].([]any) {
				m := p.(map[string]any)
				fmt.Printf("  %s: %s\n", s(m["path"]), s(m["message"]))
			}
			os.Exit(1)
		}
		check(call("POST", org()+"/blueprints", map[string]any{"source": string(src)}, &r))
		fmt.Printf("draft %s@%s created (%s)  id %s\n", s(r["name"]), s(r["version"]), s(r["digest"]), s(r["id"]))
	case "show":
		need(args, 2, "aeth blueprints show ID")
		var r map[string]any
		check(call("GET", org()+"/blueprints/"+args[1], nil, &r))
		printJSON(r)
	case "publish", "retire":
		need(args, 2, "aeth blueprints "+args[0]+" ID")
		var r map[string]any
		check(call("POST", org()+"/blueprints/"+args[1]+"/"+args[0], map[string]any{}, &r))
		fmt.Printf("%s@%s is %s", s(r["name"]), s(r["version"]), s(r["status"]))
		if args[0] == "publish" {
			fmt.Printf(" (signed by %s)", s(r["key_id"]))
		}
		fmt.Println()
	case "verify":
		need(args, 2, "aeth blueprints verify ID")
		var r map[string]any
		check(call("GET", org()+"/blueprints/"+args[1]+"/verify", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		if r["valid"] == true {
			fmt.Printf("VERIFIED  %s  key %s\n", s(r["digest"]), s(r["key_id"]))
			return
		}
		fmt.Printf("NOT VERIFIED  %v\n", r["problems"])
		os.Exit(1)
	default:
		die("usage: aeth blueprints [list|validate FILE|push FILE|show ID|publish ID|retire ID|verify ID]")
	}
}

func cmdEnvs(args []string) {
	if len(args) == 0 || args[0] == "list" {
		var r map[string]any
		check(call("GET", org()+"/environments", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range r["items"].([]any) {
			m := it.(map[string]any)
			p := m["progress"].(map[string]any)
			rows = append(rows, []string{s(m["id"]), s(m["name"]), s(m["type"]), s(m["blueprint_name"]) + "@" + s(m["blueprint_version"]),
				s(m["status"]), fmt.Sprintf("%s/%s", s(p["applied"]), s(p["total"])), s(m["expires_at"])})
		}
		table([]string{"ID", "NAME", "TYPE", "BLUEPRINT", "STATUS", "APPLIED", "EXPIRES"}, rows)
		return
	}
	switch args[0] {
	case "create":
		fs := flag.NewFlagSet("create", flag.ExitOnError)
		name := fs.String("name", "", "environment name")
		typ := fs.String("type", "development", "environment type")
		bp := fs.String("blueprint", "", "blueprint name")
		ver := fs.String("version", "", "blueprint version (default: newest published)")
		ttl := fs.Int("ttl", 0, "TTL in hours (default: blueprint maximum)")
		wait := fs.Bool("wait", false, "wait until ready or failed")
		in, bind := kv{}, kv{}
		fs.Var(in, "input", "input key=value (repeatable)")
		fs.Var(bind, "bind", "binding=CONNECTION_ID (repeatable)")
		_ = fs.Parse(args[1:])
		bindings := map[string]any{}
		for k, v := range bind {
			bindings[k] = fmt.Sprint(v)
		}
		body := map[string]any{"name": *name, "type": *typ, "blueprint": *bp, "blueprint_version": *ver, "inputs": map[string]any(in), "bindings": bindings}
		if *ttl > 0 {
			body["ttl_hours"] = *ttl
		}
		var r map[string]any
		check(call("POST", org()+"/environments", body, &r))
		fmt.Printf("environment %s provisioning (%s)\n", s(r["name"]), s(r["id"]))
		if *wait {
			waitEnv(s(r["id"]), "ready", "failed")
		}
	case "show":
		need(args, 2, "aeth envs show ID")
		var r map[string]any
		check(call("GET", org()+"/environments/"+args[1], nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		fmt.Printf("%s  %s  %s@%s  %s\n", s(r["name"]), s(r["type"]), s(r["blueprint_name"]), s(r["blueprint_version"]), s(r["status"]))
		var rows [][]string
		for _, it := range r["resources"].([]any) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["resource_id"]), s(m["operation"]), s(m["status"]), s(m["change_status"]), s(m["teardown_change_status"])})
		}
		table([]string{"RESOURCE", "OPERATION", "STATUS", "APPLY", "TEARDOWN"}, rows)
	case "teardown":
		need(args, 2, "aeth envs teardown ID [--wait]")
		var r map[string]any
		check(call("POST", org()+"/environments/"+args[1]+"/teardown", map[string]any{"reason": "requested via CLI"}, &r))
		fmt.Printf("environment %s %s\n", s(r["name"]), s(r["status"]))
		if len(args) > 2 && args[2] == "--wait" {
			waitEnv(args[1], "torn_down", "teardown_failed")
		}
	case "extend":
		need(args, 3, "aeth envs extend ID HOURS")
		var h int
		_, err := fmt.Sscanf(args[2], "%d", &h)
		check(err)
		var r map[string]any
		check(call("POST", org()+"/environments/"+args[1]+"/extend", map[string]any{"ttl_hours": h}, &r))
		fmt.Printf("environment %s expires %s\n", s(r["name"]), s(r["expires_at"]))
	default:
		die("usage: aeth envs [list|create ...|show ID|teardown ID [--wait]|extend ID HOURS]")
	}
}

func waitEnv(id string, done ...string) {
	last := ""
	for range 600 {
		var r map[string]any
		check(call("GET", org()+"/environments/"+id, nil, &r))
		st := s(r["status"])
		if st != last {
			fmt.Printf("  %s\n", st)
			last = st
		}
		for _, d := range done {
			if st == d {
				if st != done[0] {
					os.Exit(1)
				}
				return
			}
		}
		time.Sleep(time.Second)
	}
	die("timed out waiting for environment")
}
