package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/contract"
)

func usageContract() {
	fmt.Fprintln(os.Stderr, `usage (local, no server needed):
  aeth contract diff OLD.yaml NEW.yaml                    exit 3 when NEW breaks consumers of OLD
  aeth contract verify SPEC --base URL [--only "GET /path,..."] [--path name=value ...] [--auth-env VAR]
      sends GET requests only and validates JSON responses against SPEC; exit 3 on violations.
      --auth-env names an environment variable holding the Authorization header value.`)
	os.Exit(2)
}

func loadSpec(p string) *contract.Spec {
	raw, err := os.ReadFile(p)
	check(err)
	sp, err := contract.Parse(raw)
	check(err)
	return sp
}

func cmdContract(args []string) {
	if len(args) == 0 {
		usageContract()
	}
	switch args[0] {
	case "diff":
		if len(args) != 3 {
			usageContract()
		}
		r := contract.Diff(loadSpec(args[1]), loadSpec(args[2]))
		if jsonOut {
			printJSON(r)
		} else {
			fmt.Printf("compatible=%v: %d operation(s), %d added, %d removed, %d breaking, %d non-breaking change(s)\n", r.Compatible, r.Operations, r.Added, r.Removed, len(r.Breaking), len(r.NonBreaking))
			for _, c := range r.Breaking {
				fmt.Printf("  BREAKING %-14s %s %s: %s\n", c.Kind, c.Operation, c.Location, c.Detail)
			}
			for _, c := range r.NonBreaking {
				fmt.Printf("  ok       %-14s %s %s: %s\n", c.Kind, c.Operation, c.Location, c.Detail)
			}
		}
		if !r.Compatible {
			os.Exit(3)
		}
	case "verify":
		if len(args) < 2 {
			usageContract()
		}
		o := contract.VerifyOptions{Header: map[string]string{}, PathValues: map[string]string{}}
		for i := 2; i < len(args); i++ {
			if i+1 >= len(args) {
				usageContract()
			}
			v := args[i+1]
			switch args[i] {
			case "--base":
				o.BaseURL = v
			case "--only":
				for _, op := range strings.Split(v, ",") {
					o.Only = append(o.Only, strings.TrimSpace(op))
				}
			case "--path":
				k, val, ok := strings.Cut(v, "=")
				if !ok {
					usageContract()
				}
				o.PathValues[k] = val
			case "--auth-env":
				o.Header["Authorization"] = os.Getenv(v)
			default:
				usageContract()
			}
			i++
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		checks, err := contract.Verify(ctx, loadSpec(args[1]), o)
		check(err)
		failed := 0
		for _, c := range checks {
			if !c.OK && c.Skipped == "" {
				failed++
			}
		}
		if jsonOut {
			printJSON(checks)
		} else {
			for _, c := range checks {
				st := "ok"
				switch {
				case c.Skipped != "":
					st = "skip"
				case !c.OK:
					st = "FAIL"
				}
				fmt.Printf("%-4s %-40s %d %s%s\n", st, c.Operation, c.Status, c.Skipped, strings.Join(c.Violations, "; "))
			}
			fmt.Printf("%d operation(s) checked, %d failed\n", len(checks), failed)
		}
		if failed > 0 {
			os.Exit(3)
		}
	default:
		usageContract()
	}
}
