package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/aetherion/aetherion/internal/license"
	"github.com/aetherion/aetherion/pkg/offline"
)

func usageLicense() {
	fmt.Fprintln(os.Stderr, `usage (CAP-ADM-005; subscriptions never switch features off):
  aeth license sign --key KEY --id ID --customer NAME --edition NAME --expires YYYY-MM-DD --out FILE
        [--starts YYYY-MM-DD] [--support LEVEL] [--orgs N] [--users N] [--connections N] [--workers N]
        [--features a,b] [--notes TEXT]          issuer side, offline (keys: aeth offline keygen)
  aeth license verify FILE --trust PUB             offline
  aeth license show                                platform administrators
  aeth license install FILE
  aeth license remove`)
	os.Exit(2)
}

// licenseOffline handles the subcommands that need no control plane; it reports whether it did.
func licenseOffline(args []string) bool {
	if len(args) == 0 {
		usageLicense()
	}
	f, pos := flagMap(args[1:])
	day := func(k string, def time.Time) time.Time {
		if f[k] == "" {
			return def
		}
		t, err := time.Parse("2006-01-02", f[k])
		if err != nil {
			die("--" + k + " must be YYYY-MM-DD")
		}
		return t.UTC()
	}
	num := func(k string) int {
		if f[k] == "" {
			return 0
		}
		n, err := strconv.Atoi(f[k])
		if err != nil || n < 0 {
			die("--" + k + " must be a non-negative number")
		}
		return n
	}
	switch args[0] {
	case "sign":
		if f["key"] == "" || f["out"] == "" || f["expires"] == "" {
			usageLicense()
		}
		kb, err := os.ReadFile(f["key"])
		check(err)
		key, err := offline.ParsePrivateKey(kb)
		check(err)
		now := time.Now().UTC()
		l := license.License{ID: f["id"], Customer: f["customer"], Edition: f["edition"], Support: f["support"], IssuedAt: now,
			NotBefore: day("starts", now.Truncate(24*time.Hour)), ExpiresAt: day("expires", time.Time{}), Notes: f["notes"],
			Limits: license.Limits{Orgs: num("orgs"), Users: num("users"), Connections: num("connections"), Workers: num("workers")}}
		for _, x := range strings.Split(f["features"], ",") {
			if x = strings.TrimSpace(x); x != "" {
				l.Features = append(l.Features, x)
			}
		}
		doc, err := license.Sign(l, key)
		check(err)
		check(os.WriteFile(f["out"], doc, 0o644))
		fmt.Printf("%s: license %s for %s (%s) until %s\n", f["out"], l.ID, l.Customer, l.Edition, l.ExpiresAt.Format("2006-01-02"))
		return true
	case "verify":
		if len(pos) != 1 {
			usageLicense()
		}
		b, err := os.ReadFile(pos[0])
		check(err)
		l, err := license.Verify(b, trusted(f))
		check(err)
		st := license.Evaluate(l, license.Usage{}, time.Now())
		fmt.Printf("valid signature: license %s for %s (%s), %s, until %s\n", l.ID, l.Customer, l.Edition, st.State, l.ExpiresAt.Format("2006-01-02"))
		return true
	}
	return false
}

func cmdLicense(args []string) {
	if len(args) == 0 {
		usageLicense()
	}
	var out map[string]any
	switch args[0] {
	case "show":
		check(call("GET", "/api/v1/platform/license", nil, &out))
	case "install":
		if len(args) != 2 {
			usageLicense()
		}
		b, err := os.ReadFile(args[1])
		check(err)
		check(callRaw("PUT", "/api/v1/platform/license", "application/json", b, &out))
	case "remove":
		check(call("DELETE", "/api/v1/platform/license", nil, &out))
	default:
		usageLicense()
	}
	if jsonOut {
		printJSON(out)
		return
	}
	fmt.Printf("state: %v\n", out["state"])
	if l, ok := out["license"].(map[string]any); ok {
		fmt.Printf("license %v for %v (%v), expires %v\n", l["id"], l["customer"], l["edition"], l["expires_at"])
	}
	fmt.Printf("usage: %v\n", out["usage"])
	for _, w := range out["warnings"].([]any) {
		fmt.Println("warning:", w)
	}
}
