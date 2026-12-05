package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/extsdk"
)

func usageExt() {
	fmt.Fprintln(os.Stderr, `usage:
  aeth ext keygen [DIR]                                  write ext.key (private, 0600) and ext.pub
  aeth ext namespace claim NAME · aeth ext namespace show NAME · aeth ext namespaces
  aeth ext key add NAMESPACE ext.pub · aeth ext key revoke KEY_ID --reason TEXT
  aeth ext publish --manifest extension.yaml --module ext.wasm --key ext.key --key-id ID [--sbom sbom.json] [--visibility public]
  aeth ext search [TEXT] [--scope public|private|mine] · aeth ext show NS/NAME · aeth ext trust NS/NAME VERSION
  aeth ext yank NS/NAME VERSION --reason TEXT · aeth ext revoke NS/NAME VERSION --reason TEXT
  aeth ext install NS/NAME [--version CONSTRAINT] [--config JSON] [--webhook-secret REF] [--update-policy manual|patch|minor]
  aeth ext installs · aeth ext upgrade NS/NAME --version CONSTRAINT [--canary PERCENT]
  aeth ext promote|rollback|enable|disable|uninstall NS/NAME
  aeth ext invoke NS/NAME [JSON] [--wait] · aeth ext invocations NS/NAME`)
	os.Exit(2)
}

// extInstallID resolves an install by id or package name.
func extInstallID(ref string) string {
	var r map[string]any
	check(call("GET", org()+"/extensions/installs", nil, &r))
	for _, it := range anyList(r["items"]) {
		m := it.(map[string]any)
		if m["id"] == ref || m["package"] == ref {
			return s(m["id"])
		}
	}
	die("no install %q", ref)
	return ""
}

func readFile(p string) []byte {
	b, err := os.ReadFile(p)
	check(err)
	return b
}

func cmdExt(args []string) {
	if len(args) == 0 {
		usageExt()
	}
	on, args := boolFlags(args, "wait")
	f, pos := ffFlags(args[1:])
	e := org() + "/extensions"
	var r map[string]any
	installRows := func(items []any) {
		var rows [][]string
		for _, it := range items {
			m := it.(map[string]any)
			canary := ""
			if m["candidate_version"] != nil {
				canary = fmt.Sprintf("%s @%v%%", s(m["candidate_version"]), m["canary_percent"])
			}
			dep := ""
			if m["dependency_of"] != nil {
				dep = "dependency"
			}
			rows = append(rows, []string{short(m["id"]), s(m["package"]), s(m["version"]), canary, s(m["status"]), dep})
		}
		table([]string{"ID", "PACKAGE", "VERSION", "CANARY", "STATUS", ""}, rows)
	}
	switch args[0] {
	case "keygen":
		dir := "."
		if len(pos) == 1 {
			dir = pos[0]
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		check(err)
		check(os.WriteFile(filepath.Join(dir, "ext.key"), []byte(base64.StdEncoding.EncodeToString(priv.Seed())+"\n"), 0o600))
		check(os.WriteFile(filepath.Join(dir, "ext.pub"), []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644))
		fmt.Println("wrote", filepath.Join(dir, "ext.key"), "and", filepath.Join(dir, "ext.pub"))
		fmt.Println("public key:", base64.StdEncoding.EncodeToString(pub))
	case "namespaces":
		check(call("GET", e+"/namespaces", nil, &r))
		printJSON(r["items"])
	case "namespace":
		if len(pos) != 2 {
			usageExt()
		}
		switch pos[0] {
		case "claim":
			check(call("POST", e+"/namespaces", map[string]any{"name": pos[1]}, &r))
		case "show":
			check(call("GET", e+"/namespaces/"+pos[1], nil, &r))
		default:
			usageExt()
		}
		printJSON(r)
	case "key":
		if len(pos) < 2 {
			usageExt()
		}
		switch pos[0] {
		case "add":
			if len(pos) != 3 {
				usageExt()
			}
			check(call("POST", e+"/namespaces/"+pos[1]+"/keys", map[string]any{"public_key": strings.TrimSpace(string(readFile(pos[2])))}, &r))
		case "revoke":
			check(call("POST", e+"/keys/"+pos[1]+"/revoke", map[string]any{"reason": f["reason"]}, &r))
		default:
			usageExt()
		}
		printJSON(r)
	case "publish":
		if f["manifest"] == "" || f["module"] == "" || f["key"] == "" || f["key-id"] == "" {
			usageExt()
		}
		manifest, module := readFile(f["manifest"]), readFile(f["module"])
		var sbom []byte
		if f["sbom"] != "" {
			sbom = readFile(f["sbom"])
		}
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(readFile(f["key"]))))
		if err != nil || len(seed) != ed25519.SeedSize {
			die("%s is not an ext.key written by aeth ext keygen", f["key"])
		}
		sig := extsdk.Sign(ed25519.NewKeyFromSeed(seed), manifest, module, sbom)
		check(call("POST", e+"/publish", map[string]any{"manifest": string(manifest), "module": base64.StdEncoding.EncodeToString(module),
			"sbom": string(sbom), "signature": sig, "key_id": f["key-id"], "visibility": f["visibility"]}, &r))
		fmt.Printf("published %s %s (digest %s)\n", s(r["package"]), s(r["version"]), s(r["digest"]))
	case "search":
		q := ""
		if len(pos) > 0 {
			q = strings.Join(pos, " ")
		}
		check(call("GET", e+"/registry?q="+urlq(q)+"&scope="+f["scope"], nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			v := ""
			if m["publisher_verified"] == true {
				v = "verified"
			}
			rows = append(rows, []string{s(m["name"]), s(m["latest"]), s(m["visibility"]), v, s(m["installs"]), s(m["description"])})
		}
		table([]string{"PACKAGE", "LATEST", "VISIBILITY", "PUBLISHER", "INSTALLS", "DESCRIPTION"}, rows)
	case "show":
		need(pos, 1, "aeth ext show NS/NAME")
		check(call("GET", e+"/registry/"+pos[0], nil, &r))
		printJSON(r)
	case "trust":
		need(pos, 2, "aeth ext trust NS/NAME VERSION")
		check(call("GET", e+"/registry/"+pos[0]+"/versions/"+pos[1]+"/trust", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		fmt.Printf("%s %s: %v/100 (grade %s)\n", pos[0], pos[1], r["score"], s(r["grade"]))
		var rows [][]string
		for _, it := range anyList(r["signals"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["name"]), fmt.Sprintf("%v/%v", m["points"], m["max"]), s(m["detail"])})
		}
		table([]string{"SIGNAL", "POINTS", "DETAIL"}, rows)
	case "yank", "revoke":
		need(pos, 2, "aeth ext "+args[0]+" NS/NAME VERSION --reason TEXT")
		check(call("POST", e+"/registry/"+pos[0]+"/versions/"+pos[1]+"/"+args[0], map[string]any{"reason": f["reason"]}, &r))
		printJSON(r)
	case "install":
		need(pos, 1, "aeth ext install NS/NAME")
		b := map[string]any{"package": pos[0], "constraint": f["version"], "update_policy": f["update-policy"], "webhook_secret_ref": f["webhook-secret"]}
		if f["config"] != "" {
			var cfg map[string]any
			check(json.Unmarshal([]byte(f["config"]), &cfg))
			b["config"] = cfg
		}
		check(call("POST", e+"/installs", b, &r))
		fmt.Printf("installed %s %s (%s)\n", s(r["package"]), s(r["version"]), s(r["id"]))
	case "installs":
		check(call("GET", e+"/installs", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		installRows(anyList(r["items"]))
	case "upgrade":
		need(pos, 1, "aeth ext upgrade NS/NAME --version CONSTRAINT")
		b := map[string]any{"constraint": f["version"]}
		if f["canary"] != "" {
			b["canary_percent"] = numArg(f["canary"])
		}
		check(call("POST", e+"/installs/"+extInstallID(pos[0])+"/upgrade", b, &r))
		installRows([]any{r})
	case "promote", "rollback", "enable", "disable":
		need(pos, 1, "aeth ext "+args[0]+" NS/NAME")
		var body any
		if args[0] != "promote" {
			body = map[string]any{"reason": f["reason"]}
		}
		check(call("POST", e+"/installs/"+extInstallID(pos[0])+"/"+args[0], body, &r))
		installRows([]any{r})
	case "uninstall":
		need(pos, 1, "aeth ext uninstall NS/NAME")
		check(call("DELETE", e+"/installs/"+extInstallID(pos[0]), nil, &r))
		fmt.Println("uninstalled", pos[0])
	case "invoke":
		if len(pos) < 1 {
			usageExt()
		}
		payload := json.RawMessage(`{}`)
		if len(pos) > 1 {
			payload = json.RawMessage(pos[1])
		}
		check(call("POST", e+"/installs/"+extInstallID(pos[0])+"/invoke", map[string]any{"payload": payload}, &r))
		if on["wait"] {
			id := s(r["id"])
			for i := 0; i < 600 && (r["status"] == "queued"); i++ {
				time.Sleep(500 * time.Millisecond)
				check(call("GET", e+"/invocations/"+id, nil, &r))
			}
		}
		printJSON(r)
	case "invocations":
		need(pos, 1, "aeth ext invocations NS/NAME")
		check(call("GET", e+"/installs/"+extInstallID(pos[0])+"/invocations", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			c := ""
			if m["canary"] == true {
				c = "canary"
			}
			rows = append(rows, []string{short(m["id"]), s(m["version"]), c, s(m["trigger"]), s(m["status"]), s(m["duration_ms"]), s(m["created_at"])})
		}
		table([]string{"ID", "VERSION", "", "TRIGGER", "STATUS", "MS", "AT"}, rows)
	default:
		usageExt()
	}
}
