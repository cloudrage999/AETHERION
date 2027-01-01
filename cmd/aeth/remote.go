package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"

	"golang.org/x/crypto/ssh"
)

func usageRemote() {
	fmt.Fprintln(os.Stderr, `usage:
  aeth remote targets [--protocol ssh|rdp|vnc] [--tier T] [SEARCH]
  aeth remote request TARGET_NAME --reason TEXT [--minutes N] [--change CHANGE_ID]
  aeth remote requests [--pending] [--mine]
  aeth remote approve|deny REQUEST_ID [NOTE]
  aeth remote revoke-access REQUEST_ID REASON
  aeth remote open TARGET_NAME            print the gateway URL for an RDP/VNC/SSH gateway session
  aeth remote sessions [--active] [--mine]
  aeth remote revoke SESSION_ID REASON
  aeth remote ca                           print the SSH CA key and sshd configuration
  aeth ssh TARGET_NAME [--reason TEXT] [-- SSH_ARGS...]
      requests access if needed, creates a throwaway key, gets a certificate valid until the
      grant ends and runs ssh with it; the key is deleted when ssh exits`)
	os.Exit(2)
}

func remoteTarget(name string) map[string]any {
	var r map[string]any
	check(call("GET", org()+"/remote/targets?q="+url.QueryEscape(name), nil, &r))
	for _, it := range anyList(r["items"]) {
		if m := it.(map[string]any); s(m["name"]) == name {
			return m
		}
	}
	fmt.Fprintf(os.Stderr, "no target named %s\n", name)
	os.Exit(1)
	return nil
}

// activeGrant returns the caller's approved grant for a target, requesting one when reason
// is given and none exists.
func activeGrant(target map[string]any, reason string, minutes int) string {
	var r map[string]any
	check(call("GET", org()+"/remote/access-requests?mine=true&status=approved", nil, &r))
	for _, it := range anyList(r["items"]) {
		if m := it.(map[string]any); s(m["target_id"]) == s(target["id"]) {
			return s(m["id"])
		}
	}
	if reason == "" {
		fmt.Fprintln(os.Stderr, "no active access; pass --reason to request it")
		os.Exit(1)
	}
	body := map[string]any{"target_id": target["id"], "reason": reason}
	if minutes > 0 {
		body["minutes"] = minutes
	}
	check(call("POST", org()+"/remote/access-requests", body, &r))
	g := r["request"].(map[string]any)
	if s(g["status"]) != "approved" {
		fmt.Printf("access request %s is %s; run again once it is approved\n", s(g["id"]), s(g["status"]))
		os.Exit(4)
	}
	return s(g["id"])
}

func flagMap(args []string, bools ...string) (map[string]string, []string) {
	f, pos := map[string]string{}, []string{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i:]...)
			break
		}
		if len(a) > 2 && a[:2] == "--" {
			name := a[2:]
			isBool := false
			for _, b := range bools {
				isBool = isBool || b == name
			}
			if isBool {
				f[name] = "true"
				continue
			}
			if i+1 < len(args) {
				f[name] = args[i+1]
				i++
			}
			continue
		}
		pos = append(pos, a)
	}
	return f, pos
}

func cmdSSH(args []string) {
	f, pos := flagMap(args)
	if len(pos) == 0 {
		usageRemote()
	}
	t := remoteTarget(pos[0])
	if s(t["credential_mode"]) != "ssh_ca" {
		fmt.Fprintln(os.Stderr, "this target is reached through a gateway: use aeth remote open")
		os.Exit(1)
	}
	mins, _ := strconv.Atoi(f["minutes"])
	grant := activeGrant(t, f["reason"], mins)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	sp, err := ssh.NewPublicKey(pub)
	check(err)
	var r map[string]any
	check(call("POST", org()+"/remote/sessions", map[string]any{"grant_id": grant, "public_key": string(ssh.MarshalAuthorizedKey(sp))}, &r))
	dir, err := os.MkdirTemp("", "aeth-ssh-")
	check(err)
	defer os.RemoveAll(dir)
	blk, err := ssh.MarshalPrivateKey(priv, "aetherion session")
	check(err)
	keyFile, certFile := filepath.Join(dir, "id"), filepath.Join(dir, "id-cert.pub")
	check(os.WriteFile(keyFile, pem.EncodeToMemory(blk), 0o600))
	check(os.WriteFile(certFile, []byte(s(r["certificate"])+"\n"), 0o600))
	sess := r["session"].(map[string]any)
	fmt.Fprintf(os.Stderr, "session %s until %s\n", s(sess["id"]), s(sess["expires_at"]))
	sshArgs := []string{"-i", keyFile, "-o", "CertificateFile=" + certFile, "-o", "IdentitiesOnly=yes", "-p", s(t["port"]), s(t["username"]) + "@" + s(t["host"])}
	if len(pos) > 1 && pos[1] == "--" {
		sshArgs = append(sshArgs, pos[2:]...)
	}
	cmd := exec.Command("ssh", sshArgs...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	runErr := cmd.Run()
	_ = call("POST", org()+"/remote/sessions/"+s(sess["id"])+"/close", nil, nil)
	if runErr != nil {
		if ee, ok := runErr.(*exec.ExitError); ok {
			os.RemoveAll(dir)
			os.Exit(ee.ExitCode())
		}
		check(runErr)
	}
}

func cmdRemote(args []string) {
	if len(args) == 0 {
		usageRemote()
	}
	f, pos := flagMap(args[1:], "pending", "mine", "active")
	var r map[string]any
	switch args[0] {
	case "targets":
		q := url.Values{}
		for _, k := range []string{"protocol", "tier"} {
			if f[k] != "" {
				q.Set(k, f[k])
			}
		}
		if len(pos) > 0 {
			q.Set("q", pos[0])
		}
		check(call("GET", org()+"/remote/targets?"+q.Encode(), nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["name"]), s(m["protocol"]), s(m["host"]) + ":" + s(m["port"]), s(m["username"]), s(m["tier"]), s(m["credential_mode"]), s(m["require_approval"]), s(m["active_sessions"])})
		}
		table([]string{"NAME", "PROTO", "ADDRESS", "USER", "TIER", "CREDENTIAL", "APPROVAL", "ACTIVE"}, rows)
	case "request":
		if len(pos) != 1 || f["reason"] == "" {
			usageRemote()
		}
		body := map[string]any{"target_id": remoteTarget(pos[0])["id"], "reason": f["reason"], "change_id": f["change"]}
		if n, err := strconv.Atoi(f["minutes"]); err == nil {
			body["minutes"] = n
		}
		check(call("POST", org()+"/remote/access-requests", body, &r))
		g := r["request"].(map[string]any)
		fmt.Printf("request %s: %s\n", s(g["id"]), s(g["status"]))
	case "requests":
		q := url.Values{}
		if f["pending"] == "true" {
			q.Set("status", "pending")
		}
		if f["mine"] == "true" {
			q.Set("mine", "true")
		}
		check(call("GET", org()+"/remote/access-requests?"+q.Encode(), nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["id"]), s(m["target_name"]), s(m["requested_by"]), s(m["minutes"]), s(m["status"]), s(m["reason"]), s(m["expires_at"])})
		}
		table([]string{"ID", "TARGET", "BY", "MIN", "STATUS", "REASON", "EXPIRES"}, rows)
	case "approve", "deny":
		if len(pos) < 1 {
			usageRemote()
		}
		note := ""
		if len(pos) > 1 {
			note = pos[1]
		}
		check(call("POST", org()+"/remote/access-requests/"+pos[0]+"/"+args[0], map[string]any{"note": note}, &r))
		fmt.Printf("request %s: %s\n", pos[0], s(r["request"].(map[string]any)["status"]))
	case "revoke-access", "revoke":
		if len(pos) != 2 {
			usageRemote()
		}
		path := "/remote/access-requests/" + pos[0] + "/revoke"
		if args[0] == "revoke" {
			path = "/remote/sessions/" + pos[0] + "/revoke"
		}
		check(call("POST", org()+path, map[string]any{"reason": pos[1]}, &r))
		fmt.Println("revoked")
	case "open":
		if len(pos) != 1 {
			usageRemote()
		}
		t := remoteTarget(pos[0])
		mins, _ := strconv.Atoi(f["minutes"])
		check(call("POST", org()+"/remote/sessions", map[string]any{"grant_id": activeGrant(t, f["reason"], mins)}, &r))
		fmt.Println(s(r["url"]))
	case "sessions":
		q := url.Values{}
		if f["active"] == "true" {
			q.Set("status", "active")
		}
		if f["mine"] == "true" {
			q.Set("mine", "true")
		}
		check(call("GET", org()+"/remote/sessions?"+q.Encode(), nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["id"]), s(m["target_name"]), s(m["actor"]), s(m["mode"]), s(m["status"]), s(m["started_at"]), s(m["expires_at"]), s(m["recording"])})
		}
		table([]string{"ID", "TARGET", "USER", "MODE", "STATUS", "STARTED", "EXPIRES", "RECORDING"}, rows)
	case "ca":
		check(call("GET", org()+"/remote/ssh-ca", nil, &r))
		fmt.Print(s(r["sshd_config"]))
	default:
		usageRemote()
	}
}
