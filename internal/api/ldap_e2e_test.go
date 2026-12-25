package api_test

// End-to-end test of LDAP sign-in (CAP-TEN-010, CAP-INT-004) against a real OpenLDAP slapd that
// the test starts on a loopback port: service-account search, user bind, group-to-role mapping,
// just-in-time provisioning, role changes on the next sign-in, refusals and the failure throttle.

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const ldapBase = "dc=example,dc=test"

func startSlapd(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("AETHER_SLAPD_BIN")
	if bin == "" {
		bin = "/usr/sbin/slapd"
	}
	if _, err := os.Stat(bin); err != nil {
		t.Skip("SKIPPED: slapd not installed (apt install slapd ldap-utils)")
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "db"), 0o700)
	conf := fmt.Sprintf(`include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/inetorgperson.schema
include /etc/ldap/schema/nis.schema
modulepath /usr/lib/ldap
moduleload back_mdb
pidfile %[1]s/slapd.pid
database mdb
suffix "%[2]s"
rootdn "cn=admin,%[2]s"
rootpw admin-pw
directory %[1]s/db
access to attrs=userPassword by self auth by anonymous auth by * none
access to * by dn.exact="cn=reader,ou=system,%[2]s" read by * none
`, dir, ldapBase)
	_ = os.WriteFile(filepath.Join(dir, "slapd.conf"), []byte(conf), 0o600)
	if out, err := exec.Command(bin, "-f", filepath.Join(dir, "slapd.conf"), "-h", "ldap://"+addr+"/").CombinedOutput(); err != nil {
		// slapd reports start-up errors to syslog; check the configuration in the foreground for a reason.
		diag, _ := exec.Command(bin, "-T", "test", "-f", filepath.Join(dir, "slapd.conf"), "-d", "1").CombinedOutput()
		if len(diag) > 2000 {
			diag = diag[len(diag)-2000:]
		}
		t.Fatalf("slapd: %v %s\nconfiguration check: %s", err, out, diag)
	}
	t.Cleanup(func() {
		if pid, err := os.ReadFile(filepath.Join(dir, "slapd.pid")); err == nil {
			_ = exec.Command("kill", strings.TrimSpace(string(pid))).Run()
		}
	})
	entries := []string{
		"dn: " + ldapBase + "\nobjectClass: dcObject\nobjectClass: organization\no: Example\ndc: example",
		"dn: ou=people," + ldapBase + "\nobjectClass: organizationalUnit\nou: people",
		"dn: ou=groups," + ldapBase + "\nobjectClass: organizationalUnit\nou: groups",
		"dn: ou=system," + ldapBase + "\nobjectClass: organizationalUnit\nou: system",
		"dn: cn=reader,ou=system," + ldapBase + "\nobjectClass: organizationalRole\nobjectClass: simpleSecurityObject\ncn: reader\nuserPassword: reader-pw",
		person("alice", "Alice Ops"), person("bob", "Bob Dev"), person("carol", "Carol Nobody"), person("dave", "Dave Twin"), person("dave2", "Dave Twin"),
		"dn: cn=platform-ops,ou=groups," + ldapBase + "\nobjectClass: groupOfNames\ncn: platform-ops\nmember: uid=alice,ou=people," + ldapBase,
		"dn: cn=developers,ou=groups," + ldapBase + "\nobjectClass: groupOfNames\ncn: developers\nmember: uid=bob,ou=people," + ldapBase + "\nmember: uid=alice,ou=people," + ldapBase,
	}
	var ldif strings.Builder
	for _, e := range entries {
		ldif.WriteString(e + "\n\n")
	}
	_ = os.WriteFile(filepath.Join(dir, "data.ldif"), []byte(ldif.String()), 0o600)
	var err error
	for i := 0; i < 50; i++ {
		var out []byte
		out, err = exec.Command("ldapadd", "-x", "-H", "ldap://"+addr, "-D", "cn=admin,"+ldapBase, "-w", "admin-pw", "-f", filepath.Join(dir, "data.ldif")).CombinedOutput()
		if err == nil {
			break
		}
		if !strings.Contains(string(out), "Can't contact") {
			t.Fatalf("ldapadd: %v %s", err, out)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	return "ldap://" + addr
}

func person(uid, name string) string {
	mail := uid + "@example.test"
	if uid == "dave2" {
		mail = "dave@example.test"
	}
	return fmt.Sprintf("dn: uid=%s,ou=people,%s\nobjectClass: inetOrgPerson\nuid: %s\ncn: %s\nsn: %s\nmail: %s\nuserPassword: %s-pw", uid, ldapBase, uid, name, uid, mail, uid)
}

func TestLDAPLogin(t *testing.T) {
	url := startSlapd(t)
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	e.do("POST", o+"/secrets", tok, map[string]any{"name": "ldap-bind", "value": "reader-pw"}, 201)
	cfg := map[string]any{"url": url, "bind_dn": "cn=reader,ou=system," + ldapBase, "bind_password_ref": "local:ldap-bind",
		"user_base_dn": "ou=people," + ldapBase, "user_filter": "(&(objectClass=inetOrgPerson)(|(uid={login})(mail={login})))",
		"group_base_dn": "ou=groups," + ldapBase, "group_roles": map[string]any{"platform-ops": "operator", "developers": "developer"}}

	// Plain LDAP to a non-loopback host, owner via directory and bad filters are refused.
	bad := func(k string, v any) map[string]any {
		m := map[string]any{}
		for a, b := range cfg {
			m[a] = b
		}
		m[k] = v
		return m
	}
	e.do("PUT", o+"/ldap", tok, bad("url", "ldap://ldap.example.com"), 400)
	e.do("PUT", o+"/ldap", tok, bad("group_roles", map[string]any{"developers": "owner"}), 400)
	e.do("PUT", o+"/ldap", tok, bad("user_filter", "(uid=x"), 400)
	e.do("PUT", o+"/ldap", tok, bad("user_filter", "(uid=fixed)"), 400)
	e.do("PUT", o+"/ldap", tok, cfg, 200)

	// The admin test shows groups and the mapped role without a password.
	tu := e.do("POST", o+"/ldap/test", tok, map[string]any{"login": "alice"}, 200)["user"].(map[string]any)
	if tu["role"] != "operator" || !strings.Contains(toJSON(tu["groups"]), "developers") {
		t.Fatalf("test lookup: %v", tu)
	}

	login := func(user, pw string, want int) map[string]any {
		return e.do("POST", "/api/v1/auth/ldap/acme/login", "", map[string]any{"username": user, "password": pw}, want)
	}
	// Most privileged mapped group wins; the user is provisioned just in time.
	a := login("alice", "alice-pw", 200)
	atok := a["token"].(string)
	org := e.do("GET", o, atok, nil, 200)
	if org["org"].(map[string]any)["role"] != "operator" {
		t.Fatalf("alice role: %v", org["org"])
	}
	// Login by mail works too.
	login("bob@example.test", "bob-pw", 200)
	login("bob", "wrong", 401)
	login("bob", "", 401) // an empty password never reaches the directory (no anonymous bind)
	login("nobody", "x", 401)
	login("carol", "carol-pw", 403)            // no mapped group, no default role
	login("dave@example.test", "dave-pw", 401) // ambiguous entry
	login("bob)(uid=*", "bob-pw", 401)         // filter injection is escaped

	// The directory decides the role on every sign-in.
	cfg["group_roles"] = map[string]any{"developers": "developer"}
	e.do("PUT", o+"/ldap", tok, cfg, 200)
	atok = login("alice", "alice-pw", 200)["token"].(string)
	if r := e.do("GET", o, atok, nil, 200)["org"].(map[string]any)["role"]; r != "developer" {
		t.Fatalf("alice should now be developer: %v", r)
	}

	// Repeated failures lock the login for a while.
	for i := 0; i < 4; i++ { // one failure above, four here: the fifth locks the login
		login("bob", "wrong", 401)
	}
	login("bob", "bob-pw", 429)

	if lastAuditSeqAction(e, tok, "auth.ldap_login") == 0 {
		t.Fatal("LDAP sign-ins must be audited")
	}
	audit := toJSON(e.do("GET", o+"/audit?limit=200", tok, nil, 200))
	if strings.Contains(audit, "bob-pw") || strings.Contains(audit, "reader-pw") {
		t.Fatal("a password reached the audit log")
	}
}

// TestDirectoryMigration moves access from a real OpenLDAP directory into the organization in
// one step (CAP-MIG-028): a dry run that writes nothing, pre-provisioned members with roles
// from their groups, re-roled members, ambiguous and unmapped entries reported, owners never
// demoted, and members the directory does not list removed only on request.
func TestDirectoryMigration(t *testing.T) {
	url := startSlapd(t)
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	e.do("POST", o+"/secrets", tok, map[string]any{"name": "ldap-bind", "value": "reader-pw"}, 201)
	e.do("PUT", o+"/ldap", tok, map[string]any{"url": url, "bind_dn": "cn=reader,ou=system," + ldapBase, "bind_password_ref": "local:ldap-bind",
		"user_base_dn": "ou=people," + ldapBase, "user_filter": "(&(objectClass=inetOrgPerson)(|(uid={login})(mail={login})))",
		"group_base_dn": "ou=groups," + ldapBase, "group_roles": map[string]any{"platform-ops": "operator", "developers": "developer"}}, 200)
	e.do("POST", o+"/members", tok, map[string]any{"email": "bob@example.test", "display_name": "Bob", "role": "viewer", "password": "long-enough-password"}, 201)
	e.do("POST", o+"/members", tok, map[string]any{"email": "zed@example.test", "display_name": "Zed", "role": "developer", "password": "long-enough-password"}, 201)
	zed := e.login("zed@example.test", "long-enough-password")
	e.do("POST", o+"/ldap/migrate", zed, map[string]any{}, 403)

	actions := func(r map[string]any) map[string]string {
		out := map[string]string{}
		for _, x := range r["entries"].([]any) {
			k := m(x)["email"].(string)
			if k == "" {
				k = m(x)["dn"].(string)
			}
			out[k] = m(x)["action"].(string)
		}
		return out
	}
	role := func(email string) string {
		for _, x := range e.do("GET", o+"/members", tok, nil, 200)["items"].([]any) {
			if m(x)["email"] == email {
				return m(x)["role"].(string)
			}
		}
		return ""
	}
	plan := e.do("POST", o+"/ldap/migrate", tok, map[string]any{"remove_unmatched": true}, 200) // dry run by default
	a := actions(plan)
	if plan["dry_run"] != true || a["alice@example.test"] != "create" || a["bob@example.test"] != "update_role" || a["carol@example.test"] != "no_access" ||
		a["dave@example.test"] != "ambiguous" || a["zed@example.test"] != "removed" || a[adminEmail] != "not_in_directory" {
		t.Fatalf("plan: %v", a)
	}
	if role("bob@example.test") != "viewer" || role("alice@example.test") != "" || role("zed@example.test") != "developer" {
		t.Fatal("the dry run wrote")
	}

	done := e.do("POST", o+"/ldap/migrate", tok, map[string]any{"dry_run": false, "remove_unmatched": true}, 200)
	if c := m(done["counts"]); c["create"] != float64(1) || c["update_role"] != float64(1) || c["removed"] != float64(1) {
		t.Fatalf("applied: %v", c)
	}
	if role("alice@example.test") != "operator" || role("bob@example.test") != "developer" || role("zed@example.test") != "" || role(adminEmail) != "owner" {
		t.Fatalf("roles after migration: alice %s bob %s zed %s admin %s", role("alice@example.test"), role("bob@example.test"), role("zed@example.test"), role(adminEmail))
	}
	// Pre-provisioned people sign in through the directory with the access they were given.
	at := e.do("POST", "/api/v1/auth/ldap/acme/login", "", map[string]any{"username": "alice", "password": "alice-pw"}, 200)["token"].(string)
	if r := m(e.do("GET", o, at, nil, 200)["org"])["role"]; r != "operator" {
		t.Fatalf("alice: %v", r)
	}
	// Running again changes nothing.
	again := actions(e.do("POST", o+"/ldap/migrate", tok, map[string]any{"dry_run": false}, 200))
	if again["alice@example.test"] != "unchanged" || again["bob@example.test"] != "unchanged" {
		t.Fatalf("second run: %v", again)
	}
	if lastAuditSeqAction(e, tok, "identity.directory_migrated") == 0 || lastAuditSeqAction(e, tok, "identity.directory_removed") == 0 {
		t.Fatal("migration not audited")
	}
}
