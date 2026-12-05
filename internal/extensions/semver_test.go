package extensions

import (
	"strings"
	"testing"
)

func mustV(t *testing.T, s string) Version {
	v, err := ParseVersion(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestConstraints(t *testing.T) {
	cases := []struct {
		c   string
		yes []string
		no  []string
	}{
		{"^1.2.3", []string{"1.2.3", "1.9.0"}, []string{"2.0.0", "1.2.2", "1.3.0-beta"}},
		{"^0.2.3", []string{"0.2.3", "0.2.9"}, []string{"0.3.0"}},
		{"^0.0.3", []string{"0.0.3"}, []string{"0.0.4"}},
		{"~1.2.3", []string{"1.2.3", "1.2.9"}, []string{"1.3.0"}},
		{"~1", []string{"1.0.0", "1.9.9"}, []string{"2.0.0"}},
		{">=1.0.0 <2", []string{"1.0.0", "1.99.0"}, []string{"2.0.0", "0.9.0"}},
		{"1.x", []string{"1.0.0", "1.5.2"}, []string{"2.0.0"}},
		{"*", []string{"0.0.1", "9.9.9"}, []string{"1.0.0-rc.1"}},
		{"1.2.3", []string{"1.2.3"}, []string{"1.2.4"}},
		{"^1.0.0-rc.1", []string{"1.0.0-rc.2", "1.0.0", "1.1.0"}, []string{"1.1.0-rc.1"}},
		{"<1.0.0 || >=3", []string{"0.5.0", "3.1.0"}, []string{"2.0.0"}},
		{">1.2", []string{"1.3.0"}, []string{"1.2.9"}},
	}
	for _, c := range cases {
		k, err := ParseConstraint(c.c)
		if err != nil {
			t.Fatal(err)
		}
		for _, y := range c.yes {
			if !k.Allows(mustV(t, y)) {
				t.Errorf("%s should allow %s", c.c, y)
			}
		}
		for _, n := range c.no {
			if k.Allows(mustV(t, n)) {
				t.Errorf("%s should not allow %s", c.c, n)
			}
		}
	}
	if Compare(mustV(t, "1.0.0-alpha"), mustV(t, "1.0.0-alpha.1")) >= 0 || Compare(mustV(t, "1.0.0-beta.2"), mustV(t, "1.0.0-beta.11")) >= 0 {
		t.Fatal("prerelease ordering")
	}
	for _, bad := range []string{"1.2", "01.2.3", "1.2.3-", "a.b.c"} {
		if _, err := ParseVersion(bad); err == nil {
			t.Errorf("%q should not parse", bad)
		}
	}
}

func TestResolve(t *testing.T) {
	cand := func(v string, deps map[string]string) Candidate {
		return Candidate{Version: mustV(t, v), Digest: "sha256:" + v, Deps: deps}
	}
	cat := map[string][]Candidate{
		"acme/app": {cand("1.0.0", map[string]string{"acme/fmt": "^1.0", "acme/log": "^2.0"}), cand("1.1.0", map[string]string{"acme/fmt": "^2.0", "acme/log": "^2.0"})},
		"acme/fmt": {cand("1.4.0", nil), cand("2.0.0", map[string]string{"acme/log": "~2.1"})},
		"acme/log": {cand("2.0.5", nil), cand("2.1.3", nil), cand("2.2.0", nil)},
	}
	lock, err := Resolve("acme/app", "*", cat, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, l := range lock {
		got = append(got, l.Name+"@"+l.Version)
	}
	if strings.Join(got, ",") != "acme/app@1.1.0,acme/fmt@2.0.0,acme/log@2.1.3" {
		t.Fatalf("resolution: %v", got)
	}
	// Pinning log at 2.2.0 forces backtracking to app 1.0.0 (fmt 2 needs log ~2.1).
	lock, err = Resolve("acme/app", "*", cat, map[string]Version{"acme/log": mustV(t, "2.2.0")})
	if err != nil {
		t.Fatal(err)
	}
	got = got[:0]
	for _, l := range lock {
		got = append(got, l.Name+"@"+l.Version)
	}
	if strings.Join(got, ",") != "acme/app@1.0.0,acme/fmt@1.4.0,acme/log@2.2.0" {
		t.Fatalf("backtracking: %v", got)
	}
	if _, err := Resolve("acme/app", "*", cat, map[string]Version{"acme/log": mustV(t, "2.0.5"), "acme/fmt": mustV(t, "2.0.0")}); err == nil {
		t.Fatal("unsatisfiable pins resolved")
	}
	if _, err := Resolve("acme/missing", "*", cat, nil); err == nil || !strings.Contains(err.Error(), "not available") {
		t.Fatalf("missing package: %v", err)
	}
}
