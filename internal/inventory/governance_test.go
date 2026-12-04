package inventory

import "testing"

func TestNormalizeClass(t *testing.T) {
	for in, want := range map[string]string{"sensitive": "confidential", "secret": "confidential", "public": "public", "": "internal", "weird": "internal", "RESTRICTED": "restricted"} {
		if got := NormalizeClass(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}

func TestDiff(t *testing.T) {
	d := Diff(map[string]any{"lifecycle_state": "active", "owner": "app", "version": "1.2"}, "missing",
		map[string]any{"version": "1.2"}, map[string]any{"owner": "app"})
	if len(d) != 1 || d[0].Key != "lifecycle_state" || d[0].Observed != "missing" {
		t.Fatalf("%+v", d)
	}
}

func TestValidateAttrs(t *testing.T) {
	if ok, p := ValidateAttrs("unknown.type", nil); ok || len(p) != 0 {
		t.Fatal("unknown types are reported as unknown, not as schema problems")
	}
	if len(Types()) < 10 {
		t.Fatal("registry too small")
	}
}
