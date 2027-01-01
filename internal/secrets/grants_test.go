package secrets

import (
	"context"
	"testing"
)

func TestGrantPatterns(t *testing.T) {
	for p, ok := range map[string]bool{"env:*": true, "env:AETHER_SECRET_ACME_*": true, "env:AETHER_SECRET_X": true, "vault:secret/acme/*": true,
		"vault:secret/acme/db#password": true, "plugin:files:acme/*": true,
		"*": false, "local:*": false, "env:": false, "env:PATH": false, "env:A*B*": false, "vault:secret/../x/*": false, "": false} {
		if ValidPattern(p) != ok {
			t.Errorf("ValidPattern(%q) = %v", p, !ok)
		}
	}
	for _, c := range []struct {
		pattern, ref string
		ok           bool
	}{{"env:AETHER_SECRET_ACME_*", "env:AETHER_SECRET_ACME_DB", true}, {"env:AETHER_SECRET_ACME_*", "env:AETHER_SECRET_BETA_DB", false},
		{"env:*", "vault:secret/a#b", false}, {"vault:secret/a#b", "vault:secret/a#c", false}, {"vault:secret/acme/*", "vault:secret/acme2/x#y", false}} {
		if matches(c.pattern, c.ref) != c.ok {
			t.Errorf("matches(%q,%q) = %v", c.pattern, c.ref, !c.ok)
		}
	}
}

// allowAll skips the grant check, for tests of the stores behind shared references.
func allowAll(context.Context, string, string) error { return nil }
