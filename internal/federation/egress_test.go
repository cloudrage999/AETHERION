package federation

import (
	"strings"
	"testing"

	"github.com/aetherion/aetherion/pkg/provider/netguard"
)

// An organization chooses these addresses; the control plane must not read its own cloud's
// metadata service for it.
func TestIdentityProviderCannotBeTheMetadataService(t *testing.T) {
	var out map[string]any
	if err := (&Provider{}).getJSON(t.Context(), "http://169.254.169.254/latest/meta-data/", &out); !netguard.IsRefused(err) {
		t.Errorf("discovery document: %v", err)
	}
}

func TestDirectoryCannotBeTheMetadataService(t *testing.T) {
	c := LDAPConfig{URL: "ldaps://169.254.169.254"}
	if _, err := c.dial(t.Context()); err == nil || !strings.Contains(err.Error(), "refused: metadata") {
		t.Errorf("directory: %v", err)
	}
}
