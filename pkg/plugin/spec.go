package plugin

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
)

// Spec is one operator-installed plugin: an absolute executable path and its arguments.
type Spec struct {
	Name string   `json:"name,omitempty"` // secret stores: the name used in plugin:<name>:<path> references
	Path string   `json:"path"`
	Args []string `json:"args,omitempty"`
}

// ParseSpecs reads a JSON list of plugins (AETHER_PROVIDER_PLUGINS, AETHER_SECRET_PLUGINS).
func ParseSpecs(s string) ([]Spec, error) {
	if s == "" {
		return nil, nil
	}
	var out []Spec
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		return nil, fmt.Errorf("plugin list must be a JSON array of {name, path, args}: %w", err)
	}
	for _, sp := range out {
		if !filepath.IsAbs(sp.Path) {
			return nil, fmt.Errorf("plugin path %q must be absolute", sp.Path)
		}
	}
	return out, nil
}

// LoadSecretStores starts the secret-store plugins and checks that each serves the service.
func LoadSecretStores(ctx context.Context, specs []Spec) (map[string]*SecretClient, error) {
	out := map[string]*SecretClient{}
	for _, sp := range specs {
		if sp.Name == "" || out[sp.Name] != nil {
			return nil, fmt.Errorf("secret-store plugin %s needs a unique name", sp.Path)
		}
		h := &Host{Path: sp.Path, Args: sp.Args}
		ok, err := h.Serves(ctx, SecretStoreService)
		if err != nil {
			return nil, err
		}
		if !ok {
			h.Close()
			return nil, fmt.Errorf("plugin %s does not serve %s", sp.Path, SecretStoreService)
		}
		out[sp.Name] = &SecretClient{Host: h}
	}
	return out, nil
}
