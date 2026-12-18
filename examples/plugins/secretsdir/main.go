// Command secretsdir is an example secret-store plugin (CAP-SEC-015). It fronts a directory of
// secret files (as mounted by a Kubernetes secret, systemd credentials or a password manager's
// export): the reference plugin:<name>:<path> resolves to the content of <root>/<path>.
//
//	go build -o /opt/aetherion/plugins/secretsdir ./examples/plugins/secretsdir
//	AETHER_SECRET_PLUGINS='[{"name":"files","path":"/opt/aetherion/plugins/secretsdir","args":["-root","/run/secrets"]}]'
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/aetherion/aetherion/pkg/plugin"
	"github.com/aetherion/aetherion/pkg/provider"
)

type store struct{ root string }

func (s store) Resolve(ctx context.Context, p string) (string, error) {
	clean, err := provider.CleanFilePath(p)
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(filepath.Join(s.root, clean))
	if errors.Is(err, os.ErrNotExist) {
		return "", provider.WithCode(provider.Permanent("no secret at "+clean, nil), provider.CodeNotFound)
	}
	if err != nil {
		return "", provider.Transient("read secret", err)
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

func main() {
	root := flag.String("root", "", "directory of secret files")
	flag.Parse()
	if *root == "" || !filepath.IsAbs(*root) {
		fmt.Fprintln(os.Stderr, "-root must be an absolute directory")
		os.Exit(2)
	}
	if err := plugin.Serve(plugin.Plugins{SecretStore: store{root: *root}}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
