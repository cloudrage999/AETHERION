// Package providers is the provider registry. The control plane reads capability
// declarations from it; only the execution plane invokes Discover/Plan/Apply/Verify.
package providers

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"sync"

	"github.com/aetherion/aetherion/pkg/plugin"
	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/providers/alertmanager"
	"github.com/aetherion/aetherion/providers/ansible"
	"github.com/aetherion/aetherion/providers/aws"
	"github.com/aetherion/aetherion/providers/azure"
	"github.com/aetherion/aetherion/providers/chaosmesh"
	"github.com/aetherion/aetherion/providers/clickhouse"
	"github.com/aetherion/aetherion/providers/crossplane"
	"github.com/aetherion/aetherion/providers/dnsxfr"
	"github.com/aetherion/aetherion/providers/docker"
	"github.com/aetherion/aetherion/providers/forgejo"
	"github.com/aetherion/aetherion/providers/gcp"
	"github.com/aetherion/aetherion/providers/git"
	"github.com/aetherion/aetherion/providers/grafana"
	"github.com/aetherion/aetherion/providers/haproxy"
	"github.com/aetherion/aetherion/providers/harbor"
	"github.com/aetherion/aetherion/providers/helm"
	"github.com/aetherion/aetherion/providers/ipmi"
	"github.com/aetherion/aetherion/providers/jaeger"
	"github.com/aetherion/aetherion/providers/jenkins"
	"github.com/aetherion/aetherion/providers/k6"
	"github.com/aetherion/aetherion/providers/kafka"
	"github.com/aetherion/aetherion/providers/kubernetes"
	"github.com/aetherion/aetherion/providers/libvirt"
	"github.com/aetherion/aetherion/providers/litmus"
	"github.com/aetherion/aetherion/providers/loki"
	"github.com/aetherion/aetherion/providers/meshcentral"
	"github.com/aetherion/aetherion/providers/minio"
	"github.com/aetherion/aetherion/providers/mlflow"
	"github.com/aetherion/aetherion/providers/mongodb"
	"github.com/aetherion/aetherion/providers/mssql"
	"github.com/aetherion/aetherion/providers/mysql"
	"github.com/aetherion/aetherion/providers/nagios"
	"github.com/aetherion/aetherion/providers/nfs"
	"github.com/aetherion/aetherion/providers/nftables"
	"github.com/aetherion/aetherion/providers/ociregistry"
	"github.com/aetherion/aetherion/providers/openfga"
	"github.com/aetherion/aetherion/providers/openstack"
	"github.com/aetherion/aetherion/providers/opentofu"
	"github.com/aetherion/aetherion/providers/oracle"
	"github.com/aetherion/aetherion/providers/packer"
	"github.com/aetherion/aetherion/providers/pgbackrest"
	"github.com/aetherion/aetherion/providers/pkgsource"
	"github.com/aetherion/aetherion/providers/postgres"
	"github.com/aetherion/aetherion/providers/powerdns"
	"github.com/aetherion/aetherion/providers/prometheus"
	"github.com/aetherion/aetherion/providers/proxmox"
	"github.com/aetherion/aetherion/providers/pulsar"
	"github.com/aetherion/aetherion/providers/rabbitmq"
	"github.com/aetherion/aetherion/providers/redfish"
	"github.com/aetherion/aetherion/providers/redis"
	"github.com/aetherion/aetherion/providers/restic"
	"github.com/aetherion/aetherion/providers/s3"
	"github.com/aetherion/aetherion/providers/sftp"
	"github.com/aetherion/aetherion/providers/simulated"
	"github.com/aetherion/aetherion/providers/smb"
	sshprov "github.com/aetherion/aetherion/providers/ssh"
	"github.com/aetherion/aetherion/providers/tekton"
	"github.com/aetherion/aetherion/providers/tempo"
	"github.com/aetherion/aetherion/providers/vaultpki"
	"github.com/aetherion/aetherion/providers/velero"
	"github.com/aetherion/aetherion/providers/vsphere"
	"github.com/aetherion/aetherion/providers/webdav"
	"github.com/aetherion/aetherion/providers/woodpecker"
	"github.com/aetherion/aetherion/providers/zabbix"
)

// Registry holds provider implementations by name.
type Registry struct {
	mu sync.RWMutex
	m  map[string]provider.Provider
}

// Empty returns a registry without providers.
func Empty() *Registry { return &Registry{m: map[string]provider.Provider{}} }

// Default returns a registry with the first-party providers.
func Default() *Registry {
	r := Empty()
	r.Register(ansible.New())
	r.Register(powerdns.New())
	r.Register(dnsxfr.New())
	r.Register(nftables.New())
	r.Register(pgbackrest.New())
	r.Register(clickhouse.New())
	r.Register(haproxy.New())
	r.Register(helm.New())
	r.Register(jenkins.New())
	r.Register(kafka.New())
	r.Register(k6.New())
	r.Register(kubernetes.New())
	r.Register(mongodb.New())
	r.Register(mysql.New())
	r.Register(alertmanager.New())
	r.Register(docker.New())
	r.Register(grafana.New())
	r.Register(jaeger.New())
	r.Register(loki.New())
	r.Register(mssql.New())
	r.Register(oracle.New())
	r.Register(libvirt.New())
	r.Register(nfs.New())
	r.Register(pkgsource.New())
	r.Register(harbor.New())
	r.Register(meshcentral.New())
	r.Register(minio.New())
	r.Register(forgejo.New())
	r.Register(proxmox.New())
	r.Register(vsphere.New())
	r.Register(openstack.New())
	r.Register(aws.New())
	r.Register(azure.New())
	r.Register(gcp.New())
	r.Register(velero.New())
	r.Register(crossplane.New())
	r.Register(tekton.New())
	r.Register(chaosmesh.New())
	r.Register(litmus.New())
	r.Register(mlflow.New())
	r.Register(woodpecker.New())
	r.Register(ociregistry.New())
	r.Register(rabbitmq.New())
	r.Register(redis.New())
	r.Register(restic.New())
	r.Register(s3.New())
	r.Register(redfish.New())
	r.Register(ipmi.New())
	r.Register(openfga.New())
	r.Register(zabbix.New())
	r.Register(nagios.New())
	r.Register(vaultpki.New())
	r.Register(webdav.New())
	r.Register(smb.New())
	r.Register(sftp.New())
	r.Register(tempo.New())
	r.Register(opentofu.New())
	r.Register(packer.New())
	r.Register(postgres.New())
	r.Register(prometheus.New())
	r.Register(git.New())
	r.Register(pulsar.New())
	r.Register(simulated.New())
	r.Register(sshprov.New())
	return r
}

// Register adds a first-party provider; an incompatible contract version is a build error,
// so it panics (CAP-PRV-010).
func (r *Registry) Register(p provider.Provider) {
	if err := r.Add(p); err != nil {
		panic(err)
	}
}

// Add adds a provider after checking its contract version and that its name is free.
func (r *Registry) Add(p provider.Provider) error {
	c := p.Describe()
	if c.Name == "" {
		return fmt.Errorf("provider has no name")
	}
	if err := provider.Compatible(c.ContractVersion); err != nil {
		return fmt.Errorf("provider %s: %w", c.Name, err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.m[c.Name]; dup {
		return fmt.Errorf("provider %s is already registered", c.Name)
	}
	r.m[c.Name] = p
	return nil
}

// LoadPlugins starts operator-installed provider plugins (CAP-PRV-005) and adds them. A plugin
// cannot replace a built-in provider or another plugin.
func (r *Registry) LoadPlugins(ctx context.Context, specs []plugin.Spec) ([]*plugin.Provider, error) {
	var out []*plugin.Provider
	for _, sp := range specs {
		p, err := plugin.Load(ctx, sp.Path, sp.Args...)
		if err != nil {
			return out, fmt.Errorf("provider plugin %s: %w", sp.Path, err)
		}
		if err := r.Add(p); err != nil {
			p.Host.Close()
			return out, fmt.Errorf("provider plugin %s: %w", sp.Path, err)
		}
		out = append(out, p)
	}
	return out, nil
}

// Get returns a provider by name.
func (r *Registry) Get(name string) (provider.Provider, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.m[name]
	return p, ok
}

// Describe returns one provider's capabilities.
func (r *Registry) Describe(name string) (provider.Capabilities, bool) {
	p, ok := r.Get(name)
	if !ok {
		return provider.Capabilities{}, false
	}
	return complete(p.Describe()), true
}

// All returns every capability declaration sorted by name.
func (r *Registry) All() []provider.Capabilities {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]provider.Capabilities, 0, len(r.m))
	for _, p := range r.m {
		out = append(out, complete(p.Describe()))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// complete turns the lists a provider left out into empty ones, so that clients never meet null
// where the API promises a list.
func complete(c provider.Capabilities) provider.Capabilities {
	c.TestedVersions, c.Limitations, c.CatalogIDs = list(c.TestedVersions), list(c.Limitations), list(c.CatalogIDs)
	c.Config, c.Operations = list(c.Config), list(slices.Clone(c.Operations))
	for i := range c.Operations {
		c.Operations[i].Params = list(c.Operations[i].Params)
	}
	return c
}

func list[T any](v []T) []T {
	if v == nil {
		return []T{}
	}
	return v
}
