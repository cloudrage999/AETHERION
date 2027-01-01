// Package assess reads the source of the tests that a capability names as evidence and works out
// what they exercise: logic alone, the running platform, a stand-in, or a real outside system.
// It runs at build time (catalogctl); the result is catalog/verification.json.
//
// It is a reading of the source, not a record of a run. A test that needs a real system skips
// where that system is absent, so "real" means such a test exists, not that it ran in every build.
package assess

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/aetherion/aetherion/internal/catalog"
)

// systems maps the variable that points a test at an outside system to that system's name.
var systems = map[string]string{
	"ALERTMANAGER": "Alertmanager", "ANSIBLE": "Ansible", "CHAOSMESH": "Chaos Mesh", "CLICKHOUSE": "ClickHouse",
	"CROSSPLANE": "Crossplane", "DOCKER": "Docker", "FIREWALL": "nftables host", "FORGEJO": "Forgejo", "GITEA": "Gitea",
	"GRAFANA": "Grafana", "GRAFANA2": "Grafana", "HAPROXY": "HAProxy", "HARBOR": "Harbor", "JAEGER": "Jaeger",
	"JENKINS": "Jenkins", "K8S": "Kubernetes", "KAFKA": "Kafka", "LIBVIRT": "libvirt", "LITMUS": "Litmus", "LOKI": "Loki",
	"MESHCENTRAL": "MeshCentral", "MINIO": "MinIO", "MLFLOW": "MLflow", "MONGO": "MongoDB", "MSSQL": "SQL Server",
	"MYSQL": "MySQL", "NAGIOS": "Nagios", "NATS": "NATS", "NFS": "NFS", "OPENFGA": "OpenFGA", "ORACLE": "Oracle Database",
	"OTLP": "OpenTelemetry collector", "PDNS": "PowerDNS", "PG17": "PostgreSQL", "PGBACKREST": "pgBackRest", "PGL": "PostgreSQL",
	"PGREPL": "PostgreSQL", "PGVECTOR": "pgvector", "PROMETHEUS": "Prometheus", "PULSAR": "Pulsar", "RABBITMQ": "RabbitMQ",
	"REDPANDA": "Redpanda", "REGISTRY": "OCI registry", "REGISTRY2": "OCI registry", "S3": "S3 server", "SMB": "SMB", "SSH": "SSH host",
	"TARGET": "PostgreSQL", "TEKTON": "Tekton", "TEMPO": "Tempo", "TEMPORAL": "Temporal", "TOFU": "OpenTofu",
	"TRANSIT": "OpenBao", "VALKEY": "Valkey", "VELERO": "Velero", "WEBDAV": "WebDAV", "WOODPECKER": "Woodpecker", "ZABBIX": "Zabbix",
}

// standIns are targets that imitate the system: a test against one proves no more than a simulation.
var standIns = map[string]bool{"IPMI": true, "REDFISH": true, "LOCALSTACK": true}

// neutral variables tune a test and say nothing about what it runs against.
var neutral = map[string]bool{"DATABASE": true, "KEEP": true, "LOG": true, "SCALE": true, "PROVIDER": true, "SECRET": true, "PACKER": true,
	"ANALYTICS": true, "CHAOS": true, "CHART": true, "CODE": true, "DEVCONTAINER": true, "DOCS": true, "HTTPD": true,
	"PERF": true, "THEIA": true, "TOOLCHAIN": true, "WS": true}

// tools are real programs that a test starts itself.
var tools = map[string]string{"docker": "Docker", "git": "Git", "ldapadd": "OpenLDAP", "pg_dump": "PostgreSQL"}

var (
	envRe    = regexp.MustCompile(`^AETHER_TEST_([A-Z0-9]+)`)
	database = regexp.MustCompile(`(?i)postgres|database|\bsql\b|schema|replication|\bquer|\bdata\b|masking`)
	// fakes are ways to stand in for an outside system inside a test.
	fakes = regexp.MustCompile(`^(httptest\.New(TLS|Unstarted)?Server|(fake|stub|mock)[A-Z]\w*|simulator\.\w+)$`)
)

type fn struct {
	file  string
	calls []string // functions of the same package, and pkg.Name selectors
	env   []string
	tools []string
	sim   bool // names the simulated provider
	faked bool // starts a stand-in server
	boots bool // starts the platform itself, whose own test server is not a stand-in
}

type pkg map[string]*fn

// Reader gives the assessor the repository's files.
type Reader struct {
	Files func(dir string) ([]string, error) // names of the files in a directory
	Read  func(path string) ([]byte, error)
}

// Catalog works out the verification of every capability that has started.
func Catalog(c *catalog.Catalog, r Reader) (map[string]catalog.Verification, error) {
	pkgs := map[string]pkg{}
	load := func(dir string) (pkg, error) {
		if p, ok := pkgs[dir]; ok {
			return p, nil
		}
		p, err := parse(dir, r)
		pkgs[dir] = p
		return p, err
	}
	out := map[string]catalog.Verification{}
	for _, cp := range c.All() {
		v := catalog.Verification{Level: catalog.VerifiedNone}
		seen := map[string]bool{}
		for _, ref := range cp.Evidence {
			file, test, ok := strings.Cut(ref, "#")
			if strings.HasPrefix(file, "web/") {
				level, err := browser(file, r)
				if err != nil {
					return nil, err
				}
				if rank(level) > rank(v.Level) {
					v.Level = level
				}
				continue
			}
			if !strings.HasSuffix(file, "_test.go") {
				continue
			}
			p, err := load(path.Dir(file))
			if err != nil {
				return nil, err
			}
			level, sys := p.test(test)
			if !ok {
				level, sys = p.weakest(path.Base(file))
			}
			if rank(level) > rank(v.Level) {
				v.Level = level
			}
			for _, s := range sys {
				if !seen[s] {
					seen[s] = true
					v.Systems = append(v.Systems, s)
				}
			}
		}
		sort.Strings(v.Systems)
		// Many end-to-end tests use a PostgreSQL target as the thing they change. For a
		// capability about another product that says nothing about the product itself.
		if cp.External() && len(v.Systems) == 1 && v.Systems[0] == "PostgreSQL" && !database.MatchString(cp.Title+" "+strings.Join(cp.Providers, " ")) {
			v = catalog.Verification{Level: catalog.VerifiedSimulated}
		}
		if cp.Status == "planned" || cp.Status == "deprecated" || cp.Status == "not_applicable" {
			continue
		}
		out[cp.ID] = v
	}
	return out, nil
}

// browser classifies the console's own tests: a Playwright spec drives the running platform, a
// vitest file checks logic alone.
func browser(file string, r Reader) (string, error) {
	switch {
	case strings.HasSuffix(file, ".spec.ts"):
		src, err := r.Read(file)
		if err != nil {
			return "", err
		}
		if strings.Contains(strings.ToLower(string(src)), "simulated") {
			return catalog.VerifiedSimulated, nil
		}
		return catalog.VerifiedPlatform, nil
	case strings.HasSuffix(file, ".test.ts"), strings.HasSuffix(file, ".test.tsx"):
		return catalog.VerifiedUnit, nil
	}
	return catalog.VerifiedNone, nil
}

// weakest is the level of a whole test file: the reference does not say which test shows the
// capability, so only what every test of the file reaches counts.
func (p pkg) weakest(file string) (string, []string) {
	level, sys := catalog.VerifiedNone, []string(nil)
	first := true
	for n, f := range p {
		if f.file != file || !strings.HasPrefix(n, "Test") || n == "TestMain" {
			continue
		}
		l, s := p.test(n)
		if first || rank(l) < rank(level) {
			level, sys, first = l, nil, false
		}
		if l == level && l == catalog.VerifiedReal {
			sys = append(sys, s...)
		}
	}
	return level, sys
}

func rank(level string) int {
	for i, l := range catalog.VerificationLevels {
		if l == level {
			return i
		}
	}
	return -1
}

func parse(dir string, r Reader) (pkg, error) {
	names, err := r.Files(dir)
	if err != nil {
		return nil, err
	}
	p := pkg{}
	for _, n := range names {
		if !strings.HasSuffix(n, "_test.go") {
			continue
		}
		src, err := r.Read(path.Join(dir, n))
		if err != nil {
			return nil, err
		}
		f, err := parser.ParseFile(token.NewFileSet(), n, src, 0)
		if err != nil {
			return nil, err
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			name := fd.Name.Name
			if fd.Recv != nil {
				name = "." + name
			}
			p[name] = scan(fd.Body, p[name])
			p[name].file = n
		}
	}
	return p, nil
}

// scan collects what a function touches. Methods that share a name are merged, which can only
// happen for helpers.
func scan(body ast.Node, into *fn) *fn {
	if into == nil {
		into = &fn{}
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BasicLit:
			if x.Kind != token.STRING {
				return true
			}
			s, err := strconv.Unquote(x.Value)
			if err != nil {
				return true
			}
			if s == "simulated" {
				into.sim = true
			}
			if m := envRe.FindStringSubmatch(s); m != nil {
				into.env = append(into.env, m[1])
			}
		case *ast.CallExpr:
			name := callee(x.Fun)
			into.calls = append(into.calls, name)
			into.boots = into.boots || name == "dbtest.Fresh"
			if fakes.MatchString(name) {
				into.faked = true
			}
			if strings.HasPrefix(name, "exec.") {
				for _, a := range x.Args {
					if l, ok := a.(*ast.BasicLit); ok && l.Kind == token.STRING {
						s, _ := strconv.Unquote(l.Value)
						if t := tools[s]; t != "" {
							into.tools = append(into.tools, t)
						}
						break
					}
				}
			}
		}
		return true
	})
	return into
}

func callee(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		if id, ok := x.X.(*ast.Ident); ok && id.Obj == nil {
			return id.Name + "." + x.Sel.Name
		}
		return "." + x.Sel.Name
	}
	return ""
}

// test follows a test through the helpers of its package.
func (p pkg) test(name string) (string, []string) {
	if p[name] == nil {
		return catalog.VerifiedNone, nil
	}
	platform, sim := false, false
	sys := map[string]bool{}
	seen := map[string]bool{}
	var walk func(string)
	walk = func(n string) {
		if seen[n] {
			return
		}
		seen[n] = true
		if n == "dbtest.Fresh" {
			platform = true
		}
		f := p[n]
		if f == nil {
			// a method of a value: x.name
			if _, m, ok := strings.Cut(n, "."); ok && p["."+m] != nil && n != "."+m {
				walk("." + m)
			}
			return
		}
		sim = sim || f.sim || f.faked && !f.boots
		for _, e := range f.env {
			switch {
			case standIns[e]:
				sim = true
			case systems[e] != "":
				sys[systems[e]] = true
			case e == "DATABASE":
				platform = true
			}
		}
		for _, t := range f.tools {
			sys[t] = true
		}
		for _, c := range f.calls {
			walk(c)
		}
	}
	walk(name)
	var list []string
	for s := range sys {
		list = append(list, s)
	}
	sort.Strings(list)
	switch {
	case len(list) > 0:
		return catalog.VerifiedReal, list
	case sim:
		return catalog.VerifiedSimulated, nil
	case platform:
		return catalog.VerifiedPlatform, nil
	}
	return catalog.VerifiedUnit, nil
}
