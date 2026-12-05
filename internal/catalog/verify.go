package catalog

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"sort"
	"strings"
)

// Verification levels, weakest first. They say what the evidence tests actually exercise, so a
// capability's maturity claim can be checked mechanically instead of trusted.
const (
	VerifyNone       = ""            // no test evidence
	VerifyUnit       = "unit"        // tests of the logic alone, no running platform
	VerifySimulated  = "simulated"   // the capability manages an external system, but tests use simulated providers or fakes
	VerifyPlatform   = "platform"    // internal capability, tested end to end: HTTP API, PostgreSQL system of record, real worker
	VerifyRealTarget = "real_target" // tested end to end against a real instance of the external system it manages
)

var verifyRank = map[string]int{VerifyNone: 0, VerifyUnit: 1, VerifySimulated: 2, VerifyPlatform: 3, VerifyRealTarget: 4}

// ValidVerification reports whether v is a known level.
func ValidVerification(v string) bool { _, ok := verifyRank[v]; return ok && v != "" }

// Level is the public maturity label derived from status and verification.
func Level(c Capability) string {
	switch c.Status {
	case "planned", "deprecated", "not_applicable":
		return c.Status
	}
	switch c.Verification {
	case VerifyPlatform, VerifyRealTarget:
		return "integration_tested"
	case VerifyUnit, VerifySimulated:
		return "prototype"
	}
	return "unverified"
}

// externalTech maps a technology to the words that show a capability depends on it.
var externalTech = map[string]*regexp.Regexp{
	"postgresql":     regexp.MustCompile(`\b(postgres(ql)?|database|databases|sql|schemas?|tables?|backups?|restores?|replication|queries|query)\b`),
	"kubernetes":     regexp.MustCompile(`\b(kubernetes|k8s|helm|kubectl|pods?|namespaces?|clusters?)\b`),
	"cloud":          regexp.MustCompile(`\b(aws|azure|gcp|google cloud|public cloud|ec2|s3|iam roles?)\b`),
	"iac":            regexp.MustCompile(`\b(terraform|opentofu|pulumi|ansible|cloudformation)\b`),
	"virtualization": regexp.MustCompile(`\b(vmware|vsphere|proxmox|openstack|hyper-v|libvirt|virtual machines?|vms?)\b`),
	"ssh":            regexp.MustCompile(`\b(ssh|linux hosts?|bare[- ]metal|physical servers?)\b`),
	"messaging":      regexp.MustCompile(`\b(kafka|rabbitmq|nats|topics?|queues?)\b`),
	"identity":       regexp.MustCompile(`\b(oidc|saml|ldap|active directory|scim|identity providers?)\b`),
	"secrets":        regexp.MustCompile(`\b(openbao|vault|kms|hsm)\b`),
	"scm":            regexp.MustCompile(`\b(github|gitlab|bitbucket|git repositories|jenkins|argo ?cd)\b`),
	"chat":           regexp.MustCompile(`\b(slack|microsoft teams|email|smtp|pagerduty|opsgenie|webhooks?)\b`),
	"telemetry":      regexp.MustCompile(`\b(prometheus|grafana|loki|opentelemetry|otel|metrics backend)\b`),
	"containers":     regexp.MustCompile(`\b(docker|containerd|podman|container registr(y|ies)|oci registr(y|ies))\b`),
}

// realMarkers show that a test drives a real instance of a technology.
var realMarkers = map[string]*regexp.Regexp{
	"postgresql": regexp.MustCompile(`prepareTarget\(|targetDSN\(`),
	"kubernetes": regexp.MustCompile(`kindCluster\(|AETHER_TEST_KUBECONFIG`),
	"ssh":        regexp.MustCompile(`sshTarget\(|AETHER_TEST_SSH_`),
	"iac":        regexp.MustCompile(`terraformBinary\(|AETHER_TEST_TERRAFORM`),
	"scm":        regexp.MustCompile(`exec\.Command\("git"`),
}

var simMarkers = regexp.MustCompile(`"simulated"|httptest\.NewServer|httptest\.NewTLSServer|fake[A-Z]|Fake[A-Z]|stub[A-Z]`)

// TestFacts is what one evidence test exercises.
type TestFacts struct {
	Ref       string   `json:"ref"`
	Found     bool     `json:"found"`
	FullStack bool     `json:"full_stack"`
	Simulated bool     `json:"simulated"`
	Real      []string `json:"real,omitempty"`
}

// Assessment is the computed verification of one capability.
type Assessment struct {
	ID       string      `json:"id"`
	Claimed  string      `json:"claimed"`
	Computed string      `json:"computed"`
	External []string    `json:"external,omitempty"`
	Tests    []TestFacts `json:"tests"`
}

// Overclaims reports whether the catalog claims more than the evidence shows.
func (a Assessment) Overclaims() bool { return verifyRank[a.Claimed] > verifyRank[a.Computed] }

// Assess computes the verification level of every built capability from its evidence tests.
// read returns a repository file's contents.
func (c *Catalog) Assess(read func(path string) ([]byte, error)) []Assessment {
	cache := map[string]map[string]string{}
	bodies := func(path string) map[string]string {
		if m, ok := cache[path]; ok {
			return m
		}
		m := map[string]string{}
		if src, err := read(path); err == nil {
			fset := token.NewFileSet()
			if f, err := parser.ParseFile(fset, path, src, 0); err == nil {
				for _, d := range f.Decls {
					if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
						m[fd.Name.Name] = string(src[fset.Position(fd.Pos()).Offset:fset.Position(fd.End()).Offset])
					}
				}
			}
		}
		cache[path] = m
		return m
	}
	var out []Assessment
	for _, d := range c.Domains {
		for _, cp := range d.Capabilities {
			if cp.Status == "planned" || cp.Status == "not_applicable" {
				continue
			}
			a := Assessment{ID: cp.ID, Claimed: cp.Verification, Tests: []TestFacts{}}
			text := strings.ToLower(cp.Title + " " + cp.Notes)
			for tech, re := range externalTech {
				if re.MatchString(text) {
					a.External = append(a.External, tech)
				}
			}
			sort.Strings(a.External)
			real := map[string]bool{}
			full, sim, unit := false, false, false
			for _, ref := range cp.Evidence {
				path, test, ok := strings.Cut(ref, "#")
				if !ok || !strings.HasSuffix(path, "_test.go") {
					continue
				}
				tf := TestFacts{Ref: ref}
				body, found := bodies(path)[test]
				tf.Found = found
				if found {
					tf.FullStack = strings.Contains(body, "setup(t)")
					tf.Simulated = simMarkers.MatchString(body)
					for tech, re := range realMarkers {
						if re.MatchString(body) {
							tf.Real = append(tf.Real, tech)
							real[tech] = true
						}
					}
					sort.Strings(tf.Real)
					full = full || tf.FullStack
					sim = sim || tf.Simulated
					unit = true
				}
				a.Tests = append(a.Tests, tf)
			}
			a.Computed = verdict(a.External, real, full, unit)
			_ = sim
			out = append(out, a)
		}
	}
	return out
}

func verdict(external []string, real map[string]bool, full, unit bool) string {
	if !unit {
		return VerifyNone
	}
	if len(external) > 0 {
		covered := true
		for _, t := range external {
			if !real[t] {
				covered = false
			}
		}
		switch {
		case covered && full:
			return VerifyRealTarget
		case covered || full:
			// Some external system is not exercised for real: the external part is simulated.
			return VerifySimulated
		}
		return VerifyUnit
	}
	if full {
		return VerifyPlatform
	}
	return VerifyUnit
}
