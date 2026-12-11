package nexus

import (
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

func codes(s Section) map[string]bool {
	m := map[string]bool{}
	for _, f := range s.Findings {
		m[f.Code] = true
	}
	return m
}

func TestCompatibility(t *testing.T) {
	plan := func(from, to string) IntelInput {
		return IntelInput{Provider: "postgres", Plan: provider.Plan{Facts: map[string]any{"current_server_version": from, "desired_server_version": to}}}
	}
	for _, c := range []struct{ from, to, code string }{
		{"16.4", "15.8", "downgrade"}, {"14.1", "17.0", "skips_major"}, {"16.4", "17.0", "major_upgrade"}, {"16.4", "16.6", "compatible_upgrade"}, {"0.3.1", "0.4.0", "pre1_minor"},
	} {
		s := Compatibility(plan(c.from, c.to), nil)
		if !codes(s)[c.code] {
			t.Errorf("%s -> %s: want %s, got %+v", c.from, c.to, c.code, s.Findings)
		}
	}
	if s := Compatibility(plan("16.4", "17.0"), nil); s.Findings[0].Message == "" || !strings.Contains(s.Findings[0].Message, "pg_upgrade") {
		t.Errorf("postgres major upgrade should mention pg_upgrade: %+v", s.Findings)
	}
	k := IntelInput{Provider: "kubernetes", Params: map[string]any{"version": "1.31.2"}}
	if s := Compatibility(k, map[string]any{"kubernetes_version": "1.29.5"}); !codes(s)["kubernetes_skew"] {
		t.Errorf("kubernetes skew: %+v", s.Findings)
	}
	if s := Compatibility(IntelInput{Plan: provider.Plan{Facts: map[string]any{"current_replicas": 1, "desired_replicas": 3}}}, nil); !codes(s)["no_version_change"] {
		t.Errorf("replicas are not versions: %+v", s.Findings)
	}
	in := plan("16", "17")
	in.Impact = &Impact{Impacted: []ImpactedEntity{{ID: "a"}, {ID: "b"}}}
	if s := Compatibility(in, nil); len(s.Unknowns) != 1 {
		t.Errorf("dependents should raise an unknown: %+v", s.Unknowns)
	}
	if s := Compatibility(plan("latest", "17"), nil); len(s.Unknowns) == 0 {
		t.Error("unparseable versions should be unknown")
	}
}

func TestSecurityImpact(t *testing.T) {
	cases := []struct {
		in   IntelInput
		want []string
	}{
		{IntelInput{Op: provider.OperationSpec{Name: "postgres.grant_role"}}, []string{"access_change"}},
		{IntelInput{Op: provider.OperationSpec{Name: "docker.run_container"}, Params: map[string]any{"ports": map[string]any{"8080": "0.0.0.0:80"}}}, []string{"exposure"}},
		{IntelInput{Op: provider.OperationSpec{Name: "kubernetes.apply"}, Plan: provider.Plan{Changes: []provider.PlannedChange{{Type: "networking.k8s.io/NetworkPolicy", Action: "delete"}}}}, []string{"network_control"}},
		{IntelInput{Op: provider.OperationSpec{Name: "s3.delete_bucket", Destructive: true}, Restricted: 2, Environment: "production"}, []string{"data_loss", "restricted_in_blast_radius", "production"}},
		{IntelInput{Op: provider.OperationSpec{Name: "simulated.scale_deployment"}, Impact: &Impact{Level: LevelGraphDerived}}, []string{"none"}},
	}
	for _, c := range cases {
		s := SecurityImpact(c.in)
		for _, w := range c.want {
			if !codes(s)[w] {
				t.Errorf("%s: want %s, got %+v", c.in.Op.Name, w, s.Findings)
			}
		}
	}
}

func TestRecoveryFeasibility(t *testing.T) {
	recent, old := time.Now().Add(-2*time.Hour), time.Now().Add(-72*time.Hour)
	del := provider.OperationSpec{Name: "x.delete", Destructive: true, Rollback: "none: data is deleted"}
	for _, c := range []struct {
		in     IntelInput
		backup *time.Time
		want   string
	}{
		{IntelInput{Plan: provider.Plan{Noop: true}, Op: del}, nil, "trivial"},
		{IntelInput{Op: del}, &recent, "from_backup"},
		{IntelInput{Op: del}, &old, "not_recoverable"},
		{IntelInput{Op: del}, nil, "not_recoverable"},
		{IntelInput{Op: provider.OperationSpec{Name: "x.scale", Rollback: "scale back"}}, nil, "reversible"},
		{IntelInput{Op: provider.OperationSpec{Name: "x.check", Rollback: "none needed"}}, nil, "reversible"},
		{IntelInput{Op: provider.OperationSpec{Name: "x.mystery"}}, nil, "unknown"},
	} {
		if got := RecoveryFeasibility(c.in, c.backup); got.Feasibility != c.want {
			t.Errorf("%s (backup %v): got %s want %s", c.in.Op.Name, c.backup, got.Feasibility, c.want)
		}
	}
}
