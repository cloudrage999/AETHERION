// Package deploy checks the deployment profile reference (CAP-DPL-010) against the files that
// define each profile, so the documented sizing and ports cannot drift from what ships.
package deploy

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type row struct{ replicas, mem, cpu, pids string }

// sections splits the guide into "## Profile: name" sections.
func sections(t *testing.T) map[string]string {
	raw, err := os.ReadFile("../docs/guides/deployment-profiles.md")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	parts := regexp.MustCompile(`(?m)^## Profile: (\S+)\n`).FindAllStringSubmatchIndex(string(raw), -1)
	for i, p := range parts {
		end := len(raw)
		if i+1 < len(parts) {
			end = parts[i+1][0]
		}
		out[string(raw[p[2]:p[3]])] = string(raw[p[1]:end])
	}
	return out
}

// table returns the rows of the markdown table under "### heading", keyed by the first cell.
func table(sec, heading string) map[string][]string {
	i := strings.Index(sec, "### "+heading+"\n")
	if i < 0 {
		return nil
	}
	rows := map[string][]string{}
	for _, l := range strings.Split(sec[i:], "\n")[1:] {
		if strings.HasPrefix(l, "### ") {
			break
		}
		if !strings.HasPrefix(l, "| ") || strings.HasPrefix(l, "| ---") {
			continue
		}
		var cells []string
		for _, c := range strings.Split(strings.Trim(l, "|"), "|") {
			cells = append(cells, strings.TrimSpace(c))
		}
		rows[cells[0]] = cells[1:]
	}
	return rows
}

type compose struct {
	Services map[string]struct {
		MemLimit  string   `yaml:"mem_limit"`
		CPUs      *float64 `yaml:"cpus"`
		PidsLimit int      `yaml:"pids_limit"`
		Ports     []string `yaml:"ports"`
		Deploy    struct {
			Replicas int `yaml:"replicas"`
		} `yaml:"deploy"`
	} `yaml:"services"`
}

func loadYAML(t *testing.T, path string, v any) {
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(raw, v); err != nil {
		t.Fatal(path, err)
	}
}

func or(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// checkCompose compares a profile's sizing and port tables with its Compose file.
func checkCompose(t *testing.T, sec, path string) {
	var c compose
	loadYAML(t, path, &c)
	sizing, ports := table(sec, "Sizing"), table(sec, "Ports")
	published := map[string]bool{}
	for name, s := range c.Services {
		for _, p := range s.Ports {
			published[p[strings.LastIndex(p, ":")+1:]] = true
		}
		got, ok := sizing[name]
		if !ok {
			if s.MemLimit != "" || len(s.Ports) > 0 {
				t.Errorf("%s: service %s is not in the sizing table", path, name)
			}
			continue
		}
		replicas := strconv.Itoa(max(s.Deploy.Replicas, 1))
		cpu := "none"
		if s.CPUs != nil {
			cpu = strconv.FormatFloat(*s.CPUs, 'f', 1, 64)
		}
		pids := "none"
		if s.PidsLimit > 0 {
			pids = strconv.Itoa(s.PidsLimit)
		}
		want := []string{replicas, or(s.MemLimit, "none"), cpu, pids}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s: %s documented %v, file says %v", path, name, got, want)
		}
	}
	for port, cells := range ports {
		if pub := strings.HasPrefix(cells[0], "yes"); pub != published[port] {
			t.Errorf("%s: port %s documented published=%v, file says %v", path, port, pub, published[port])
		}
		delete(published, port)
	}
	for port := range published {
		t.Errorf("%s: published port %s is not documented", path, port)
	}
}

func TestProfileReference(t *testing.T) {
	secs := sections(t)
	for _, name := range []string{"evaluation", "small", "kubernetes", "resilient", "bare-metal", "enterprise-private-cloud", "managed-cell", "hybrid-global", "air-gapped"} {
		sec, ok := secs[name]
		if !ok {
			t.Fatalf("profile %s is not documented", name)
		}
		for _, h := range []string{"Sizing", "Ports", "Backup and restore", "Upgrade", "High availability", "Failure modes", "Runbooks"} {
			if !strings.Contains(sec, "### "+h+"\n") {
				t.Errorf("profile %s has no %q section", name, h)
			}
		}
		for _, m := range regexp.MustCompile(`\]\(([a-z0-9-]+\.md)\)`).FindAllStringSubmatch(sec, -1) {
			if _, err := os.Stat("../docs/guides/" + m[1]); err != nil {
				t.Errorf("profile %s links to missing %s", name, m[1])
			}
		}
		for _, m := range regexp.MustCompile("`(scripts/[a-z-]+\\.sh)`").FindAllStringSubmatch(sec, -1) {
			if _, err := os.Stat("../" + m[1]); err != nil {
				t.Errorf("profile %s names missing %s", name, m[1])
			}
		}
	}
	checkCompose(t, secs["evaluation"], "compose/compose.yaml")
	checkCompose(t, secs["small"], "small/compose.yaml")

	var v struct {
		Aetherd struct {
			Resources struct{ Limits map[string]string } `yaml:"resources"`
		} `yaml:"aetherd"`
		Worker struct {
			Replicas  int                                `yaml:"replicas"`
			Resources struct{ Limits map[string]string } `yaml:"resources"`
		} `yaml:"worker"`
		Service struct{ Port int } `yaml:"service"`
	}
	loadYAML(t, "helm/aetherion/values.yaml", &v)
	k := table(secs["kubernetes"], "Sizing")
	want := map[string][]string{
		"aetherd": {"1", or(v.Aetherd.Resources.Limits["memory"], "none"), or(v.Aetherd.Resources.Limits["cpu"], "none"), "none"},
		"worker":  {strconv.Itoa(v.Worker.Replicas), or(v.Worker.Resources.Limits["memory"], "none"), or(v.Worker.Resources.Limits["cpu"], "none"), "none"},
	}
	for name, w := range want {
		if strings.Join(k[name], ",") != strings.Join(w, ",") {
			t.Errorf("helm: %s documented %v, values say %v", name, k[name], w)
		}
	}
	if _, ok := table(secs["kubernetes"], "Ports")[strconv.Itoa(v.Service.Port)]; !ok {
		t.Errorf("helm: service port %d is not documented", v.Service.Port)
	}
}
