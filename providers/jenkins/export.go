package jenkins

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"strings"

	"github.com/aetherion/aetherion/pkg/provider"
)

// ExportPipeline reads a freestyle job's config.xml into the neutral pipeline form
// (CAP-MIG-027). Shell build steps and string, boolean and choice parameters are carried;
// everything else (SCM, triggers, wrappers, publishers, other builders) is listed as
// unsupported. Pipeline (Jenkinsfile) jobs are refused: their definition is code.
func (p *Provider) ExportPipeline(ctx context.Context, cn provider.Connection, job string) (*provider.PipelineDef, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	path, err := jobPath(job)
	if err != nil {
		return nil, err
	}
	code, raw, err := c.Raw(ctx, "GET", path+"/config.xml", nil, "")
	if err != nil {
		return nil, err
	}
	if code == 404 {
		return nil, provider.WithCode(provider.Business("job %s not found", job), provider.CodeNotFound)
	}
	if code != 200 {
		return nil, provider.Transient(fmt.Sprintf("config.xml returned %d", code), nil)
	}
	return parseFreestyle(job, raw)
}

type xnode struct {
	XMLName  xml.Name
	Class    string  `xml:"class,attr"`
	Plugin   string  `xml:"plugin,attr"`
	Content  string  `xml:",chardata"`
	Children []xnode `xml:",any"`
}

func (n xnode) child(name string) *xnode {
	for i := range n.Children {
		if n.Children[i].XMLName.Local == name {
			return &n.Children[i]
		}
	}
	return nil
}

func (n xnode) text(name string) string {
	if c := n.child(name); c != nil {
		return strings.TrimSpace(c.Content)
	}
	return ""
}

func parseFreestyle(job string, raw []byte) (*provider.PipelineDef, error) {
	var root xnode
	body := raw
	// Jenkins writes <?xml version='1.1' ...?>, which encoding/xml refuses; the 1.1
	// differences do not matter for job definitions.
	if t := bytes.TrimSpace(body); bytes.HasPrefix(t, []byte("<?xml")) {
		if i := bytes.Index(t, []byte("?>")); i > 0 {
			body = t[i+2:]
		}
	}
	if err := xml.Unmarshal(body, &root); err != nil {
		return nil, provider.Business("config.xml is not XML: %v", err)
	}
	switch root.XMLName.Local {
	case "project":
	case "flow-definition":
		return nil, provider.Business("job %s is a Pipeline (Jenkinsfile) job; only freestyle jobs are translated", job)
	default:
		return nil, provider.Business("job %s is a %s; only freestyle jobs are translated", job, root.XMLName.Local)
	}
	sum := sha256.Sum256(raw)
	d := &provider.PipelineDef{Name: job, Kind: "jenkins.freestyle", Description: root.text("description"), Disabled: root.text("disabled") == "true",
		Params: []provider.PipelineParam{}, Steps: []provider.PipelineStep{}, Unsupported: []string{}, SourceSHA: hex.EncodeToString(sum[:])}
	unsupported := func(f string, a ...any) { d.Unsupported = append(d.Unsupported, fmt.Sprintf(f, a...)) }
	for _, top := range root.Children {
		switch top.XMLName.Local {
		case "properties":
			for _, prop := range top.Children {
				if prop.XMLName.Local != "hudson.model.ParametersDefinitionProperty" {
					unsupported("job property %s", prop.XMLName.Local)
					continue
				}
				defs := prop.child("parameterDefinitions")
				if defs == nil {
					continue
				}
				for _, pd := range defs.Children {
					name := pd.text("name")
					switch pd.XMLName.Local {
					case "hudson.model.StringParameterDefinition", "hudson.model.TextParameterDefinition":
						d.Params = append(d.Params, provider.PipelineParam{Name: name, Type: "string", Default: pd.text("defaultValue")})
					case "hudson.model.BooleanParameterDefinition":
						d.Params = append(d.Params, provider.PipelineParam{Name: name, Type: "bool", Default: pd.text("defaultValue")})
					case "hudson.model.ChoiceParameterDefinition":
						var choices []string
						if ch := pd.child("choices"); ch != nil {
							for _, a := range ch.Children {
								for _, s := range a.Children {
									choices = append(choices, strings.TrimSpace(s.Content))
								}
							}
						}
						def := ""
						if len(choices) > 0 {
							def = choices[0]
						}
						d.Params = append(d.Params, provider.PipelineParam{Name: name, Type: "choice", Default: def, Choices: choices})
					default:
						unsupported("parameter %s (%s)", name, pd.XMLName.Local)
					}
				}
			}
		case "builders":
			for i, b := range top.Children {
				if b.XMLName.Local == "hudson.tasks.Shell" {
					d.Steps = append(d.Steps, provider.PipelineStep{Name: fmt.Sprintf("shell-%d", i+1), Shell: strings.TrimSpace(b.text("command"))})
				} else {
					unsupported("build step %s", b.XMLName.Local)
				}
			}
		case "scm":
			if top.Class != "" && top.Class != "hudson.scm.NullSCM" {
				unsupported("source checkout %s (the target CI clones its own repository)", top.Class)
			}
		case "triggers", "publishers", "buildWrappers":
			for _, x := range top.Children {
				unsupported("%s %s", strings.TrimSuffix(top.XMLName.Local, "s"), x.XMLName.Local)
			}
		case "assignedNode":
			if t := strings.TrimSpace(top.Content); t != "" {
				unsupported("agent label %q (steps run in a container image instead)", t)
			}
		}
	}
	if len(d.Steps) == 0 {
		unsupported("no shell build steps")
	}
	return d, nil
}
