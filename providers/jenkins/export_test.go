package jenkins

import (
	"strings"
	"testing"
)

func TestParseFreestyle(t *testing.T) {
	cfg := `<?xml version='1.1' encoding='UTF-8'?>
<project>
  <description>demo</description>
  <properties>
    <hudson.model.ParametersDefinitionProperty><parameterDefinitions>
      <hudson.model.StringParameterDefinition><name>GREETING</name><defaultValue>hello</defaultValue></hudson.model.StringParameterDefinition>
      <hudson.model.ChoiceParameterDefinition><name>TIER</name><choices class="java.util.Arrays$ArrayList"><a class="string-array"><string>dev</string><string>prod</string></a></choices></hudson.model.ChoiceParameterDefinition>
      <hudson.model.FileParameterDefinition><name>UPLOAD</name></hudson.model.FileParameterDefinition>
    </parameterDefinitions></hudson.model.ParametersDefinitionProperty>
  </properties>
  <scm class="hudson.plugins.git.GitSCM"/>
  <assignedNode>linux</assignedNode>
  <triggers><hudson.triggers.TimerTrigger><spec>H 2 * * *</spec></hudson.triggers.TimerTrigger></triggers>
  <builders>
    <hudson.tasks.Shell><command>echo one</command></hudson.tasks.Shell>
    <hudson.tasks.Maven/>
    <hudson.tasks.Shell><command>echo two</command></hudson.tasks.Shell>
  </builders>
  <publishers><hudson.tasks.Mailer/></publishers>
</project>`
	d, err := parseFreestyle("demo", []byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Steps) != 2 || d.Steps[1].Shell != "echo two" || len(d.Params) != 2 || d.Params[1].Default != "dev" {
		t.Fatalf("%+v", d)
	}
	u := strings.Join(d.Unsupported, "|")
	for _, want := range []string{"UPLOAD", "GitSCM", "linux", "TimerTrigger", "hudson.tasks.Maven", "Mailer"} {
		if !strings.Contains(u, want) {
			t.Fatalf("unsupported misses %s: %v", want, d.Unsupported)
		}
	}
	if _, err := parseFreestyle("p", []byte(`<flow-definition/>`)); err == nil {
		t.Fatal("pipeline jobs are refused")
	}
}
