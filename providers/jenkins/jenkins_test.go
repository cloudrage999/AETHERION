package jenkins

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

const jobXML = `<?xml version='1.1' encoding='UTF-8'?>
<project>
  <description>created by the AETHERION provider test</description>
  <properties>
    <hudson.model.ParametersDefinitionProperty>
      <parameterDefinitions>
        <hudson.model.StringParameterDefinition><name>GREETING</name><defaultValue>hello</defaultValue></hudson.model.StringParameterDefinition>
        <hudson.model.BooleanParameterDefinition><name>FAIL</name><defaultValue>false</defaultValue></hudson.model.BooleanParameterDefinition>
      </parameterDefinitions>
    </hudson.model.ParametersDefinitionProperty>
  </properties>
  <canRoam>true</canRoam>
  <disabled>false</disabled>
  <builders>
    <hudson.tasks.Shell><command>echo "$GREETING from aetherion"; test "$FAIL" != "true"</command></hudson.tasks.Shell>
  </builders>
</project>`

func TestLiveJenkins(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	base := providertest.Env(t, "AETHER_TEST_JENKINS", "scripts/test-targets.sh delivery")
	conn := provider.Connection{ID: "jk", Config: map[string]any{"url": base, "user": os.Getenv("AETHER_TEST_JENKINS_USER"), "allow_http": true}, Secret: os.Getenv("AETHER_TEST_JENKINS_TOKEN")}
	ctx := context.Background()
	if err := p.Health(ctx, conn); err != nil {
		t.Fatal(err)
	}
	bad := conn
	bad.Secret = "11000000000000000000000000000000ff"
	if err := p.Health(ctx, bad); err == nil || provider.Normalize(err).Code != provider.CodeAuth {
		t.Fatalf("bad token: %v", err)
	}
	c, _ := client(conn)
	job := fmt.Sprintf("deploy-checkout-%d", time.Now().UnixNano()%1e6)
	if code, b, err := c.Raw(ctx, "POST", "/createItem?name="+job, []byte(jobXML), "application/xml"); err != nil || code != 200 {
		t.Fatalf("create job: %d %v %s", code, err, b)
	}

	providertest.Refused(t, p, conn, "jenkins.build", map[string]any{"job": job, "parameters": map[string]any{"UNDECLARED": "x"}})
	providertest.Refused(t, p, conn, "jenkins.build", map[string]any{"job": "../script"})
	params := map[string]any{"job": job, "parameters": map[string]any{"GREETING": "hi"}}
	providertest.Cycle(t, p, conn, "jenkins.build", params, provider.Verified)

	// A failing build fails the apply with the result.
	_, err := p.Apply(ctx, conn, provider.ChangeRequest{Operation: "jenkins.build", Params: map[string]any{"job": job, "parameters": map[string]any{"FAIL": true}}})
	if err == nil || !strings.Contains(err.Error(), "FAILURE") {
		t.Fatalf("failing build: %v", err)
	}
	if vr, _ := p.Verify(ctx, conn, provider.ChangeRequest{Operation: "jenkins.build", Params: params}); vr.Outcome != provider.VerifyFailed {
		t.Fatalf("verify after a failed build: %+v", vr)
	}

	providertest.Cycle(t, p, conn, "jenkins.disable_job", map[string]any{"job": job}, provider.Verified)
	if pl := providertest.Plan(t, p, conn, "jenkins.disable_job", map[string]any{"job": job}); !pl.Noop {
		t.Fatal("disabling a disabled job is a noop")
	}
	providertest.Refused(t, p, conn, "jenkins.build", params)
	providertest.Cycle(t, p, conn, "jenkins.enable_job", map[string]any{"job": job}, provider.Verified)

	obs, n := providertest.Discover(t, p, conn)
	if n["jenkins.controller"] != 1 || n["jenkins.agent"] < 1 || n["jenkins.job"] < 1 {
		t.Fatalf("discovered %v", n)
	}
	for _, e := range obs.Entities {
		if e.Name == job && (e.ObservedState["last_result"] != "FAILURE" || len(e.Attrs["recent_builds"].([]map[string]any)) != 2) {
			t.Fatalf("job entity: %+v", e)
		}
	}
}
