package aws

import (
	"context"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

// TestLiveLocalStack runs the cycle against LocalStack's EC2 and STS emulation
// (scripts/test-targets.sh localstack). LocalStack emulates the AWS APIs; it is not AWS.
func TestLiveLocalStack(t *testing.T) {
	ep := providertest.Env(t, "AETHER_TEST_LOCALSTACK", "scripts/test-targets.sh localstack")
	cn := provider.Connection{ID: "aws", Config: map[string]any{"endpoint": ep, "allow_http": true, "regions": []any{"us-east-1"}},
		Secret: `{"access_key_id":"test","secret_access_key":"test"}`}
	ctx := context.Background()
	p := New()
	p.Poll = 500 * time.Millisecond
	providertest.Describe(t, p)
	if err := p.Health(ctx, cn); err != nil {
		t.Fatal(err)
	}
	c, err := newClient(ctx, cn)
	if err != nil {
		t.Fatal(err)
	}
	// Fixtures: a subnet in the default VPC, an image, a volume.
	var subnets struct {
		Items []struct {
			ID string `xml:"subnetId"`
		} `xml:"subnetSet>item"`
	}
	if err := c.call(ctx, "ec2", "us-east-1", "DescribeSubnets", ec2Version, nil, &subnets); err != nil || len(subnets.Items) == 0 {
		t.Fatalf("subnets: %v %v", err, subnets)
	}
	var images struct {
		Items []struct {
			ID string `xml:"imageId"`
		} `xml:"imagesSet>item"`
	}
	if err := c.call(ctx, "ec2", "us-east-1", "DescribeImages", ec2Version, nil, &images); err != nil || len(images.Items) == 0 {
		t.Fatalf("images: %v", err)
	}
	var vol struct {
		ID string `xml:"volumeId"`
	}
	if err := c.call(ctx, "ec2", "us-east-1", "CreateVolume", ec2Version, url.Values{"AvailabilityZone": {"us-east-1a"}, "Size": {"8"}}, &vol); err != nil {
		t.Fatal(err)
	}
	sfx := time.Now().Format("150405")
	run := map[string]any{"region": "us-east-1", "name": "aeth-web-" + sfx, "image_id": images.Items[0].ID, "instance_type": "t3.micro", "subnet_id": subnets.Items[0].ID}

	providertest.Refused(t, p, cn, "aws.run_instance", map[string]any{"region": "eu-west-1", "name": "x", "image_id": images.Items[0].ID, "instance_type": "t3.micro", "subnet_id": subnets.Items[0].ID})
	providertest.Refused(t, p, cn, "aws.set_instance_state", map[string]any{"region": "us-east-1", "instance_id": "i-0123456789abcdef0", "state": "stopped"})
	providertest.Cycle(t, p, cn, "aws.run_instance", run, provider.Verified)
	if pl := providertest.Plan(t, p, cn, "aws.run_instance", run); !pl.Noop {
		t.Fatal("instance with the Name tag is not a noop")
	}
	st, _ := c.read(ctx, change{op: "aws.run_instance", region: "us-east-1", name: run["name"].(string)})
	id := st.named[0].ID
	pl, _ := providertest.Cycle(t, p, cn, "aws.set_instance_state", map[string]any{"region": "us-east-1", "instance_id": id, "state": "stopped"}, provider.Verified)
	if pl.Facts["previous_state"] != "running" {
		t.Fatalf("plan %+v", pl)
	}
	providertest.Cycle(t, p, cn, "aws.set_instance_state", map[string]any{"region": "us-east-1", "instance_id": id, "state": "running"}, provider.Verified)
	providertest.Cycle(t, p, cn, "aws.create_snapshot", map[string]any{"region": "us-east-1", "volume_id": vol.ID, "name": "before-upgrade-" + sfx}, provider.Verified)
	if pl := providertest.Plan(t, p, cn, "aws.create_snapshot", map[string]any{"region": "us-east-1", "volume_id": vol.ID, "name": "before-upgrade-" + sfx}); !pl.Noop {
		t.Fatal("named snapshot is not a noop")
	}

	_, n := providertest.Discover(t, p, cn)
	if n["aws.account"] != 1 || n["aws.region"] != 1 || n["aws.vpc"] < 1 || n["aws.subnet"] < 1 || n["aws.instance"] < 1 || n["aws.volume"] < 1 || n["aws.security_group"] < 1 {
		t.Fatalf("discovery %v", n)
	}
	if os.Getenv("AETHER_TEST_LOCALSTACK_KEEP") == "" {
		_ = c.call(ctx, "ec2", "us-east-1", "TerminateInstances", ec2Version, url.Values{"InstanceId.1": {id}}, nil)
	}
}
