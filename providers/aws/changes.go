package aws

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

var (
	idRe   = map[string]*regexp.Regexp{"instance_id": regexp.MustCompile(`^i-[0-9a-f]{8,17}$`), "volume_id": regexp.MustCompile(`^vol-[0-9a-f]{8,17}$`), "image_id": regexp.MustCompile(`^ami-[0-9a-f]{8,17}$`), "subnet_id": regexp.MustCompile(`^subnet-[0-9a-f]{8,17}$`)}
	nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._:/=+@-]{0,127}$`)
	typeRe = regexp.MustCompile(`^[a-z][a-z0-9-]*\.[a-z0-9]+$`)
)

type change struct {
	op, region, instance, state, volume, name string
	image, itype, subnet                      string
	groups                                    []string
}

func parse(cn provider.Connection, r provider.ChangeRequest) (change, error) {
	p := r.Params
	ch := change{op: r.Operation, region: provider.StringParam(p, "region"), instance: provider.StringParam(p, "instance_id"), state: provider.StringParam(p, "state"),
		volume: provider.StringParam(p, "volume_id"), name: provider.StringParam(p, "name"), image: provider.StringParam(p, "image_id"),
		itype: provider.StringParam(p, "instance_type"), subnet: provider.StringParam(p, "subnet_id"), groups: provider.StringListParam(p, "security_group_ids")}
	rs, _ := regions(cn)
	ok := false
	for _, r := range rs {
		ok = ok || r == ch.region
	}
	if !ok {
		return ch, provider.WithCode(provider.Business("region %q is not one of the connection's regions %v", ch.region, rs), provider.CodeAuth)
	}
	need := func(k, v string) error {
		if !idRe[k].MatchString(v) {
			return provider.Business("%s is not a valid id", k)
		}
		return nil
	}
	switch r.Operation {
	case "aws.set_instance_state":
		if ch.state != "running" && ch.state != "stopped" {
			return ch, provider.Business("state must be running or stopped")
		}
		return ch, need("instance_id", ch.instance)
	case "aws.create_snapshot":
		if !nameRe.MatchString(ch.name) {
			return ch, provider.Business("name is required")
		}
		return ch, need("volume_id", ch.volume)
	case "aws.run_instance":
		if !nameRe.MatchString(ch.name) || !typeRe.MatchString(ch.itype) {
			return ch, provider.Business("name and instance_type (such as t3.micro) are required")
		}
		if err := need("image_id", ch.image); err != nil {
			return ch, err
		}
		return ch, need("subnet_id", ch.subnet)
	}
	return ch, provider.Business("unknown operation %q", r.Operation)
}

type snapshot struct {
	ID       string `xml:"snapshotId"`
	VolumeID string `xml:"volumeId"`
	State    string `xml:"status"`
	Progress string `xml:"progress"`
	Tags     []tag  `xml:"tagSet>item"`
}

func (c *client) snapshots(ctx context.Context, region, volume, name string) ([]snapshot, error) {
	var r struct {
		Items []snapshot `xml:"snapshotSet>item"`
	}
	p := url.Values{"Owner.1": {"self"}, "Filter.1.Name": {"volume-id"}, "Filter.1.Value.1": {volume}, "Filter.2.Name": {"tag:Name"}, "Filter.2.Value.1": {name}}
	err := c.call(ctx, "ec2", region, "DescribeSnapshots", ec2Version, p, &r)
	return r.Items, err
}

type state struct {
	inst  *instance
	snaps []snapshot
	named []instance // run_instance: live instances with the Name tag
}

func (c *client) read(ctx context.Context, ch change) (state, error) {
	var st state
	switch ch.op {
	case "aws.set_instance_state":
		ins, err := c.instances(ctx, ch.region, url.Values{"InstanceId.1": {ch.instance}})
		if err != nil {
			if pe, ok := err.(*provider.Error); ok && pe.Code == provider.CodeNotFound {
				return st, nil
			}
			return st, err
		}
		if len(ins) == 1 {
			st.inst = &ins[0]
		}
	case "aws.create_snapshot":
		var err error
		st.snaps, err = c.snapshots(ctx, ch.region, ch.volume, ch.name)
		return st, err
	case "aws.run_instance":
		ins, err := c.instances(ctx, ch.region, url.Values{"Filter.1.Name": {"tag:Name"}, "Filter.1.Value.1": {ch.name},
			"Filter.2.Name": {"instance-state-name"}, "Filter.2.Value.1": {"pending"}, "Filter.2.Value.2": {"running"}, "Filter.2.Value.3": {"stopping"}, "Filter.2.Value.4": {"stopped"}})
		if err != nil {
			return st, err
		}
		st.named = ins
	}
	return st, nil
}

func (ch change) done(st state) bool {
	switch ch.op {
	case "aws.set_instance_state":
		return st.inst != nil && st.inst.State == ch.state
	case "aws.create_snapshot":
		return len(st.snaps) > 0
	case "aws.run_instance":
		return len(st.named) > 0
	}
	return false
}

// Plan states the exact change.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	ch, err := parse(cn, r)
	if err != nil {
		return nil, err
	}
	c, err := newClient(ctx, cn)
	if err != nil {
		return nil, err
	}
	st, err := c.read(ctx, ch)
	if err != nil {
		return nil, err
	}
	return plan(ch, st)
}

func plan(ch change, st state) (*provider.Plan, error) {
	pl := &provider.Plan{Exact: true, Facts: map[string]any{}}
	add := func(action, typ, detail string) {
		pl.Changes = append(pl.Changes, provider.PlannedChange{Action: action, Type: typ, ProviderRef: pl.TargetRef, Detail: detail})
	}
	switch ch.op {
	case "aws.set_instance_state":
		pl.TargetRef = "aws://" + ch.region + "/instance/" + ch.instance
		if st.inst == nil {
			return nil, provider.WithCode(provider.Business("instance %s does not exist in %s", ch.instance, ch.region), provider.CodeNotFound)
		}
		pl.Facts["previous_state"] = st.inst.State
		if st.inst.State != "running" && st.inst.State != "stopped" && !ch.done(st) {
			return nil, provider.WithCode(provider.Business("instance %s is %s; wait until it is running or stopped", ch.instance, st.inst.State), provider.CodeConflict)
		}
		if ch.state == "stopped" {
			pl.Warnings = append(pl.Warnings, "services on the instance become unavailable; instance-store data is lost and a public IP without an Elastic IP changes")
		}
		add("update", "aws.instance", st.inst.State+" -> "+ch.state)
	case "aws.create_snapshot":
		pl.TargetRef = "aws://" + ch.region + "/volume/" + ch.volume
		add("create", "aws.snapshot", ch.name)
	case "aws.run_instance":
		pl.TargetRef = "aws://" + ch.region + "/instance/name=" + ch.name
		if len(st.named) > 1 {
			return nil, provider.WithCode(provider.Business("%d instances already carry the Name tag %s", len(st.named), ch.name), provider.CodeConflict)
		}
		add("create", "aws.instance", fmt.Sprintf("%s from %s in %s", ch.itype, ch.image, ch.subnet))
		pl.Warnings = append(pl.Warnings, "a running instance is billed until it is stopped or terminated")
	}
	if ch.done(st) {
		pl.Noop, pl.Changes, pl.Warnings = true, nil, nil
	}
	return pl, nil
}

// Apply makes the change and waits for it to settle.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	ch, err := parse(cn, r)
	if err != nil {
		return nil, err
	}
	c, err := newClient(ctx, cn)
	if err != nil {
		return nil, err
	}
	st, err := c.read(ctx, ch)
	if err != nil {
		return nil, err
	}
	pl, err := plan(ch, st)
	if err != nil {
		return nil, err
	}
	if pl.Noop {
		return &provider.ApplyResult{Applied: false, Output: []string{"already in the requested state"}}, nil
	}
	switch ch.op {
	case "aws.set_instance_state":
		action := "StartInstances"
		if ch.state == "stopped" {
			action = "StopInstances"
		}
		if err := c.call(ctx, "ec2", ch.region, action, ec2Version, url.Values{"InstanceId.1": {ch.instance}}, nil); err != nil {
			return nil, err
		}
		if err := p.until(ctx, 10*time.Minute, func() (bool, error) {
			st, err := c.read(ctx, ch)
			return ch.done(st), err
		}); err != nil {
			return nil, err
		}
		return &provider.ApplyResult{Applied: true, Output: []string{action + " " + ch.instance}}, nil
	case "aws.create_snapshot":
		var r struct {
			ID string `xml:"snapshotId"`
		}
		params := url.Values{"VolumeId": {ch.volume}, "Description": {"AETHERION " + ch.name},
			"TagSpecification.1.ResourceType": {"snapshot"}, "TagSpecification.1.Tag.1.Key": {"Name"}, "TagSpecification.1.Tag.1.Value": {ch.name},
			"TagSpecification.1.Tag.2.Key": {"created-by"}, "TagSpecification.1.Tag.2.Value": {"aetherion"}}
		if err := c.call(ctx, "ec2", ch.region, "CreateSnapshot", ec2Version, params, &r); err != nil {
			return nil, err
		}
		if err := p.until(ctx, 60*time.Minute, func() (bool, error) {
			ss, err := c.snapshots(ctx, ch.region, ch.volume, ch.name)
			for _, s := range ss {
				if s.State == "error" {
					return false, provider.Business("snapshot %s failed", s.ID)
				}
				if s.State == "completed" {
					return true, nil
				}
			}
			return false, err
		}); err != nil {
			return nil, err
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"CreateSnapshot " + r.ID}}, nil
	case "aws.run_instance":
		tokSum := sha256.Sum256([]byte(ch.region + "|" + ch.name + "|" + ch.image + "|" + ch.subnet))
		params := url.Values{"ImageId": {ch.image}, "InstanceType": {ch.itype}, "MinCount": {"1"}, "MaxCount": {"1"}, "SubnetId": {ch.subnet},
			"ClientToken": {hex.EncodeToString(tokSum[:16])}, "MetadataOptions.HttpTokens": {"required"},
			"TagSpecification.1.ResourceType": {"instance"}, "TagSpecification.1.Tag.1.Key": {"Name"}, "TagSpecification.1.Tag.1.Value": {ch.name},
			"TagSpecification.1.Tag.2.Key": {"created-by"}, "TagSpecification.1.Tag.2.Value": {"aetherion"}}
		for i, g := range ch.groups {
			params.Set("SecurityGroupId."+strconv.Itoa(i+1), g)
		}
		var r struct {
			Instances []instance `xml:"instancesSet>item"`
		}
		if err := c.call(ctx, "ec2", ch.region, "RunInstances", ec2Version, params, &r); err != nil {
			return nil, err
		}
		if len(r.Instances) != 1 {
			return nil, provider.Business("RunInstances returned %d instances", len(r.Instances))
		}
		id := r.Instances[0].ID
		if err := p.until(ctx, 10*time.Minute, func() (bool, error) {
			ins, err := c.instances(ctx, ch.region, url.Values{"InstanceId.1": {id}})
			return err == nil && len(ins) == 1 && ins[0].State == "running", err
		}); err != nil {
			return nil, err
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"RunInstances " + id}}, nil
	}
	return nil, provider.Business("unknown operation")
}

func (p *Provider) until(ctx context.Context, limit time.Duration, f func() (bool, error)) error {
	deadline := time.Now().Add(limit)
	for {
		ok, err := f()
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		if time.Now().After(deadline) {
			return provider.WithCode(provider.Transient("AWS did not settle within "+limit.String(), nil), provider.CodeTimeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(p.Poll):
		}
	}
}

// Verify reads the resource back.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	ch, err := parse(cn, r)
	if err != nil {
		return nil, err
	}
	c, err := newClient(ctx, cn)
	if err != nil {
		return nil, err
	}
	st, err := c.read(ctx, ch)
	if err != nil {
		return nil, err
	}
	ok, detail, state := ch.done(st), "", ""
	switch ch.op {
	case "aws.set_instance_state":
		if st.inst != nil {
			state = st.inst.State
			detail = "instance is " + state
		}
	case "aws.create_snapshot":
		ok = len(st.snaps) > 0 && st.snaps[0].State == "completed"
		if len(st.snaps) > 0 {
			state = st.snaps[0].State
			detail = "snapshot " + st.snaps[0].ID + " is " + state
		}
	case "aws.run_instance":
		ok = len(st.named) == 1 && st.named[0].State == "running"
		if len(st.named) > 0 {
			state = st.named[0].State
			detail = "instance " + st.named[0].ID + " is " + state
		}
	}
	out := provider.Verified
	if !ok && slices.Contains([]string{"pending", "stopping"}, state) {
		return nil, provider.Settling(detail)
	}
	if !ok {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{{Name: ch.op, Passed: ok, Detail: detail}}}, nil
}
