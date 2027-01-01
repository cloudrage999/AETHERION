// Package aws is the first-party provider for Amazon Web Services accounts (CAP-INF-004):
// STS identity (optionally assuming a role), and EC2 for discovery of instances, VPCs, subnets,
// security groups and EBS volumes in the configured regions, instance start/stop, EBS snapshots
// and new instances. Requests use the EC2 and STS Query APIs signed with Signature Version 4
// (pkg/provider/sigv4); no SDK is linked. Every change is waited on until it settles.
package aws

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"github.com/aetherion/aetherion/pkg/provider/sigv4"
)

// Name is the provider identifier.
const Name = "aws"

// Provider implements provider.Provider for AWS.
type Provider struct {
	// Poll is the state polling interval (tests shorten it).
	Poll time.Duration
}

// New returns a provider.
func New() *Provider { return &Provider{Poll: 5 * time.Second} }

var regionRe = regexp.MustCompile(`^[a-z]{2}(-gov)?-[a-z]+-\d$`)

type client struct {
	creds    sigv4.Credentials
	endpoint string // override (LocalStack, VPC endpoints); empty uses the AWS endpoints
	http     *http.Client
}

func regions(cn provider.Connection) ([]string, error) {
	rs := provider.StringListParam(cn.Config, "regions")
	if len(rs) == 0 {
		rs = []string{"us-east-1"}
	}
	for _, r := range rs {
		if !regionRe.MatchString(r) {
			return nil, provider.Permanent("regions must be AWS region names such as eu-west-1", nil)
		}
	}
	return rs, nil
}

func newClient(ctx context.Context, cn provider.Connection) (*client, error) {
	if _, err := regions(cn); err != nil {
		return nil, err
	}
	var s struct {
		AccessKeyID     string `json:"access_key_id"`
		SecretAccessKey string `json:"secret_access_key"`
		SessionToken    string `json:"session_token"`
	}
	if err := json.Unmarshal([]byte(cn.Secret), &s); err != nil || s.AccessKeyID == "" || s.SecretAccessKey == "" {
		return nil, provider.WithCode(provider.Permanent(`the secret must be {"access_key_id": ..., "secret_access_key": ...} (session_token optional)`, nil), provider.CodeAuth)
	}
	c := &client{creds: sigv4.Credentials{AccessKey: s.AccessKeyID, SecretKey: s.SecretAccessKey, SessionToken: s.SessionToken},
		http: &http.Client{CheckRedirect: netguard.SameHostRedirect, Timeout: 60 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, DialContext: netguard.DialContext}}}
	if ep := strings.TrimRight(provider.StringParam(cn.Config, "endpoint"), "/"); ep != "" {
		u, err := url.Parse(ep)
		if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && provider.BoolParam(cn.Config, "allow_http", false))) {
			return nil, provider.Permanent("endpoint must be an https URL (http only with allow_http, for a local emulator)", err)
		}
		c.endpoint = ep
	}
	if role := provider.StringParam(cn.Config, "role_arn"); role != "" {
		if err := c.assume(ctx, role, provider.StringParam(cn.Config, "external_id")); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (c *client) url(service, region string) string {
	if c.endpoint != "" {
		return c.endpoint + "/"
	}
	if service == "sts" {
		return "https://sts." + region + ".amazonaws.com/"
	}
	return "https://" + service + "." + region + ".amazonaws.com/"
}

type awsError struct {
	Code    string `xml:"Errors>Error>Code"`
	Message string `xml:"Errors>Error>Message"`
	// STS uses another envelope.
	STSCode    string `xml:"Error>Code"`
	STSMessage string `xml:"Error>Message"`
}

// call sends one Query API request and decodes the XML response into out.
func (c *client) call(ctx context.Context, service, region, action, version string, params url.Values, out any) error {
	form := url.Values{"Action": {action}, "Version": {version}}
	for k, v := range params {
		form[k] = v
	}
	body := []byte(form.Encode())
	req, err := http.NewRequestWithContext(ctx, "POST", c.url(service, region), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	sigv4.Sign(req, body, c.creds, region, service, time.Now())
	resp, err := c.http.Do(req)
	if err != nil {
		return provider.WithCode(provider.Transient("AWS unreachable", err), provider.CodeUnavailable)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if resp.StatusCode >= 300 {
		var e awsError
		_ = xml.Unmarshal(b, &e)
		code, msg := e.Code+e.STSCode, e.Message+e.STSMessage
		switch {
		case resp.StatusCode == 401 || resp.StatusCode == 403 || strings.Contains(code, "AuthFailure") || code == "InvalidClientTokenId" || code == "SignatureDoesNotMatch" || code == "UnauthorizedOperation" || code == "AccessDenied":
			return provider.WithCode(provider.Permanent("AWS refused "+action+": "+code+" "+msg, nil), provider.CodeAuth)
		case code == "RequestLimitExceeded" || code == "Throttling":
			return provider.RateLimited("AWS throttled "+action, 10*time.Second, nil)
		case strings.HasSuffix(code, ".NotFound") || strings.HasSuffix(code, ".Malformed"):
			return provider.WithCode(provider.Business("%s: %s", code, msg), provider.CodeNotFound)
		case strings.HasPrefix(code, "IncorrectInstanceState") || code == "IncorrectState":
			return provider.WithCode(provider.Business("%s: %s", code, msg), provider.CodeConflict)
		case resp.StatusCode >= 500:
			return provider.Transient("AWS error "+code, nil)
		}
		return provider.Business("AWS %s failed: %s %s", action, code, msg)
	}
	if out != nil {
		if err := xml.Unmarshal(b, out); err != nil {
			return provider.Transient("unreadable AWS response for "+action, err)
		}
	}
	return nil
}

func (c *client) assume(ctx context.Context, role, externalID string) error {
	p := url.Values{"RoleArn": {role}, "RoleSessionName": {"aetherion"}, "DurationSeconds": {"3600"}}
	if externalID != "" {
		p.Set("ExternalId", externalID)
	}
	var r struct {
		Creds struct {
			AccessKeyID     string `xml:"AccessKeyId"`
			SecretAccessKey string `xml:"SecretAccessKey"`
			SessionToken    string `xml:"SessionToken"`
		} `xml:"AssumeRoleResult>Credentials"`
	}
	if err := c.call(ctx, "sts", "us-east-1", "AssumeRole", "2011-06-15", p, &r); err != nil {
		return err
	}
	if r.Creds.AccessKeyID == "" {
		return provider.WithCode(provider.Permanent("AssumeRole returned no credentials", nil), provider.CodeAuth)
	}
	c.creds = sigv4.Credentials{AccessKey: r.Creds.AccessKeyID, SecretKey: r.Creds.SecretAccessKey, SessionToken: r.Creds.SessionToken}
	return nil
}

type identity struct {
	Account string `xml:"GetCallerIdentityResult>Account"`
	Arn     string `xml:"GetCallerIdentityResult>Arn"`
}

func (c *client) whoami(ctx context.Context) (*identity, error) {
	var id identity
	if err := c.call(ctx, "sts", "us-east-1", "GetCallerIdentity", "2011-06-15", nil, &id); err != nil {
		return nil, err
	}
	return &id, nil
}

const ec2Version = "2016-11-15"

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	region := provider.ParamSpec{Name: "region", Type: "string", Required: true}
	return provider.Capabilities{
		Name: Name, DisplayName: "Amazon Web Services", Category: "cloud", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"LocalStack 4.4 (EC2 and STS emulation); never run against a real AWS account"},
		Discover:       provider.Supported,
		Config: []provider.ParamSpec{{Name: "regions", Type: "string_list", Default: []string{"us-east-1"}},
			{Name: "role_arn", Type: "string", Description: "Role to assume for every call (recommended: a read-mostly role in the target account)"},
			{Name: "external_id", Type: "string"}, {Name: "endpoint", Type: "string", Description: "Override for an emulator or VPC endpoint"}, {Name: "allow_http", Type: "bool", Default: false}},
		SecretHint: `{"access_key_id": ..., "secret_access_key": ...} (session_token optional), stored as a secret reference. Prefer role_arn with a narrowly scoped role.`,
		Operations: []provider.OperationSpec{
			{Name: "aws.set_instance_state", Title: "Start or stop an EC2 instance", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Starts a stopped instance or stops a running one, then waits for the state.", Rollback: "aws.set_instance_state with the previous state",
				Undo:   provider.UndoBy("aws.set_instance_state", "region", "instance_id", "state=$fact:previous_state"),
				Params: []provider.ParamSpec{region, {Name: "instance_id", Type: "string", Required: true}, {Name: "state", Type: "string", Required: true, Enum: []string{"running", "stopped"}}}},
			{Name: "aws.create_snapshot", Title: "Snapshot an EBS volume", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Creates an EBS snapshot tagged with a name and waits until it completes. A snapshot of the volume with that name tag is a no-op.",
				Rollback:    "delete the snapshot in EC2",
				Params:      []provider.ParamSpec{region, {Name: "volume_id", Type: "string", Required: true}, {Name: "name", Type: "string", Required: true}}},
			{Name: "aws.run_instance", Title: "Launch an EC2 instance", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Launches one instance with a Name tag from an AMI into a subnet and waits for running. EC2's client token makes retries safe; an instance with the Name tag is a no-op.",
				Rollback:    "terminate the instance in EC2",
				Params: []provider.ParamSpec{region, {Name: "name", Type: "string", Required: true}, {Name: "image_id", Type: "string", Required: true},
					{Name: "instance_type", Type: "string", Required: true}, {Name: "subnet_id", Type: "string", Required: true}, {Name: "security_group_ids", Type: "string_list"}}},
		},
		Limitations: []string{"Tested against LocalStack's EC2 and STS emulation, not a real AWS account.",
			"Discovery covers EC2 (instances, VPCs, subnets, security groups, volumes); S3 is the s3 provider's job. RDS, EKS, Lambda, IAM and billing are not read.",
			"Nothing is terminated or deleted. Pagination follows NextToken up to 10 pages (about 10,000 instances) per region."},
		CatalogIDs: []string{"CAP-INF-004"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := regions(provider.Connection{Config: m})
	return err
}

// Health checks the identity with STS.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := newClient(ctx, cn)
	if err != nil {
		return err
	}
	_, err = c.whoami(ctx)
	return err
}

type tag struct {
	Key   string `xml:"key"`
	Value string `xml:"value"`
}

func tagName(ts []tag) string {
	for _, t := range ts {
		if t.Key == "Name" {
			return t.Value
		}
	}
	return ""
}

type instance struct {
	ID       string `xml:"instanceId"`
	Type     string `xml:"instanceType"`
	ImageID  string `xml:"imageId"`
	State    string `xml:"instanceState>name"`
	SubnetID string `xml:"subnetId"`
	VpcID    string `xml:"vpcId"`
	Private  string `xml:"privateIpAddress"`
	Public   string `xml:"ipAddress"`
	AZ       string `xml:"placement>availabilityZone"`
	Tags     []tag  `xml:"tagSet>item"`
	Volumes  []struct {
		VolumeID string `xml:"ebs>volumeId"`
	} `xml:"blockDeviceMapping>item"`
}

// maxPages bounds one list.
const maxPages = 200

// pages calls get until it returns no token. It fails rather than stop early, because what is
// missing from a list reads as deleted.
func pages(action string, get func(token string) (next string, err error)) error {
	tok := ""
	for i := 0; i < maxPages; i++ {
		next, err := get(tok)
		if err != nil || next == "" {
			return err
		}
		tok = next
	}
	return provider.Business("%s returned more than %d pages; split the connection by region", action, maxPages)
}

func (c *client) instances(ctx context.Context, region string, filters url.Values) ([]instance, error) {
	var out []instance
	err := pages("DescribeInstances", func(next string) (string, error) {
		p := url.Values{"MaxResults": {"1000"}}
		for k, v := range filters {
			p[k] = v
			delete(p, "MaxResults") // EC2 refuses MaxResults with instance ids
		}
		if next != "" {
			p.Set("NextToken", next)
		}
		var r struct {
			Reservations []struct {
				Instances []instance `xml:"instancesSet>item"`
			} `xml:"reservationSet>item"`
			Next string `xml:"nextToken"`
		}
		if err := c.call(ctx, "ec2", region, "DescribeInstances", ec2Version, p, &r); err != nil {
			return "", err
		}
		for _, rs := range r.Reservations {
			out = append(out, rs.Instances...)
		}
		return r.Next, nil
	})
	return out, err
}

// Discover reads the account identity and EC2 resources per region.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := newClient(ctx, cn)
	if err != nil {
		return nil, err
	}
	id, err := c.whoami(ctx)
	if err != nil {
		return nil, err
	}
	rs, _ := regions(cn)
	root := "aws://" + id.Account
	o := &provider.Observation{ObservedAt: time.Now().UTC()}
	rel := func(a, b, t string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: a, DstRef: b, Type: t, Method: provider.MethodObservedConfig, Confidence: 1})
	}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "aws.account", Name: id.Account, ProviderRef: root, Attrs: map[string]any{"caller_arn": id.Arn}})
	cov := map[string]any{"regions": rs}
	for _, region := range rs {
		rref := root + "/" + region
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "aws.region", Name: region, ProviderRef: rref})
		rel(root, rref, "contains")
		type vpcsItem struct {
			ID        string `xml:"vpcId"`
			CIDR      string `xml:"cidrBlock"`
			IsDefault bool   `xml:"isDefault"`
			Tags      []tag  `xml:"tagSet>item"`
		}
		var vpcs struct{ Items []vpcsItem }
		if err := pages("DescribeVpcs", func(token string) (string, error) {
			p := url.Values{"MaxResults": {"1000"}}
			if token != "" {
				p.Set("NextToken", token)
			}
			var r struct {
				Items []vpcsItem `xml:"vpcSet>item"`
				Next  string     `xml:"nextToken"`
			}
			err := c.call(ctx, "ec2", region, "DescribeVpcs", ec2Version, p, &r)
			vpcs.Items = append(vpcs.Items, r.Items...)
			return r.Next, err
		}); err != nil {
			return nil, err
		}
		for _, v := range vpcs.Items {
			ref := rref + "/vpc/" + v.ID
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "aws.vpc", Name: firstNonEmpty(tagName(v.Tags), v.ID), ProviderRef: ref, Attrs: map[string]any{"id": v.ID, "cidr": v.CIDR, "default": v.IsDefault}})
			rel(rref, ref, "contains")
		}
		type subnetsItem struct {
			ID    string `xml:"subnetId"`
			VpcID string `xml:"vpcId"`
			CIDR  string `xml:"cidrBlock"`
			AZ    string `xml:"availabilityZone"`
			Tags  []tag  `xml:"tagSet>item"`
		}
		var subnets struct{ Items []subnetsItem }
		if err := pages("DescribeSubnets", func(token string) (string, error) {
			p := url.Values{"MaxResults": {"1000"}}
			if token != "" {
				p.Set("NextToken", token)
			}
			var r struct {
				Items []subnetsItem `xml:"subnetSet>item"`
				Next  string        `xml:"nextToken"`
			}
			err := c.call(ctx, "ec2", region, "DescribeSubnets", ec2Version, p, &r)
			subnets.Items = append(subnets.Items, r.Items...)
			return r.Next, err
		}); err != nil {
			return nil, err
		}
		for _, s := range subnets.Items {
			ref := rref + "/subnet/" + s.ID
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "aws.subnet", Name: firstNonEmpty(tagName(s.Tags), s.ID), ProviderRef: ref, Attrs: map[string]any{"id": s.ID, "cidr": s.CIDR, "az": s.AZ}})
			rel(rref+"/vpc/"+s.VpcID, ref, "contains")
		}
		type sgsItem struct {
			ID      string `xml:"groupId"`
			Name    string `xml:"groupName"`
			VpcID   string `xml:"vpcId"`
			Ingress []struct {
				From   int      `xml:"fromPort"`
				To     int      `xml:"toPort"`
				Proto  string   `xml:"ipProtocol"`
				Ranges []string `xml:"ipRanges>item>cidrIp"`
			} `xml:"ipPermissions>item"`
		}
		var sgs struct{ Items []sgsItem }
		if err := pages("DescribeSecurityGroups", func(token string) (string, error) {
			p := url.Values{"MaxResults": {"1000"}}
			if token != "" {
				p.Set("NextToken", token)
			}
			var r struct {
				Items []sgsItem `xml:"securityGroupInfo>item"`
				Next  string    `xml:"nextToken"`
			}
			err := c.call(ctx, "ec2", region, "DescribeSecurityGroups", ec2Version, p, &r)
			sgs.Items = append(sgs.Items, r.Items...)
			return r.Next, err
		}); err != nil {
			return nil, err
		}
		for _, g := range sgs.Items {
			open := false
			for _, in := range g.Ingress {
				for _, r := range in.Ranges {
					if r == "0.0.0.0/0" {
						open = true
					}
				}
			}
			ref := rref + "/sg/" + g.ID
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "aws.security_group", Name: g.Name, ProviderRef: ref, Attrs: map[string]any{"id": g.ID, "rules": len(g.Ingress), "open_to_internet": open}})
			if g.VpcID != "" {
				rel(rref+"/vpc/"+g.VpcID, ref, "contains")
			}
		}
		ins, err := c.instances(ctx, region, nil)
		if err != nil {
			return nil, err
		}
		for _, in := range ins {
			ref := rref + "/instance/" + in.ID
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "aws.instance", Name: firstNonEmpty(tagName(in.Tags), in.ID), ProviderRef: ref,
				Attrs:         map[string]any{"id": in.ID, "type": in.Type, "image": in.ImageID, "az": in.AZ, "private_ip": in.Private, "public_ip": in.Public},
				ObservedState: map[string]any{"state": in.State}})
			if in.SubnetID != "" {
				rel(rref+"/subnet/"+in.SubnetID, ref, "hosts")
			}
			for _, v := range in.Volumes {
				if v.VolumeID != "" {
					rel(ref, rref+"/volume/"+v.VolumeID, "depends_on")
				}
			}
		}
		type volsItem struct {
			ID        string `xml:"volumeId"`
			Size      int    `xml:"size"`
			Type      string `xml:"volumeType"`
			State     string `xml:"status"`
			Encrypted bool   `xml:"encrypted"`
			Tags      []tag  `xml:"tagSet>item"`
		}
		var vols struct{ Items []volsItem }
		if err := pages("DescribeVolumes", func(token string) (string, error) {
			p := url.Values{"MaxResults": {"1000"}}
			if token != "" {
				p.Set("NextToken", token)
			}
			var r struct {
				Items []volsItem `xml:"volumeSet>item"`
				Next  string     `xml:"nextToken"`
			}
			err := c.call(ctx, "ec2", region, "DescribeVolumes", ec2Version, p, &r)
			vols.Items = append(vols.Items, r.Items...)
			return r.Next, err
		}); err != nil {
			return nil, err
		}
		for _, v := range vols.Items {
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "aws.volume", Name: firstNonEmpty(tagName(v.Tags), v.ID), ProviderRef: rref + "/volume/" + v.ID,
				Attrs: map[string]any{"id": v.ID, "size_gb": v.Size, "type": v.Type, "encrypted": v.Encrypted}, ObservedState: map[string]any{"state": v.State}})
		}
		cov[region] = map[string]any{"vpcs": len(vpcs.Items), "subnets": len(subnets.Items), "security_groups": len(sgs.Items), "instances": len(ins), "volumes": len(vols.Items)}
	}
	o.Coverage = cov
	return o, nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
