package minio

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/aetherion/aetherion/pkg/provider"
)

// change is a parsed, validated request.
type change struct {
	op          string
	name        string          // policy name (put/delete), or the policy to attach/detach
	doc         json.RawMessage // put_policy, compacted
	user, group string
	status      string
	bucket      string
	quota       int64
}

func parse(r provider.ChangeRequest) (change, error) {
	c := change{op: r.Operation}
	p := r.Params
	switch r.Operation {
	case "minio.put_policy", "minio.delete_policy":
		c.name = provider.StringParam(p, "name")
		if !policyRe.MatchString(c.name) {
			return c, provider.Business("name must be 1-128 letters, digits, _ . -")
		}
		if builtinPolicies[c.name] {
			return c, provider.Business("%s is a MinIO built-in policy and is not changed", c.name)
		}
		if r.Operation == "minio.put_policy" {
			raw, err := json.Marshal(p["policy"])
			if err != nil || p["policy"] == nil {
				return c, provider.Business("policy must be a policy document")
			}
			var d struct {
				Version   string `json:"Version"`
				Statement []struct {
					Effect   string `json:"Effect"`
					Action   any    `json:"Action"`
					Resource any    `json:"Resource"`
				} `json:"Statement"`
			}
			if json.Unmarshal(raw, &d) != nil || d.Version != "2012-10-17" || len(d.Statement) == 0 {
				return c, provider.Business(`policy needs "Version": "2012-10-17" and at least one Statement`)
			}
			for i, s := range d.Statement {
				if s.Effect != "Allow" && s.Effect != "Deny" {
					return c, provider.Business("statement %d: Effect must be Allow or Deny", i+1)
				}
				if s.Action == nil {
					return c, provider.Business("statement %d has no Action", i+1)
				}
			}
			var buf bytes.Buffer
			_ = json.Compact(&buf, raw)
			c.doc = buf.Bytes()
		}
	case "minio.attach_policy", "minio.detach_policy":
		c.name, c.user, c.group = provider.StringParam(p, "policy"), provider.StringParam(p, "user"), provider.StringParam(p, "group")
		if !policyRe.MatchString(c.name) {
			return c, provider.Business("policy must be a policy name")
		}
		if (c.user == "") == (c.group == "") {
			return c, provider.Business("give exactly one of user or group")
		}
		if c.user != "" && !userRe.MatchString(c.user) {
			return c, provider.Business("user must be an access key name")
		}
		if c.group != "" && !policyRe.MatchString(c.group) {
			return c, provider.Business("group must be a group name")
		}
	case "minio.set_user_status":
		c.user, c.status = provider.StringParam(p, "user"), provider.StringParam(p, "status")
		if !userRe.MatchString(c.user) {
			return c, provider.Business("user must be an access key name")
		}
		if c.status != "enabled" && c.status != "disabled" {
			return c, provider.Business("status must be enabled or disabled")
		}
	case "minio.set_bucket_quota":
		c.bucket = provider.StringParam(p, "bucket")
		c.quota = int64(provider.IntParam(p, "quota_bytes", -1))
		if !bucketRe.MatchString(c.bucket) {
			return c, provider.Business("bucket must be an S3 bucket name")
		}
		if c.quota < 0 {
			return c, provider.Business("quota_bytes must be 0 (no quota) or a size in bytes")
		}
	default:
		return c, provider.Business("unknown operation %q", r.Operation)
	}
	return c, nil
}

// state is what plan, guards and verification read.
type state struct {
	doc        json.RawMessage // put/delete: current document
	attachedTo []string        // delete: users and groups using the policy
	policies   []string        // attach/detach: the principal's policies
	exists     bool            // the principal or bucket exists
	status     string          // set_user_status
	quota      int64           // set_bucket_quota
	usage      int64           // bucket size, -1 unknown
}

func (c *client) quotaOf(ctx context.Context, bucket string) (int64, bool, error) {
	var q struct {
		Quota uint64 `json:"quota"`
		Size  uint64 `json:"size"`
		Type  string `json:"quotatype"`
	}
	code, b, err := c.call(ctx, "GET", "/get-bucket-quota", url.Values{"bucket": {bucket}}, nil, "")
	if err != nil {
		return 0, false, err
	}
	if code == 404 {
		var e adminError
		_ = json.Unmarshal(b, &e)
		if e.Code == "XMinioAdminNoSuchQuotaConfiguration" {
			return 0, true, nil // the bucket exists without a quota
		}
		return 0, false, nil
	}
	if err := json.Unmarshal(b, &q); err != nil {
		return 0, false, provider.Transient("unreadable bucket quota", err)
	}
	n := q.Size
	if n == 0 {
		n = q.Quota
	}
	return int64(n), true, nil
}

func (c *client) bucketUsage(ctx context.Context, bucket string) int64 {
	var du struct {
		Buckets map[string]struct {
			Size int64 `json:"size"`
		} `json:"bucketsUsageInfo"`
	}
	if ok, err := c.getJSON(ctx, "/datausageinfo", nil, &du); err != nil || !ok {
		return -1
	}
	if b, ok := du.Buckets[bucket]; ok {
		return b.Size
	}
	return -1
}

func (c *client) read(ctx context.Context, ch change) (state, error) {
	st := state{usage: -1}
	var err error
	switch ch.op {
	case "minio.put_policy", "minio.delete_policy":
		if st.doc, err = c.policy(ctx, ch.name); err != nil {
			return st, err
		}
		if ch.op == "minio.delete_policy" && st.doc != nil {
			users, err := c.users(ctx)
			if err != nil {
				return st, err
			}
			for k, u := range users {
				if slices.Contains(splitPolicies(u.PolicyName), ch.name) {
					st.attachedTo = append(st.attachedTo, "user "+k)
				}
			}
			groups, err := c.groups(ctx)
			if err != nil {
				return st, err
			}
			for _, g := range groups {
				if slices.Contains(splitPolicies(g.Policy), ch.name) {
					st.attachedTo = append(st.attachedTo, "group "+g.Name)
				}
			}
			slices.Sort(st.attachedTo)
		}
	case "minio.attach_policy", "minio.detach_policy", "minio.set_user_status":
		if ch.user != "" {
			u, err := c.user(ctx, ch.user)
			if err != nil || u == nil {
				return st, err
			}
			st.exists, st.policies, st.status = true, splitPolicies(u.PolicyName), u.Status
		} else {
			g, err := c.group(ctx, ch.group)
			if err != nil || g == nil {
				return st, err
			}
			st.exists, st.policies = true, splitPolicies(g.Policy)
		}
	case "minio.set_bucket_quota":
		if st.quota, st.exists, err = c.quotaOf(ctx, ch.bucket); err != nil {
			return st, err
		}
		if st.exists {
			st.usage = c.bucketUsage(ctx, ch.bucket)
		}
	}
	return st, nil
}

func sameDoc(a, b json.RawMessage) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	ja, _ := json.Marshal(x)
	jb, _ := json.Marshal(y)
	return bytes.Equal(ja, jb)
}

// done reports whether the requested end state already holds.
func (ch change) done(st state) bool {
	switch ch.op {
	case "minio.put_policy":
		return st.doc != nil && sameDoc(st.doc, ch.doc)
	case "minio.delete_policy":
		return st.doc == nil
	case "minio.attach_policy":
		return slices.Contains(st.policies, ch.name)
	case "minio.detach_policy":
		return !slices.Contains(st.policies, ch.name)
	case "minio.set_user_status":
		return st.status == ch.status
	case "minio.set_bucket_quota":
		return st.quota == ch.quota
	}
	return false
}

func (ch change) principal() string {
	if ch.user != "" {
		return "user " + ch.user
	}
	return "group " + ch.group
}

// Plan reads the current state and states the exact change.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	ch, err := parse(r)
	if err != nil {
		return nil, err
	}
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	st, err := c.read(ctx, ch)
	if err != nil {
		return nil, err
	}
	root := "minio://" + c.base.Host
	pl := &provider.Plan{Exact: true, Facts: map[string]any{}}
	add := func(action, typ, ref, detail string) {
		pl.Changes = append(pl.Changes, provider.PlannedChange{Action: action, Type: typ, ProviderRef: ref, Detail: detail})
	}
	switch ch.op {
	case "minio.put_policy", "minio.delete_policy":
		pl.TargetRef = root + "/policy/" + ch.name
		if st.doc != nil {
			pl.Facts["previous_policy"] = json.RawMessage(st.doc)
		}
		if ch.op == "minio.put_policy" {
			action := "create"
			if st.doc != nil {
				action = "update"
			}
			if allowsAdmin(ch.doc) {
				pl.Warnings = append(pl.Warnings, "the policy allows admin actions: anyone it is attached to can administer this MinIO deployment")
			}
			add(action, "minio.policy", pl.TargetRef, string(ch.doc))
			pl.Statements = []string{"PUT " + c.prefix + "/add-canned-policy?name=" + ch.name}
		} else {
			if len(st.attachedTo) > 0 {
				return nil, provider.WithCode(provider.Business("policy %s is attached to %s; detach it first", ch.name, strings.Join(st.attachedTo, ", ")), provider.CodeConflict)
			}
			add("delete", "minio.policy", pl.TargetRef, "")
			pl.Statements = []string{"DELETE " + c.prefix + "/remove-canned-policy?name=" + ch.name}
		}
	case "minio.attach_policy", "minio.detach_policy":
		ref := root + "/user/" + ch.user
		if ch.group != "" {
			ref = root + "/group/" + ch.group
		}
		pl.TargetRef = ref
		if !st.exists {
			return nil, provider.WithCode(provider.Business("%s does not exist", ch.principal()), provider.CodeNotFound)
		}
		doc, err := c.policy(ctx, ch.name)
		if err != nil {
			return nil, err
		}
		if doc == nil && ch.op == "minio.attach_policy" {
			return nil, provider.WithCode(provider.Business("policy %s does not exist", ch.name), provider.CodeNotFound)
		}
		if ch.op == "minio.attach_policy" && (ch.name == "consoleAdmin" || allowsAdmin(doc)) {
			pl.Warnings = append(pl.Warnings, ch.principal()+" would be able to administer this MinIO deployment")
		}
		pl.Facts["previous_policies"] = st.policies
		verb := strings.TrimPrefix(ch.op, "minio.")
		add("update", "minio."+strings.SplitN(ch.principal(), " ", 2)[0], ref, strings.Replace(verb, "_policy", "", 1)+" "+ch.name)
		pl.Statements = []string{"POST " + c.prefix + "/idp/builtin/policy/" + strings.TrimSuffix(verb, "_policy") + " (encrypted body)"}
	case "minio.set_user_status":
		pl.TargetRef = root + "/user/" + ch.user
		if strings.EqualFold(ch.user, c.creds.AccessKey) {
			return nil, provider.Business("the connection's own account is not disabled or enabled through itself")
		}
		if !st.exists {
			return nil, provider.WithCode(provider.Business("user %s does not exist", ch.user), provider.CodeNotFound)
		}
		pl.Facts["previous_status"] = st.status
		add("update", "minio.user", pl.TargetRef, "status "+st.status+" -> "+ch.status)
		pl.Statements = []string{"PUT " + c.prefix + "/set-user-status?accessKey=" + ch.user + "&status=" + ch.status}
	case "minio.set_bucket_quota":
		pl.TargetRef = root + "/bucket/" + ch.bucket
		if !st.exists {
			return nil, provider.WithCode(provider.Business("bucket %s does not exist", ch.bucket), provider.CodeNotFound)
		}
		pl.Facts["previous_quota_bytes"], pl.Facts["usage_bytes"] = st.quota, st.usage
		if ch.quota > 0 && st.usage >= ch.quota {
			pl.Warnings = append(pl.Warnings, fmt.Sprintf("the bucket already holds %d bytes, at or over the new quota: writes to it will fail", st.usage))
		}
		add("update", "minio.bucket", pl.TargetRef, fmt.Sprintf("hard quota %d -> %d bytes", st.quota, ch.quota))
		pl.Statements = []string{"PUT " + c.prefix + "/set-bucket-quota?bucket=" + ch.bucket}
	}
	if ch.done(st) {
		pl.Noop, pl.Changes, pl.Statements, pl.Warnings = true, nil, nil, nil
	}
	return pl, nil
}

// Apply makes the change (nothing when it already holds).
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	if _, err := p.Plan(ctx, cn, r); err != nil { // guards run again at apply time
		return nil, err
	}
	ch, _ := parse(r)
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	st, err := c.read(ctx, ch)
	if err != nil {
		return nil, err
	}
	if ch.done(st) {
		return &provider.ApplyResult{Applied: false, Output: []string{"already in the requested state"}}, nil
	}
	switch ch.op {
	case "minio.put_policy":
		_, _, err = c.call(ctx, "PUT", "/add-canned-policy", url.Values{"name": {ch.name}}, ch.doc, "application/json")
	case "minio.delete_policy":
		_, _, err = c.call(ctx, "DELETE", "/remove-canned-policy", url.Values{"name": {ch.name}}, nil, "")
	case "minio.attach_policy", "minio.detach_policy":
		req := map[string]any{"policies": []string{ch.name}}
		if ch.user != "" {
			req["user"] = ch.user
		} else {
			req["group"] = ch.group
		}
		body, _ := json.Marshal(req)
		var enc []byte
		if enc, err = encryptData(c.creds.SecretKey, body); err != nil {
			return nil, err
		}
		suffix := "attach"
		if ch.op == "minio.detach_policy" {
			suffix = "detach"
		}
		var code int
		var b []byte
		code, b, err = c.call(ctx, "POST", "/idp/builtin/policy/"+suffix, nil, enc, "application/octet-stream")
		if err != nil && code == 400 {
			var e adminError
			_ = json.Unmarshal(b, &e)
			if e.Code == "XMinioAdminPolicyChangeAlreadyApplied" {
				err = nil // raced with another change to the same end state
			}
		}
	case "minio.set_user_status":
		_, _, err = c.call(ctx, "PUT", "/set-user-status", url.Values{"accessKey": {ch.user}, "status": {ch.status}}, nil, "")
	case "minio.set_bucket_quota":
		body, _ := json.Marshal(map[string]any{"quota": ch.quota, "size": ch.quota, "quotatype": "hard"})
		_, _, err = c.call(ctx, "PUT", "/set-bucket-quota", url.Values{"bucket": {ch.bucket}}, body, "application/json")
	}
	if err != nil {
		return nil, err
	}
	return &provider.ApplyResult{Applied: true, Output: []string{r.Operation + " " + ch.name + ch.user + ch.group + ch.bucket}}, nil
}

// Verify reads the state back.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	ch, err := parse(r)
	if err != nil {
		return nil, err
	}
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	st, err := c.read(ctx, ch)
	if err != nil {
		return nil, err
	}
	ok := ch.done(st)
	detail := ""
	switch ch.op {
	case "minio.put_policy":
		detail = "policy document read back matches"
	case "minio.delete_policy":
		detail = "policy no longer listed"
	case "minio.attach_policy", "minio.detach_policy":
		detail = ch.principal() + " policies: " + strings.Join(st.policies, ",")
	case "minio.set_user_status":
		detail = "status " + st.status
	case "minio.set_bucket_quota":
		detail = fmt.Sprintf("hard quota %d bytes", st.quota)
	}
	out := provider.Verified
	if !ok {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{{Name: strings.TrimPrefix(ch.op, "minio."), Passed: ok, Detail: detail}}}, nil
}
