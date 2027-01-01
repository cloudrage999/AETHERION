// Package jenkins is the first-party Jenkins provider. It discovers jobs (including folders),
// recent builds, agents and the build queue, triggers builds with declared parameters and waits
// for their result, and enables or disables jobs. It talks to the Jenkins JSON API with a user
// and API token; job definitions are read-only.
package jenkins

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

// Name is the provider identifier.
const Name = "jenkins"

// Provider implements provider.Provider for Jenkins.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var (
	segRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,99}$`)
	paramRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	queueRe = regexp.MustCompile(`/queue/item/([0-9]+)/?$`)
)

func client(cn provider.Connection) (*restclient.Client, error) {
	c, err := restclient.New(provider.StringParam(cn.Config, "url"), provider.BoolParam(cn.Config, "allow_http", false))
	if err != nil {
		return nil, err
	}
	u := provider.StringParam(cn.Config, "user")
	if u == "" || cn.Secret == "" {
		return nil, provider.WithCode(provider.Permanent("user and API token are required", nil), provider.CodeAuth)
	}
	c.User, c.Pass = u, cn.Secret
	return c, nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	job := provider.ParamSpec{Name: "job", Type: "string", Required: true, Description: "Job name; folders separated by /"}
	return provider.Capabilities{
		Name: Name, DisplayName: "Jenkins", Category: "ci", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Jenkins 2.4xx LTS (JDK 21)"}, Discover: provider.Supported,
		Config:     []provider.ParamSpec{{Name: "url", Type: "string", Required: true}, {Name: "user", Type: "string", Required: true}, {Name: "allow_http", Type: "bool", Default: false}},
		SecretHint: "The user's Jenkins API token (not the password).",
		Operations: []provider.OperationSpec{
			{Name: "jenkins.build", Title: "Run a build", Support: provider.Supported, BaseRisk: "medium", PlanExact: true,
				Description: "Triggers a build of a buildable job with parameters the job declares (unknown parameters are refused), waits for it to start and finish, and fails when the result is not SUCCESS.",
				Rollback:    "depends on the job: a build cannot be undone by Jenkins",
				Params:      []provider.ParamSpec{job, {Name: "parameters", Type: "object"}, {Name: "wait_minutes", Type: "int", Default: 30}}},
			{Name: "jenkins.disable_job", Title: "Disable job", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Disables a job so no new builds start (running builds continue).", Rollback: "jenkins.enable_job",
				Undo: provider.UndoBy("jenkins.enable_job", "job"), Params: []provider.ParamSpec{job}},
			{Name: "jenkins.enable_job", Title: "Enable job", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Enables a disabled job.", Rollback: "jenkins.disable_job",
				Undo: provider.UndoBy("jenkins.disable_job", "job"), Params: []provider.ParamSpec{job}},
		},
		Limitations: []string{"Job definitions (config.xml, Jenkinsfiles) are read-only.", "Folders are discovered two levels deep.",
			"Verification of a build checks the job's latest completed build; concurrent builds of the same job are not told apart.", "Plugins and credentials are not managed."},
		CatalogIDs: []string{"CAP-INT-027"},
	}
}

// ValidateConfig checks configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := restclient.New(provider.StringParam(m, "url"), provider.BoolParam(m, "allow_http", false))
	if err == nil && provider.StringParam(m, "user") == "" {
		return provider.Business("user is required")
	}
	return err
}

// Health reads the root API.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := client(cn)
	if err != nil {
		return err
	}
	var root struct {
		Mode string `json:"mode"`
	}
	code, err := c.Do(ctx, "GET", "/api/json?tree=mode", nil, &root)
	if err == nil && (code == 404 || root.Mode == "") {
		return provider.Permanent("not a Jenkins API", nil)
	}
	return err
}

// jobPath turns "a/b" into "/job/a/job/b".
func jobPath(name string) (string, error) {
	parts := strings.Split(name, "/")
	if len(parts) > 5 {
		return "", provider.Business("job paths are at most 5 folders deep")
	}
	var b strings.Builder
	for _, p := range parts {
		if !segRe.MatchString(p) {
			return "", provider.Business("job name %q is not valid", name)
		}
		b.WriteString("/job/" + url.PathEscape(p))
	}
	return b.String(), nil
}

type build struct {
	Number    int    `json:"number"`
	Result    string `json:"result"`
	Building  bool   `json:"building"`
	Timestamp int64  `json:"timestamp"`
	Duration  int64  `json:"duration"`
	URL       string `json:"url"`
}

type jobInfo struct {
	Class     string  `json:"_class"`
	Name      string  `json:"name"`
	FullName  string  `json:"fullName"`
	Color     string  `json:"color"`
	Buildable bool    `json:"buildable"`
	InQueue   bool    `json:"inQueue"`
	LastBuild *build  `json:"lastBuild"`
	LastDone  *build  `json:"lastCompletedBuild"`
	Builds    []build `json:"builds"`
	Jobs      []jobInfo
	Property  []struct {
		Defs []struct {
			Name    string `json:"name"`
			Type    string `json:"type"`
			Default *struct {
				Value any `json:"value"`
			} `json:"defaultParameterValue"`
		} `json:"parameterDefinitions"`
	} `json:"property"`
}

const buildTree = "number,result,building,timestamp,duration,url"

func (j *jobInfo) params() map[string]bool {
	out := map[string]bool{}
	for _, p := range j.Property {
		for _, d := range p.Defs {
			out[d.Name] = true
		}
	}
	return out
}

func getJob(ctx context.Context, c *restclient.Client, name string) (*jobInfo, error) {
	path, err := jobPath(name)
	if err != nil {
		return nil, err
	}
	var j jobInfo
	tree := "_class,name,fullName,color,buildable,inQueue,lastBuild[" + buildTree + "],lastCompletedBuild[" + buildTree + "],property[parameterDefinitions[name,type,defaultParameterValue[value]]]"
	code, err := c.Do(ctx, "GET", path+"/api/json?tree="+url.QueryEscape(tree), nil, &j)
	if err != nil {
		return nil, err
	}
	if code == 404 {
		return nil, provider.WithCode(provider.Business("job %q does not exist", name), provider.CodeNotFound)
	}
	return &j, nil
}

// Discover lists jobs (two folder levels), recent builds, agents and the queue length.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	jobTree := "_class,name,fullName,color,buildable,builds[" + buildTree + "]{0,5}"
	var root struct {
		Jobs []jobInfo `json:"jobs"`
	}
	tree := "jobs[" + jobTree + ",jobs[" + jobTree + ",jobs[" + jobTree + "]]]"
	if _, err := c.Do(ctx, "GET", "/api/json?tree="+url.QueryEscape(tree), nil, &root); err != nil {
		return nil, err
	}
	var comp struct {
		Computer []struct {
			DisplayName  string `json:"displayName"`
			Offline      bool   `json:"offline"`
			NumExecutors int    `json:"numExecutors"`
			Idle         bool   `json:"idle"`
		} `json:"computer"`
		Busy int `json:"busyExecutors"`
		All  int `json:"totalExecutors"`
	}
	if _, err := c.Do(ctx, "GET", "/computer/api/json?tree="+url.QueryEscape("busyExecutors,totalExecutors,computer[displayName,offline,numExecutors,idle]"), nil, &comp); err != nil {
		return nil, err
	}
	var queue struct {
		Items []any `json:"items"`
	}
	_, _ = c.Do(ctx, "GET", "/queue/api/json?tree=items[id]", nil, &queue)
	u, _ := url.Parse(c.Base)
	rootRef := "jenkins://" + u.Host + u.Path
	o := &provider.Observation{ObservedAt: time.Now().UTC()}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "jenkins.controller", Name: u.Host, ProviderRef: rootRef,
		ObservedState: map[string]any{"queue": len(queue.Items), "busy_executors": comp.Busy, "total_executors": comp.All}})
	for _, a := range comp.Computer {
		ref := rootRef + "/agent/" + a.DisplayName
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "jenkins.agent", Name: a.DisplayName, ProviderRef: ref,
			Attrs: map[string]any{"executors": a.NumExecutors}, ObservedState: map[string]any{"offline": a.Offline, "idle": a.Idle}})
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: rootRef, DstRef: ref, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
	}
	var walk func(parent string, js []jobInfo)
	walk = func(parent string, js []jobInfo) {
		sort.Slice(js, func(i, k int) bool { return js[i].FullName < js[k].FullName })
		for _, j := range js {
			ref := rootRef + "/job/" + j.FullName
			folder := strings.Contains(j.Class, "Folder") || strings.Contains(j.Class, "MultiBranch")
			typ := "jenkins.job"
			if folder {
				typ = "jenkins.folder"
			}
			state := map[string]any{"color": j.Color}
			attrs := map[string]any{"class": j.Class}
			if !folder {
				state["buildable"] = j.Buildable
				var recent []map[string]any
				for _, b := range j.Builds {
					recent = append(recent, map[string]any{"number": b.Number, "result": b.Result, "building": b.Building, "duration_ms": b.Duration, "at": time.UnixMilli(b.Timestamp).UTC()})
				}
				attrs["recent_builds"] = recent
				if len(j.Builds) > 0 {
					state["last_result"], state["last_build"] = j.Builds[0].Result, j.Builds[0].Number
				}
			}
			o.Entities = append(o.Entities, provider.EntityObservation{Type: typ, Name: j.FullName, ProviderRef: ref, Attrs: attrs, ObservedState: state})
			o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: parent, DstRef: ref, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
			walk(ref, j.Jobs)
		}
	}
	walk(rootRef, root.Jobs)
	return o, nil
}

func buildParams(j *jobInfo, raw map[string]any) (url.Values, error) {
	declared := j.params()
	q := url.Values{}
	for k, v := range raw {
		if !paramRe.MatchString(k) || !declared[k] {
			return nil, provider.Business("parameter %q is not declared by the job", k)
		}
		switch x := v.(type) {
		case string:
			q.Set(k, x)
		case bool:
			q.Set(k, strconv.FormatBool(x))
		case float64:
			q.Set(k, strconv.FormatFloat(x, 'f', -1, 64))
		default:
			return nil, provider.Business("parameter %q must be a string, number or boolean", k)
		}
	}
	return q, nil
}

// Plan checks the job and parameters, or states the enable/disable.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	name := provider.StringParam(r.Params, "job")
	j, err := getJob(ctx, c, name)
	if err != nil {
		return nil, err
	}
	ref := "jenkins:job/" + name
	switch r.Operation {
	case "jenkins.build":
		raw, _ := r.Params["parameters"].(map[string]any)
		q, err := buildParams(j, raw)
		if err != nil {
			return nil, err
		}
		if !j.Buildable {
			return nil, provider.Business("job %q is not buildable (disabled or a folder)", name)
		}
		pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"parameters": q, "in_queue": j.InQueue},
			Changes: []provider.PlannedChange{{Action: "build", Type: "jenkins.job", ProviderRef: ref, Detail: "trigger a build of " + name}}}
		if j.LastDone != nil {
			pl.Facts["last_result"] = j.LastDone.Result
		}
		if j.InQueue {
			pl.Warnings = append(pl.Warnings, "a build of this job is already queued; Jenkins may merge identical requests")
		}
		return pl, nil
	case "jenkins.disable_job", "jenkins.enable_job":
		want := r.Operation == "jenkins.enable_job"
		disabled := j.Color == "disabled" || strings.HasPrefix(j.Color, "disabled")
		if disabled != want {
			return &provider.Plan{Exact: true, Noop: true, TargetRef: ref, Changes: []provider.PlannedChange{{Action: "noop", Type: "jenkins.job", ProviderRef: ref}}}, nil
		}
		action := map[bool]string{true: "enable", false: "disable"}[want]
		return &provider.Plan{Exact: true, TargetRef: ref, Changes: []provider.PlannedChange{{Action: "update", Type: "jenkins.job", ProviderRef: ref, Detail: action + " " + name}}}, nil
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

// Apply triggers and waits for the build, or toggles the job.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	name := provider.StringParam(r.Params, "job")
	path, err := jobPath(name)
	if err != nil {
		return nil, err
	}
	switch r.Operation {
	case "jenkins.disable_job", "jenkins.enable_job":
		action := strings.TrimSuffix(strings.TrimPrefix(r.Operation, "jenkins."), "_job")
		if _, err := c.Do(ctx, "POST", path+"/"+action, []byte{}, nil); err != nil {
			return nil, err
		}
		return &provider.ApplyResult{Applied: true, Output: []string{name + " " + action + "d"}}, nil
	case "jenkins.build":
	default:
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	j, err := getJob(ctx, c, name)
	if err != nil {
		return nil, err
	}
	raw, _ := r.Params["parameters"].(map[string]any)
	q, err := buildParams(j, raw)
	if err != nil {
		return nil, err
	}
	endpoint := path + "/build"
	if len(j.params()) > 0 {
		endpoint = path + "/buildWithParameters"
	}
	if len(q) > 0 {
		endpoint += "?" + q.Encode()
	}
	code, hdr, _, err := c.Full(ctx, "POST", endpoint, []byte{}, "application/x-www-form-urlencoded")
	if err != nil {
		return nil, err
	}
	m := queueRe.FindStringSubmatch(hdr.Get("Location"))
	if code != 201 || m == nil {
		return nil, provider.Transient(fmt.Sprintf("Jenkins accepted the request (%d) without a queue item", code), nil)
	}
	wait := time.Duration(provider.IntParam(r.Params, "wait_minutes", 30)) * time.Minute
	if wait <= 0 || wait > 6*time.Hour {
		wait = 30 * time.Minute
	}
	deadline := time.Now().Add(wait)
	var number int
	for number == 0 {
		var item struct {
			Cancelled  bool   `json:"cancelled"`
			Why        string `json:"why"`
			Executable *struct {
				Number int `json:"number"`
			} `json:"executable"`
		}
		if _, err := c.Do(ctx, "GET", "/queue/item/"+m[1]+"/api/json", nil, &item); err != nil {
			return nil, err
		}
		if item.Cancelled {
			return nil, provider.Business("the queued build was cancelled")
		}
		if item.Executable != nil {
			number = item.Executable.Number
			break
		}
		if time.Now().After(deadline) {
			return nil, provider.WithCode(provider.Transient("build did not start: "+item.Why, nil), provider.CodeTimeout)
		}
		if err := sleep(ctx, time.Second); err != nil {
			return nil, err
		}
	}
	for {
		var b build
		if _, err := c.Do(ctx, "GET", fmt.Sprintf("%s/%d/api/json?tree=%s", path, number, buildTree), nil, &b); err != nil {
			return nil, err
		}
		if !b.Building && b.Result != "" {
			line := fmt.Sprintf("%s #%d finished %s in %s", name, number, b.Result, time.Duration(b.Duration)*time.Millisecond)
			if b.Result != "SUCCESS" {
				return nil, provider.Business("%s", line)
			}
			return &provider.ApplyResult{Applied: true, Output: []string{line, b.URL}}, nil
		}
		if time.Now().After(deadline) {
			return nil, provider.WithCode(provider.Transient(fmt.Sprintf("%s #%d still running after %s", name, number, wait), nil), provider.CodeTimeout)
		}
		if err := sleep(ctx, 2*time.Second); err != nil {
			return nil, err
		}
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// Verify reads the job back.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	name := provider.StringParam(r.Params, "job")
	j, err := getJob(ctx, c, name)
	if err != nil {
		return nil, err
	}
	var check provider.Check
	switch r.Operation {
	case "jenkins.build":
		ok := j.LastDone != nil && j.LastDone.Result == "SUCCESS"
		detail := "no completed build"
		if j.LastDone != nil {
			detail = fmt.Sprintf("#%d %s", j.LastDone.Number, j.LastDone.Result)
		}
		check = provider.Check{Name: "the job's latest completed build succeeded", Passed: ok, Detail: detail}
	case "jenkins.disable_job":
		check = provider.Check{Name: "the job is disabled", Passed: !j.Buildable, Detail: j.Color}
	case "jenkins.enable_job":
		check = provider.Check{Name: "the job is buildable", Passed: j.Buildable, Detail: j.Color}
	default:
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	out := provider.Verified
	if !check.Passed {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{check}}, nil
}
