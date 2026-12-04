package delivery

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// VerifyGitHubSignature checks the X-Hub-Signature-256 header (HMAC-SHA256 of the body).
func VerifyGitHubSignature(secret string, body []byte, header string) bool {
	got, ok := strings.CutPrefix(header, "sha256=")
	if !ok || secret == "" {
		return false
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write(body)
	want := hex.EncodeToString(m.Sum(nil))
	return hmac.Equal([]byte(got), []byte(want))
}

// VerifyGitLabToken checks the X-Gitlab-Token header in constant time.
func VerifyGitLabToken(secret, header string) bool {
	return secret != "" && subtle.ConstantTimeCompare([]byte(secret), []byte(header)) == 1
}

// FromGitHubWorkflowRun maps a GitHub "workflow_run" webhook payload to a run.
func FromGitHubWorkflowRun(body []byte) (*RunInput, error) {
	var p struct {
		Action      string `json:"action"`
		WorkflowRun *struct {
			ID         int64      `json:"id"`
			RunNumber  int        `json:"run_number"`
			HeadSHA    string     `json:"head_sha"`
			HeadBranch string     `json:"head_branch"`
			Status     string     `json:"status"`
			Conclusion string     `json:"conclusion"`
			HTMLURL    string     `json:"html_url"`
			Event      string     `json:"event"`
			StartedAt  *time.Time `json:"run_started_at"`
			UpdatedAt  *time.Time `json:"updated_at"`
			Actor      struct {
				Login string `json:"login"`
			} `json:"triggering_actor"`
		} `json:"workflow_run"`
	}
	if err := json.Unmarshal(body, &p); err != nil || p.WorkflowRun == nil {
		return nil, fmt.Errorf("not a GitHub workflow_run event")
	}
	w := p.WorkflowRun
	in := &RunInput{ExternalID: strconv.FormatInt(w.ID, 10), Number: &w.RunNumber, CommitSHA: w.HeadSHA, Ref: "refs/heads/" + w.HeadBranch,
		URL: w.HTMLURL, TriggeredBy: w.Actor.Login, StartedAt: w.StartedAt}
	switch w.Status {
	case "queued", "requested", "waiting", "pending":
		in.Status = "queued"
	case "in_progress":
		in.Status = "running"
	case "completed":
		in.FinishedAt = w.UpdatedAt
		switch w.Conclusion {
		case "success":
			in.Status = "succeeded"
		case "cancelled", "skipped":
			in.Status = "cancelled"
		default:
			in.Status = "failed"
		}
	default:
		return nil, fmt.Errorf("unknown workflow_run status %q", w.Status)
	}
	return in, nil
}

// FromGitLabPipeline maps a GitLab "Pipeline Hook" payload to a run, with one stage per build.
func FromGitLabPipeline(body []byte) (*RunInput, error) {
	var p struct {
		ObjectKind string `json:"object_kind"`
		Attrs      struct {
			ID         int64  `json:"id"`
			IID        int    `json:"iid"`
			SHA        string `json:"sha"`
			Ref        string `json:"ref"`
			Status     string `json:"status"`
			CreatedAt  string `json:"created_at"`
			FinishedAt string `json:"finished_at"`
			URL        string `json:"url"`
		} `json:"object_attributes"`
		User struct {
			Username string `json:"username"`
		} `json:"user"`
		Builds []struct {
			Name   string `json:"name"`
			Stage  string `json:"stage"`
			Status string `json:"status"`
		} `json:"builds"`
	}
	if err := json.Unmarshal(body, &p); err != nil || p.ObjectKind != "pipeline" {
		return nil, fmt.Errorf("not a GitLab pipeline event")
	}
	a := p.Attrs
	in := &RunInput{ExternalID: strconv.FormatInt(a.ID, 10), Number: &a.IID, CommitSHA: a.SHA, Ref: "refs/heads/" + a.Ref, URL: a.URL, TriggeredBy: p.User.Username}
	parse := func(s string) *time.Time {
		for _, f := range []string{"2006-01-02 15:04:05 MST", time.RFC3339} {
			if t, err := time.Parse(f, s); err == nil {
				return &t
			}
		}
		return nil
	}
	in.StartedAt, in.FinishedAt = parse(a.CreatedAt), parse(a.FinishedAt)
	m := map[string]string{"created": "queued", "waiting_for_resource": "queued", "preparing": "queued", "pending": "queued", "scheduled": "queued",
		"running": "running", "success": "succeeded", "failed": "failed", "canceled": "cancelled", "skipped": "cancelled", "manual": "queued"}
	st, ok := m[a.Status]
	if !ok {
		return nil, fmt.Errorf("unknown GitLab pipeline status %q", a.Status)
	}
	in.Status = st
	for _, b := range p.Builds {
		in.Stages = append(in.Stages, Stage{Name: b.Stage + "/" + b.Name, Status: m[b.Status]})
	}
	return in, nil
}
