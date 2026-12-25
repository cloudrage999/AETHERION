package forgejo

import (
	"context"
	"fmt"
	"net/url"
	"slices"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

type change struct {
	op, owner, name, branch string
	visibility, desc, defBr string
	private, archived       bool
	rule                    protection
}

func parse(cn provider.Connection, r provider.ChangeRequest) (change, error) {
	p := r.Params
	ch := change{op: r.Operation, owner: provider.StringParam(p, "owner"), name: provider.StringParam(p, "name"), branch: provider.StringParam(p, "branch")}
	switch r.Operation {
	case "forgejo.create_org":
		ch.visibility = provider.StringParam(p, "visibility")
		if ch.visibility == "" {
			ch.visibility = "private"
		}
		if !slices.Contains([]string{"private", "limited", "public"}, ch.visibility) {
			return ch, provider.Business("visibility must be private, limited or public")
		}
		ch.owner = ch.name
	case "forgejo.create_repo":
		ch.private = provider.BoolParam(p, "private", true)
		ch.desc, ch.defBr = provider.StringParam(p, "description"), provider.StringParam(p, "default_branch")
		if ch.defBr == "" {
			ch.defBr = "main"
		}
		if !branchRe.MatchString(ch.defBr) {
			return ch, provider.Business("default_branch is not a valid branch name")
		}
	case "forgejo.archive_repo":
		if _, ok := p["archived"]; !ok {
			return ch, provider.Business("archived is required")
		}
		ch.archived = provider.BoolParam(p, "archived", true)
	case "forgejo.set_branch_protection", "forgejo.remove_branch_protection":
		if !branchRe.MatchString(ch.branch) {
			return ch, provider.Business("branch must be a branch name or glob pattern")
		}
		if r.Operation == "forgejo.set_branch_protection" {
			ch.rule = protection{Rule: ch.branch, RequiredApprovals: provider.IntParam(p, "required_approvals", 1), RequireSigned: provider.BoolParam(p, "require_signed_commits", false),
				BlockOnRejected: provider.BoolParam(p, "block_on_rejected_reviews", true), DismissStale: provider.BoolParam(p, "dismiss_stale_approvals", true),
				EnablePush: provider.BoolParam(p, "allow_push", false), StatusCheckContexts: provider.StringListParam(p, "status_checks")}
			ch.rule.EnableStatusCheck = len(ch.rule.StatusCheckContexts) > 0
			if ch.rule.RequiredApprovals < 0 || ch.rule.RequiredApprovals > 20 {
				return ch, provider.Business("required_approvals must be 0 to 20")
			}
		}
	default:
		return ch, provider.Business("unknown operation %q", r.Operation)
	}
	if !nameRe.MatchString(ch.owner) || (r.Operation != "forgejo.create_org" && !nameRe.MatchString(ch.name)) {
		return ch, provider.Business("owner and name must be letters, digits, _ . - (at most 100)")
	}
	if !allowedOrg(cn, ch.owner) {
		return ch, provider.WithCode(provider.Business("organization %s is outside the connection's orgs", ch.owner), provider.CodeAuth)
	}
	return ch, nil
}

func (ch change) repoPath() string {
	return api + "/repos/" + url.PathEscape(ch.owner) + "/" + url.PathEscape(ch.name)
}

func getProtection(ctx context.Context, c *restclient.Client, ch change) (*protection, error) {
	var pr protection
	code, err := c.Do(ctx, "GET", ch.repoPath()+"/branch_protections/"+url.PathEscape(ch.branch), nil, &pr)
	if err != nil || code == 404 {
		return nil, err
	}
	return &pr, nil
}

// same compares the fields this provider sets.
func same(a, b protection) bool {
	return a.RequiredApprovals == b.RequiredApprovals && a.RequireSigned == b.RequireSigned && a.BlockOnRejected == b.BlockOnRejected &&
		a.DismissStale == b.DismissStale && a.EnablePush == b.EnablePush && a.EnableStatusCheck == b.EnableStatusCheck &&
		slices.Equal(sortedCopy(a.StatusCheckContexts), sortedCopy(b.StatusCheckContexts))
}

func sortedCopy(s []string) []string {
	c := append([]string{}, s...)
	slices.Sort(c)
	return c
}

type state struct {
	org  *org
	repo *repo
	prot *protection
}

func read(ctx context.Context, c *restclient.Client, ch change) (state, error) {
	var st state
	var err error
	if st.org, err = getOrg(ctx, c, ch.owner); err != nil || ch.op == "forgejo.create_org" {
		return st, err
	}
	if st.repo, err = getRepo(ctx, c, ch.owner, ch.name); err != nil || st.repo == nil {
		return st, err
	}
	if ch.branch != "" {
		st.prot, err = getProtection(ctx, c, ch)
	}
	return st, err
}

func (ch change) done(st state) bool {
	switch ch.op {
	case "forgejo.create_org":
		return st.org != nil
	case "forgejo.create_repo":
		return st.repo != nil
	case "forgejo.archive_repo":
		return st.repo != nil && st.repo.Archived == ch.archived
	case "forgejo.set_branch_protection":
		return st.prot != nil && same(*st.prot, ch.rule)
	case "forgejo.remove_branch_protection":
		return st.prot == nil
	}
	return false
}

// Plan states the exact change.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	ch, err := parse(cn, r)
	if err != nil {
		return nil, err
	}
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	st, err := read(ctx, c, ch)
	if err != nil {
		return nil, err
	}
	u, _ := url.Parse(c.Base)
	root := "forgejo://" + u.Host + "/" + ch.owner
	pl := &provider.Plan{Exact: true, TargetRef: root + "/" + ch.name, Facts: map[string]any{}}
	add := func(action, typ, detail string) {
		pl.Changes = append(pl.Changes, provider.PlannedChange{Action: action, Type: typ, ProviderRef: pl.TargetRef, Detail: detail})
	}
	if ch.op != "forgejo.create_org" && st.org == nil {
		return nil, provider.WithCode(provider.Business("organization %s does not exist", ch.owner), provider.CodeNotFound)
	}
	switch ch.op {
	case "forgejo.create_org":
		pl.TargetRef = root
		if st.org != nil && st.org.Visibility != ch.visibility {
			return nil, provider.WithCode(provider.Business("organization %s exists with visibility %s", ch.owner, st.org.Visibility), provider.CodeConflict)
		}
		add("create", "forgejo.org", "visibility "+ch.visibility)
		if ch.visibility == "public" {
			pl.Warnings = append(pl.Warnings, "a public organization is visible to anyone who can reach the forge")
		}
	case "forgejo.create_repo":
		if st.repo != nil && st.repo.Private != ch.private {
			return nil, provider.WithCode(provider.Business("repository exists with private=%v", st.repo.Private), provider.CodeConflict)
		}
		add("create", "forgejo.repository", fmt.Sprintf("private=%v default_branch=%s", ch.private, ch.defBr))
		if !ch.private {
			pl.Warnings = append(pl.Warnings, "the repository will be public")
		}
	case "forgejo.archive_repo", "forgejo.set_branch_protection", "forgejo.remove_branch_protection":
		if st.repo == nil {
			return nil, provider.WithCode(provider.Business("repository %s/%s does not exist", ch.owner, ch.name), provider.CodeNotFound)
		}
		switch ch.op {
		case "forgejo.archive_repo":
			pl.Facts["previous_archived"] = st.repo.Archived
			add("update", "forgejo.repository", fmt.Sprintf("archived %v -> %v", st.repo.Archived, ch.archived))
		case "forgejo.set_branch_protection":
			if st.prot != nil {
				pl.Facts["previous_rule"] = *st.prot
			}
			action := "create"
			if st.prot != nil {
				action = "update"
			}
			add(action, "forgejo.branch_protection", fmt.Sprintf("%s: approvals=%d signed=%v push=%v checks=%v", ch.branch, ch.rule.RequiredApprovals, ch.rule.RequireSigned, ch.rule.EnablePush, ch.rule.StatusCheckContexts))
			if ch.rule.EnablePush && ch.rule.RequiredApprovals == 0 {
				pl.Warnings = append(pl.Warnings, "anyone with write access can push to "+ch.branch+" without review")
			}
		case "forgejo.remove_branch_protection":
			if st.prot != nil {
				pl.Facts["previous_rule"] = *st.prot
			}
			if ch.branch == st.repo.DefaultBranch {
				pl.Warnings = append(pl.Warnings, "this unprotects the default branch: direct and force pushes become possible")
			}
			add("delete", "forgejo.branch_protection", ch.branch)
		}
	}
	if ch.done(st) {
		pl.Noop, pl.Changes, pl.Warnings = true, nil, nil
	}
	return pl, nil
}

func (ch change) body() map[string]any {
	return map[string]any{"rule_name": ch.branch, "enable_push": ch.rule.EnablePush, "required_approvals": ch.rule.RequiredApprovals,
		"require_signed_commits": ch.rule.RequireSigned, "block_on_rejected_reviews": ch.rule.BlockOnRejected, "dismiss_stale_approvals": ch.rule.DismissStale,
		"enable_status_check": ch.rule.EnableStatusCheck, "status_check_contexts": append([]string{}, ch.rule.StatusCheckContexts...)}
}

func expect(code int, err error, want ...int) error {
	if err != nil {
		return err
	}
	if !slices.Contains(want, code) {
		if code == 401 || code == 403 {
			return provider.WithCode(provider.Permanent(fmt.Sprintf("the forge refused the change (%d)", code), nil), provider.CodeAuth)
		}
		if code == 409 || code == 422 {
			return provider.WithCode(provider.Business("the forge answered %d", code), provider.CodeConflict)
		}
		return provider.Business("the forge answered %d", code)
	}
	return nil
}

// Apply makes the change; nothing when the end state holds.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	pl, err := p.Plan(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	if pl.Noop {
		return &provider.ApplyResult{Applied: false, Output: []string{"already in the requested state"}}, nil
	}
	ch, _ := parse(cn, r)
	c, _ := client(cn)
	var code int
	switch ch.op {
	case "forgejo.create_org":
		code, err = c.Do(ctx, "POST", api+"/orgs", map[string]any{"username": ch.owner, "visibility": ch.visibility}, nil)
		err = expect(code, err, 201)
	case "forgejo.create_repo":
		code, err = c.Do(ctx, "POST", api+"/orgs/"+url.PathEscape(ch.owner)+"/repos", map[string]any{"name": ch.name, "private": ch.private,
			"description": ch.desc, "default_branch": ch.defBr, "auto_init": true}, nil)
		err = expect(code, err, 201)
	case "forgejo.archive_repo":
		code, err = c.Do(ctx, "PATCH", ch.repoPath(), map[string]any{"archived": ch.archived}, nil)
		err = expect(code, err, 200)
	case "forgejo.set_branch_protection":
		if _, exists := pl.Facts["previous_rule"]; exists {
			code, err = c.Do(ctx, "PATCH", ch.repoPath()+"/branch_protections/"+url.PathEscape(ch.branch), ch.body(), nil)
			err = expect(code, err, 200)
		} else {
			code, err = c.Do(ctx, "POST", ch.repoPath()+"/branch_protections", ch.body(), nil)
			err = expect(code, err, 201)
		}
	case "forgejo.remove_branch_protection":
		code, err = c.Do(ctx, "DELETE", ch.repoPath()+"/branch_protections/"+url.PathEscape(ch.branch), nil, nil)
		err = expect(code, err, 204, 404)
	}
	if err != nil {
		return nil, err
	}
	return &provider.ApplyResult{Applied: true, Output: []string{fmt.Sprintf("%s %s/%s %s", ch.op, ch.owner, ch.name, ch.branch)}}, nil
}

// Verify reads the state back.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	ch, err := parse(cn, r)
	if err != nil {
		return nil, err
	}
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	st, err := read(ctx, c, ch)
	if err != nil {
		return nil, err
	}
	ok := ch.done(st)
	detail := "end state read back"
	if ch.op == "forgejo.create_repo" && st.repo != nil {
		detail = fmt.Sprintf("repository exists, private=%v, default branch %s", st.repo.Private, st.repo.DefaultBranch)
		ok = ok && st.repo.Private == ch.private
	}
	out := provider.Verified
	if !ok {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{{Name: ch.op, Passed: ok, Detail: detail}}}, nil
}
