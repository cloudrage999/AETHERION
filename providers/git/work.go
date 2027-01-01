package git

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

// Export limits that apply whatever the caller asks for.
const (
	maxIssues   = 5000
	maxComments = 500
	maxPages    = 1000
	maxBody     = 256 << 10
	pageSize    = 50
)

// ExportWork reads a repository's milestones, issues with their comments, and wiki pages
// through the Gitea/Forgejo REST API (CAP-MIG-031). Pull requests are left out. It only reads.
func (p *Provider) ExportWork(ctx context.Context, cn provider.Connection, repo string, lim provider.WorkLimits) (*provider.WorkExport, error) {
	if !ValidRepository(repo) || strings.Count(repo, "/") != 1 {
		return nil, provider.Permanent("repository must be owner/name", nil)
	}
	s, err := open(cn)
	if err != nil {
		return nil, err
	}
	c, err := restclient.New(s.base.String()+"/api/v1", s.base.Scheme == "http")
	if err != nil {
		return nil, err
	}
	if cn.Secret != "" {
		c.Header = map[string]string{"Authorization": "token " + cn.Secret}
	}
	lim.Issues = clamp(lim.Issues, maxIssues)
	lim.CommentsPerItem = clamp(lim.CommentsPerItem, maxComments)
	lim.Pages = clamp(lim.Pages, maxPages)
	base := "/repos/" + repo
	var info struct {
		HasIssues bool `json:"has_issues"`
		HasWiki   bool `json:"has_wiki"`
	}
	code, err := c.Do(ctx, "GET", base, nil, &info)
	if err != nil {
		return nil, err
	}
	if code == 404 {
		return nil, provider.WithCode(provider.Permanent("repository not found (or not visible to the credentials)", nil), provider.CodeNotFound)
	}
	out := &provider.WorkExport{System: "gitea", Repository: repo, Milestones: []provider.WorkMilestone{}, Issues: []provider.WorkIssue{}, Pages: []provider.WikiPage{}}

	for page := 1; ; page++ {
		var ms []struct {
			Title       string  `json:"title"`
			Description string  `json:"description"`
			State       string  `json:"state"`
			Due         *string `json:"due_on"`
		}
		if _, err := c.Do(ctx, "GET", fmt.Sprintf("%s/milestones?state=all&limit=%d&page=%d", base, pageSize, page), nil, &ms); err != nil {
			return nil, err
		}
		for _, m := range ms {
			w := provider.WorkMilestone{Title: m.Title, Description: cut(m.Description), State: m.State}
			if m.Due != nil && len(*m.Due) >= 10 {
				w.Due = (*m.Due)[:10]
			}
			out.Milestones = append(out.Milestones, w)
		}
		if len(ms) < pageSize || len(out.Milestones) >= 1000 {
			break
		}
	}

	if info.HasIssues {
	issues:
		for page := 1; ; page++ {
			var is []struct {
				Number    int     `json:"number"`
				Title     string  `json:"title"`
				Body      string  `json:"body"`
				State     string  `json:"state"`
				HTMLURL   string  `json:"html_url"`
				CreatedAt string  `json:"created_at"`
				Due       *string `json:"due_date"`
				Comments  int     `json:"comments"`
				User      struct {
					Login string `json:"login"`
				} `json:"user"`
				Labels []struct {
					Name string `json:"name"`
				} `json:"labels"`
				Milestone *struct {
					Title string `json:"title"`
				} `json:"milestone"`
				Assignees []struct {
					Login string `json:"login"`
				} `json:"assignees"`
			}
			if _, err := c.Do(ctx, "GET", fmt.Sprintf("%s/issues?state=all&type=issues&limit=%d&page=%d", base, pageSize, page), nil, &is); err != nil {
				return nil, err
			}
			for _, i := range is {
				if len(out.Issues) >= lim.Issues {
					out.Truncated = append(out.Truncated, fmt.Sprintf("issues beyond the first %d", lim.Issues))
					break issues
				}
				w := provider.WorkIssue{Number: i.Number, Title: i.Title, Body: cut(i.Body), State: i.State, URL: i.HTMLURL, CreatedAt: i.CreatedAt,
					Author: i.User.Login, Labels: []string{}, Assignees: []string{}, Comments: []provider.WorkComment{}}
				if i.Due != nil && len(*i.Due) >= 10 {
					w.Due = (*i.Due)[:10]
				}
				for _, l := range i.Labels {
					w.Labels = append(w.Labels, l.Name)
				}
				for _, a := range i.Assignees {
					w.Assignees = append(w.Assignees, a.Login)
				}
				if i.Milestone != nil {
					w.Milestone = i.Milestone.Title
				}
				if i.Comments > 0 {
					if err := comments(ctx, c, base, &w, lim.CommentsPerItem, out); err != nil {
						return nil, err
					}
				}
				out.Issues = append(out.Issues, w)
			}
			if len(is) < pageSize {
				break
			}
		}
	}

	if info.HasWiki {
		var pages []struct {
			Title  string `json:"title"`
			SubURL string `json:"sub_url"`
		}
		for page := 1; ; page++ {
			var ps []struct {
				Title  string `json:"title"`
				SubURL string `json:"sub_url"`
			}
			code, b, err := c.Raw(ctx, "GET", fmt.Sprintf("%s/wiki/pages?limit=%d&page=%d", base, pageSize, page), nil, "application/json")
			if err != nil {
				return nil, err
			}
			if code == 404 {
				// "no such file or directory" means the wiki has no pages yet. Anything else
				// means the server could not read a wiki that exists (Gitea 1.22 reads the
				// wiki's "master" branch even when it lives on "main"): say so rather than
				// importing nothing silently.
				if !strings.Contains(string(b), "no such file or directory") {
					out.Warnings = append(out.Warnings, "the wiki exists but the server's API could not read it ("+strings.TrimSpace(snippet(b))+"); no pages were imported")
				}
				break
			}
			if err := json.Unmarshal(b, &ps); err != nil {
				return nil, provider.Transient("unreadable wiki page list", err)
			}
			pages = append(pages, ps...)
			if len(ps) < pageSize {
				break
			}
		}
		for _, pg := range pages {
			if len(out.Pages) >= lim.Pages {
				out.Truncated = append(out.Truncated, fmt.Sprintf("wiki pages beyond the first %d", lim.Pages))
				break
			}
			var body struct {
				Content string `json:"content_base64"`
			}
			if _, err := c.Do(ctx, "GET", base+"/wiki/page/"+url.PathEscape(pg.SubURL), nil, &body); err != nil {
				return nil, err
			}
			b, err := base64.StdEncoding.DecodeString(body.Content)
			if err != nil {
				return nil, provider.Transient("wiki page "+pg.Title+" is not valid base64", err)
			}
			out.Pages = append(out.Pages, provider.WikiPage{Title: pg.Title, Body: cut(string(b))})
		}
	}
	return out, nil
}

// comments reads an issue's comments; Gitea returns them in one response, oldest first.
func comments(ctx context.Context, c *restclient.Client, base string, w *provider.WorkIssue, limit int, out *provider.WorkExport) error {
	var cs []struct {
		ID        int64  `json:"id"`
		Body      string `json:"body"`
		CreatedAt string `json:"created_at"`
		User      struct {
			Login string `json:"login"`
		} `json:"user"`
	}
	if _, err := c.Do(ctx, "GET", fmt.Sprintf("%s/issues/%d/comments", base, w.Number), nil, &cs); err != nil {
		return err
	}
	for _, x := range cs {
		if len(w.Comments) >= limit {
			out.Truncated = append(out.Truncated, fmt.Sprintf("comments of #%d beyond the first %d", w.Number, limit))
			return nil
		}
		w.Comments = append(w.Comments, provider.WorkComment{ID: x.ID, Author: x.User.Login, Body: cut(x.Body), CreatedAt: x.CreatedAt})
	}
	return nil
}

func clamp(v, max int) int {
	if v <= 0 || v > max {
		return max
	}
	return v
}

// cut bounds one body; the cut is marked so it is never mistaken for the whole text.
func cut(s string) string {
	if len(s) <= maxBody {
		return s
	}
	return s[:maxBody] + "\n\n[truncated by the migration: the original is longer]"
}

func snippet(b []byte) string {
	if len(b) > 200 {
		return strings.ToValidUTF8(string(b[:200]), "")
	}
	return string(b)
}
