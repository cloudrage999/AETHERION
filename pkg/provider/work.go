package provider

import "context"

// WorkExport is project work read from a forge for a migration into AETHERION's work items
// and knowledge center (CAP-MIG-031). Bodies are Markdown as the forge stores them.
type WorkExport struct {
	System     string          `json:"system"`
	Repository string          `json:"repository"`
	Milestones []WorkMilestone `json:"milestones"`
	Issues     []WorkIssue     `json:"issues"`
	Pages      []WikiPage      `json:"pages"`
	// Truncated lists what was cut to stay inside the limits, so the report can say so.
	Truncated []string `json:"truncated,omitempty"`
	// Warnings are parts the server could not deliver.
	Warnings []string `json:"warnings,omitempty"`
}

// WorkMilestone is a forge milestone.
type WorkMilestone struct {
	Title       string `json:"title"`
	Description string `json:"description"`
	State       string `json:"state"` // open | closed
	Due         string `json:"due,omitempty"`
}

// WorkIssue is a forge issue (pull requests are not included).
type WorkIssue struct {
	Number    int           `json:"number"`
	Title     string        `json:"title"`
	Body      string        `json:"body"`
	State     string        `json:"state"` // open | closed
	Labels    []string      `json:"labels"`
	Milestone string        `json:"milestone,omitempty"`
	Assignees []string      `json:"assignees"`
	Author    string        `json:"author"`
	URL       string        `json:"url"`
	Due       string        `json:"due,omitempty"`
	CreatedAt string        `json:"created_at"`
	Comments  []WorkComment `json:"comments"`
}

// WorkComment is one issue comment.
type WorkComment struct {
	ID        int64  `json:"id"`
	Author    string `json:"author"`
	Body      string `json:"body"`
	CreatedAt string `json:"created_at"`
}

// WikiPage is one wiki page.
type WikiPage struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

// WorkLimits bounds an export.
type WorkLimits struct {
	Issues          int `json:"issues"`
	CommentsPerItem int `json:"comments_per_item"`
	Pages           int `json:"pages"`
}

// WorkSource is implemented by providers that can export a repository's issues, milestones
// and wiki.
type WorkSource interface {
	ExportWork(ctx context.Context, cn Connection, repo string, lim WorkLimits) (*WorkExport, error)
}
