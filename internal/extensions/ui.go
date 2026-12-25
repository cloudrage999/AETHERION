package extensions

// Declarative UI extensions (CAP-EXT-009). An extension can contribute pages to the console by
// declaring them in its manifest: text, forms whose fields the platform validates, results
// that show parts of the extension's output as a table, key-value list, list or JSON, and
// links. The console renders them with its own components only; an extension never ships
// HTML, scripts or styles, so a contributed page cannot run code in the browser or read
// anything the person can see elsewhere. Submitting a form invokes the extension in its
// sandbox like any other invocation (trigger "ui"), with the form values checked against the
// declaration first.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

// UI is what an extension contributes to the console.
type UI struct {
	Pages []Page `yaml:"pages" json:"pages"`
}

// Page is one contributed page.
type Page struct {
	ID    string `yaml:"id" json:"id"`
	Title string `yaml:"title" json:"title"`
	// Placement is navigation (its own page) or entity (a panel on inventory entity pages).
	Placement   string   `yaml:"placement" json:"placement"`
	EntityKinds []string `yaml:"entity_kinds,omitempty" json:"entity_kinds,omitempty"`
	Blocks      []Block  `yaml:"blocks" json:"blocks"`
}

// Block is one element of a page.
type Block struct {
	Type    string    `yaml:"type" json:"type"` // text | form | result | link
	Text    string    `yaml:"text,omitempty" json:"text,omitempty"`
	Fields  []UIField `yaml:"fields,omitempty" json:"fields,omitempty"`
	Submit  string    `yaml:"submit,omitempty" json:"submit,omitempty"`
	View    string    `yaml:"view,omitempty" json:"view,omitempty"` // table | keyvalue | list | json
	Path    string    `yaml:"path,omitempty" json:"path,omitempty"` // dotted keys into the output
	Columns []Column  `yaml:"columns,omitempty" json:"columns,omitempty"`
	URL     string    `yaml:"url,omitempty" json:"url,omitempty"`
	Label   string    `yaml:"label,omitempty" json:"label,omitempty"`
}

// UIField is one input of a form.
type UIField struct {
	Name     string   `yaml:"name" json:"name"`
	Label    string   `yaml:"label" json:"label"`
	Type     string   `yaml:"type" json:"type"` // string | number | boolean | select
	Required bool     `yaml:"required,omitempty" json:"required,omitempty"`
	Options  []string `yaml:"options,omitempty" json:"options,omitempty"`
	Max      int      `yaml:"max_length,omitempty" json:"max_length,omitempty"`
}

// Column is one column of a table result.
type Column struct {
	Key   string `yaml:"key" json:"key"`
	Label string `yaml:"label" json:"label"`
}

var (
	uiIDRe   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,40}$`)
	keyRe    = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,40}$`)
	pathRe   = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,40}(\.[a-zA-Z_][a-zA-Z0-9_]{0,40}){0,5}$`)
	kindRe   = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,60}$`)
	uiBlocks = []string{"text", "form", "result", "link"}
	uiViews  = []string{"table", "keyvalue", "list", "json"}
	uiTypes  = []string{"string", "number", "boolean", "select"}
)

const (
	maxPages   = 10
	maxBlocks  = 20
	maxFields  = 20
	maxText    = 4000
	maxLabel   = 80
	maxOptions = 50
)

func plainLabel(s string) bool {
	return s != "" && len(s) <= maxLabel && !strings.ContainsAny(s, "<>\n")
}

// Validate checks the declaration.
func (u *UI) Validate() error {
	if len(u.Pages) == 0 || len(u.Pages) > maxPages {
		return bad("ui: between 1 and %d pages", maxPages)
	}
	seen := map[string]bool{}
	for _, p := range u.Pages {
		if !uiIDRe.MatchString(p.ID) || seen[p.ID] {
			return bad("ui: page id %q must be a unique lowercase name", p.ID)
		}
		seen[p.ID] = true
		if !plainLabel(p.Title) {
			return bad("ui page %s: title is plain text of at most %d characters", p.ID, maxLabel)
		}
		switch p.Placement {
		case "navigation":
			if len(p.EntityKinds) > 0 {
				return bad("ui page %s: entity_kinds is only for entity pages", p.ID)
			}
		case "entity":
			if len(p.EntityKinds) == 0 || len(p.EntityKinds) > 20 {
				return bad("ui page %s: an entity page names 1 to 20 entity_kinds", p.ID)
			}
			for _, k := range p.EntityKinds {
				if !kindRe.MatchString(k) {
					return bad("ui page %s: entity kind %q is not valid", p.ID, k)
				}
			}
		default:
			return bad("ui page %s: placement is navigation or entity", p.ID)
		}
		if len(p.Blocks) == 0 || len(p.Blocks) > maxBlocks {
			return bad("ui page %s: between 1 and %d blocks", p.ID, maxBlocks)
		}
		forms := 0
		for i, b := range p.Blocks {
			where := fmt.Sprintf("ui page %s block %d", p.ID, i+1)
			if !slices.Contains(uiBlocks, b.Type) {
				return bad("%s: type is one of %s", where, strings.Join(uiBlocks, ", "))
			}
			if b.Type != "text" && b.Text != "" {
				return bad("%s: only text blocks have text", where)
			}
			switch b.Type {
			case "text":
				if b.Text == "" || len(b.Text) > maxText {
					return bad("%s: text of 1 to %d characters", where, maxText)
				}
			case "form":
				forms++
				if forms > 1 {
					return bad("ui page %s: one form per page", p.ID)
				}
				if len(b.Fields) > maxFields {
					return bad("%s: at most %d fields", where, maxFields)
				}
				names := map[string]bool{}
				for _, f := range b.Fields {
					if !keyRe.MatchString(f.Name) || names[f.Name] {
						return bad("%s: field name %q must be a unique identifier", where, f.Name)
					}
					names[f.Name] = true
					if !plainLabel(f.Label) || !slices.Contains(uiTypes, f.Type) {
						return bad("%s: field %s needs a plain label and a type of %s", where, f.Name, strings.Join(uiTypes, ", "))
					}
					if (f.Type == "select") != (len(f.Options) > 0) || len(f.Options) > maxOptions {
						return bad("%s: field %s: select fields, and only they, list 1 to %d options", where, f.Name, maxOptions)
					}
					for _, o := range f.Options {
						if !plainLabel(o) {
							return bad("%s: field %s: options are plain text", where, f.Name)
						}
					}
					if f.Max < 0 || f.Max > 4000 {
						return bad("%s: field %s: max_length is 0 to 4000", where, f.Name)
					}
				}
				if b.Submit != "" && !plainLabel(b.Submit) {
					return bad("%s: submit is a plain label", where)
				}
			case "result":
				if !slices.Contains(uiViews, b.View) {
					return bad("%s: view is one of %s", where, strings.Join(uiViews, ", "))
				}
				if b.Path != "" && !pathRe.MatchString(b.Path) {
					return bad("%s: path is dotted keys such as labels or result.items", where)
				}
				if (b.View == "table") != (len(b.Columns) > 0) || len(b.Columns) > 12 {
					return bad("%s: table results, and only they, list 1 to 12 columns", where)
				}
				for _, c := range b.Columns {
					if !keyRe.MatchString(c.Key) || !plainLabel(c.Label) {
						return bad("%s: columns have a key and a plain label", where)
					}
				}
			case "link":
				u, err := url.Parse(b.URL)
				if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || len(b.URL) > 500 {
					return bad("%s: links are https addresses", where)
				}
				if !plainLabel(b.Label) {
					return bad("%s: a link needs a plain label", where)
				}
			}
		}
	}
	return nil
}

// Form returns a page's form fields.
func (p Page) Form() ([]UIField, bool) {
	for _, b := range p.Blocks {
		if b.Type == "form" {
			return b.Fields, true
		}
	}
	return nil, false
}

// CheckForm validates submitted values against the declared fields and returns them typed.
func (p Page) CheckForm(values map[string]any) (map[string]any, error) {
	fields, ok := p.Form()
	if !ok {
		return nil, bad("page %s has no form", p.ID)
	}
	out := map[string]any{}
	for k := range values {
		if !slices.ContainsFunc(fields, func(f UIField) bool { return f.Name == k }) {
			return nil, bad("field %s is not on the form", k)
		}
	}
	for _, f := range fields {
		v, set := values[f.Name]
		if !set || v == nil || v == "" {
			if f.Required {
				return nil, bad("%s is required", f.Label)
			}
			continue
		}
		switch f.Type {
		case "string", "select":
			s, ok := v.(string)
			if !ok {
				return nil, bad("%s must be text", f.Label)
			}
			if f.Max > 0 && len(s) > f.Max {
				return nil, bad("%s is limited to %d characters", f.Label, f.Max)
			}
			if f.Type == "select" && !slices.Contains(f.Options, s) {
				return nil, bad("%s must be one of %s", f.Label, strings.Join(f.Options, ", "))
			}
			out[f.Name] = s
		case "number":
			n, ok := v.(float64)
			if !ok {
				return nil, bad("%s must be a number", f.Label)
			}
			out[f.Name] = n
		case "boolean":
			b, ok := v.(bool)
			if !ok {
				return nil, bad("%s must be true or false", f.Label)
			}
			out[f.Name] = b
		}
	}
	return out, nil
}

// Contribution is one active install's pages.
type Contribution struct {
	InstallID string `json:"install_id"`
	Package   string `json:"package"`
	Version   string `json:"version"`
	Pages     []Page `json:"pages"`
}

// UIContributions lists the pages of active installs.
func (s *Service) UIContributions(ctx context.Context, tx pgx.Tx) ([]Contribution, error) {
	rows, err := tx.Query(ctx, `SELECT i.id::text, p.full_name, v.version, v.manifest_raw FROM ext_installs i JOIN ext_versions v ON v.id=i.version_id
		JOIN ext_packages p ON p.id=i.package_id WHERE i.status='active' AND v.status <> 'revoked' ORDER BY p.full_name`)
	if err != nil {
		return nil, err
	}
	type row struct{ id, pkg, version, raw string }
	rs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
		var x row
		return x, r.Scan(&x.id, &x.pkg, &x.version, &x.raw)
	})
	if err != nil {
		return nil, err
	}
	out := []Contribution{}
	for _, r := range rs {
		m, err := ParseManifest([]byte(r.raw))
		if err != nil || m.UI == nil {
			continue
		}
		out = append(out, Contribution{InstallID: r.id, Package: r.pkg, Version: r.version, Pages: m.UI.Pages})
	}
	return out, nil
}

// SubmitUI validates a page's form and invokes the extension with it.
func (s *Service) SubmitUI(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, installID, pageID string, values map[string]any, entity map[string]any) (*Invocation, error) {
	cs, err := s.UIContributions(ctx, tx)
	if err != nil {
		return nil, err
	}
	for _, c := range cs {
		if c.InstallID != installID {
			continue
		}
		for _, p := range c.Pages {
			if p.ID != pageID {
				continue
			}
			form, err := p.CheckForm(values)
			if err != nil {
				return nil, err
			}
			body := map[string]any{"page": p.ID, "form": form}
			if p.Placement == "entity" {
				if entity == nil {
					return nil, bad("page %s is an entity panel; submit it from an entity", p.ID)
				}
				if t, _ := entity["type"].(string); !slices.Contains(p.EntityKinds, t) {
					return nil, bad("page %s is not shown for %s entities", p.ID, t)
				}
				body["entity"] = entity
			} else if entity != nil {
				return nil, bad("page %s is not an entity panel", p.ID)
			}
			raw, _ := json.Marshal(body)
			return s.Invoke(ctx, tx, tenantID, cellID, actor, installID, "ui", "page:"+p.ID, raw)
		}
		return nil, &Error{404, "page not found"}
	}
	return nil, &Error{404, "no active install with a console page"}
}
