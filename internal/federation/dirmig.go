package federation

// Identity and access migration from a directory (CAP-MIG-028). Instead of waiting for people
// to sign in one by one, an administrator reads the whole directory with the service account,
// sees what each person's access would become (their groups mapped to roles exactly as at
// sign-in), and applies it: accounts are pre-provisioned without passwords (they sign in
// through the directory), memberships created or re-roled, owners never demoted, and members
// the directory does not know are reported and only removed when asked to. A dry run writes
// nothing.

import (
	"context"
	"sort"
	"strings"

	"github.com/go-ldap/ldap/v3"
	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
)

// MaxDirectoryUsers bounds one migration.
const MaxDirectoryUsers = 5000

// DirectoryEntry is one person's planned access.
type DirectoryEntry struct {
	Email       string   `json:"email"`
	Name        string   `json:"name"`
	DN          string   `json:"dn,omitempty"`
	Groups      []string `json:"groups,omitempty"`
	Role        string   `json:"role,omitempty"`
	CurrentRole string   `json:"current_role,omitempty"`
	// Action is create (new member), update_role, unchanged, owner_kept, no_access (no mapped
	// group and no default role), ambiguous (several entries share the email), no_email,
	// not_in_directory (a member the directory does not list) or removed.
	Action string `json:"action"`
}

// DirectoryMigration is the plan, or the result when applied.
type DirectoryMigration struct {
	DryRun          bool             `json:"dry_run"`
	RemoveUnmatched bool             `json:"remove_unmatched"`
	Entries         []DirectoryEntry `json:"entries"`
	Counts          map[string]int   `json:"counts"`
	Truncated       bool             `json:"truncated"`
}

// MigrateDirectory plans or applies directory-based access for the organization. actorEmail
// is never removed, so an administrator cannot lock themselves out.
func (s *Service) MigrateDirectory(ctx context.Context, tenantID, cellID, actor, actorEmail string, dryRun, removeUnmatched bool) (*DirectoryMigration, error) {
	var c *LDAPConfig
	if err := s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error { var err error; c, err = s.GetLDAPConfig(ctx, tx); return err }); err != nil {
		return nil, err
	}
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	pw, err := s.Secrets.Resolve(ctx, tenantID, c.BindPasswordRef)
	if err != nil {
		return nil, &Error{502, "bind password could not be resolved"}
	}
	if err := conn.Bind(c.BindDN, pw); err != nil {
		return nil, &Error{502, "service bind failed: check bind_dn and its password"}
	}
	// The sign-in filter with every login: {login} becomes a presence wildcard.
	filter := strings.ReplaceAll(c.UserFilter, "{login}", "*")
	res, err := conn.SearchWithPaging(ldap.NewSearchRequest(c.UserBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, MaxDirectoryUsers+1, 60, false, filter,
		[]string{c.EmailAttr, c.NameAttr, "uid", "memberOf"}, nil), 200)
	if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return nil, &Error{502, "user search failed: " + err.Error()}
	}
	out := &DirectoryMigration{DryRun: dryRun, RemoveUnmatched: removeUnmatched, Entries: []DirectoryEntry{}, Counts: map[string]int{}}
	entries := res.Entries
	if len(entries) > MaxDirectoryUsers {
		entries, out.Truncated = entries[:MaxDirectoryUsers], true
	}
	byEmail := map[string][]*DirectoryUser{}
	var noEmail []DirectoryEntry
	for _, e := range entries {
		du, err := c.resolve(conn, e)
		if err != nil {
			return nil, err
		}
		if du.Email == "" || !strings.Contains(du.Email, "@") {
			noEmail = append(noEmail, DirectoryEntry{DN: du.DN, Name: du.Name, Action: "no_email"})
			continue
		}
		byEmail[du.Email] = append(byEmail[du.Email], du)
	}

	err = s.DB.System(ctx, func(tx pgx.Tx) error {
		current := map[string]string{}
		rows, err := tx.Query(ctx, `SELECT lower(u.email), m.role FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.tenant_id=$1`, tenantID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var e, r string
			if err := rows.Scan(&e, &r); err != nil {
				rows.Close()
				return err
			}
			current[e] = r
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		emails := make([]string, 0, len(byEmail))
		for e := range byEmail {
			emails = append(emails, e)
		}
		sort.Strings(emails)
		for _, email := range emails {
			dus := byEmail[email]
			du := dus[0]
			ent := DirectoryEntry{Email: email, Name: du.Name, DN: du.DN, Groups: du.Groups, Role: du.Role, CurrentRole: current[email]}
			switch {
			case len(dus) > 1:
				ent.Action, ent.Role, ent.Groups = "ambiguous", "", nil
			case ent.CurrentRole == "owner":
				ent.Action = "owner_kept"
			case du.Role == "":
				ent.Action = "no_access"
			case ent.CurrentRole == "":
				ent.Action = "create"
			case ent.CurrentRole != du.Role:
				ent.Action = "update_role"
			default:
				ent.Action = "unchanged"
			}
			if !dryRun && (ent.Action == "create" || ent.Action == "update_role") {
				u, _, err := s.Identity.EnsureFederatedUser(ctx, tx, email, du.Name, true)
				if err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `INSERT INTO memberships(tenant_id,cell_id,user_id,role) VALUES ($1,$2,$3,$4)
					ON CONFLICT (tenant_id,user_id) DO UPDATE SET role=EXCLUDED.role`, tenantID, cellID, u.ID, du.Role); err != nil {
					return err
				}
				if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "identity.directory_" + ent.Action, Target: "user:" + u.ID,
					Outcome: "success", Payload: map[string]any{"email": email, "role": du.Role, "previous_role": ent.CurrentRole}}); err != nil {
					return err
				}
			}
			delete(current, email)
			out.Entries = append(out.Entries, ent)
		}
		gone := make([]string, 0, len(current))
		for e := range current {
			gone = append(gone, e)
		}
		sort.Strings(gone)
		for _, email := range gone {
			ent := DirectoryEntry{Email: email, CurrentRole: current[email], Action: "not_in_directory"}
			if removeUnmatched && current[email] != "owner" && email != strings.ToLower(actorEmail) {
				ent.Action = "removed"
				if !dryRun {
					if _, err := tx.Exec(ctx, `DELETE FROM memberships WHERE tenant_id=$1 AND user_id=(SELECT id FROM users WHERE lower(email)=$2)`, tenantID, email); err != nil {
						return err
					}
					if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "identity.directory_removed", Target: "user:" + email,
						Outcome: "success", Payload: map[string]any{"previous_role": ent.CurrentRole}}); err != nil {
						return err
					}
				}
			}
			out.Entries = append(out.Entries, ent)
		}
		out.Entries = append(out.Entries, noEmail...)
		for _, e := range out.Entries {
			out.Counts[e.Action]++
		}
		if dryRun {
			return nil
		}
		_, err = audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "identity.directory_migrated", Target: "org:" + tenantID,
			Outcome: "success", Payload: map[string]any{"counts": out.Counts, "remove_unmatched": removeUnmatched, "truncated": out.Truncated}})
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
