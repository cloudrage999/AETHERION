package nexus

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// unreadSystems reports the connected systems whose last discovery failed or read only a part,
// because something that depends on the target may be missing there.
func unreadSystems(ctx context.Context, tx pgx.Tx) ([]Unknown, error) {
	var out []Unknown
	for _, g := range []struct{ cond, question, resolved string }{
		{`status='error'`, "Do systems that could not be read depend on this? Discovery last failed for %s.", "Fix the connection and run discovery again."},
		{`status<>'error' AND jsonb_array_length(last_warnings)>0`, "Is something missing from systems that were read only in part? See the discovery warnings of %s.",
			"Give the connection the missing read permissions, or split it, and run discovery again."},
	} {
		rows, err := tx.Query(ctx, `SELECT name, count(*) OVER () FROM connections WHERE status<>'retired' AND `+g.cond+` ORDER BY name LIMIT 5`)
		if err != nil {
			return nil, err
		}
		var names []string
		var name string
		var total int
		if _, err := pgx.ForEachRow(rows, []any{&name, &total}, func() error { names = append(names, name); return nil }); err != nil {
			return nil, err
		}
		if len(names) == 0 {
			continue
		}
		list := strings.Join(names, ", ")
		if total > len(names) {
			list += fmt.Sprintf(" and %d more", total-len(names))
		}
		out = append(out, Unknown{Question: fmt.Sprintf(g.question, list), ResolvedBy: g.resolved})
	}
	return out, nil
}
