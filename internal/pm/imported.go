package pm

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/pkg/clip"
)

// ItemByExt finds the item linked to an external system's key; nil when none is.
func (s *Service) ItemByExt(ctx context.Context, tx pgx.Tx, system, key string) (*Item, error) {
	x, err := scanItem(tx.QueryRow(ctx, itemSelect+` WHERE i.ext_system=$1 AND i.ext_key=$2`, system, key))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return x, err
}

// MilestoneByName finds a milestone by name; nil when none has it.
func (s *Service) MilestoneByName(ctx context.Context, tx pgx.Tx, name string) (*Milestone, error) {
	var id string
	err := tx.QueryRow(ctx, `SELECT id::text FROM pm_milestones WHERE name=$1`, name).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return s.milestone(ctx, tx, id)
}

// ImportComment records a comment migrated from another system (CAP-MIG-031). It keeps the
// original time, notifies nobody and resolves no mentions, and is skipped (false) when the
// item already holds the comment with this external id.
func (s *Service) ImportComment(ctx context.Context, tx pgx.Tx, tenantID, cellID, itemID, extID, author, body string, at time.Time) (bool, error) {
	body = strings.TrimSpace(body)
	if body == "" {
		return false, nil
	}
	if len(body) > 20000 {
		body = clip.Text(body, 19950) + "\n\n[truncated by the migration]"
	}
	tag, err := tx.Exec(ctx, `INSERT INTO pm_comments (id, tenant_id, cell_id, item_id, kind, author, body, mentions, ext_id, created_at)
		VALUES ($1,$2,$3,$4,'comment',$5,$6,'{}'::uuid[],$7,$8) ON CONFLICT (item_id, ext_id) WHERE ext_id IS NOT NULL DO NOTHING`,
		ids.New(), tenantID, cellID, itemID, author, body, extID, at)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}
