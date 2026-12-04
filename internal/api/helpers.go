package api

import (
	"errors"

	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/platform/db"
)

func db_unique(err error) bool { return db.IsUniqueViolation(err) } //nolint:revive

func asForbidden(err error, target **change.ErrForbidden) bool { return errors.As(err, target) }
