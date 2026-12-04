package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/aetherion/aetherion/pkg/provider"
)

func TestClassify(t *testing.T) {
	cases := map[string]struct{ class, code string }{
		"28P01": {provider.ClassPermanent, provider.CodeAuth},
		"53300": {provider.ClassTransient, provider.CodeRateLimited},
		"57014": {provider.ClassTransient, provider.CodeTimeout},
		"08006": {provider.ClassTransient, provider.CodeUnavailable},
		"40001": {provider.ClassTransient, provider.CodeConflict},
		"3D000": {provider.ClassPermanent, provider.CodeNotFound},
		"23505": {provider.ClassPermanent, provider.CodeConflict},
		"42601": {provider.ClassPermanent, provider.CodeInvalid},
		"XX000": {provider.ClassPermanent, provider.CodeInternal},
	}
	for code, want := range cases {
		n := provider.Normalize(classify("op", &pgconn.PgError{Code: code, Message: "m"}))
		if n.Class != want.class || n.Code != want.code {
			t.Errorf("%s: got %s/%s want %s/%s", code, n.Class, n.Code, want.class, want.code)
		}
	}
	if n := provider.Normalize(classify("op", &pgconn.PgError{Code: "53300"})); n.RetryAfter != 5*time.Second {
		t.Fatalf("rate limit must carry a retry delay: %v", n.RetryAfter)
	}
	if n := provider.Normalize(classify("op", context.DeadlineExceeded)); n.Code != provider.CodeTimeout || n.Class != provider.ClassTransient {
		t.Fatalf("deadline: %+v", n)
	}
	if n := provider.Normalize(errors.New("x")); n.Class != provider.ClassPermanent || n.Code != provider.CodeInternal {
		t.Fatalf("unclassified: %+v", n)
	}
}
