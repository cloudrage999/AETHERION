package worker

import (
	"context"
	"encoding/json"

	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/providers/git"
)

// runRepoInit pushes the first commit of a new repository (CAP-S2P-006).
func (w *Worker) runRepoInit(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.RepoInitInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return nil, provider.Permanent("bad input", err)
	}
	if in.Connection.Provider != git.Name {
		return nil, provider.Permanent("repository initialization needs a git connection", nil)
	}
	_, conn, err := w.connection(ctx, job, in.Connection)
	if err != nil {
		return nil, err
	}
	h, err := git.Initialize(ctx, conn, in.Repository, in.Branch, in.Message, in.Files, "")
	if err != nil {
		return nil, err
	}
	return jobs.RepoInitResult{Commit: h, Files: len(in.Files)}, nil
}
