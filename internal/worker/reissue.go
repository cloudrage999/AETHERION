package worker

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/pkg/provider"
)

// runSecretReissue sets a new credential at the connection's issuer (CAP-MIG-030).
func (w *Worker) runSecretReissue(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.SecretReissueInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return nil, provider.Permanent("bad input", err)
	}
	p, c, err := w.connectionAs(ctx, job, in.Connection, "")
	if err != nil {
		return nil, err
	}
	ri, ok := p.(provider.CredentialReissuer)
	if !ok {
		return nil, provider.WithCode(provider.Permanent("provider "+in.Connection.Provider+" cannot re-issue credentials", nil), provider.CodeInvalid)
	}
	var cred struct {
		Secret string `json:"secret"`
	}
	if err := w.call(ctx, "/worker/v1/jobs/"+job.ID+"/credentials", map[string]any{"role": "reissue"}, &cred); err != nil {
		var ae *apiError
		if errors.As(err, &ae) && ae.Status == 424 {
			return nil, provider.Permanent("new credential unavailable", err)
		}
		return nil, provider.Transient("credential broker", err)
	}
	return ri.ReissueCredential(ctx, c, cred.Secret)
}
