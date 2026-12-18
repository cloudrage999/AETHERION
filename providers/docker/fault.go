package docker

import (
	"context"
	"fmt"
	"net/url"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

// FaultKinds are the faults the Docker provider can inject (CAP-NEX-029).
var FaultKinds = []string{"pause", "stop", "disconnect"}

// InjectFault applies one fault to a container labelled io.aetherion.chaos=allowed:
// pause freezes its processes (cgroup freezer), stop kills it, disconnect detaches it from one
// network. The returned revert unpauses, starts or reconnects it and checks it is running.
func (p *Provider) InjectFault(ctx context.Context, cn provider.Connection, f provider.Fault) (func(context.Context) error, error) {
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	var ct struct {
		ID     string `json:"Id"`
		Name   string `json:"Name"`
		Config struct {
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
		State struct {
			Running bool `json:"Running"`
			Paused  bool `json:"Paused"`
		} `json:"State"`
		NetworkSettings struct {
			Networks map[string]any `json:"Networks"`
		} `json:"NetworkSettings"`
	}
	if _, err := c.Do(ctx, "GET", "/containers/"+url.PathEscape(f.Target)+"/json", nil, &ct); err != nil {
		return nil, provider.WithCode(provider.Permanent("fault target "+f.Target+" not found", err), provider.CodeInvalid)
	}
	if ct.Config.Labels[provider.FaultOptInLabel] != "allowed" {
		return nil, provider.WithCode(provider.Permanent(fmt.Sprintf("container %s has not opted in to fault injection (label %s=allowed)", f.Target, provider.FaultOptInLabel), nil), provider.CodeInvalid)
	}
	if !ct.State.Running || ct.State.Paused {
		return nil, provider.WithCode(provider.Permanent("container "+f.Target+" is not running normally; a fault needs a healthy starting point", nil), provider.CodeInvalid)
	}
	id := ct.ID
	running := func(ctx context.Context) error {
		for i := 0; i < 20; i++ {
			if _, err := c.Do(ctx, "GET", "/containers/"+id+"/json", nil, &ct); err == nil && ct.State.Running && !ct.State.Paused {
				return nil
			}
			time.Sleep(250 * time.Millisecond)
		}
		return fmt.Errorf("container %s is not running after the revert", f.Target)
	}
	switch f.Kind {
	case "pause":
		if _, err := c.Do(ctx, "POST", "/containers/"+id+"/pause", nil, nil); err != nil {
			return nil, err
		}
		return func(ctx context.Context) error {
			if _, err := c.Do(ctx, "POST", "/containers/"+id+"/unpause", nil, nil); err != nil {
				return err
			}
			return running(ctx)
		}, nil
	case "stop":
		if _, err := c.Do(ctx, "POST", "/containers/"+id+"/kill", nil, nil); err != nil {
			return nil, err
		}
		return func(ctx context.Context) error {
			if _, err := c.Do(ctx, "POST", "/containers/"+id+"/start", nil, nil); err != nil {
				return err
			}
			return running(ctx)
		}, nil
	case "disconnect":
		if _, ok := ct.NetworkSettings.Networks[f.Network]; !ok || f.Network == "" {
			return nil, provider.WithCode(provider.Permanent(fmt.Sprintf("container %s is not attached to network %q", f.Target, f.Network), nil), provider.CodeInvalid)
		}
		if _, err := c.Do(ctx, "POST", "/networks/"+url.PathEscape(f.Network)+"/disconnect", map[string]any{"Container": id, "Force": true}, nil); err != nil {
			return nil, err
		}
		return func(ctx context.Context) error {
			if _, err := c.Do(ctx, "POST", "/networks/"+url.PathEscape(f.Network)+"/connect", map[string]any{"Container": id}, nil); err != nil {
				return err
			}
			return running(ctx)
		}, nil
	}
	return nil, provider.WithCode(provider.Permanent("unknown fault kind "+f.Kind, nil), provider.CodeInvalid)
}
