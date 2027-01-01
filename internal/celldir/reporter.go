package celldir

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/aetherion/aetherion/pkg/provider/netguard"
)

// CheckDirectoryURL accepts https, or http to a loopback address only (for a plane on the same host).
func CheckDirectoryURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("directory URL must be an absolute https:// address")
	}
	if u.Scheme == "http" {
		if ip := net.ParseIP(u.Hostname()); (ip != nil && ip.IsLoopback()) || u.Hostname() == "localhost" {
			return u, nil
		}
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("directory URL must use https (plain http is allowed only to a loopback address)")
	}
	return u, nil
}

// Reporter posts this cell's summary to the global management plane.
type Reporter struct {
	Pool    *pgxpool.Pool
	CellID  string
	Version string
	URL     string
	Token   string
	Every   time.Duration
	Client  *http.Client
	Log     *slog.Logger
}

// Collect builds the report from this cell's database. It reads organization slugs and the
// count of workers seen in the last two minutes, nothing else.
func (r *Reporter) Collect(ctx context.Context) (Report, error) {
	rep := Report{CellID: r.CellID, Version: r.Version, GeneratedAt: time.Now().UTC(), Orgs: []string{}}
	conn, err := r.Pool.Acquire(ctx)
	if err != nil {
		return rep, err
	}
	defer conn.Release()
	err = pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('app.system','on',true)`); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT slug FROM organizations WHERE cell_id=$1 ORDER BY slug`, r.CellID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				rows.Close()
				return err
			}
			rep.Orgs = append(rep.Orgs, s)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT count(*) FROM workers WHERE status='active' AND last_seen_at > now() - interval '2 minutes'`).Scan(&rep.WorkersOnline)
	})
	rep.Ready = err == nil
	return rep, err
}

// Send posts one report and returns the plane's answer.
func (r *Reporter) Send(ctx context.Context) (map[string]any, error) {
	u, err := CheckDirectoryURL(r.URL)
	if err != nil {
		return nil, err
	}
	rep, cerr := r.Collect(ctx)
	if cerr != nil && r.Log != nil {
		r.Log.Warn("directory report: cell not ready", "err", cerr)
	}
	b, _ := json.Marshal(rep)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.JoinPath("/api/v1/directory/report").String(), bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+r.Token)
	c := r.Client
	if c == nil {
		c = &http.Client{Timeout: 15 * time.Second, CheckRedirect: netguard.SameHostRedirect}
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("directory report: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("directory report: plane answered %d: %s", resp.StatusCode, bytes.TrimSpace(body))
	}
	var out map[string]any
	_ = json.Unmarshal(body, &out)
	return out, nil
}

// Run reports on every tick until ctx ends. Failures are logged and retried next tick.
func (r *Reporter) Run(ctx context.Context) {
	every := r.Every
	if every <= 0 {
		every = time.Minute
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		out, err := r.Send(ctx)
		if r.Log != nil {
			if err != nil {
				r.Log.Warn("directory report failed", "err", err)
			} else if c, ok := out["conflicts"]; ok {
				r.Log.Warn("directory report: organizations served by another cell were not routed here", "conflicts", c)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
