package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/aetherion/aetherion/pkg/githooks"
)

func usageHooks() {
	fmt.Fprintln(os.Stderr, `usage:
  aeth hooks install [--force] [--repo DIR]     pre-commit, commit-msg and pre-push shims calling this aeth binary
  aeth hooks uninstall [--repo DIR]             removes them and restores hooks moved aside by --force
  aeth hooks status [--repo DIR]
  aeth hooks run pre-commit | commit-msg FILE | pre-push REMOTE URL   (called by Git)
settings (git config): aeth.hooks.maxFileSize BYTES · aeth.hooks.conventionalCommits true
                       aeth.hooks.protectedBranches main,release · aeth.hooks.skipSecrets true`)
	os.Exit(2)
}

func cmdHooks(args []string) {
	if len(args) == 0 {
		usageHooks()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	repo, force, rest := ".", false, []string{}
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--force":
			force = true
		case "--repo":
			if i+1 >= len(args) {
				usageHooks()
			}
			repo = args[i+1]
			i++
		default:
			rest = append(rest, args[i])
		}
	}
	show := func(sts []githooks.Status, err error) {
		check(err)
		if jsonOut {
			printJSON(sts)
			return
		}
		for _, s := range sts {
			note := s.Changed
			if s.Changed == "kept" {
				note = "kept (written by someone else; use --force to move it to " + filepath.Base(s.Path) + ".pre-aeth)"
			}
			fmt.Printf("%-11s %-8s %s\n", s.Hook, s.State, note)
		}
	}
	switch args[0] {
	case "install":
		exe, err := os.Executable()
		check(err)
		exe, err = filepath.EvalSymlinks(exe)
		check(err)
		show(githooks.Install(ctx, repo, exe, force))
	case "uninstall":
		show(githooks.Uninstall(ctx, repo))
	case "status":
		show(githooks.List(ctx, repo))
	case "run":
		if len(rest) == 0 {
			usageHooks()
		}
		cfg := githooks.LoadConfig(ctx, repo)
		var probs []githooks.Problem
		var err error
		switch rest[0] {
		case "pre-commit":
			probs, err = githooks.PreCommit(ctx, repo, cfg)
		case "commit-msg":
			if len(rest) != 2 {
				usageHooks()
			}
			probs, err = githooks.CommitMsg(rest[1], cfg)
		case "pre-push":
			if len(rest) < 2 {
				usageHooks()
			}
			in, rerr := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
			check(rerr)
			probs, err = githooks.PrePush(ctx, repo, rest[1], in, cfg)
		default:
			usageHooks()
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "aeth %s hook: %v\n", rest[0], err)
			os.Exit(1)
		}
		if len(probs) > 0 {
			fmt.Fprintf(os.Stderr, "aeth %s hook refused (%d problem(s)):\n", rest[0], len(probs))
			for _, p := range probs {
				fmt.Fprintln(os.Stderr, "  "+p.String())
			}
			os.Exit(1)
		}
	default:
		usageHooks()
	}
}
