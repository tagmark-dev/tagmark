// Command tagmark is the Tagmark client.
//
//	scan   offline report of secrets that entered agent context
//	init   set up a repo and this machine
//	hook   run by Claude Code at session start and end; local work only
//	send   ship queued metadata to the service; the only command that uses
//	       the network (init runs it once)
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/tagmark-dev/tagmark/internal/fingerprint"
	"github.com/tagmark-dev/tagmark/internal/hook"
	"github.com/tagmark-dev/tagmark/internal/report"
	"github.com/tagmark-dev/tagmark/internal/rules"
	"github.com/tagmark-dev/tagmark/internal/scan"
	"github.com/tagmark-dev/tagmark/internal/sender"
	"github.com/tagmark-dev/tagmark/internal/setup"
	"github.com/tagmark-dev/tagmark/internal/state"
)

// version is set at release time with -ldflags.
var version = "0.1.0-dev"

const usage = `Usage:
  tagmark scan [--path DIR] [--repo DIR] [--locate FINGERPRINT] [--json]
                                         report secrets that entered Claude Code sessions
                                         and local .claude/settings.local.json
  tagmark init [--repo DIR] [--api-url URL]
                                         add Tagmark's canary hooks to a repo (hosted beta;
                                         API key: TAGMARK_API_KEY)
  tagmark send                           ship queued session metadata now (hosted beta)
  tagmark version

scan reads the transcripts on this machine (and .claude/settings.local.json in the
current repo) and works offline. It never prints, stores or sends a secret value.

init and send connect to the Tagmark hosted beta (https://tagmark.dev) to plant
per-session canaries and alert when context escapes. Hooks do local work only;
prompts, code and secret values never leave your machine.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "scan":
		return runScan(ctx, args[1:], stdout, stderr)
	case "init":
		return runInit(ctx, args[1:], stdout, stderr)
	case "send":
		return runSend(ctx, args[1:], stdout, stderr)
	case "hook":
		// Fail open: whatever happens, the session continues.
		if dir, err := fingerprint.DefaultDir(); err == nil && len(args) == 2 {
			home, _ := os.UserHomeDir()
			hook.Run(args[1], os.Stdin, stdout, hook.Env{
				State:  state.Dir(dir),
				Getenv: os.Getenv,
				Home:   home,
				Now:    time.Now,
				Spawn:  hook.SpawnSender,
			})
		}
		return 0
	case "version", "--version":
		fmt.Fprintf(stdout, "tagmark %s (rules: gitleaks %s without generic-api-key)\n", version, rules.UpstreamVersion)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "tagmark: unknown command %q\n\n%s", args[0], usage)
	return 2
}

// defaultRoot is where Claude Code keeps transcripts.
func defaultRoot(home string) string {
	if dir := os.Getenv("CLAUDE_CONFIG_DIR"); dir != "" {
		return filepath.Join(dir, "projects")
	}
	return filepath.Join(home, ".claude", "projects")
}

func runScan(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tagmark scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("path", "", "transcripts folder (default ~/.claude/projects)")
	repoDir := fs.String("repo", ".", "repository to check for .claude/settings.local.json (empty to skip)")
	locate := fs.String("locate", "", "show transcript file and line for a fingerprint prefix (never prints secret values)")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "tagmark scan: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if *locate != "" {
		if _, err := scan.ValidFingerprintPrefix(*locate); err != nil {
			fmt.Fprintf(stderr, "tagmark scan: --locate: %v\n", err)
			return 2
		}
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "tagmark scan: %v\n", err)
		return 1
	}

	if *repoDir != "" {
		if info, err := os.Stat(*repoDir); err != nil || !info.IsDir() {
			return fail(fmt.Errorf("--repo is not an existing folder"))
		}
	}

	home, _ := os.UserHomeDir()
	usedDefaultRoot := false
	if *root == "" {
		if os.Getenv("CLAUDE_CONFIG_DIR") == "" && home == "" {
			return fail(fmt.Errorf("cannot find the home directory; pass --path"))
		}
		*root = defaultRoot(home)
		usedDefaultRoot = true
	}
	set, err := rules.Default()
	if err != nil {
		return fail(err)
	}
	dir, err := fingerprint.DefaultDir()
	if err != nil {
		return fail(err)
	}
	key, err := fingerprint.LoadOrCreate(dir)
	if err != nil {
		return fail(err)
	}
	opts := scan.Options{Root: *root, RepoDir: *repoDir, Key: key, Rules: set, Version: version, Home: home}
	if *locate != "" {
		locRep, err := scan.Locate(ctx, opts, *locate)
		if err != nil {
			if usedDefaultRoot && errors.Is(err, os.ErrNotExist) {
				fmt.Fprintf(stderr, "tagmark scan: %v (no Claude Code transcripts found yet; pass --path DIR if they live elsewhere)\n", err)
				return 1
			}
			return fail(err)
		}
		if *asJSON {
			err = report.LocateJSON(stdout, locRep)
		} else {
			err = report.LocateText(stdout, locRep)
		}
		if err != nil {
			return fail(err)
		}
		return 0
	}
	rep, err := scan.Run(ctx, opts)
	if err != nil {
		if usedDefaultRoot && errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(stderr, "tagmark scan: %v (no Claude Code transcripts found yet; pass --path DIR if they live elsewhere)\n", err)
			return 1
		}
		return fail(err)
	}
	if *asJSON {
		err = report.JSON(stdout, rep)
	} else {
		err = report.Text(stdout, rep)
	}
	if err != nil {
		return fail(err)
	}
	return 0
}

func runInit(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tagmark init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repo := fs.String("repo", ".", "repository to set up")
	apiURL := fs.String("api-url", os.Getenv("TAGMARK_API_URL"), "Tagmark service address")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "tagmark init: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "tagmark init: %v\n", err)
		return 1
	}
	if *apiURL != "" {
		if err := sender.ValidateURL(*apiURL); err != nil {
			return fail(err)
		}
	}
	if info, err := os.Stat(*repo); err != nil || !info.IsDir() {
		return fail(fmt.Errorf("%s is not a folder", *repo))
	}

	path, changed, err := setup.Repo(*repo)
	if err != nil {
		return fail(err)
	}
	if changed {
		fmt.Fprintf(stdout, "Repo:    wrote %s (session hooks, deny rules for .env reads). Commit it so everyone who pulls is covered.\n", path)
	} else {
		fmt.Fprintf(stdout, "Repo:    %s already has Tagmark's hooks and deny rules.\n", path)
	}

	home, err := fingerprint.DefaultDir()
	if err != nil {
		return fail(err)
	}
	dir := state.Dir(home)
	// The key comes from the environment, not a flag, so it stays out of
	// shell history and process lists.
	apiKey := os.Getenv("TAGMARK_API_KEY")
	before, err := dir.LoadConfig()
	if err != nil {
		return fail(err)
	}
	// Ask the service which org the key belongs to. A replaced key for the
	// same org keeps what is queued; any other new key may be another org's,
	// which must not get it (setup.Plan).
	orgID := ""
	next, _ := setup.Plan(before, *apiURL, apiKey, "")
	if next.Ready() {
		orgID, err = sender.Org(ctx, next, version)
		// A key the service itself turns down is not saved: with it the
		// machine would report nothing, and saving it would discard what
		// the machine holds for the key that works. A service that cannot
		// be reached says nothing about the key, so init carries on.
		if errors.Is(err, sender.ErrKeyRefused) {
			kept := "This machine is still not set up"
			if before.Ready() {
				kept = "This machine keeps the settings it had"
			}
			fmt.Fprintf(stderr, "Machine: the service did not accept the API key, so nothing was changed. %s. Check TAGMARK_API_KEY (a client key starts with tmk_) and run init again.\n", kept)
			return 1
		}
	}
	// Give the old org a last chance to take its queue; whatever is left is
	// discarded with the old key.
	if _, forget := setup.Plan(before, *apiURL, apiKey, orgID); forget && before.Ready() {
		sender.Run(ctx, dir, version)
	}
	cfg, dropped, err := setup.Machine(dir, *apiURL, apiKey, orgID)
	if err != nil {
		return fail(err)
	}
	if dropped > 0 {
		fmt.Fprintf(stdout, "Machine: the new API key is not known to be for the same org as the old one. Events the service did not take under the old key: %d. They were discarded and are never sent with the new one, so the sessions they describe show as not reporting.\n", dropped)
	}
	if !cfg.Ready() {
		fmt.Fprintf(stderr, "Machine: not set up yet. Run init again with --api-url and TAGMARK_API_KEY; until then sessions here are not reported.\n")
		return 1
	}
	if _, err := sender.Run(ctx, dir, version); err != nil {
		fmt.Fprintf(stderr, "Machine: configured, but %v. Sessions start without a canary until `tagmark send` succeeds.\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Machine: configured; %d canaries ready for the next sessions.\n", dir.PoolSize())
	return 0
}

func runSend(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tagmark send", flag.ContinueOnError)
	fs.SetOutput(stderr)
	quiet := fs.Bool("quiet", false, "print nothing (used when a hook starts the sender)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	home, err := fingerprint.DefaultDir()
	if err != nil {
		fmt.Fprintf(stderr, "tagmark send: %v\n", err)
		return 1
	}
	res, err := sender.Run(ctx, state.Dir(home), version)
	if err != nil {
		if !*quiet {
			fmt.Fprintf(stderr, "tagmark send: %v\n", err)
		}
		return 1
	}
	if !*quiet {
		if res.Busy {
			fmt.Fprintln(stdout, "Another sender is already running.")
		} else {
			fmt.Fprintf(stdout, "Sent %d events (%d refused), minted %d canaries.\n", res.Sent, res.Refused, res.Minted)
		}
	}
	return 0
}
