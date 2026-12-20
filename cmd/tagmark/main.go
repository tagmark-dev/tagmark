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
	"strings"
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
var version = "0.2.0-dev"

const usage = `Usage:
  tagmark scan [--path DIR] [--codex-path DIR] [--repo DIR] [--locate all|FP[,FP...]]
               [--context] [--include-ignored] [--verbose] [--json]
                                         report secrets in Claude Code and Codex sessions,
                                         agent/MCP configs, and context-to-code exposure
  tagmark ignore [FP...] [--reason TEXT] [--remove] [--json]
                                         manage the auditable local ignore list (hashes only)
  tagmark init [--repo DIR] [--api-url URL]
                                         add Tagmark's canary hooks to a repo (hosted beta;
                                         API key: TAGMARK_API_KEY)
  tagmark send                           ship queued session metadata now (hosted beta)
  tagmark version

scan reads Claude Code and Codex transcripts on this machine, audits local agent/MCP
configs and guardrails, and checks whether transcript secrets landed in repo files.
It runs offline and never prints, stores or sends a secret value.
Use --locate all --context to audit every finding with redacted surrounding lines.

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
	case "ignore":
		return runIgnore(args[1:], stdout, stderr)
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
		fmt.Fprintf(stdout, "tagmark %s (rules: gitleaks %s + tagmark)\n", version, rules.UpstreamVersion)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "tagmark: unknown command %q\n\n%s", args[0], usage)
	return 2
}

// defaultRoot is where Claude Code keeps transcripts. Returns "" when neither
// CLAUDE_CONFIG_DIR nor home is known.
func defaultRoot(home string) string {
	if dir := os.Getenv("CLAUDE_CONFIG_DIR"); dir != "" {
		return filepath.Join(dir, "projects")
	}
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".claude", "projects")
}

// defaultCodexRoot is where Codex CLI keeps session transcripts. Returns ""
// when neither CODEX_HOME nor home is known.
func defaultCodexRoot(home string) string {
	if dir := os.Getenv("CODEX_HOME"); dir != "" {
		return filepath.Join(dir, "sessions")
	}
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".codex", "sessions")
}

func runScan(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tagmark scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("path", "", "Claude Code transcripts folder (default ~/.claude/projects)")
	codexRoot := fs.String("codex-path", "", "Codex transcripts folder (default ~/.codex/sessions when present)")
	repoDir := fs.String("repo", ".", "repository to check for agent/MCP configs and context-to-code (empty to skip)")
	locate := fs.String("locate", "", "show file and line for \"all\" or comma-separated fingerprint prefixes")
	withContext := fs.Bool("context", false, "include redacted single-line context and safe JWT claims with --locate")
	includeIgnored := fs.Bool("include-ignored", false, "include fingerprints listed in ignore.toml")
	verbose := fs.Bool("verbose", false, "include detailed parser counts in the scan header")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "tagmark scan: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if *withContext && *locate == "" {
		fmt.Fprintf(stderr, "tagmark scan: --context requires --locate (try: tagmark scan --locate all --context)\n")
		return 2
	}
	if *locate != "" {
		if _, _, err := scan.ParseLocateQuery(*locate); err != nil {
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
	explicitPath := *root != ""
	explicitCodex := *codexRoot != ""
	if !explicitPath && !explicitCodex {
		if os.Getenv("CLAUDE_CONFIG_DIR") == "" && os.Getenv("CODEX_HOME") == "" && home == "" {
			return fail(fmt.Errorf("cannot find the home directory; pass --path or --codex-path"))
		}
		claudeDef := defaultRoot(home)
		codexDef := defaultCodexRoot(home)
		if claudeDef != "" {
			if _, err := os.Stat(claudeDef); err == nil {
				*root = claudeDef
			}
		}
		if codexDef != "" {
			if _, err := os.Stat(codexDef); err == nil {
				*codexRoot = codexDef
			}
		}
		if *root == "" && *codexRoot == "" {
			// Neither default directory exists; keep a defined default so the
			// friendly not-exist message triggers below.
			if claudeDef != "" {
				*root = claudeDef
			} else {
				*codexRoot = codexDef
			}
			usedDefaultRoot = true
		}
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
	var ignoreList *scan.IgnoreList
	if !*includeIgnored {
		ignoreList, err = scan.LoadIgnoreList(dir)
		if err != nil {
			return fail(err)
		}
	}
	opts := scan.Options{
		Root:            *root,
		CodexRoot:       *codexRoot,
		RepoDir:         *repoDir,
		ClaudeConfigDir: os.Getenv("CLAUDE_CONFIG_DIR"),
		CodexHome:       os.Getenv("CODEX_HOME"),
		Key:             key,
		Rules:           set,
		Version:         version,
		Home:            home,
		Context:         *withContext,
		Ignore:          ignoreList,
		IncludeIgnored:  *includeIgnored,
	}
	if *locate != "" {
		locRep, err := scan.Locate(ctx, opts, *locate)
		if err != nil {
			if usedDefaultRoot && errors.Is(err, os.ErrNotExist) {
				fmt.Fprintf(stderr, "tagmark scan: %v (no Claude Code or Codex transcripts found yet; pass --path or --codex-path if they live elsewhere)\n", err)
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
			fmt.Fprintf(stderr, "tagmark scan: %v (no Claude Code or Codex transcripts found yet; pass --path or --codex-path if they live elsewhere)\n", err)
			return 1
		}
		return fail(err)
	}
	if *asJSON {
		err = report.JSON(stdout, rep)
	} else {
		err = report.TextWithOptions(stdout, rep, report.TextOptions{Verbose: *verbose})
	}
	if err != nil {
		return fail(err)
	}
	return 0
}

func runIgnore(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tagmark ignore", flag.ContinueOnError)
	fs.SetOutput(stderr)
	reason := fs.String("reason", "", "audit note explaining why this fingerprint is ignored (never paste a secret)")
	remove := fs.Bool("remove", false, "remove the listed fingerprint(s) from the ignore list")
	asJSON := fs.Bool("json", false, "print the ignore list as JSON")
	// Allow flags after positional fingerprints (e.g. "tagmark ignore abc123 --reason test").
	if err := fs.Parse(reorderFlags(args, map[string]bool{"reason": true, "-reason": true, "--reason": true})); err != nil {
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "tagmark ignore: %v\n", err)
		return 1
	}

	dir, err := fingerprint.DefaultDir()
	if err != nil {
		return fail(err)
	}
	list, err := scan.LoadIgnoreList(dir)
	if err != nil {
		return fail(err)
	}
	ignorePath := scan.IgnorePath(dir)
	displayPath := ignorePath
	if home, err := os.UserHomeDir(); err == nil && home != "" && strings.HasPrefix(ignorePath, home+string(filepath.Separator)) {
		displayPath = "~" + ignorePath[len(home):]
	}

	// Collect positional fingerprint args (also accepting comma-separated tokens).
	var prefixes []string
	for _, arg := range fs.Args() {
		for _, part := range strings.Split(arg, ",") {
			if p := strings.TrimSpace(part); p != "" {
				prefixes = append(prefixes, p)
			}
		}
	}

	if len(prefixes) == 0 {
		if *remove {
			fmt.Fprintln(stderr, "tagmark ignore: --remove requires at least one fingerprint")
			return 2
		}
		if *asJSON {
			if err := report.IgnoreJSON(stdout, list, displayPath); err != nil {
				return fail(err)
			}
		} else {
			if err := report.IgnoreText(stdout, list, displayPath); err != nil {
				return fail(err)
			}
		}
		return 0
	}

	if *remove {
		removed, err := list.Remove(prefixes)
		if err != nil {
			fmt.Fprintf(stderr, "tagmark ignore: %v\n", err)
			return 2
		}
		if len(removed) == 0 {
			fmt.Fprintf(stdout, "No matching entries found in %s.\n", displayPath)
			return 0
		}
		if err := scan.SaveIgnoreList(dir, list); err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "Removed %d ignored fingerprint(s) from %s.\n", len(removed), displayPath)
		return 0
	}

	set, err := rules.Default()
	if err != nil {
		return fail(err)
	}
	if err := scan.ValidateIgnoreReason(*reason, set); err != nil {
		fmt.Fprintf(stderr, "tagmark ignore: %v\n", err)
		return 2
	}
	key, err := fingerprint.LoadOrCreate(dir)
	if err != nil {
		return fail(err)
	}
	added, updated, err := list.Add(key.ID(), prefixes, *reason, time.Now())
	if err != nil {
		fmt.Fprintf(stderr, "tagmark ignore: %v\n", err)
		return 2
	}
	if err := scan.SaveIgnoreList(dir, list); err != nil {
		return fail(err)
	}
	fmt.Fprintf(stdout, "Saved %d new, %d updated entry(s) in %s (key %s).\n", added, updated, displayPath, key.ID())
	return 0
}

// reorderFlags moves flag tokens before positional arguments so users can type
// either `tagmark ignore --reason "..." <fp>` or `tagmark ignore <fp> --reason "..."`.
func reorderFlags(args []string, takesValue map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if !strings.Contains(a, "=") && takesValue[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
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
