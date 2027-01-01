// Command tagmark is the Tagmark client.
//
//	scan    offline report of secrets that entered agent context
//	ignore  manage the auditable local ignore list (hashes only)
//	client  client-layer auditing (audit: offline bundle/baseline diff; watch: zero-root egress monitor)
//	init    set up a repo and this machine
//	hook    run by Claude Code at session start and end; local work only
//	send    ship queued metadata to the Tagmark service (init runs it once)
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tagmark-dev/tagmark/internal/clientaudit"
	"github.com/tagmark-dev/tagmark/internal/clientwatch"
	"github.com/tagmark-dev/tagmark/internal/fingerprint"
	"github.com/tagmark-dev/tagmark/internal/hook"
	"github.com/tagmark-dev/tagmark/internal/report"
	"github.com/tagmark-dev/tagmark/internal/rules"
	"github.com/tagmark-dev/tagmark/internal/scan"
	"github.com/tagmark-dev/tagmark/internal/sender"
	"github.com/tagmark-dev/tagmark/internal/setup"
	"github.com/tagmark-dev/tagmark/internal/state"
	"github.com/tagmark-dev/tagmark/internal/watchproxy"
)

// version is set at release time with -ldflags.
var version = "0.3.2-dev"

const usage = `Usage:
  tagmark scan [--path DIR] [--codex-path DIR] [--repo DIR] [--locate all|FP[,FP...]]
               [--context] [--include-ignored] [--verbose] [--json]
                                         report secrets in Claude Code and Codex sessions,
                                         agent/MCP configs, and context-to-code exposure
  tagmark ignore [FP...] [--reason TEXT] [--remove] [--json]
                                         manage the auditable local ignore list (hashes only)
  tagmark client audit [--client NAME[,NAME...]] [--path PATH]...
                       [--update-baseline] [--include-baseline]
                       [--fail-on low|medium|high] [--verbose] [--json]
                                         audit installed AI desktop apps & CLIs against local baselines
  tagmark client watch [--client NAME[,NAME...]] [--pid PID]...
                       [--interval 1s] [--duration 0] [--repo DIR]
                       [--allow-host HOST[,HOST...]] [--allow-cidr CIDR[,CIDR...]]
                       [--no-allowlist] [--idle-after 60s] [--probe-threshold 5]
                       [--proxy] [--proxy-addr 127.0.0.1:0]
                       [--fail-on low|medium|high] [--json] [-- COMMAND [ARGS...]]
                                         watch active AI client egress and localhost probing (zero-root)
  tagmark client allow [HOST|CIDR...] [--client NAME] [--reason TEXT] [--remove] [--json]
                                         manage the auditable watch host/CIDR allowlist
  tagmark init [--repo DIR] [--api-url URL]
                                         add Tagmark's canary hooks to a repo (hosted beta;
                                         API key: TAGMARK_API_KEY)
  tagmark send                           ship queued session metadata now (hosted beta)
  tagmark version

scan reads Claude Code and Codex transcripts on this machine, audits local agent/MCP
configs and guardrails, and checks whether transcript secrets landed in repo files.
It runs offline and shows the secrets it finds only as fingerprints. It knows providers'
key formats; it does not look for passwords or keys with no known format in transcripts.
Use --locate all --context to audit every finding with redacted surrounding lines.

init and send connect to the Tagmark hosted beta (https://tagmark.dev) to plant
per-session canaries and alert when context escapes. Hooks do local work only;
prompts and code never leave your machine, and names are checked for known
secret formats before they are sent.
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
	case "client":
		return runClient(ctx, args[1:], stdout, stderr)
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
	// Ask the service which org the key belongs to, before anything is
	// written, in the repo or on the machine. A replaced key for the
	// same org keeps what is queued; any other new key may be another org's,
	// which must not get it (setup.Plan).
	orgID := ""
	next, _ := setup.Plan(before, *apiURL, apiKey, "")
	if !next.Ready() {
		fmt.Fprintf(stderr, "Machine: not set up yet. Run init again with --api-url and TAGMARK_API_KEY; nothing was changed in the repo or on this machine.\n")
		return 1
	}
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
		fmt.Fprintf(stderr, "Machine: the service did not accept the API key, so nothing was changed, in the repo or on this machine. %s. Check TAGMARK_API_KEY (a client key starts with tmk_) and run init again.\n", kept)
		return 1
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

const clientUsage = `Usage:
  tagmark client audit [--client NAME[,NAME...]] [--path PATH]...
                       [--update-baseline] [--include-baseline]
                       [--fail-on low|medium|high] [--verbose] [--json]
                                         audit installed AI desktop apps & CLIs against local baselines
  tagmark client watch [--client NAME[,NAME...]] [--pid PID]...
                       [--interval 1s] [--duration 0] [--repo DIR]
                       [--allow-host HOST[,HOST...]] [--allow-cidr CIDR[,CIDR...]]
                       [--no-allowlist] [--idle-after 60s] [--probe-threshold 5]
                       [--proxy] [--proxy-addr 127.0.0.1:0]
                       [--fail-on low|medium|high] [--json] [-- COMMAND [ARGS...]]
                                         watch active AI client egress and localhost probing (zero-root)
  tagmark client allow [HOST|CIDR...] [--client NAME] [--reason TEXT] [--remove] [--json]
                                         manage the auditable watch host/CIDR allowlist

client audit inspects installed AI clients offline (macOS apps, app.asar archives,
native/Wasm modules, codesign entitlements, Info.plist privacy keys, and endpoints)
and diffs updates against local snapshots in $TAGMARK_HOME/clients/.

client watch monitors running AI client PIDs without root (ps/lsof on macOS,
/proc on Linux) for unexpected external egress, localhost port probing, and idle
beacons. Add --proxy for an opt-in loopback-only HTTP CONNECT proxy (no TLS MITM)
that gives exact hostnames, with no gaps between polls. Configured MCP server
hosts and saved watch-allowlist.toml entries are applied automatically unless
--no-allowlist is passed.
`

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func runClient(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, clientUsage)
		return 2
	}
	switch args[0] {
	case "audit":
		return runClientAudit(ctx, args[1:], stdout, stderr)
	case "watch":
		return runClientWatch(ctx, args[1:], stdout, stderr)
	case "allow":
		return runClientAllow(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, clientUsage)
		return 0
	default:
		fmt.Fprintf(stderr, "tagmark client: unknown subcommand %q\n\n%s", report.SanitizeText(args[0]), clientUsage)
		return 2
	}
}

func runClientAudit(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tagmark client audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	validIDs := strings.Join(clientaudit.KnownClientIDs(), ",")
	clientNames := fs.String("client", "", "comma-separated built-in client IDs ("+validIDs+", or \"all\")")
	var customPaths multiFlag
	fs.Var(&customPaths, "path", "custom .app bundle, directory, or CLI binary to audit (repeatable; skips auto-discovery unless --client is also set)")
	updateBaseline := fs.Bool("update-baseline", false, "accept changed snapshots as the new local baselines (archives prior baselines)")
	includeBaseline := fs.Bool("include-baseline", false, "also display and evaluate standalone baseline observations on already-baselined clients")
	failOn := fs.String("fail-on", "", "exit with code 3 if any diff finding (or baseline observation with --include-baseline) meets or exceeds severity (low, medium, high)")
	verbose := fs.Bool("verbose", false, "show all findings and per-client stats without truncation")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "tagmark client audit: unexpected argument %q\n", report.SanitizeText(fs.Arg(0)))
		return 2
	}

	var threshold clientaudit.Severity
	if *failOn != "" {
		sev, err := clientaudit.ParseSeverity(*failOn)
		if err != nil {
			fmt.Fprintf(stderr, "tagmark client audit: --fail-on: %v\n", err)
			return 2
		}
		threshold = sev
	}
	if *updateBaseline && threshold != "" {
		fmt.Fprintln(stderr, "tagmark client audit: --update-baseline cannot be combined with --fail-on")
		return 2
	}

	for _, p := range customPaths {
		if strings.TrimSpace(p) == "" {
			fmt.Fprintln(stderr, "tagmark client audit: --path cannot be empty")
			return 2
		}
	}

	var filter []string
	hasClientFlag := *clientNames != ""
	if hasClientFlag {
		ids, _, err := clientaudit.ParseClientFilter(*clientNames)
		if err != nil {
			fmt.Fprintf(stderr, "tagmark client audit: --client: %v\n", err)
			return 2
		}
		filter = ids
	}
	skipAuto := len(customPaths) > 0 && !hasClientFlag

	fail := func(err error) int {
		fmt.Fprintf(stderr, "tagmark client audit: %s\n", report.SanitizeText(err.Error()))
		return 1
	}

	stateDir, err := fingerprint.DefaultDir()
	if err != nil {
		return fail(err)
	}
	set, err := rules.Default()
	if err != nil {
		return fail(err)
	}
	home, _ := os.UserHomeDir()

	rep, err := clientaudit.Run(ctx, clientaudit.Options{
		StateDir:        stateDir,
		Home:            home,
		Version:         version,
		Rules:           set,
		ClientFilter:    filter,
		CustomPaths:     customPaths,
		SkipAuto:        skipAuto,
		UpdateBaseline:  *updateBaseline,
		IncludeBaseline: *includeBaseline,
	})
	if err != nil {
		return fail(err)
	}

	if *asJSON {
		err = report.ClientAuditJSON(stdout, rep)
	} else {
		err = report.ClientAuditText(stdout, rep, report.ClientAuditOptions{Verbose: *verbose})
	}
	if err != nil {
		return fail(err)
	}

	if rep.Summary.Errors > 0 {
		return 1
	}
	if threshold != "" && rep.ExceedsThreshold(threshold, *includeBaseline) {
		return 3
	}
	return 0
}

func runClientWatch(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	// Split optional wrapped command after "--" so flags belong strictly to watch.
	var flagArgs, wrappedCmd []string
	for i, a := range args {
		if a == "--" {
			flagArgs = args[:i]
			wrappedCmd = args[i+1:]
			break
		}
	}
	if wrappedCmd == nil && (len(args) == 0 || args[len(args)-1] != "--") {
		flagArgs = args
	}

	fs := flag.NewFlagSet("tagmark client watch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	validIDs := strings.Join(clientaudit.KnownClientIDs(), ",")
	clientNames := fs.String("client", "", "comma-separated built-in client IDs ("+validIDs+", or \"all\")")
	var pidFlags multiFlag
	fs.Var(&pidFlags, "pid", "explicit process ID to watch (repeatable)")
	interval := fs.Duration("interval", clientwatch.DefaultInterval, "socket polling interval (min 200ms)")
	duration := fs.Duration("duration", 0, "stop automatically after this duration (0 = until Ctrl-C or wrapped command exit)")
	repoDir := fs.String("repo", ".", "repository to inspect for configured MCP/route hosts (empty to skip)")
	var allowHosts multiFlag
	fs.Var(&allowHosts, "allow-host", "additional allowed hostname or domain suffix (repeatable or comma-separated)")
	var allowCIDRs multiFlag
	fs.Var(&allowCIDRs, "allow-cidr", "additional allowed IP or CIDR range for passive mode (repeatable or comma-separated)")
	noAllowlist := fs.Bool("no-allowlist", false, "ignore saved watch-allowlist.toml and configured MCP/route hosts for a strict audit")
	idleAfter := fs.Duration("idle-after", clientwatch.DefaultIdleAfter, "flag new external connections as idle beacons after this much inactivity")
	probeThreshold := fs.Int("probe-threshold", clientwatch.DefaultProbeThreshold, "distinct loopback ports in 15s required to flag localhost probing")
	useProxy := fs.Bool("proxy", false, "start an opt-in loopback-only HTTP CONNECT metadata proxy (no TLS MITM)")
	proxyAddr := fs.String("proxy-addr", "127.0.0.1:0", "loopback bind address for --proxy (127.0.0.1:<port> or [::1]:<port>)")
	failOn := fs.String("fail-on", "", "exit with code 3 if any alert meets or exceeds severity (low, medium, high)")
	asJSON := fs.Bool("json", false, "print the final summary report as JSON")
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "tagmark client watch: unexpected argument %q (use -- before a wrapped command)\n", report.SanitizeText(fs.Arg(0)))
		return 2
	}

	var threshold clientaudit.Severity
	if *failOn != "" {
		sev, err := clientaudit.ParseSeverity(*failOn)
		if err != nil {
			fmt.Fprintf(stderr, "tagmark client watch: --fail-on: %s\n", report.SanitizeText(err.Error()))
			return 2
		}
		threshold = sev
	}
	if *interval < clientwatch.MinInterval {
		fmt.Fprintf(stderr, "tagmark client watch: --interval must be at least %s\n", clientwatch.MinInterval)
		return 2
	}
	if *duration < 0 {
		fmt.Fprintln(stderr, "tagmark client watch: --duration cannot be negative")
		return 2
	}
	if *idleAfter <= 0 {
		fmt.Fprintln(stderr, "tagmark client watch: --idle-after must be positive")
		return 2
	}
	if *probeThreshold < 1 {
		fmt.Fprintln(stderr, "tagmark client watch: --probe-threshold must be >= 1")
		return 2
	}

	var filter []string
	allClients := false
	if *clientNames != "" {
		ids, all, err := clientaudit.ParseClientFilter(*clientNames)
		if err != nil {
			fmt.Fprintf(stderr, "tagmark client watch: --client: %s\n", report.SanitizeText(err.Error()))
			return 2
		}
		filter = ids
		allClients = all
	}

	var pids []int
	for _, raw := range pidFlags {
		for _, part := range strings.Split(raw, ",") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			n, err := strconv.Atoi(p)
			if err != nil || n <= 0 {
				fmt.Fprintf(stderr, "tagmark client watch: invalid --pid %q\n", report.SanitizeText(p))
				return 2
			}
			pids = append(pids, n)
		}
	}

	var hostList, cidrList []string
	for _, raw := range allowHosts {
		for _, part := range strings.Split(raw, ",") {
			if p := strings.TrimSpace(part); p != "" {
				hostList = append(hostList, p)
			}
		}
	}
	for _, raw := range allowCIDRs {
		for _, part := range strings.Split(raw, ",") {
			if p := strings.TrimSpace(part); p != "" {
				cidrList = append(cidrList, p)
			}
		}
	}
	allowlist, err := clientwatch.NewAllowlist(hostList, cidrList)
	if err != nil {
		fmt.Fprintf(stderr, "tagmark client watch: %s\n", report.SanitizeText(err.Error()))
		return 2
	}

	// Validate --proxy-addr unconditionally so invalid/non-loopback values fail fast.
	if _, _, err := watchproxy.ValidateLoopbackAddr(*proxyAddr); err != nil {
		fmt.Fprintf(stderr, "tagmark client watch: --proxy-addr: %s\n", report.SanitizeText(err.Error()))
		return 2
	}

	fail := func(err error) int {
		fmt.Fprintf(stderr, "tagmark client watch: %s\n", report.SanitizeText(err.Error()))
		return 1
	}

	// Bind --duration directly onto watchCtx so both clientwatch.Run and any
	// wrapped command terminate together when --duration expires.
	var watchCtx context.Context
	var cancel context.CancelFunc
	if *duration > 0 {
		watchCtx, cancel = context.WithTimeout(ctx, *duration)
	} else {
		watchCtx, cancel = context.WithCancel(ctx)
	}
	defer cancel()

	var proxySrv *watchproxy.Server
	var proxyEvents <-chan clientwatch.ProxyConnect
	mode := "passive"
	proxyDisplayURL := ""
	proxyClientID, proxyClientName := inferWatchClient(wrappedCmd, filter)

	if *useProxy {
		proxySrv, err = watchproxy.StartWithOptions(*proxyAddr, watchproxy.Options{
			RequireAuth: len(wrappedCmd) > 0,
		})
		if err != nil {
			return fail(err)
		}
		defer proxySrv.Close()
		proxyEvents = proxySrv.Events()
		proxyDisplayURL = proxySrv.URL()
		mode = "passive+proxy"
	}

	home, _ := os.UserHomeDir()
	var allowParts []string
	if !*noAllowlist {
		if stateDir, dirErr := fingerprint.DefaultDir(); dirErr == nil {
			af, loadErr := clientwatch.LoadAllowlistFile(stateDir)
			if loadErr != nil {
				return fail(loadErr)
			}
			if n := allowlist.AddSaved(af); n > 0 {
				allowParts = append(allowParts, fmt.Sprintf("%d saved (watch-allowlist.toml)", n))
			}
		}
		cfgHosts := clientwatch.DiscoverConfigHosts(*repoDir, home, os.Getenv("CLAUDE_CONFIG_DIR"), os.Getenv("CODEX_HOME"))
		if n := allowlist.AddConfigHosts(cfgHosts); n > 0 {
			allowParts = append(allowParts, fmt.Sprintf("%d configured MCP/route host(s)", n))
		}
	}
	allowSummary := strings.Join(allowParts, ", ")

	// When wrapping a command, write live watch header/alerts to stderr so the
	// wrapped command owns stdout exclusively (zero concurrent write races).
	liveOut := stdout
	if len(wrappedCmd) > 0 {
		liveOut = stderr
	}
	if !*asJSON {
		report.ClientWatchHeader(liveOut, mode, proxyDisplayURL, wrappedCmd, allowSummary)
	}

	var childExitCode int
	var childDone chan error
	if len(wrappedCmd) > 0 {
		cmd := exec.CommandContext(watchCtx, wrappedCmd[0], wrappedCmd[1:]...)
		cmd.Stdin = os.Stdin
		if *asJSON {
			cmd.Stdout = stderr
		} else {
			cmd.Stdout = stdout
		}
		cmd.Stderr = stderr
		if proxySrv != nil {
			cmd.Env = withProxyEnv(os.Environ(), proxySrv.AuthURL())
		}
		if err := cmd.Start(); err != nil {
			return fail(fmt.Errorf("start %s: %w", filepath.Base(wrappedCmd[0]), err))
		}
		pids = append(pids, cmd.Process.Pid)
		childDone = make(chan error, 1)
		go func() {
			waitErr := cmd.Wait()
			// Close the proxy before cancelling watchCtx so any final buffered
			// proxy events are drained cleanly before the report is snapshotted.
			if proxySrv != nil {
				_ = proxySrv.Close()
			}
			childDone <- waitErr
			cancel()
		}()
	}

	var outMu sync.Mutex
	var onAlert func(clientwatch.Alert)
	if !*asJSON {
		onAlert = func(a clientwatch.Alert) {
			outMu.Lock()
			defer outMu.Unlock()
			report.ClientWatchAlertLine(liveOut, a)
		}
	}

	opts := clientwatch.Options{
		Version:           version,
		Home:              home,
		ClientFilter:      filter,
		IncludeAllClients: allClients,
		PIDs:              pids,
		Interval:          *interval,
		IdleAfter:         *idleAfter,
		ProbeThreshold:    *probeThreshold,
		Allowlist:         allowlist,
		Mode:              mode,
		WrappedCommand:    len(wrappedCmd) > 0,
		ProxyEvents:       proxyEvents,
		ProxyClientID:     proxyClientID,
		ProxyDisplay:      proxyClientName,
		OnAlert:           onAlert,
	}
	if proxySrv != nil {
		opts.ProxyAddr = proxySrv.Addr()
		opts.ProxyPort = proxySrv.Port()
		opts.ProxyBindIP = proxySrv.BindIP()
		opts.ProxyDropped = proxySrv.Dropped
	}

	rep := clientwatch.Run(watchCtx, opts)

	// Cancel watchCtx and close proxy before waiting on childDone so a child
	// still running at --duration expiry is terminated immediately.
	cancel()
	if proxySrv != nil {
		_ = proxySrv.Close()
	}

	if childDone != nil {
		if err := <-childDone; err != nil {
			if exitErr, ok := err.(*exec.ExitError); ok {
				code := exitErr.ExitCode()
				if code > 0 {
					childExitCode = code
				} else if ctx.Err() == nil && watchCtx.Err() == nil {
					// Killed by an external signal (ExitCode == -1): map to 1, never 255.
					childExitCode = 1
				}
			} else if ctx.Err() == nil && watchCtx.Err() == nil {
				childExitCode = 1
			}
		}
	}

	if *asJSON {
		if err := report.ClientWatchJSON(stdout, rep); err != nil {
			return fail(err)
		}
	} else {
		if err := report.ClientWatchText(liveOut, rep); err != nil {
			return fail(err)
		}
	}

	if threshold != "" && rep.ExceedsThreshold(threshold) {
		return 3
	}
	if childExitCode != 0 {
		return childExitCode
	}
	return 0
}

func inferWatchClient(wrappedCmd, filter []string) (id, display string) {
	// Respect an explicit single --client flag even when wrapping via a launcher
	// such as `npx @anthropic-ai/claude-code`.
	if len(filter) == 1 {
		return filter[0], clientaudit.DisplayNameFor(filter[0])
	}
	if len(wrappedCmd) > 0 {
		base := strings.ToLower(filepath.Base(wrappedCmd[0]))
		switch base {
		case "claude":
			return "claude-code", "Claude Code"
		case "codex":
			return "codex-cli", "Codex CLI"
		case "cursor":
			return "cursor", "Cursor"
		default:
			return "cmd-" + base, base
		}
	}
	return "proxy", "Proxied client"
}

func withProxyEnv(env []string, proxyURL string) []string {
	out := make([]string, 0, len(env)+4)
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(k) {
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY":
			continue
		}
		out = append(out, kv)
	}
	return append(out,
		"HTTPS_PROXY="+proxyURL,
		"HTTP_PROXY="+proxyURL,
		"https_proxy="+proxyURL,
		"http_proxy="+proxyURL,
	)
}

func runClientAllow(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tagmark client allow", flag.ContinueOnError)
	fs.SetOutput(stderr)
	validIDs := strings.Join(clientaudit.KnownClientIDs(), ",")
	clientName := fs.String("client", "", "scope entry to one client ("+validIDs+"; omit for all clients)")
	reason := fs.String("reason", "", "audit note explaining why this host or CIDR is allowed (never paste a secret)")
	remove := fs.Bool("remove", false, "remove matching host/CIDR entry(s) from watch-allowlist.toml")
	asJSON := fs.Bool("json", false, "print the allowlist as JSON")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"reason": true, "client": true})); err != nil {
		return 2
	}

	fail := func(err error) int {
		fmt.Fprintf(stderr, "tagmark client allow: %s\n", report.SanitizeText(err.Error()))
		return 1
	}

	clientScope := ""
	if strings.TrimSpace(*clientName) != "" {
		ids, all, err := clientaudit.ParseClientFilter(*clientName)
		if err != nil {
			fmt.Fprintf(stderr, "tagmark client allow: --client: %s\n", report.SanitizeText(err.Error()))
			return 2
		}
		if !all {
			if len(ids) != 1 {
				fmt.Fprintln(stderr, "tagmark client allow: --client accepts a single client ID (or omit for all clients)")
				return 2
			}
			clientScope = ids[0]
		}
	}

	stateDir, err := fingerprint.DefaultDir()
	if err != nil {
		return fail(err)
	}
	af, err := clientwatch.LoadAllowlistFile(stateDir)
	if err != nil {
		return fail(err)
	}
	allowPath := clientwatch.AllowlistPath(stateDir)
	displayPath := allowPath
	if home, err := os.UserHomeDir(); err == nil && home != "" && strings.HasPrefix(allowPath, home+string(filepath.Separator)) {
		displayPath = "~" + allowPath[len(home):]
	}

	var targets []string
	for _, arg := range fs.Args() {
		for _, part := range strings.Split(arg, ",") {
			if p := strings.TrimSpace(part); p != "" {
				targets = append(targets, p)
			}
		}
	}

	if len(targets) == 0 {
		if *remove {
			fmt.Fprintln(stderr, "tagmark client allow: --remove requires at least one host or CIDR")
			return 2
		}
		if *asJSON {
			if err := report.WatchAllowJSON(stdout, af, displayPath); err != nil {
				return fail(err)
			}
		} else {
			if err := report.WatchAllowText(stdout, af, displayPath); err != nil {
				return fail(err)
			}
		}
		return 0
	}

	if *remove {
		removed, err := af.Remove(targets, clientScope)
		if err != nil {
			fmt.Fprintf(stderr, "tagmark client allow: %s\n", report.SanitizeText(err.Error()))
			return 2
		}
		if removed == 0 {
			fmt.Fprintf(stdout, "No matching entries found in %s.\n", displayPath)
			return 0
		}
		if err := clientwatch.SaveAllowlistFile(stateDir, af); err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "Removed %d allowlist entry(s) from %s.\n", removed, displayPath)
		return 0
	}

	set, err := rules.Default()
	if err != nil {
		return fail(err)
	}
	if err := clientwatch.ValidateAllowReason(*reason, set); err != nil {
		fmt.Fprintf(stderr, "tagmark client allow: %s\n", report.SanitizeText(err.Error()))
		return 2
	}
	added, updated, err := af.Add(targets, clientScope, *reason, time.Now())
	if err != nil {
		fmt.Fprintf(stderr, "tagmark client allow: %s\n", report.SanitizeText(err.Error()))
		return 2
	}
	if err := clientwatch.SaveAllowlistFile(stateDir, af); err != nil {
		return fail(err)
	}
	fmt.Fprintf(stdout, "Saved %d new, %d updated entry(s) in %s.\n", added, updated, displayPath)
	return 0
}
