# Tagmark

**Find out which real secrets entered your AI coding agents' context — and when context escapes.**

Tagmark is an open-source client for developers and teams using AI coding agents (Claude Code and Codex). Run `tagmark scan` offline to see which real credentials entered your agent sessions, audit local MCP/agent configs and guardrail posture, and catch transcript secrets that landed in repo files — without ever printing, storing, or transmitting a secret value.

## Install

**Homebrew (macOS and Linux)**

```bash
brew install tagmark-dev/tap/tagmark
```

**Go**

```bash
go install github.com/tagmark-dev/tagmark/cmd/tagmark@latest
```

**Prebuilt binaries**

Download prebuilt binaries and SHA-256 checksums for macOS, Linux, and Windows from [GitHub Releases](https://github.com/tagmark-dev/tagmark/releases).

## `tagmark scan`

`tagmark scan` reads the session transcripts Claude Code (`~/.claude/projects/**/*.jsonl`, or `$CLAUDE_CONFIG_DIR/projects`) and Codex (`~/.codex/sessions/**/*.jsonl`, or `$CODEX_HOME/sessions`) already store on your machine, checks `.claude/settings.local.json`, audits local agent/MCP configs (`.mcp.json`, `~/.claude.json`, `.claude/settings.json`, `~/.claude/settings.json`, `.codex/config.toml`, `~/.codex/config.toml`), and flags transcript secrets that also appear in your repo's working tree.

Anything in a session transcript has already been sent to the model provider (and to any tool or MCP server that saw it). Anything hardcoded in `.claude/settings.local.json` — such as tokens captured when approving a `Bash(...)` command — sits in your repository folder and leaks if that file is ever tracked in git.

**Nothing leaves your machine.** `tagmark scan` runs completely offline and never prints, stores, or transmits a secret value. Each finding is shown as a keyed HMAC-SHA256 fingerprint (with a random key kept locally in `~/.config/tagmark/fingerprint.key`), a provider rule type, where it entered context, and one concrete fix per repo.

```bash
tagmark scan
```

Example output:

```text
Tagmark scan · Claude Code transcripts · offline, nothing left this machine
7 sessions in 4 repos · 2026-11-02 to 2026-11-12 · 0.1s
Text scanned: 11 typed, 26 tool calls, 26 tool results (8 file read, 15 shell, 3 MCP pieces; 0 results with no matching call)
Not evaluated: 1 unparseable line, 0 unreadable files or folders, 0 sessions with no recognised text, 0 sessions with tool calls but no tool results, sessions already deleted by transcript retention, other machines

3 unique secrets in 4 of 7 sessions (57.1%) · 12 matches deduplicated · liveness not checked
2 public-by-design keys (not counted)

repo: github.com/acme/payments-service    2 secrets · 3 of 4 sessions
  df44df0a  linear-api-key  file read (.env), shell output, agent command  3 sessions  last seen 2026-11-09
  65818bef  github-pat      typed                                          1 session   last seen 2026-11-09
  Fix: Stop the agent reading .env: add Read(./.env), Read(./.env.*) to permissions.deny in the committed .claude/settings.json. Then rotate these 2 secrets: they were already sent to a model provider.

repo: github.com/acme/deploy-scripts    1 secret · 1 of 1 session
  78f03d3d  github-pat  shell output  1 session  last seen 2026-11-07
  Fix: Turn on sandbox credential masking on each machine: sandbox.enabled, sandbox.network.tlsTerminate, and sandbox.credentials entries with mode "mask" in user settings (~/.claude/settings.json; mask mode is ignored in repo settings). It covers shell commands only, not file reads or MCP results. Then rotate this secret: it was already sent to a model provider.

2 repos with no near misses found (2 sessions evaluated)

Public by design (not near misses)
  4580671c  stripe-publishable-key    repo: github.com/acme/mobile-app
  6e65e27f  supabase-anon-key         repo: github.com/acme/mobile-app

Run 'tagmark scan --locate <fingerprint>' to see file and line without printing the secret.

Fingerprints are keyed hashes (key 0eea2f5c, kept on this machine). No secret value is shown or stored.
```

### Useful flags

```bash
# Audit every finding in one pass with redacted single-line context and safe JWT claims:
tagmark scan --locate all --context

# Locate one or more specific fingerprints (file + line, optionally with redacted context):
tagmark scan --locate df44df0a --context
tagmark scan --locate df44df0a,65818bef --context

# Silence verified test/synthetic fingerprints in an auditable hash-only list (~/.config/tagmark/ignore.toml):
tagmark ignore df44df0a --reason "synthetic unit-test fixture"
tagmark ignore                         # audit all ignored fingerprints and reasons
tagmark ignore --remove df44df0a       # unignore a fingerprint
tagmark scan --include-ignored         # bypass ignore.toml for a full audit

# Machine-readable JSON output (schema v1) or verbose parser telemetry:
tagmark scan --json
tagmark scan --verbose

# Scan custom Claude Code or Codex transcript directories, or a specific repo:
tagmark scan --path /path/to/claude/projects --codex-path /path/to/codex/sessions --repo /path/to/repo

# Skip repo-level config, posture, and context-to-code checks (user-level configs still run):
tagmark scan --repo ""
```

### What it looks for

- **Provider-specific credential patterns** (GitHub, GitLab, Linear, AWS, Slack, Stripe, npm, Doppler, Supabase service-role keys, JWTs, `Authorization` headers, and 200+ more), based on Gitleaks `8.30.1` plus Tagmark rules.
- **No generic high-entropy noise.** `generic-api-key` is explicitly excluded because on real coding transcripts it produces tens of thousands of false positives.
- **Deduplicated and rolled up.** One key seen across 40 turns, multiple rules, git worktrees, and nested subfolders is reported as one finding under one repo.
- **Public-by-design keys separated.** Supabase anon/publishable keys, Firebase web config keys, and Stripe publishable keys are listed separately so they never inflate your near-miss count.
- **`.claude/settings.local.json` checked separately.** Hardcoded secrets in `permissions.allow` Bash rules or `env` are reported in their own section alongside whether the file is tracked in git (checked by reading `.git/index` directly without spawning `git`), so local settings exposure is never confused with credentials already sent to a model provider.

### Verifiable privacy and offline guarantees

Tagmark's guarantees are enforced by automated tests you can run yourself (`go test ./...`):

- **Zero network imports in scanning or hooks (`TestDependencies`):** The only third-party dependency in the entire client is `github.com/BurntSushi/toml`, and Go's import graph verifies that `internal/scan`, `internal/transcript`, `internal/rules`, `internal/report`, `internal/route`, and `internal/hook` cannot import `net` or `net/*`.
- **Zero secret values emitted (`TestBinaryLeaksNoSecretValues`):** Builds the real binary, runs `scan` and `--locate` in text and JSON modes over fixture transcripts and `.claude/settings.local.json`, and asserts that no 8-character fragment of any fixture secret appears in stdout, stderr, or any file written to disk.
- **Silence is never green (`TestNothingFoundIsNotGreen`):** Every report names what was *not* evaluated (unparseable lines, unreadable files, transcript retention, other machines) and never claims a machine is "safe" or "clean".

### What it is not

- Not prevention. Tagmark reports and tells you what to fix or rotate; blocking belongs in Claude Code's `permissions.deny`, sandbox credential masking, and network controls.
- Not a repository secret scanner. Use GitHub secret scanning, GitGuardian, or a Gitleaks pre-commit hook for git history.
- Not developer surveillance. Findings are grouped by repo with one concrete fix per repo.

## Open Source and Hosted Beta

| | Open Source (`tagmark scan`) | Hosted Beta (`tagmark init` / `tagmark send`) |
| --- | --- | --- |
| **License / Price** | Apache 2.0, free forever | Waitlist open at [tagmark.dev](https://tagmark.dev) |
| **Runs** | 100% offline on your machine | Lightweight local hooks + hosted canary listeners |
| **Detects** | Real secrets in agent transcripts and configs, plus agent posture & context-to-code exposure | Active external use of per-session canaries (provider leaks, reseller/router logging, downstream scrapers), CI route probes, and 90-day route & MCP blast-radius inventory |
| **Leaves your machine** | Nothing | Metadata only (session ID, repo, stripped route, MCP server identities, canary ID) — never prompts, code, or secret values |

See [docs/threat-model.md](docs/threat-model.md) for the exact threat model and data-flow table.

## Security

See [SECURITY.md](SECURITY.md) to report a vulnerability privately.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
