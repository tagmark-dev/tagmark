# Tagmark

**Find out which real secrets entered your AI coding agents' context — and when context escapes.**

Tagmark is an open-source client for developers and teams using AI coding agents (Claude Code and Codex). Run `tagmark scan` offline to see which real credentials entered your agent sessions, audit local MCP/agent configs and guardrail posture, and catch transcript secrets that landed in repo files — with every secret it finds shown only as a fingerprint.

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

**Nothing leaves your machine.** `tagmark scan` runs completely offline. Each finding is shown as a keyed HMAC-SHA256 fingerprint (with a random key kept locally in `~/.config/tagmark/fingerprint.key`), a provider rule type, where it entered context, and one concrete fix per repo.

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

Tip: Run tagmark scan --locate <fingerprint> --context (or --locate all --context) to see the redacted text around each finding.

Fingerprints are keyed hashes (key 0eea2f5c, kept on this machine). Secrets found are shown only as fingerprints.
```

### Useful flags

`--context` shows plain words only. The secret becomes `[REDACTED]`, and anything else on the line that is not a plain word becomes `***`. A password that reads like ordinary words can still show, so read the output before you share it.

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

- **Provider-specific credential patterns** (GitHub, GitLab, Linear, AWS access key IDs, Slack, Stripe, npm, Doppler, OpenAI, Anthropic, OpenRouter, Groq, xAI, Replicate, Resend, Vercel, Tailscale, Supabase service-role keys, JWTs, `Authorization` headers, and 200+ more), based on Gitleaks `8.30.1` plus Tagmark rules.
- **No generic high-entropy noise.** `generic-api-key` is explicitly excluded because on real coding transcripts it produces tens of thousands of false positives.
- **Deduplicated and rolled up.** One key seen across 40 turns, multiple rules, git worktrees, and nested subfolders is reported as one finding under one repo.
- **Public-by-design keys separated.** Supabase anon/publishable keys, Firebase web config keys, and Stripe publishable keys are listed separately so they never inflate your near-miss count.
- **`.claude/settings.local.json` checked separately.** Hardcoded secrets in `permissions.allow` Bash rules or `env` are reported in their own section alongside whether the file is tracked in git (checked by reading `.git/index` directly without spawning `git`), so local settings exposure is never confused with credentials already sent to a model provider.

### What it does not look for

Transcripts are checked for known key formats only. `tagmark scan` does **not** report these when they appear in a session:

- Passwords, including database passwords and connection strings such as `postgres://user:password@host`.
- Keys and tokens with no recognisable format, such as an AWS secret access key on its own or a JWT signing secret.
- Secrets that are encoded, for example in base64.

Agent and MCP config files get a wider check, because a value's name says what it is: bearer headers, keys and passwords in URLs, and hardcoded values with names like `API_KEY` or `PASSWORD` are reported even when the format is unknown.

"No near misses found" means none of the known formats were found in what was read.

## `tagmark client audit`

`tagmark client audit` extends Tagmark from the agent/context layer down to the **installed AI clients themselves** (desktop wrappers and CLIs). It auto-discovers locally installed clients — macOS Claude Desktop, Cursor, and ChatGPT Desktop, plus `claude` (Claude Code) and `codex` (Codex CLI) on `PATH`, as well as custom `--path` targets — captures local metadata baselines under `~/.config/tagmark/clients/`, and diffs future updates for high-signal changes:

- **Opaque high-entropy blobs, Wasm, and native modules:** Flags added or modified encrypted/high-entropy blobs (`*.bin` / `*.dat` >= 4 KiB with Shannon entropy > 7.5), WebAssembly modules (`.wasm` or `\x00asm` magic bytes even with disguised extensions), and native `.node`/`.dylib`/Mach-O/ELF binaries inside app bundles, Electron `app.asar` archives, and `app.asar.unpacked/`.
- **macOS entitlements & privacy strings:** Inspects code-signing identity (`TeamIdentifier`, `CDHash`, ad-hoc downgrades, `app-sandbox` removal), `codesign` entitlements, and `Info.plist` privacy usage keys (`NSInputMonitoringUsageDescription`, `NSAccessibilityUsageDescription`, `NSScreenCaptureUsageDescription`, `NSAppleEventsUsageDescription`, `NSLocalNetworkUsageDescription`, etc.).
- **Newly introduced URLs & API paths:** Extracts canonicalized URLs (query/userinfo stripped) and relative API paths (such as `/device_check_token`) from bundled JS/resources and native CLI binaries, alerting only on newly added endpoints across updates so output stays low-noise.

On first discovery, `tagmark client audit` creates a baseline and surfaces standalone **baseline observations** for pre-existing high-signal artifacts. Subsequent runs diff read-only against the saved baseline without mutating it until you explicitly accept the update.

```bash
# Discover installed AI clients and create or diff local baselines:
tagmark client audit

# Audit specific clients or custom app bundles / CLI binaries:
tagmark client audit --client claude-desktop,claude-code
tagmark client audit --path /Applications/MyAI.app

# Automation / CI mode: exit code 3 if any diff finding meets or exceeds severity:
tagmark client audit --fail-on high --json

# Include standalone baseline observations on already-baselined clients:
tagmark client audit --include-baseline

# Accept reviewed updates as the new local baselines (archives prior baselines):
tagmark client audit --update-baseline
```

## `tagmark client watch`

`tagmark client watch` is a lightweight, zero-root runtime monitor for active AI desktop apps and CLIs (macOS `ps`/`lsof`, Linux `/proc` + `/proc/net/*`). It follows each client's full process tree (including Electron Network/Renderer helpers and child MCP servers) and watches for:

- **Unexpected external egress:** Flags connections to non-allowlisted hosts (`--proxy` mode) or non-allowlisted external IPs (passive socket mode).
- **Localhost port probing:** Flags clients rapidly contacting multiple distinct non-listening ports on `127.0.0.1` / `::1` (such as scanning local proxy or debug ports).
- **Idle / background beacons:** Flags brand-new external connections opened while a client has been idle past `--idle-after` (ignoring persistent keepalive sockets opened while active).

```bash
# Passively watch all running AI clients without root (Ctrl-C for summary):
tagmark client watch

# Watch a specific client or PID for 60s and exit 3 on any HIGH alert:
tagmark client watch --client claude-desktop --duration 60s --fail-on high --json

# Opt-in loopback-only HTTP CONNECT proxy (no TLS MITM) for exact hostnames, with no gaps between polls:
tagmark client watch --proxy -- claude
tagmark client watch --proxy --proxy-addr 127.0.0.1:8888 --allow-host gateway.corp.internal

# Manage the auditable host/CIDR allowlist (~/.config/tagmark/watch-allowlist.toml):
tagmark client allow api.github.com --client claude-code --reason "GitHub MCP server"
tagmark client allow                           # audit saved allowlist entries
tagmark client allow --remove api.github.com   # remove an entry
tagmark client watch --no-allowlist            # bypass saved allowlist & auto-discovered MCP hosts
```

Configured remote MCP server hosts and custom model routes (from `.mcp.json`, `~/.claude.json`, `.claude/settings.json`, `~/.claude/settings.json`, `.codex/config.toml`, `~/.codex/config.toml`) plus saved `watch-allowlist.toml` entries are applied automatically and listed in the watch header unless `--no-allowlist` is passed.

**OS limits (always shown in `Not evaluated`):** Unprivileged socket polling sees `IP:port` only (no TLS paths, headers, or SNI hostnames, and short `<interval` bursts can fall between polls), and cannot observe in-process syscalls or macOS XPC system daemons (such as `devicecheckd`). Adding `--proxy` gives exact `CONNECT host:port` hostnames with no gaps between polls, for traffic the client sends through the proxy, while still never intercepting or decrypting TLS traffic.

### Verifiable privacy and offline guarantees

These guarantees are checked by automated tests you can run yourself (`go test ./...`):

- **Strict network isolation (`TestDependencies`):** The only third-party dependency in the entire client is `github.com/BurntSushi/toml`. Go's import graph verifies that `internal/scan`, `internal/clientaudit`, `internal/clientwatch`, `internal/transcript`, `internal/rules`, `internal/report`, `internal/route`, and `internal/hook` cannot import `net` or `net/*` (beyond pure value-type `net/netip` IP/CIDR parsing). Only `internal/sender` and the isolated loopback-only `internal/watchproxy` (and `cmd/tagmark`) may use network I/O.
- **No matched secret is printed or stored (`TestBinaryLeaksNoSecretValues`):** Builds the real binary, runs `scan` and `--locate` in text and JSON modes over fixture transcripts and `.claude/settings.local.json`, and asserts that no 8-character fragment of any fixture secret appears in stdout, stderr, or any file written to disk.
- **Names are checked before they are queued (`TestNamesWithSecretsNeverReachTheQueue`):** For the hosted beta, repo, branch and MCP server names with a known secret format in them are cut before they are written to the queue. A password with no known format in a branch name is not recognised.
- **Silence is never green (`TestNothingFoundIsNotGreen`):** Reports name what was *not* evaluated (unparseable lines, unreadable files, repo files over 1 MB, build and dependency folders, transcript retention, other machines) and never claim a machine is "safe" or "clean".

### What it is not

- Not prevention. Tagmark reports and tells you what to fix or rotate; blocking belongs in Claude Code's `permissions.deny`, sandbox credential masking, and network controls.
- Not a repository secret scanner. Use GitHub secret scanning, GitGuardian, or a Gitleaks pre-commit hook for git history.
- Not developer surveillance. Findings are grouped by repo with one concrete fix per repo.

## Open Source and Hosted Beta

| | Open Source (`tagmark scan`, `tagmark client audit`, `tagmark client watch`) | Hosted Beta (`tagmark init` / `tagmark send`) |
| --- | --- | --- |
| **License / Price** | Apache 2.0, free forever | Waitlist open at [tagmark.dev](https://tagmark.dev) |
| **Runs** | Locally on your machine (`scan` & `client audit` 100% offline; `client watch` zero-root passive or opt-in loopback `--proxy`) | Lightweight local hooks + hosted canary listeners |
| **Detects** | Real secrets in agent transcripts and configs, agent posture & context-to-code exposure, client-layer update diffs (blobs, Wasm/native modules, macOS entitlements, privacy keys, endpoints), and runtime client egress, localhost probing, and idle beacons | Active external use of per-session canaries (provider leaks, reseller/router logging, downstream scrapers), CI route probes, and 90-day route & MCP blast-radius inventory |
| **Leaves your machine** | Nothing | Metadata only: session ID, start and end times, machine ID, agent name, settings hash, repo, branch, commit, stripped route, MCP server identities, canary ID, hook errors and client version. Never prompts or code |

See [docs/threat-model.md](docs/threat-model.md) for the exact threat model and data-flow table.

## Security

See [SECURITY.md](SECURITY.md) to report a vulnerability privately.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
