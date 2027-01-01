# Tagmark threat model

*What Tagmark detects, what it doesn't, and exactly what the client sends. Public.*

## What Tagmark is

A safety net. It tells you when context your AI coding agents sent out has been used outside your control, and which real secrets entered that context. It is not a firewall and not a tamper-proof monitor.

## Threats in scope

| Threat | Example | How Tagmark detects it |
| --- | --- | --- |
| Provider breach | An attacker copies requests at an inference provider's front door | Prompt canary used outside, after the session |
| Reseller or router logging | A cheap reseller logs prompts and passes them on | Prompt canary or route probe used outside; route identified |
| Scraping of URLs in prompts | A provider or downstream log scraper fetches URLs from prompts days later | URL canary fetched from a non-provider-tool source |
| Compromised or leaky MCP server | A local or remote MCP server reads workspace files or exposes session inventory | Configured MCP servers are inventoried per session for 90-day blast-radius scoping; workspace decoys catch local file exfiltration (v1) |
| Prompt injection or malicious tool reading files | A tool reads a decoy file and sends it out | Workspace decoy used outside (v1) |
| Secrets entering agent context | An agent reads `.env` or prints a token | Near miss, from transcripts (`tagmark scan`) or hooks (v1) |
| Secrets saved in local agent or MCP configs | Clicking "always allow" writes a token into `.claude/settings.local.json`, or plaintext keys sit in `.mcp.json`, `~/.claude.json`, or `config.toml` | Local settings & agent/MCP config posture check in `tagmark scan` (separate from transcript near misses) |
| Context to code | A secret from agent context ends up in a repository file | Near-miss fingerprint correlation against the repository working tree in `tagmark scan` (with `.git/index` tracking status) |
| Client-layer supply-chain or telemetry changes | An AI desktop app or CLI update ships an opaque encrypted blob, Wasm/native binary, broader macOS entitlement, privacy prompt, or new API endpoint outside the transcript/MCP layer | Local baseline capture and diffing in `tagmark client audit` (plus standalone baseline observations on first run) |
| Unexpected client runtime egress or local probing | An AI desktop app or CLI phones home while idle, probes localhost ports, or connects to non-allowlisted external hosts | Zero-root process/socket polling and opt-in loopback-only CONNECT metadata proxy in `tagmark client watch` |
| Broken setup | A hook stops running after an agent update | Machine shows as uncovered; challenge canaries fail (v1) |

## Out of scope

- **Prevention.** Tagmark reports. Blocking is left to agents' sandboxes, credential masking and firewalls; Tagmark can recommend and test them.
- **A developer who deliberately forges the client.** The client is open source and runs on the developer's machine. Tagmark catches breakage and removed hooks; it does not claim to stop a determined insider, the way a smoke detector doesn't claim to stop arson.
- **Proof of absence.** No firing does not prove no leak: a party that logs data but never uses it stays invisible. Tagmark reports "not evaluated", never "safe".
- **Local model runners.** No hooks to attach to, and no remote inference.
- **Repository secret scanning.** Use GitHub secret scanning, GitGuardian or a pre-commit hook.

## What the client sends

### `tagmark scan`

Nothing. It runs offline, and output stays on your machine. Secrets it finds are shown only as keyed fingerprints. `--context` also shows the plain words around a finding and masks the rest of the line; a password that reads like ordinary words can still show there. Transcripts are checked for known key formats, not for passwords, connection strings or keys with no known format.

### `tagmark client audit`

Nothing. It runs offline (`TestDependencies` verifies `internal/clientaudit` imports no network I/O packages). It reads installed AI app bundles and CLIs read-only and stores metadata-only baselines under `$TAGMARK_HOME/clients/` — never user data, raw file contents, or secret values (URL userinfo/query strings are stripped and secret-shaped strings are redacted before writing).

### `tagmark client watch`

Nothing to Tagmark. Passive mode (`internal/clientwatch`) reads local user-owned process and socket tables (`ps`/`lsof` on macOS, `/proc` on Linux) and cannot open sockets (`TestDependencies` verifies it imports no network I/O packages). The opt-in `--proxy` mode (`internal/watchproxy`) binds loopback only (`127.0.0.1` / `::1`), performs no TLS interception (no root CA, no MITM), and records only `host:port`, timing, and connection metadata locally.

### `tagmark hook` (hosted service)

| Sent | Never sent |
| --- | --- |
| Session ID, start and end times, agent name | Prompts or model responses |
| Machine ID: a random ID made by `tagmark init` | Your host name or user name as fields of their own |
| Settings hash: a hash of the repo's `.claude/settings.json` | The settings themselves |
| Repo identifier, branch and commit at session end | Source code or file contents |
| Route: provider or router base URL (scheme, host and port; never the path; the service cuts anything more an older client sent before storing it), configured MCP servers | Secrets found by `tagmark scan`, as values or as fingerprints |
| The canary minted for the session | Model credentials or API keys |
| Hook errors (which step failed, never the error text) and client version | Anything from your shell environment beyond the above |

Repo, branch and MCP server names are checked for known secret formats on your machine, and a match is cut before the report is queued. A secret with no known format, such as a password someone put in a branch name, is not recognised and would be sent.

Near misses are not sent today. When hooks report them (v1), that will be metadata only: type, keyed fingerprint, source and repo. The key stays on your machine.

`tagmark init` also asks the service which org your API key belongs to and keeps the answer, an opaque ID, in `config.toml`. The request carries the key and nothing about your machine. When you replace a key, `init` uses the ID to tell a new key for the same org, which keeps the reports still waiting to be sent, from another org's key. With another org's key, or when the service cannot say, everything held for the old key is discarded and never sent with the new one. `config.toml` also holds an `epoch`, a random ID that changes when that happens; each waiting report is marked with it on disk so that one written by a hook that was already running is discarded too. The epoch never leaves your machine.

### Route probe (GitHub Action, in your CI)

| Sent to Tagmark | Never sent to Tagmark |
| --- | --- |
| Route: provider or router base URL (scheme, host and port; never the path) | Your model key. It goes to the route you listed and nowhere else; redirects are not followed |
| Model name, repo identifier, CI run number and attempt, probe version | The route's answer. The probe discards it unread |
| Whether the route answered: HTTP status, or one of `timeout`, `network`, `redirect` | The path of a gateway URL, or any error text |

The probe sends the route one short request holding only a canary, with no tools. A client key can read back the base URLs of routes its org's sessions used (the probe lists the ones a run left out).

## What the hosted service sees

- The metadata above.
- The IP address your machine's background sender connects from, like any web service. Tagmark keeps it per machine to tell your own use of a canary from someone else's. The client does not look up or send its address.
- Requests to its canary listeners: source IP, user agent, time, and for DNS the resolver's IP. These come from whoever used the canary, not from you.

## Evidence levels

Tagmark separates three kinds of evidence (the sessions page does not label every figure with its kind yet):

- **Observed:** seen by Tagmark's own infrastructure (a canary firing). A developer can't erase it afterwards.
- **Client-reported:** sent by the client on the developer's machine (sessions, routes and hook errors today; near misses and coverage once hooks report them).
- **Not evaluated:** Tagmark had no way to observe it.

## Known limits

- Hooks don't see every piece of context (auto-loaded, compacted or attached content), so near-miss counts are a floor.
- Some tool output reaches the model before anything can stop it; the answer is detection and rotation.
- DNS firings show a resolver's IP, so attribution relies more on timing.
- Session start and end times come from the developer's machine. A wrong clock moves the line between "during the session" and "after it".
- People who share one public address (an office, a VPN) look alike: a colleague using your canary during your session reads as your own use.
- A probe result is "none observed" or a leak, never a pass. A route that keeps prompts and never uses them stays invisible to a probe too.
- Route probes reach only routes that speak the Anthropic Messages API with an API key. Bedrock, Vertex and Foundry routes show as "not probed".
- First-tier providers (Anthropic, OpenAI directly) were not implicated in the 2026 Dragos research; teams on them will rarely see a firing.
- `tagmark client audit` inspects static bundles, `app.asar` archives, plists, and code signatures only; it does not disassemble native Mach-O/ELF bytecode, read OS-private TCC grants (such as Full Disk Access), or observe runtime network egress.
- `tagmark client watch` runs without root or TLS MITM: passive socket polling sees `IP:port` only (no TLS paths, headers, or SNI hostnames, and sub-poll bursts can be missed), and neither passive mode nor `--proxy` observes in-process syscalls or macOS XPC system daemons (such as `devicecheckd`).
