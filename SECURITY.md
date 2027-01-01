# Security policy

Tagmark is a security tool, so we hold it to a higher bar: it must never become one more place your secrets leak.

## Reporting a vulnerability

Please do not open a public issue for a security vulnerability.

- **Preferred:** report privately via GitHub Security Advisories at <https://github.com/tagmark-dev/tagmark/security/advisories/new>.
- **Email:** **security@tagmark.dev** with a description, steps to reproduce, and the affected version.

We aim to acknowledge reports within 2 business days and to share a fix timeline within 7. We'll credit you in the release notes unless you'd rather not be named.

## In scope

- The `tagmark` client in this repository, including `tagmark scan`.
- Any way the client could print, store or transmit a secret value, prompt or source code.
- Any way a canary could be confused with, or leak, a real credential.
- The hosted service (canary listener, API, dashboard) once it is public.

## Out of scope

- Findings that require an already-compromised developer machine.
- A developer deliberately modifying the open-source client to report false data. Tagmark is a safety net, not a tamper-proof monitor; see [docs/threat-model.md](docs/threat-model.md).
- Social engineering and denial of service against our infrastructure.

## Commitments

- `tagmark scan` runs offline, and shows the secrets it finds only as fingerprints.
- The client never holds or uses model credentials, and never sends prompts or code.
- Hooks never block on the network and fail open.

The full list of what the client sends, and what Tagmark does and does not detect, is in [docs/threat-model.md](docs/threat-model.md).

## Supported versions

Until 1.0, only the latest release receives security fixes.
