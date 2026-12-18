# Security Policy

## Supported Versions

`hestiacp-toolkit` (`1.1.x`) targets **HestiaCP `1.10.11`** on **Debian 12 / 13** and **Ubuntu 22.04 / 24.04 / 26.04** LTS hosts.

| Version | Target HestiaCP | Security Support |
| --- | --- | --- |
| `1.1.x` | `1.10.11` | Supported |
| `1.0.x` | `1.10.11` | Security fixes backported via `1.1.x` |

## Security Design Principles

- **Read-only audit defaults:** Diagnostic scripts such as `v-security-audit`, `v-verify-backups`, `v-system-report`, `v-mail-forward-policy`, and `v-harden-server --status` perform non-mutating inspections by default.
- **Version-gate protection (`HOLD` safety):** Core panel patches enforce strict HestiaCP `SUPPORTED_HESTIA_VERSION` verification before patching `/usr/local/hestia/bin/*` or `/usr/local/hestia/func/*` (`DPkg::Post-Invoke` hook), refusing unsafe overwrites if upstream files drift.
- **Lock-protected & atomic backup hooks:** Backup verification, Restic snapshots, and retention pruning use `flock` locks and atomic status updates without leaking credentials.
- **Dry-run-first mutations:** Permission fixes (`v-fix-web-permissions`), cleanup (`v-clean-garbage`), and backup pruning (`v-prune-backups`) support preview (`--dry-run`) and explicit scoping (never blind global overrides without operator confirmation).
- **Zero hardcoded credentials:** Repositories ship zero private hostnames, customer data, API tokens, or keys; operator configuration lives strictly on-host under root-owned configs (`/etc/hestiacp-useful-tools.conf`, `/etc/hestiacp-restic-master.key`, `/usr/local/hestia/conf/restic.conf`, `/usr/local/hestia/data/users/*/restic.conf`).
- **Fail-closed AI control plane:** Remote AI orchestration is available through [webxtekstudio/hestiacp-mcp](https://github.com/webxtekstudio/hestiacp-mcp) using 100% literal `sudoers`, `dryRun` gating, and human-in-the-loop confirmation.

## Reporting a Vulnerability

If you discover a security vulnerability in `hestiacp-toolkit`, please report it privately to the repository maintainers with reproduction steps and impact details before opening a public issue.
