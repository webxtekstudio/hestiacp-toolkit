# Changelog

All notable changes to `hestiacp-toolkit` are documented in this file.

## [1.2.1] - 2026-12-18

### Changed
- Verified and pinned core file patches to **HestiaCP `1.10.11`** (`scripts/lib/version-gate.sh`, docs, SVGs, and `AI/knowledge/` manuals covering `528` core binaries including `v-list-sys-inventory`, `v-list-sys-mail-queue`, PHP-FPM OPcache/pool isolation, and Exim RFC 3834 updates).
- `backup-core-patches`: adapted `patch_restic_backup_exclusions` to match `1.10.11`'s `if ! "$BIN/v-backup-user-config" "$user"` block, preserved `1.10.11`'s `update_user_restic_snapshot_count` call in `v-delete-user-backup-restic`, skipped redundant mutations where `1.10.11` ships native Restic `--no-lock`, `/delete/backup/incremental/`, and fd-pinned staging, and synced `list_backup_incremental.php` + `hestia-restic-inc-ctrl-v6` with `1.10.11` markup and `is_string()` guards.
- `install.sh`: moved default `server-hardening-heal` cron schedule from `04:50` to `07:15` (`15 7 * * *`) so post-update self-healing always runs after HestiaCP `1.10.11`'s randomized `01:00..06:55` auto-update window.

## [1.2.0] - 2026-12-07

### Added
- `v-github-mirror`, `v-github-mirror-ctl`, and `lib/vault.py`: Hybrid Admin + User GitHub Mirror architecture with AES-256-CBC + HMAC-SHA256 encrypted credential vault (`/etc/hestiacp-github-mirror.d/vault/`), one-click legacy `.token` migration, GitHub API drift & PAT expiration auditing (`--audit`, `NOTIFY_ON_WARNINGS`), per-mirror scheduling (`daily`, `12h`, `6h`, `weekly`, `manual`, and 5-field `cron:<min>_<hour>_<dom>_<mon>_<dow>`), and streaming `.tar.gz` archive export (`export`).
- Standalone **Backups -> GitHub Mirrors** Web UI (`/list/backup/github/` and `/usr/local/hestia/web/js/custom_scripts/github-mirror-ui.php`, zero core HestiaCP patches) styled natively with HestiaCP `units-table` and themes: live searchable GitHub repo picker, conditional custom cron inputs, encrypted vault modal, bulk sync/delete/audit actions, downloadable scoped logs, and inline `i` info popovers.
- `toolkit-manifest.json` + `scripts/generate-manifest.sh` (`--check`) + `tests/mcp-integration.test.sh` + CI workflow for automated integrity verification with `hestiacp-mcp`, `v-system-report --no-email`, and `install.sh` lock-contention hardening.

### Changed
- `backup-core-patches`: defaulted `/list/backup/incremental/` (`hestia-restic-inc-ctrl-v4`) to newest-first `Date` ordering instead of inheriting `$_SESSION["userSortOrder"] === "name"` on hex snapshot hashes, and unified `Per page: 10 / 25 / 50 / 100 / All` pagination (persisted in `localStorage`) across `/list/backup/`, `/list/backup/incremental/`, and `/list/backup/github/` in `backup-instant-search.js`.
- `install.sh`: updated `github-mirror-sync` cron setup to hourly `--scheduled` so per-mirror schedules evaluate accurately while avoiding unnecessary pulls.

## [1.1.1] - 2026-12-03

### Security & Fixes
- `v-clean-garbage`: restricted `/tmp` and `/var/tmp` core dump and lock-file scans to root-owned top-level entries (`-maxdepth 1 -user 0`) with explicit non-symlink guards to prevent unprivileged subdirectory TOCTOU unlinks.
- `v-harden-server`: replaced shell `find`/wildcard loops in `sanitize_tenant_web_logs()` with descriptor-pinned `O_NOFOLLOW` traversal, and created `crowdsec-firewall-bouncer.yaml.local` strictly under `umask 077`.
- `v-fix-web-permissions`: moved empty `wp-content/debug.log` cleanup into descriptor-pinned `_py_fs_op()` (`O_NOFOLLOW`) and fixed `get_all_users()` (`--all` mode) to call `v-list-sys-users plain` instead of invalid `v-list-users list`.
- `v-restic-manager` & `scripts/backup-core-patches/lib/hestia.sh`: enforced strict `valid_restic_user()` / `valid_restic_snapshot()` validation (rejecting `.`, `..`, leading `-`), added `--` before `$snapshot` in `restic` calls, validated `$_GET["snapshot"]` in panel web handlers, and atomically recorded `BACKUP_VERIFY_FAILED` in `backup-verify.status` when `v-verify-backups` fails with exit `126`/`127`.
- `install.sh`: restricted implicit `HESTIA_APT_HOOK=1` auto-detection to actual `dpkg`/`apt`/`apt-get` parent processes (`DPKG_FRONTEND_LOCKED` / `APT_HOOK_INFO_FD` / `PPID`), enforced `chown root:root` and ownership checks (`-O`) in `ensure_dir_0700()`, guarded cron mutations against symlinks, and cleared `sftp_pass`/`ftp_pass` variables immediately after setup.
- `v-add-exim-limit`: scoped `authenticated = *` checks and `sed` edits strictly inside `# [hestia-exim-limit-start]` / `# [hestia-exim-limit-end]` markers.
- `v-github-mirror`: added `--help` handling, root UID enforcement (`EUID -eq 0`), and explicit rejection of protected `conf`, `.ssh`, `backup`, and `tmp` tenant subdirectories.
- Documentation: aligned `SECURITY.md` (`1.1.x` & accurate Restic paths) and `AI/knowledge/11` & `16`.

## [1.1.0] - 2026-12-03

### Added
- Hardened `install.sh` with non-root test sandbox overrides (`HESTIA_INSTALL_ALLOW_NONROOT=1`, strictly ignored under UID 0), explicit `ensure_dir_0700` directory creation, and safer cron/tar schedule handling.
- Added fail-closed exit codes (`127` missing binary, `126` non-executable) when `v-verify-backups` is unavailable during `v-restic-manager --run-daily`.
- Expanded `tests/run-tests.sh` to 7 suites (refusing UID 0 test runs and covering non-root installer sandboxes and `v-verify-backups` missing/non-executable error paths).
- Updated 8 operational manuals under `AI/knowledge/` (`01`, `04`, `06`, `10`, `11`, `12`, `14`, `16`) to align paths, PHP tuning, Fail2Ban, Nginx templates, backups, CLI flags, Dovecot, and extended tools.

## [1.0.0] - 2026-12-03

### Added
- Rebranded and transferred from `hestiacp-useful-tools` to `webxtekstudio/hestiacp-toolkit` while preserving backwards-compatible on-host paths (`/var/backups/hestiacp-useful-tools` and `/etc/hestiacp-useful-tools.conf`).
- Verified baseline targeting **HestiaCP `1.10.10`** across Debian (`12`, `13`) and Ubuntu (`22.04`, `24.04`, `26.04`).
- 12 production CLI modules including `v-harden-server` (6-pillar hardening + cron self-heal), 70-check `v-security-audit`, `v-verify-backups`, `v-restic-manager`, `v-prune-backups`, `v-system-report`, `v-mail-forward-policy`, `v-optimize-fail2ban`, `v-optimize-logrotate`, `v-patch-nginx-txt-nocache`, `v-github-mirror`, `v-fix-web-permissions`, `v-clean-garbage`, and `v-add-exim-limit`.
- 3 server optimization guides (`mariadb_optimize`, `php_optimize`, `swap_setup`) and 16 curated `AI/knowledge/` operational manuals.
- Companion AI Control Plane documentation linking [webxtekstudio/hestiacp-mcp](https://github.com/webxtekstudio/hestiacp-mcp), Obsidian CRT vector architecture diagrams (`docs/assets/toolkit-architecture.svg`, `docs/assets/hardening-backup-flow.svg`), MIT `LICENSE`, and `SECURITY.md`.
