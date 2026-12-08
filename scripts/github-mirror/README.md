# GitHub Mirror (`github-mirror`)

Zero-trust pull-only Git repository mirroring with a native **Backups -> GitHub Mirrors** Web UI, encrypted credential vault, per-repository schedules, and hybrid Admin + User self-service isolation for HestiaCP.

---

## Why Pull-Only GitHub Mirrors Belong Inside HestiaCP Backups

GitHub is a collaboration platform, not an immutable backup vault. Account lockouts, compromised tokens, accidental `git push --force`, or repository deletions can wipe remote history in seconds.

By mirroring repositories pull-only into the exclusive per-account `/home/<user>/git/<repo>` directory (outside `web/` and PHP-FPM `open_basedir`):
1. **Incremental & Immutable Off-Site Code Backups:** Every scheduled HestiaCP backup (`v-backup-users`, Restic incremental snapshots, and Backblaze B2 archives) automatically includes your latest source code as `User Directory: git` alongside databases, web files, and mail.
2. **Block-Level Deduplication:** Because mirrors stay synced daily (default `daily`) without duplicating credentials or `public_html` files, Restic deduplicates unchanged Git objects efficiently.
3. **Zero Exposure to Web Roots:** Repositories live exclusively inside `/home/<user>/git/<repo>` (`0700 <user>:<user>`), outside all `web/` and PHP-FPM `open_basedir` trees.

---

## Hybrid Admin + User Permission Model

| Capability | Server Administrator (`admin`) | HestiaCP User (`ALLOW_USER_MIRRORS="true"`) |
|---|---|---|
| **View mirrors** | All accounts (`Admin Managed` + `User Managed`) | Own account (`User Managed` + read-only `Admin Managed`) |
| **Add / Edit / Delete Admin mirrors** | Full CRUD across any user | Read-only (`Admin Managed` lock; edit/delete/collision blocked) |
| **Add / Edit / Delete User mirrors** | Full CRUD | Own account only (up to `MAX_USER_MIRRORS`, default `10`) |
| **Allowed URLs** | `https://`, `git@host:org/repo.git`, `ssh://` | `https://` only (private/loopback SSRF hosts blocked) |
| **Allowed Destinations** | `git/<slug>` (exclusive) | `git/<slug>` (exclusive) |
| **Credentials Used** | Admin vault slot (`admin.enc`, legacy `.token`, or `/root/.ssh`) | Strictly user vault slot (`user-<user>.enc`) or public HTTPS |
| **Logs & Drift Audit** | Full server log + full org/user drift audit | Filtered strictly to `[user=<actor>]` and own PAT |

---

## Architecture & File Layout

| Component | Path | Permissions & Role |
|---|---|---|
| **Sync Engine** | `/usr/local/hestia/bin/v-github-mirror` | `0755 root:root` (pull-only staging + `state.json` writer) |
| **Control Plane CLI** | `/usr/local/hestia/bin/v-github-mirror-ctl` | `0755 root:root` (RBAC, CRUD, live catalog, vault management) |
| **Vault Library** | `/usr/local/hestia/bin/v-github-mirror.d/vault.py` | `0600 root:root` (AES-256-CBC + HMAC-SHA256 crypto) |
| **Admin Config** | `/etc/hestiacp-github-mirror.conf` | `0600 root:root` (Admin-managed mirrors, 7th field `SCHEDULE`) |
| **User Configs** | `/etc/hestiacp-github-mirror.d/users/<user>.conf` | `0600 root:root` (User self-service mirrors) |
| **Encrypted Vault** | `/etc/hestiacp-github-mirror.d/vault/*.enc` | `0400 root:root` (master key in `.vault.key`, `0400`) |
| **Global Settings** | `/etc/hestiacp-github-mirror.settings` | `0600 root:root` (schedules, notifications, self-service limits) |
| **Runtime State & Cache** | `/var/lib/hestiacp-github-mirror/state.json` | `0640 root:root` (sync status, commit SHA/date, size, warnings) |
| **Web UI (No Core Patches)** | `/usr/local/hestia/web/list/backup/github/` | Standalone HestiaCP Backups view + toolbar button hook |
| **Execution Log** | `/var/log/hestia/github-mirror.log` | `0640` (tagged with `[user=...][scope=...][id=...]`) |

### Encrypted Credential Vault (AES-256-CBC + HMAC-SHA256)
- All PATs and optional Admin SSH deploy keys are encrypted at rest inside `/etc/hestiacp-github-mirror.d/vault/` (`admin.enc` and `user-<user>.enc`) using per-slot keys derived from `/etc/hestiacp-github-mirror.d/.vault.key` (`0400 root:root`).
- Encryption and decryption run via `openssl enc -aes-256-cbc -pbkdf2 -iter 100000` with secrets passed over `os.pipe()` file descriptors (`-pass fd:<fd>`), verified with Encrypt-then-MAC (`HMAC-SHA256`) before decryption.
- Secrets are never passed on CLI arguments, never stored inside `/home/<user>/`, never archived into user backups, and never returned to the browser.
- Legacy plaintext `/etc/hestiacp-github-mirror.token` files remain supported transparently until migrated via `v-github-mirror-ctl vault-migrate` (or the 1-click banner in the Web UI).

---

## Installation

```bash
cd /root/hestiacp-toolkit/scripts/github-mirror
bash install.sh
```

Pass `--disable-ui` if you prefer CLI-only installation without the Backups Web UI button and `/list/backup/github/` page:

```bash
bash install.sh --disable-ui
```

---

## Backups -> GitHub Mirrors Web UI (`/list/backup/github/`)

Open **Backups -> GitHub Mirrors** in the HestiaCP panel to:
1. **Inspect all mirrors sorted and searchable** by user, repository, status (`OK`, `WARNING`, `ERROR`, `SYNCING`, `PENDING`), last commit SHA/date, schedule, disk usage, and unified `Per page: 10 / 25 / 50 / 100 / All` pagination.
2. **Add Repositories via Live GitHub Search:** Click **Add Mirror** to load your accessible GitHub repositories in real time (`?ajax=repos`), search by name/description, filter out archived/forked/already-mirrored repos, and click any repository to auto-fill its URL, default branch, and private `git/<slug>` destination.
3. **Assign to Any User (Admin) or Manage Own Repos (User):** Admins assign repos to any HestiaCP account (`Admin Managed`), while users manage only their own `User Managed` repos.
4. **Sync On Demand, Download `.tar.gz`, & Inspect/Download Logs:** Trigger asynchronous background pulls (`Sync Now`, bulk `Sync`, `Sync All`) with live polling, download a full mirror archive (`.tar.gz`, including `.git` history) with one click (`?ajax=download`), run on-demand **Audit Drift**, and view or download scoped execution logs (`?ajax=logs&download=1`).
5. **Manage Encrypted Keys, Custom Cron & Settings:** Store/test/rotate PATs (and optional SSH deploy keys for `git@`/`ssh://` remotes) in the **Vault** modal, configure global or per-mirror schedules (including 5-field **Custom cron...**), and click inline `i` info popovers for field help.

---

## CLI Usage & Configuration

### Config Format (`hestiacp-github-mirror.conf`)
```text
# USER|REPO_URL|BRANCH|DESTINATION_PATH|RETENTION_MODE|RETENTION_COUNT|SCHEDULE
admin|https://github.com/example-org/repo.git|main|git/repo|overwrite|1|inherit
user1|https://github.com/example-org/site-src.git|production|git/site-src|versioned|5|daily
```
Supported schedules: `inherit` (uses `DEFAULT_SCHEDULE="daily"`), `daily`, `12h`, `6h`, `weekly`, `manual`, or custom 5-field cron `cron:<min>_<hour>_<dom>_<mon>_<dow>` (e.g. `cron:30_1_*_*_*`).

### Engine & Control Plane Commands
```bash
v-github-mirror                      # Sync all configured mirrors + run API drift audit (exits 1 on sync failure)
v-github-mirror --scheduled          # Sync only mirrors currently due according to state.json
v-github-mirror --audit              # Read-only GitHub API drift & PAT expiry audit (exits 0 clean, 2 warnings)
v-github-mirror --test-email         # Send test HTML report (OK/WARN/FAIL sections) to admin
v-github-mirror --force-notification # Sync and send HTML report even when status is SUCCESS

v-github-mirror-ctl list --json
v-github-mirror-ctl repos --json --refresh
v-github-mirror-ctl token-set --scope admin < /path/to/token
v-github-mirror-ctl vault-migrate
v-github-mirror-ctl sync --id <mirror_id> --async
v-github-mirror-ctl export --id <mirror_id> > mirror.tar.gz
```

---

## Zero-Trust Security Model
1. **Pull-Only Root Staging:** Network `git ls-remote`, `git fetch`, and `git clone --bare` run strictly as `root` inside `/var/lib/hestiacp-github-mirror`, with credentials injected transiently via `GIT_CONFIG_VALUE_0` HTTP headers (or ephemeral `0600` stage SSH key cleaned immediately on exit).
2. **Offline Tenant Repositories:** Local fetches/resets inside `/home/<user>/...` run as the unprivileged HestiaCP user with `protocol.allow=never`, `GIT_SSH_COMMAND=/bin/false`, `core.hooksPath=/dev/null`, `core.symlinks=false`, and `core.fileMode=false`.
3. **Sanitized `.git/config` (`0700`):** Before and after every local git operation, `_sanitize_user_git_repo` atomically rewrites `.git/config` using `O_NOFOLLOW` file descriptors, setting `symlinks = false` and `filemode = false` while stripping all remote URLs, credentials, hooks, filters, and `fsmonitor` directives.
4. **Non-Executable Working Tree (`& ~0o7111`):** After every clone or hard reset, `_harden_mirror_working_tree` uses descriptor-pinned `O_NOFOLLOW` traversal to strip execute and special mode bits (`0o7111`) from regular files inside the mirror directory (including `.git/hooks/*.sample`) without following symlinks or modifying parent directories.
