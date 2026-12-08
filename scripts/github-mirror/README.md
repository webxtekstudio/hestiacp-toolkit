# GitHub Mirror (`github-mirror`)

Zero-trust pull-only Git repository mirroring with a native **Backups -> GitHub Mirrors** Web UI, encrypted credential vault, per-repository schedules, and hybrid Admin + User self-service isolation for HestiaCP.

---

## Why Pull-Only GitHub Mirrors Belong Inside HestiaCP Backups

GitHub is a collaboration platform, not an immutable backup vault. Account lockouts, compromised tokens, accidental `git push --force`, or repository deletions can wipe remote history in seconds.

By mirroring repositories pull-only into `/home/<user>/git/<repo>.zip` (exclusive per-account `0700` folder outside `web/` and PHP-FPM `open_basedir`):
1. **Incremental & Immutable Off-Site Code Backups:** Every scheduled HestiaCP backup (`v-backup-users`, Restic incremental snapshots, and Backblaze B2 archives) includes your latest source code snapshots cleanly as `0600` `.zip` archives alongside databases, web files, and mail.
2. **Inert Single-File Storage:** Zero unpacked `.php`, `.sh`, `.js`, or symlink files are ever written onto tenant disks; only verified `.zip` archives live in `/home/<user>/git/`.
3. **Skip Unchanged Commits:** In `overwrite` mode, `v-github-mirror` compares `git ls-remote` against the commit SHA embedded in the local `.zip` comment and skips redundant downloads when nothing changed.

---

## Hybrid Admin + User Permission Model

| Capability | Server Administrator (`admin`) | HestiaCP User (`ALLOW_USER_MIRRORS="true"`) |
|---|---|---|
| **View mirrors** | All accounts (`Admin Managed` + `User Managed`) | Own account (`User Managed` + read-only `Admin Managed`) |
| **Add / Edit / Delete Admin mirrors** | Full CRUD across any user | Read-only (`Admin Managed` lock; edit/delete/collision blocked) |
| **Add / Edit / Delete User mirrors** | Full CRUD | Own account only (up to `MAX_USER_MIRRORS`, default `10`, and `MAX_USER_ACCOUNTS`, default `3` connections) |
| **Allowed URLs** | `https://`, `git@host:org/repo.git`, `ssh://` | `https://` only (private/loopback SSRF hosts blocked) |
| **Allowed Destinations** | `git/<slug>` (exclusive) | `git/<slug>` (exclusive) |
| **Credentials Used** | Admin vault slot (`admin.enc` multi-account profiles, legacy `.token`, or `/root/.ssh`) | Strictly user vault slot (`user-<user>.enc`, up to `MAX_USER_ACCOUNTS`) or public HTTPS |
| **Logs & Drift Audit** | Full server log + full org/user drift audit | Filtered strictly to `[user=<actor>]` and own PAT |

---

## Architecture & File Layout

| Component | Path | Permissions & Role |
|---|---|---|
| **Sync Engine** | `/usr/local/hestia/bin/v-github-mirror` | `0755 root:root` (pull-only staging + `state.json` writer) |
| **Control Plane CLI** | `/usr/local/hestia/bin/v-github-mirror-ctl` | `0755 root:root` (RBAC, CRUD, live catalog, vault management) |
| **Vault Library** | `/usr/local/hestia/bin/v-github-mirror.d/vault.py` | `0600 root:root` (AES-256-CBC + HMAC-SHA256 crypto) |
| **Admin Config** | `/etc/hestiacp-github-mirror.conf` | `0600 root:root` (Admin-managed mirrors, 7th field `SCHEDULE`, optional 8th field `GITHUB_PROFILE`) |
| **User Configs** | `/etc/hestiacp-github-mirror.d/users/<user>.conf` | `0600 root:root` (User self-service mirrors) |
| **Encrypted Vault** | `/etc/hestiacp-github-mirror.d/vault/*.enc` | `0400 root:root` (master key in `.vault.key`, `0400`) |
| **Global Settings** | `/etc/hestiacp-github-mirror.settings` | `0600 root:root` (schedules, notifications, self-service limits) |
| **Runtime State & Cache** | `/var/lib/hestiacp-github-mirror/state.json` | `0640 root:root` (sync status, commit SHA/date, size, warnings) |
| **Web UI (No Core Patches)** | `/usr/local/hestia/web/list/backup/github/` | Standalone HestiaCP Backups view + toolbar button hook |
| **Execution Log** | `/var/log/hestia/github-mirror.log` | `0640` (tagged with `[user=...][scope=...][id=...]`) |

### Encrypted Credential Vault (AES-256-CBC + HMAC-SHA256)
- All PATs (including named multi-account GitHub connections per actor, up to `MAX_USER_ACCOUNTS`, default `3` for non-admin users) and optional Admin SSH deploy keys are encrypted at rest inside `/etc/hestiacp-github-mirror.d/vault/` (`admin.enc` and `user-<user>.enc`) using per-slot keys derived from `/etc/hestiacp-github-mirror.d/.vault.key` (`0400 root:root`). Mirrors reference a specific vault profile via the optional 8th `GITHUB_PROFILE` column (`default` when omitted).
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
1. **Inspect all mirrors sorted and searchable** by user, GitHub account filter pills, repository, status (`OK`, `WARNING`, `ERROR`, `SYNCING`, `PENDING`), last commit SHA/date, schedule, disk usage, and unified `Per page: 10 / 25 / 50 / 100 / All` pagination.
2. **Add Repositories via Live GitHub Search:** Click **Add Mirror** to choose a connected GitHub account profile and load your accessible GitHub repositories in real time (`?ajax=repos`), search by name/description, filter out archived/forked/already-mirrored repos, and click any repository to auto-fill its URL, default branch, and private `git/<slug>` destination.
3. **Assign to Any User (Admin) or Manage Own Repos (User):** Admins assign repos to any HestiaCP account (`Admin Managed`), while users manage only their own `User Managed` repos.
4. **Sync On Demand, Per-User Bell Toggle, Download `.zip`, & Logs:** Trigger asynchronous background pulls (`Sync Now`, bulk `Sync`, `Sync All`) with live polling, choose your personal panel bell mode (`Bell: All` / `Bell: Errors` / `Bell: Off (Manual)` stored per account in `/etc/hestiacp-github-mirror.d/prefs.json`, applying to manual syncs only without silencing email reports or scheduled alerts), receive anti-spam scheduled alerts (`PANEL_NOTIFY_SCHEDULED="warnings"` with unread bell deduplication and 24-hour identical alert cooldown), download the inert `.zip` archive with one click (`?ajax=download`), run on-demand **Audit Drift**, and view or download scoped execution logs (`?ajax=logs&download=1`).
5. **Manage Multi-Account Encrypted Keys, Custom Cron & Settings:** Add, test, switch, or rotate named GitHub PAT connections (plus optional SSH deploy keys for `git@`/`ssh://` remotes) in the **Vault** modal, configure global or per-mirror schedules (including 5-field **Custom cron...**), and click inline `i` info popovers for field help.

---

## CLI Usage & Configuration

### Config Format (`hestiacp-github-mirror.conf`)
```text
# USER|REPO_URL|BRANCH|DESTINATION_PATH|RETENTION_MODE|RETENTION_COUNT|SCHEDULE[|GITHUB_PROFILE]
admin|https://github.com/example-org/repo.git|main|git/repo|overwrite|1|inherit
user1|https://github.com/example-org/site-src.git|production|git/site-src|versioned|5|daily|default
```
Supported schedules: `inherit` (uses `DEFAULT_SCHEDULE="daily"`), `daily`, `12h`, `6h`, `weekly`, `manual`, or custom 5-field cron `cron:<min>_<hour>_<dom>_<mon>_<dow>` (e.g. `cron:30_1_*_*_*`). The optional 8th `GITHUB_PROFILE` column selects a named vault credential profile (default: `default`).

### Engine & Control Plane Commands
```bash
v-github-mirror                      # Sync all configured mirrors + run API drift audit (exits 1 on sync failure)
v-github-mirror --scheduled          # Sync only mirrors currently due according to state.json
v-github-mirror --audit              # Read-only GitHub API drift & PAT expiry audit (exits 0 clean, 2 warnings)
v-github-mirror --test-email         # Send test HTML report (OK/WARN/FAIL sections) to admin
v-github-mirror --force-notification # Sync and send HTML report even when status is SUCCESS
v-github-mirror --mirror-id <id> --notify-user <user> # Sync modifier: emit panel bell notification to <user> honoring prefs.json (manual syncs only)

v-github-mirror-ctl prefs-set --panel-bell all|errors|off [--actor USER] # Personal panel_bell preference applies to manual syncs only

v-github-mirror-ctl list --json
v-github-mirror-ctl repos --json --refresh
v-github-mirror-ctl token-set --scope admin < /path/to/token
v-github-mirror-ctl vault-migrate
v-github-mirror-ctl sync --id <mirror_id> --async
v-github-mirror-ctl export --id <mirror_id> > mirror.zip
```

---

## Zero-Trust Security Model
1. **Pull-Only Root Staging:** Network `git ls-remote` and `git fetch --no-tags --depth 1` run strictly as `root` inside `/var/lib/hestiacp-github-mirror`, with credentials injected transiently via `GIT_CONFIG_VALUE_0` HTTP headers (or ephemeral `0600` stage SSH key cleaned immediately on exit) and `core.hooksPath=/dev/null`, `core.fsmonitor=false`, `core.symlinks=false`.
2. **Inert `.zip` Archive Publishing (`0600`):** `git archive --format=zip` builds the archive directly from Git's object store inside root staging without ever checking out unpacked files. After `zipfile.testzip()` CRC validation, `_install_zip_atomic` writes `/home/<user>/git/<repo>.zip` (or `<repo>_YYYYMMDD_HHMMSS.zip`) atomically using descriptor-pinned `O_NOFOLLOW` calls (`0600 <user>:<user>`).
3. **Zero Unpacked Files on Tenant Disks:** No executable scripts, PHP files, `.git/hooks`, or symlinks exist anywhere inside `/home/<user>/git/`, keeping mirrors completely inert on disk while preserving original repository modes inside the `.zip` archive.
