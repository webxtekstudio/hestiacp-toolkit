#!/bin/bash

# HestiaCP Custom Tools - Master Installer
# Installs scripts to /usr/local/hestia/bin and sets up configuration files in /etc
#
# Usage:
#   bash install.sh                           - install all scripts + interactive setup wizard
#   bash install.sh --setup-crons             - install all scripts + create/update cron entries
#   bash install.sh --setup-crons --crowdsec  - install all + crons + CrowdSec IPS
#   bash install.sh --all                     - install everything (all scripts + crons + CrowdSec)
#   bash install.sh --dovecot-imap-limit [N]  - standalone: set Dovecot IMAP mail_max_userip_connections (default: 30)
#   bash install.sh --fail2ban                - standalone: install & apply Fail2Ban email optimizer
#   bash install.sh --mail-forward-policy     - standalone: install & apply Mail Forward Policy
#   bash install.sh --harden                  - standalone: install & apply Server Hardening (Pillars 1-5)
#   bash install.sh --crowdsec                - standalone: install & apply Server Hardening + CrowdSec (Pillars 1-6)

set -o pipefail

# ---------------------------------------------------------------------------
# Environment
# ---------------------------------------------------------------------------
export HESTIA="${HESTIA:-/usr/local/hestia}"
export PATH="$HESTIA/bin:/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin:$PATH"

SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
MODULES_DIR="$SRC_DIR/scripts"
DEST_DIR="$HESTIA/bin"
CRON_FILE="/etc/cron.d/hestiacp-custom"
LEGACY_CRON_DIR="/etc/cron.d"
SECURITY_AUDIT_LOG_DIR="/var/log/hestia/security-audit"
SYSTEM_REPORT_LOG_DIR="/var/log/v-system-report"
BAK_DIR="/var/backups/hestiacp-useful-tools"
HESTIAWEB_CRONTAB="/var/spool/cron/crontabs/hestiaweb"
LOCK_DIR_OVERRIDE=""
INTERACTIVE_WIZARD_OVERRIDE=false
HESTIA_CONF="$HESTIA/conf/hestia.conf"
DOVECOT_CONF_DIR="/etc/dovecot/conf.d"

# Test-only sandbox path overrides: strictly ignored under privileged (root) execution.
if [ "${EUID:-$(id -u)}" -ne 0 ] && [ "${HESTIA_INSTALL_ALLOW_NONROOT:-0}" = "1" ]; then
    MODULES_DIR="${HESTIA_TOOLS_MODULES_DIR:-$MODULES_DIR}"
    CRON_FILE="${HESTIA_TOOLS_CRON_FILE:-$CRON_FILE}"
    LEGACY_CRON_DIR="${HESTIA_TOOLS_LEGACY_CRON_DIR:-$LEGACY_CRON_DIR}"
    SECURITY_AUDIT_LOG_DIR="${HESTIA_TOOLS_SECURITY_AUDIT_LOG_DIR:-$SECURITY_AUDIT_LOG_DIR}"
    SYSTEM_REPORT_LOG_DIR="${HESTIA_TOOLS_SYSTEM_REPORT_LOG_DIR:-$SYSTEM_REPORT_LOG_DIR}"
    BAK_DIR="${HESTIA_TOOLS_BACKUP_DIR:-$BAK_DIR}"
    HESTIAWEB_CRONTAB="${HESTIA_CRONTAB_FILE:-$HESTIAWEB_CRONTAB}"
    LOCK_DIR_OVERRIDE="${HESTIA_TOOLS_LOCK_DIR:-}"
    DOVECOT_CONF_DIR="${HESTIA_TOOLS_DOVECOT_CONF_DIR:-$DOVECOT_CONF_DIR}"
    [ "${HESTIA_INSTALL_FORCE_WIZARD:-0}" = "1" ] && INTERACTIVE_WIZARD_OVERRIDE=true
fi

SETUP_CRONS=false
TAR_SCHEDULE_ACTION="auto"
SETUP_CROWDSEC=false
FULL_INSTALL_ALL=false
WANT_FAIL2BAN_ONLY=false
WANT_HARDEN_ONLY=false
WANT_MFP_ONLY=false
CROWDSEC_WIZARD_ONLY=false
DOVECOT_IMAP_LIMIT=""
DOVECOT_LIMIT_ONLY=false
RUN_ONLY_MODULE=""
RUN_ONLY_ARGS=()
INSTALL_ERRORS=0
ORIG_ARGC=$#

print_usage() {
    echo "Usage: $0 [OPTIONS]"
    echo ""
    echo "Full installation options (combinable):"
    echo "  --setup-crons               Create/update /etc/cron.d/hestiacp-custom schedules"
    echo "  --setup-crons --crowdsec    Install all modules + crons + CrowdSec IPS (Pillar 6)"
    echo "  --all                       Install everything: all modules + crons + CrowdSec IPS"
    echo "  --dovecot-imap-limit [N]    Set Dovecot IMAP mail_max_userip_connections (default: 30, range: 10-100)"
    echo "  --allow-untested-hestia     Allow core patches to run on a HestiaCP version other than the pinned release"
    echo "  --apt-hook                  Internal APT post-invoke mode (holds core patches cleanly on version mismatch)"
    echo ""
    echo "Standalone single-module shortcuts:"
    echo "  --fail2ban                  Install and apply only the Fail2Ban email optimizer"
    echo "  --mail-forward-policy       Install and apply only the Mail Forward Policy"
    echo "  --harden                    Install and apply only Server Hardening (Pillars 1-5)"
    echo "  --crowdsec                  Install and apply only Server Hardening + CrowdSec (All 6 Pillars)"
    echo ""
    echo "Without flags:                Install all modules + interactive setup wizard"
}

# ---------------------------------------------------------------------------
# 1. Parse & validate CLI arguments FIRST (no root or lock side effects yet)
# ---------------------------------------------------------------------------
while [ "$#" -gt 0 ]; do
    case "$1" in
        --setup-crons)             SETUP_CRONS=true; shift ;;
        --crowdsec)                SETUP_CROWDSEC=true; shift ;;
        --all)                     FULL_INSTALL_ALL=true; SETUP_CRONS=true; SETUP_CROWDSEC=true; shift ;;
        --fail2ban)                WANT_FAIL2BAN_ONLY=true; shift ;;
        --mail-forward-policy)     WANT_MFP_ONLY=true; shift ;;
        --harden)                  WANT_HARDEN_ONLY=true; shift ;;
        --dovecot-imap-limit=*)
            DOVECOT_IMAP_LIMIT="${1#*=}"
            if [ -z "$DOVECOT_IMAP_LIMIT" ]; then
                echo "ERROR: --dovecot-imap-limit= requires a numeric value (10-100)." >&2
                exit 1
            fi
            shift
            ;;
        --dovecot-imap-limit)
            if [ "$#" -ge 2 ] && [[ "${2:-}" != -* ]]; then
                DOVECOT_IMAP_LIMIT="$2"
                shift 2
            else
                DOVECOT_IMAP_LIMIT="30"
                shift
            fi
            ;;
        --allow-untested-hestia)   export ALLOW_UNTESTED_HESTIA=1; shift ;;
        --apt-hook)                export HESTIA_APT_HOOK=1; shift ;;
        --help|-h)
            print_usage
            exit 0
            ;;
        *)
            echo "ERROR: Unknown option: $1" >&2
            echo "Run '$0 --help' for usage." >&2
            exit 1
            ;;
    esac
done

if [ -n "$DOVECOT_IMAP_LIMIT" ]; then
    if ! [[ "$DOVECOT_IMAP_LIMIT" =~ ^[0-9]+$ ]] || [ "$DOVECOT_IMAP_LIMIT" -lt 10 ] || [ "$DOVECOT_IMAP_LIMIT" -gt 100 ]; then
        echo "ERROR: --dovecot-imap-limit must be an integer between 10 and 100 (got: $DOVECOT_IMAP_LIMIT)." >&2
        exit 1
    fi
fi

# Resolve standalone vs full-install flag combinations without silent drops
if [ "$WANT_FAIL2BAN_ONLY" = true ]; then
    if [ "$WANT_MFP_ONLY" = true ] || [ "$WANT_HARDEN_ONLY" = true ] || [ "$SETUP_CROWDSEC" = true ] || [ "$SETUP_CRONS" = true ] || [ "$FULL_INSTALL_ALL" = true ] || [ -n "$DOVECOT_IMAP_LIMIT" ]; then
        echo "ERROR: --fail2ban is a standalone module shortcut and cannot be combined with other flags." >&2
        exit 1
    fi
    RUN_ONLY_MODULE="fail2ban-optimize"
    RUN_ONLY_ARGS=("--force")
elif [ "$WANT_MFP_ONLY" = true ]; then
    if [ "$WANT_HARDEN_ONLY" = true ] || [ "$SETUP_CROWDSEC" = true ] || [ "$SETUP_CRONS" = true ] || [ "$FULL_INSTALL_ALL" = true ] || [ -n "$DOVECOT_IMAP_LIMIT" ]; then
        echo "ERROR: --mail-forward-policy is a standalone module shortcut and cannot be combined with other flags." >&2
        exit 1
    fi
    RUN_ONLY_MODULE="mail-forward-policy"
elif [ "$WANT_HARDEN_ONLY" = true ]; then
    if [ "$SETUP_CRONS" = true ] || [ "$FULL_INSTALL_ALL" = true ] || [ -n "$DOVECOT_IMAP_LIMIT" ]; then
        echo "ERROR: --harden is a standalone module shortcut; omit --harden to install all modules." >&2
        exit 1
    fi
    RUN_ONLY_MODULE="server-hardening"
    [ "$SETUP_CROWDSEC" = true ] && RUN_ONLY_ARGS=("--crowdsec")
elif [ "$SETUP_CROWDSEC" = true ] && [ "$SETUP_CRONS" = false ] && [ "$FULL_INSTALL_ALL" = false ] && [ -z "$DOVECOT_IMAP_LIMIT" ]; then
    # Standalone 'bash install.sh --crowdsec' installs only Server Hardening (All 6 Pillars)
    RUN_ONLY_MODULE="server-hardening"
    RUN_ONLY_ARGS=("--crowdsec")
elif [ -n "$DOVECOT_IMAP_LIMIT" ] && [ "$SETUP_CRONS" = false ] && [ "$SETUP_CROWDSEC" = false ] && [ "$FULL_INSTALL_ALL" = false ] && [ "${HESTIA_APT_HOOK:-0}" != "1" ]; then
    DOVECOT_LIMIT_ONLY=true
fi

apply_dovecot_imap_limit() {
    local limit="$1"
    local target_file="$DOVECOT_CONF_DIR/99-hestiacp-imap-limits.conf"
    local tmp_conf="" backup_conf="" had_prev=false

    if [ -L "$DOVECOT_CONF_DIR" ] || [ ! -d "$DOVECOT_CONF_DIR" ]; then
        echo "  -> [INFO] Dovecot config directory not found ($DOVECOT_CONF_DIR) - skipping IMAP limit tuning."
        return 0
    fi
    if [ -L "$target_file" ]; then
        echo "ERROR: Refusing symlinked Dovecot drop-in: $target_file" >&2
        return 1
    fi

    tmp_conf="$(mktemp "$DOVECOT_CONF_DIR/.99-hestiacp-imap-limits.XXXXXX")" || {
        echo "ERROR: Failed to create temporary Dovecot drop-in in $DOVECOT_CONF_DIR" >&2
        return 1
    }

    if ! cat > "$tmp_conf" << EOF
# Managed by hestiacp-toolkit (install.sh --dovecot-imap-limit $limit)
# Prevents false lockouts for multi-device NAT IMAP clients (Apple Mail/Outlook/Thunderbird)
protocol imap {
  mail_max_userip_connections = $limit
}
EOF
    then
        rm -f -- "$tmp_conf"
        echo "ERROR: Failed to write Dovecot IMAP limit drop-in." >&2
        return 1
    fi

    chmod 0644 "$tmp_conf" 2>/dev/null || true
    if [ "${EUID:-$(id -u)}" -eq 0 ]; then
        chown root:root "$tmp_conf" 2>/dev/null || true
    fi

    if [ -f "$target_file" ]; then
        had_prev=true
        backup_conf="$(mktemp "$DOVECOT_CONF_DIR/.99-hestiacp-imap-limits.bak.XXXXXX" 2>/dev/null || true)"
        if [ -n "$backup_conf" ]; then
            cp -p -- "$target_file" "$backup_conf" 2>/dev/null || { rm -f -- "$backup_conf"; backup_conf=""; }
        fi
    fi

    if ! mv -f -- "$tmp_conf" "$target_file"; then
        rm -f -- "$tmp_conf" "$backup_conf"
        echo "ERROR: Failed to install $target_file" >&2
        return 1
    fi

    if command -v doveconf >/dev/null 2>&1; then
        if ! doveconf -n >/dev/null 2>&1; then
            echo "ERROR: doveconf -n validation failed after writing $target_file; rolling back." >&2
            if [ "$had_prev" = true ] && [ -n "$backup_conf" ] && [ -f "$backup_conf" ]; then
                mv -f -- "$backup_conf" "$target_file" || true
            else
                rm -f -- "$target_file"
            fi
            return 1
        fi
    fi
    [ -n "$backup_conf" ] && rm -f -- "$backup_conf"

    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet dovecot 2>/dev/null; then
        if ! systemctl reload dovecot; then
            echo "ERROR: Failed to reload dovecot after writing $target_file" >&2
            return 1
        fi
    fi

    echo "  -> [OK] Set Dovecot IMAP mail_max_userip_connections=$limit in $target_file"
    return 0
}

# ---------------------------------------------------------------------------
# 2. Enforce root execution BEFORE acquiring system locks
# ---------------------------------------------------------------------------
if [ "$EUID" -ne 0 ] && [ "${HESTIA_INSTALL_ALLOW_NONROOT:-0}" != "1" ]; then
    echo "ERROR: Please run as root (or use sudo)" >&2
    exit 1
fi

# ---------------------------------------------------------------------------
# 3. Recursion, APT-hook detection & concurrency guard
#    - Env guard catches direct child re-entry (e.g. sub-module -> apt -> DPkg::Post-Invoke)
#    - Legacy APT-hook detection runs before flock so lock contention exits 0 under apt/dpkg
#    - Kernel flock in root-owned /run prevents concurrent runs without /tmp symlink/DoS risk
#    - Sub-processes run with 9>&- so no child or daemon inherits the lock FD
# ---------------------------------------------------------------------------
[ "${HESTIA_TOOLS_INSTALLING:-}" = "1" ] && exit 0
export HESTIA_TOOLS_INSTALLING=1

# Legacy APT DPkg::Post-Invoke calls install.sh with 0 arguments, </dev/null, and no SSH/sudo session.
# Restrict automatic APT-hook downgrade to actual dpkg/apt parent invocations (or explicit --apt-hook).
if [ "$ORIG_ARGC" -eq 0 ] && [ ! -t 0 ] && [ "$INTERACTIVE_WIZARD_OVERRIDE" != true ] && [ -z "${HESTIA_APT_HOOK:-}" ] && [ -z "${SSH_CONNECTION:-}" ] && [ -z "${SUDO_USER:-}" ]; then
    ppid_comm="$(ps -o comm= -p "${PPID:-0}" 2>/dev/null | tr -d '[:space:]' || true)"
    if [ -n "${DPKG_FRONTEND_LOCKED:-}" ] || [ -n "${APT_HOOK_INFO_FD:-}" ] || [[ "$ppid_comm" =~ ^(dpkg|apt|apt-get)$ ]]; then
        export HESTIA_APT_HOOK=1
    fi
fi

LOCK_DIR="${LOCK_DIR_OVERRIDE:-/run}"
[ -d "$LOCK_DIR" ] || LOCK_DIR="/var/lock"
LOCK_FILE="$LOCK_DIR/hestiacp-useful-tools.lock"

if [ -L "$LOCK_FILE" ]; then
    echo "ERROR: Refusing symlinked installer lock file: $LOCK_FILE" >&2
    exit 1
fi

verify_inherited_lock_fd() {
    local lock_fd="${HESTIA_TOOLS_LOCK_FD:-}"
    local fd_target="/proc/self/fd/$lock_fd"
    local fd_id="" file_id=""

    case "$lock_fd" in
        ""|*[!0-9]*) return 1 ;;
    esac
    [ "$lock_fd" -gt 2 ] 2>/dev/null || return 1
    [ -e "$fd_target" ] && [ -e "$LOCK_FILE" ] && [ ! -L "$LOCK_FILE" ] || return 1

    fd_id="$(stat -Lc '%d:%i' -- "$fd_target" 2>/dev/null || true)"
    file_id="$(stat -c '%d:%i' -- "$LOCK_FILE" 2>/dev/null || true)"
    [ -n "$fd_id" ] && [ "$fd_id" = "$file_id" ] || return 1

    # Confirm the lock file actually has an active exclusive flock held by an ancestor.
    if (exec 8>"$LOCK_FILE" && flock -n 8) 2>/dev/null; then
        return 1
    fi
    return 0
}

if command -v flock >/dev/null 2>&1; then
    if verify_inherited_lock_fd; then
        :
    else
        (umask 077 && : >> "$LOCK_FILE") 2>/dev/null || true
        if [ -L "$LOCK_FILE" ]; then
            echo "ERROR: Refusing symlinked installer lock file: $LOCK_FILE" >&2
            exit 1
        fi
        exec 9>"$LOCK_FILE"
        if ! flock -n 9; then
            if [ "${HESTIA_APT_HOOK:-0}" = "1" ]; then
                echo "[INFO] Another HestiaCP tools installation is already in progress - skipping (APT hook)." >&2
                exit 0
            fi
            echo "TOOLKIT_LOCK_BUSY: Another HestiaCP tools installation is already in progress." >&2
            exit 75
        fi
    fi
fi

# ---------------------------------------------------------------------------
# 4. HestiaCP version gate for core file patches
# ---------------------------------------------------------------------------
if [ -z "$RUN_ONLY_MODULE" ] && [ "$DOVECOT_LIMIT_ONLY" != true ] && [ -f "$SRC_DIR/scripts/lib/version-gate.sh" ]; then
    # shellcheck source=scripts/lib/version-gate.sh
    source "$SRC_DIR/scripts/lib/version-gate.sh"
    if [ "${HESTIA_APT_HOOK:-0}" = "1" ]; then
        check_hestia_core_patch_compatibility "apt-hook" || true
    else
        check_hestia_core_patch_compatibility "manual" || exit 1
    fi
fi

# ---------------------------------------------------------------------------
# 5. Single-module & standalone option shortcuts
# ---------------------------------------------------------------------------
if [ -n "$RUN_ONLY_MODULE" ]; then
    module_install="$MODULES_DIR/$RUN_ONLY_MODULE/install.sh"
    if [ ! -f "$module_install" ]; then
        echo "ERROR: Module installer not found: $module_install" >&2
        exit 1
    fi

    echo "Running single module: $RUN_ONLY_MODULE"
    mod_rc=0
    bash "$module_install" ${RUN_ONLY_ARGS[@]+"${RUN_ONLY_ARGS[@]}"} 9>&- || mod_rc=$?
    if [ "${HESTIA_APT_HOOK:-0}" = "1" ]; then
        exit 0
    fi
    exit "$mod_rc"
fi

if [ "$DOVECOT_LIMIT_ONLY" = true ]; then
    echo "Applying Dovecot IMAP concurrency tuning..."
    apply_dovecot_imap_limit "$DOVECOT_IMAP_LIMIT"
    exit $?
fi

# ---------------------------------------------------------------------------
# 5. Full installation
# ---------------------------------------------------------------------------
echo "========================================"
echo " HestiaCP Custom Tools Installer"
echo " Source: $SRC_DIR"
echo "========================================"

if [ ! -d "$DEST_DIR" ]; then
    echo "ERROR: HestiaCP bin directory not found at $DEST_DIR" >&2
    exit 1
fi

ensure_dir_0700() {
    local dir="$1"
    if [ -L "$dir" ]; then
        return 1
    fi
    if ! (umask 077 && mkdir -p "$dir") || [ -L "$dir" ] || ! chmod 0700 "$dir"; then
        return 1
    fi
    if [ "${EUID:-$(id -u)}" -eq 0 ]; then
        chown root:root "$dir" 2>/dev/null || return 1
        [ -O "$dir" ] || return 1
    fi
    return 0
}

cron_has_active_github_mirror_jobs() {
    local active_lines
    [ -f "$CRON_FILE" ] && [ ! -L "$CRON_FILE" ] || return 1
    active_lines="$(grep -vE '^[[:space:]]*(#|$)' "$CRON_FILE" 2>/dev/null || true)"
    printf '%s\n' "$active_lines" | grep -E '(^|[[:space:]])(/usr/local/hestia/bin/)?v-github-mirror([[:space:]]|$)' | grep -vq -- '--force-notification' || return 1
    printf '%s\n' "$active_lines" | grep -qE '(^|[[:space:]])(/usr/local/hestia/bin/)?v-github-mirror[[:space:]].*--force-notification'
}

cron_field_is_valid() {
    local expr="$1"
    local min="$2"
    local max="$3"
    local item base step a b
    local -a items=()

    [ -n "$expr" ] || return 1
    case "$expr" in
        ,*|*,|*,,*) return 1 ;;
    esac

    IFS=',' read -r -a items <<< "$expr"
    [ "${#items[@]}" -gt 0 ] || return 1

    for item in "${items[@]}"; do
        [ -n "$item" ] || return 1
        base="$item"
        step=""
        if [[ "$item" == */* ]]; then
            base="${item%%/*}"
            step="${item#*/}"
            [[ "$step" =~ ^[1-9][0-9]*$ ]] || return 1
            (( 10#$step <= max )) || return 1
        fi
        if [ "$base" = "*" ]; then
            continue
        elif [[ "$base" =~ ^([0-9]{1,2})-([0-9]{1,2})$ ]]; then
            a="${BASH_REMATCH[1]}"
            b="${BASH_REMATCH[2]}"
            (( 10#$a >= min && 10#$b <= max && 10#$a <= 10#$b )) || return 1
        elif [[ "$base" =~ ^[0-9]{1,2}$ ]] && [ -z "$step" ]; then
            (( 10#$base >= min && 10#$base <= max )) || return 1
        else
            return 1
        fi
    done
    return 0
}

cron_has_active_restic_daily() {
    local line f1 f2 f3 f4 f5 f6 rest user cmd arg
    local need_run_daily seen_run_daily expect_redir_target valid
    local -a args=()

    [ -f "$CRON_FILE" ] && [ ! -L "$CRON_FILE" ] || return 1

    while IFS= read -r line || [ -n "$line" ]; do
        line="${line%$'\r'}"
        line="${line#"${line%%[![:space:]]*}"}"
        [ -z "$line" ] && continue
        [[ "$line" == \#* ]] && continue

        IFS=$' \t' read -r f1 f2 f3 f4 f5 f6 rest <<< "$line"
        if [ "$f1" = "@daily" ] || [ "$f1" = "@midnight" ]; then
            IFS=$' \t' read -r _ user cmd rest <<< "$line"
        else
            [ "$f3" = "*" ] && [ "$f4" = "*" ] && [ "$f5" = "*" ] || continue
            cron_field_is_valid "$f1" 0 59 || continue
            cron_field_is_valid "$f2" 0 23 || continue
            user="$f6"
            IFS=$' \t' read -r cmd rest <<< "$rest"
        fi

        [ "$user" = "root" ] || continue

        if [ "$cmd" = "/usr/local/hestia/bin/v-restic-manager" ] || [ "$cmd" = "v-restic-manager" ]; then
            need_run_daily=true
        elif [[ "$cmd" != *..* ]] && [[ "$cmd" =~ ^((/[A-Za-z0-9._-]+)*/)?run-restic-daily\.sh$ ]]; then
            need_run_daily=false
        else
            continue
        fi

        seen_run_daily=false
        expect_redir_target=false
        valid=true
        args=()
        IFS=$' \t' read -r -a args <<< "$rest"
        for arg in "${args[@]}"; do
            if [ "$expect_redir_target" = true ]; then
                if [[ "$arg" != -* ]] && [[ ! "$arg" =~ [\#\;\|\&\<\>\`[:space:]] ]] && [[ "$arg" != *'$('* ]]; then
                    expect_redir_target=false
                    continue
                fi
                valid=false
                break
            fi
            case "$arg" in
                \#*)
                    break
                    ;;
                --run-daily)
                    if [ "$need_run_daily" = true ] && [ "$seen_run_daily" = false ]; then
                        seen_run_daily=true
                    else
                        valid=false
                        break
                    fi
                    ;;
                '>'|'>>'|'1>'|'1>>'|'2>'|'2>>'|'&>'|'&>>')
                    expect_redir_target=true
                    ;;
                '2>&1'|'1>&2')
                    ;;
                *)
                    if [[ "$arg" =~ ^([12&]?>>?)/[^\#\;\|\&\<\>\`[:space:]]+$ ]] && [[ "$arg" != *'$('* ]]; then
                        continue
                    fi
                    valid=false
                    break
                    ;;
            esac
        done

        if [ "$valid" = true ] && [ "$expect_redir_target" = false ] && \
           { [ "$need_run_daily" = false ] || [ "$seen_run_daily" = true ]; }; then
            return 0
        fi
    done < "$CRON_FILE"

    return 1
}

add_cron_entry() {
    local tag="$1"
    local schedule="$2"
    local command="$3"

    if grep -q "# hestiacp-custom:$tag" "$CRON_FILE" 2>/dev/null; then
        echo "  -> [INFO] Cron already exists: $tag (skipped)"
        return 0
    else
        if {
            echo "# hestiacp-custom:$tag"
            echo "$schedule $command"
            echo ""
        } >> "$CRON_FILE"; then
            echo "  -> [OK] Cron added: $tag ($schedule)"
        else
            echo "  -> [WARN] Failed to append cron entry '$tag' to $CRON_FILE" >&2
            INSTALL_ERRORS=$((INSTALL_ERRORS + 1))
            return 1
        fi
    fi
}

# ---------------------------------------------------------------------------
# STEP 1: INSTALL ALL MODULES
# ---------------------------------------------------------------------------

echo ""
echo "--- Installing Modules ---"

for module_dir in "$MODULES_DIR"/*; do
    [ -d "$module_dir" ] || continue
    module_name=$(basename "$module_dir")

    if [ -f "$module_dir/install.sh" ]; then
        echo "Installing module: $module_name"

        if [ "$module_name" = "server-hardening" ] && [ "$SETUP_CROWDSEC" = true ]; then
            bash "$module_dir/install.sh" --crowdsec 9>&-
        else
            bash "$module_dir/install.sh" 9>&-
        fi

        rc=$?
        if [ "$rc" -ne 0 ]; then
            echo "  -> [WARN] Module '$module_name' exited with code $rc"
            INSTALL_ERRORS=$((INSTALL_ERRORS + 1))
        fi
    fi
done

# ---------------------------------------------------------------------------
# STEP 2: SETUP WIZARD (only on first install, only if interactive terminal)
# ---------------------------------------------------------------------------

backup_system=$(grep "^BACKUP_SYSTEM=" "$HESTIA_CONF" 2>/dev/null | cut -d"'" -f2)

if ! echo "$backup_system" | grep -qE "b2|sftp|ftp|rclone" && { [ -t 0 ] || [ "$INTERACTIVE_WIZARD_OVERRIDE" = true ]; }; then
    echo ""
    echo "========================================"
    echo " Setup Wizard"
    echo "========================================"
    echo ""
    echo "Backups are currently saved to disk only (local)."
    echo "All features (folder organization, retention, reports)"
    echo "work in local mode - no cloud account needed."
    echo ""
    echo "Optionally, you can also send copies to a remote destination:"
    echo ""
    echo "  1) Local only      - backups stay on this server (default)"
    echo "  2) Backblaze B2    - cheap cloud storage (~\$0.005/GB/month)"
    echo "  3) SFTP            - backup to another server via SSH"
    echo "  4) FTP             - classic FTP server"
    echo ""
    read -rp "Choose [1-4] (default: 1): " backup_choice
    backup_choice=${backup_choice:-1}

    case "$backup_choice" in
        2)
            echo ""
            echo "--- Backblaze B2 Setup ---"
            echo ""
            echo "You need 3 things from https://www.backblaze.com:"
            echo "  1. Create a B2 Bucket (B2 Cloud Storage → Buckets)"
            echo "  2. Create an App Key (App Keys → Add a New Application Key)"
            echo "  3. Copy the Key ID and Application Key"
            echo ""
            read -rp "  Bucket name: " b2_bucket
            read -rp "  Key ID:      " b2_keyid
            read -rsp "  App Key:     " b2_appkey
            echo ""
            if [ -n "$b2_bucket" ] && [ -n "$b2_keyid" ] && [ -n "$b2_appkey" ]; then
                echo ""
                if v-add-backup-host b2 "$b2_bucket" "$b2_keyid" "$b2_appkey" 9>&- 2>&1; then
                    echo "  ✅ Backblaze B2 configured! Backups will be saved locally + uploaded to B2."
                else
                    echo "  ❌ Failed. You can try manually later:"
                    echo "     v-add-backup-host b2 $b2_bucket $b2_keyid YOUR_APP_KEY"
                fi
            else
                echo "  Skipped - missing credentials."
            fi
            unset b2_appkey
            ;;
        3)
            echo ""
            echo "--- SFTP Setup ---"
            echo ""
            read -rp "  Host (e.g. backup.example.com): " sftp_host
            read -rp "  Username:                       " sftp_user
            read -rsp "  Password:                       " sftp_pass
            echo ""
            read -rp "  Remote path (default: /backup):  " sftp_path
            sftp_path=${sftp_path:-/backup}
            read -rp "  Port (default: 22):              " sftp_port
            sftp_port=${sftp_port:-22}
            if [ -n "$sftp_host" ] && [ -n "$sftp_user" ]; then
                echo ""
                if v-add-backup-host sftp "$sftp_host" "$sftp_user" "$sftp_pass" "$sftp_path" "$sftp_port" 9>&- 2>&1; then
                    echo "  ✅ SFTP configured! Backups will be saved locally + uploaded via SFTP."
                else
                    echo "  ❌ Failed. Try manually: v-add-backup-host sftp HOST USER PASSWORD"
                fi
            fi
            unset sftp_pass
            ;;
        4)
            echo ""
            echo "--- FTP Setup ---"
            echo ""
            read -rp "  Host (e.g. ftp.example.com): " ftp_host
            read -rp "  Username:                    " ftp_user
            read -rsp "  Password:                    " ftp_pass
            echo ""
            read -rp "  Remote path (default: /backup): " ftp_path
            ftp_path=${ftp_path:-/backup}
            read -rp "  Port (default: 21):             " ftp_port
            ftp_port=${ftp_port:-21}
            if [ -n "$ftp_host" ] && [ -n "$ftp_user" ]; then
                echo ""
                if v-add-backup-host ftp "$ftp_host" "$ftp_user" "$ftp_pass" "$ftp_path" "$ftp_port" 9>&- 2>&1; then
                    echo "  ✅ FTP configured! Backups will be saved locally + uploaded via FTP."
                else
                    echo "  ❌ Failed. Try manually: v-add-backup-host ftp HOST USER PASSWORD"
                fi
            fi
            unset ftp_pass
            ;;
        *)
            echo ""
            echo "  ✅ Local-only mode selected. Backups will stay on this server."
            echo "  You can add remote backup anytime with: v-add-backup-host"
            ;;
    esac

    # --- Cron setup ---
    echo ""
    echo "---"
    echo ""
    echo "Do you want to set up automatic cron schedules?"
    echo "(cleanup, reports, security audit, GitHub mirror, daily Restic if enabled)"
    echo ""
    read -rp "Set up crons? [Y/n]: " setup_crons_answer
    setup_crons_answer=${setup_crons_answer:-Y}
    if [[ "$setup_crons_answer" =~ ^[Yy] ]]; then
        SETUP_CRONS=true
    fi

    # --- Hybrid Monthly .tar + Daily Restic schedule option ---
    if [ -f "$HESTIAWEB_CRONTAB" ] && grep -q "v-backup-users" "$HESTIAWEB_CRONTAB" 2>/dev/null; then
        echo ""
        echo "Classic .tar Backup Schedule (v-backup-users):"
        echo "  1) Monthly on the 1st at 03:30 UTC (recommended default with Daily Restic at 02:30)"
        echo "  2) Keep current HestiaCP schedule"
        read -rp "Choose [1-2] (default: 1): " tar_sched_choice
        if [ "${tar_sched_choice:-1}" = "1" ]; then
            TAR_SCHEDULE_ACTION="monthly"
            echo "  -> Selected monthly .tar schedule (will apply only when daily Restic cron is active)."
        else
            TAR_SCHEDULE_ACTION="keep"
            echo "  -> Keeping current HestiaCP .tar backup schedule."
        fi
    fi

    # --- CrowdSec question ---
    if [ "$SETUP_CROWDSEC" != true ]; then
        echo ""
        echo "---"
        echo ""
        echo "Do you want to enable CrowdSec Collaborative IPS? (Pillar 6)"
        echo "This adds real-time community threat intelligence and nftables bouncing."
        echo ""
        read -rp "Enable CrowdSec? [y/N]: " crowdsec_answer
        crowdsec_answer=${crowdsec_answer:-N}
        if [[ "$crowdsec_answer" =~ ^[Yy] ]]; then
            SETUP_CROWDSEC=true
            CROWDSEC_WIZARD_ONLY=true
            echo "  -> CrowdSec will be configured after cron setup."
        fi
    fi
fi

# ---------------------------------------------------------------------------
# STEP 3: CRON SETUP (from wizard or --setup-crons / --all flag)
# ---------------------------------------------------------------------------

cron_write_ok=true
if [ "$SETUP_CRONS" = true ]; then
    echo ""
    echo "--- Setting Up Cron Jobs ---"

    # Ensure log directories exist with root-only permissions
    if ! ensure_dir_0700 "$SECURITY_AUDIT_LOG_DIR"; then
        echo "  -> [WARN] Failed to create $SECURITY_AUDIT_LOG_DIR" >&2
        INSTALL_ERRORS=$((INSTALL_ERRORS + 1))
    fi
    if ! ensure_dir_0700 "$SYSTEM_REPORT_LOG_DIR"; then
        echo "  -> [WARN] Failed to create $SYSTEM_REPORT_LOG_DIR" >&2
        INSTALL_ERRORS=$((INSTALL_ERRORS + 1))
    fi

    cron_file_ready=false
    if [ ! -e "$CRON_FILE" ] && [ ! -L "$CRON_FILE" ]; then
        if cat > "$CRON_FILE" << 'CRONHEADER'
# HestiaCP Custom Tools - Cron Schedule
# Managed by install.sh - re-run with --setup-crons to update
SHELL=/bin/bash
PATH=/usr/local/hestia/bin:/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin

CRONHEADER
        then
            echo "  -> Created $CRON_FILE"
            cron_file_ready=true
        else
            echo "  -> [WARN] Failed to create $CRON_FILE" >&2
            INSTALL_ERRORS=$((INSTALL_ERRORS + 1))
        fi
    elif [ -L "$CRON_FILE" ] || [ ! -f "$CRON_FILE" ]; then
        echo "  -> [WARN] Cron target is not a regular file: $CRON_FILE" >&2
        INSTALL_ERRORS=$((INSTALL_ERRORS + 1))
    else
        cron_file_ready=true
    fi

    cron_write_ok="$cron_file_ready"
    if [ "$cron_file_ready" = true ]; then
        add_cron_entry "clean-garbage" \
            "30 4 * * 0" \
            "root /usr/local/hestia/bin/v-clean-garbage >> /var/log/hestia/clean-garbage.log 2>&1" || cron_write_ok=false

        add_cron_entry "github-mirror-sync" \
            "0 * * * *" \
            "root /usr/local/hestia/bin/v-github-mirror --scheduled >> /var/log/hestia/github-mirror.cron.log 2>&1" || cron_write_ok=false

        add_cron_entry "github-mirror-weekly-report" \
            "0 6 * * 0" \
            "root /usr/local/hestia/bin/v-github-mirror --force-notification >> /var/log/hestia/github-mirror.cron.log 2>&1" || cron_write_ok=false

        add_cron_entry "system-report" \
            "0 8 * * 0" \
            "root /usr/local/hestia/bin/v-system-report >> /var/log/hestia/system-report.log 2>&1" || cron_write_ok=false

        add_cron_entry "security-audit" \
            "0 7 * * 0" \
            "root /usr/local/hestia/bin/v-security-audit --system --backend --quiet --email >> /var/log/hestia/security-audit/weekly.log 2>&1" || cron_write_ok=false

        add_cron_entry "server-hardening-heal" \
            "50 4 * * *" \
            "root /usr/local/hestia/bin/v-harden-server --cron-heal >> /var/log/hestia/server-hardening.log 2>&1" || cron_write_ok=false

        if [ -f "$HESTIA/conf/restic.conf" ] && grep -q "^BACKUP_INCREMENTAL='yes'" "$HESTIA_CONF" 2>/dev/null; then
            if ! grep -qE "v-restic-manager|run-restic-daily\.sh" "$CRON_FILE" 2>/dev/null; then
                add_cron_entry "restic-daily" \
                    "30 2 * * *" \
                    "root /usr/local/hestia/bin/v-restic-manager --run-daily >> /var/log/hestia/restic-daily.log 2>&1" || cron_write_ok=false
            fi
        fi

        if [ -f "$CRON_FILE" ] && [ ! -L "$CRON_FILE" ]; then
            if ! chmod 644 "$CRON_FILE"; then
                echo "  -> [WARN] Failed to set permissions on $CRON_FILE" >&2
                INSTALL_ERRORS=$((INSTALL_ERRORS + 1))
                cron_write_ok=false
            fi
        else
            echo "  -> [WARN] Cron file not found after setup: $CRON_FILE" >&2
            INSTALL_ERRORS=$((INSTALL_ERRORS + 1))
            cron_write_ok=false
        fi
    fi

    # Archive legacy mirror crons ONLY after both replacement GitHub Mirror commands are active in $CRON_FILE
    if [ "$cron_write_ok" = true ] && cron_has_active_github_mirror_jobs; then
        ts="$(date +%Y%m%d-%H%M%S)"
        for legacy_cron in "$LEGACY_CRON_DIR"/hestia-github-mirror "$LEGACY_CRON_DIR"/hestia-github-mirror-weekly "$LEGACY_CRON_DIR"/hestia-github-mirror*.disabled.*; do
            [ -f "$legacy_cron" ] && [ ! -L "$legacy_cron" ] || continue
            if ensure_dir_0700 "$BAK_DIR" && mv -f "$legacy_cron" "$BAK_DIR/$(basename "$legacy_cron").${ts}"; then
                echo "  -> Archived legacy cron to $BAK_DIR: $(basename "$legacy_cron")"
            else
                echo "  -> [WARN] Failed to archive legacy cron: $legacy_cron" >&2
                INSTALL_ERRORS=$((INSTALL_ERRORS + 1))
            fi
        done
    fi
fi

# Apply Hybrid Monthly .tar schedule ONLY when daily Restic cron is active (and never if user chose to keep)
if [ "$TAR_SCHEDULE_ACTION" != "keep" ] && \
   { [ "$TAR_SCHEDULE_ACTION" = "monthly" ] || [ "$SETUP_CRONS" = true ]; }; then
    if [ "$cron_write_ok" = true ] && [ -f "$HESTIA/conf/restic.conf" ] && \
       grep -q "^BACKUP_INCREMENTAL='yes'" "$HESTIA_CONF" 2>/dev/null && \
       cron_has_active_restic_daily; then
        tar_cron_match_re='^10 05 \* \* \*[[:space:]]+.*v-backup-users([[:space:]]|$)'
        tar_cron_sub_re='s|^10 05 \* \* \*\([[:space:]]\+.*v-backup-users\([[:space:]].*\)\?$\)|30 03 1 * *\1|'
        if [ "$TAR_SCHEDULE_ACTION" = "monthly" ]; then
            tar_cron_match_re='^[[:space:]]*([0-9*/,-]+[[:space:]]+){5}.*v-backup-users([[:space:]]|$)'
            tar_cron_sub_re='s|^[[:space:]]*[0-9*/,-]\+[[:space:]]\+[0-9*/,-]\+[[:space:]]\+[0-9*/,-]\+[[:space:]]\+[0-9*/,-]\+[[:space:]]\+[0-9*/,-]\+\([[:space:]]\+.*v-backup-users\([[:space:]].*\)\?$\)|30 03 1 * *\1|'
        fi
        if [ -f "$HESTIAWEB_CRONTAB" ] && [ ! -L "$HESTIAWEB_CRONTAB" ] && grep -qE "$tar_cron_match_re" "$HESTIAWEB_CRONTAB" 2>/dev/null; then
            if sed -i "$tar_cron_sub_re" "$HESTIAWEB_CRONTAB" && grep -qE '^30 03 1 \* \*[[:space:]]+.*v-backup-users([[:space:]]|$)' "$HESTIAWEB_CRONTAB" 2>/dev/null; then
                echo "  -> [OK] Updated v-backup-users to Monthly Hybrid schedule (30 03 1 * *)"
            else
                echo "  -> [WARN] Failed to update $HESTIAWEB_CRONTAB" >&2
                INSTALL_ERRORS=$((INSTALL_ERRORS + 1))
            fi
        elif [ "$TAR_SCHEDULE_ACTION" = "monthly" ]; then
            echo "  -> [INFO] No active uncommented v-backup-users cron line matched in $HESTIAWEB_CRONTAB; kept existing schedule."
        fi
    elif [ "$TAR_SCHEDULE_ACTION" = "monthly" ]; then
        echo "  -> [INFO] Kept existing .tar backup schedule because daily Restic cron is not active."
    fi
fi

# ---------------------------------------------------------------------------
# STEP 4: Apply CrowdSec if requested interactively in the Setup Wizard
# (When --all or --setup-crons --crowdsec is passed via CLI, STEP 1 already
# ran server-hardening/install.sh --crowdsec.)
# ---------------------------------------------------------------------------
if [ "$CROWDSEC_WIZARD_ONLY" = true ] && [ -x "$DEST_DIR/v-harden-server" ]; then
    echo ""
    echo "--- Applying CrowdSec IPS (Pillar 6) ---"
    "$DEST_DIR/v-harden-server" --crowdsec 9>&- 2>&1
    rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "  -> [WARN] CrowdSec setup had issues (exit code $rc)"
        INSTALL_ERRORS=$((INSTALL_ERRORS + 1))
    fi
fi

if [ -n "$DOVECOT_IMAP_LIMIT" ]; then
    echo ""
    echo "--- Applying Dovecot IMAP Concurrency Limit ---"
    if ! apply_dovecot_imap_limit "$DOVECOT_IMAP_LIMIT"; then
        INSTALL_ERRORS=$((INSTALL_ERRORS + 1))
    fi
fi

# ---------------------------------------------------------------------------
# DONE
# ---------------------------------------------------------------------------

backup_system=$(grep "^BACKUP_SYSTEM=" "$HESTIA_CONF" 2>/dev/null | cut -d"'" -f2)

echo ""
echo "========================================"
if [ "$INSTALL_ERRORS" -gt 0 ]; then
    echo " ⚠️  Installation complete with $INSTALL_ERRORS warning(s)"
else
    echo " ✅ Installation complete!"
fi
echo "========================================"
echo ""
echo " Scripts:  $DEST_DIR"
echo " Configs:  /etc/hestiacp-*.conf"
if [ "$SETUP_CRONS" = true ]; then
    echo " Crons:    $CRON_FILE"
fi
echo " Backups:  ${backup_system:-local}"
echo ""
echo " Next steps:"
echo "   1. Test backup via Server interface or:  v-backup-user admin"
if [ "$SETUP_CRONS" != true ]; then
    echo "   2. Setup optional tool crons:  bash install.sh --setup-crons"
fi
echo ""
echo "========================================"

if [ "$INSTALL_ERRORS" -gt 0 ] && [ "${HESTIA_APT_HOOK:-0}" != "1" ]; then
    exit 1
fi
exit 0
