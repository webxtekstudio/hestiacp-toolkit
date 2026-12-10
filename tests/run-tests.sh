#!/bin/bash
# =============================================================================
# HestiaCP Useful Tools — Automated Test Suite
#
# Validates syntax, Fail2Ban <-> iptables drift detection & post-reboot healing,
# web log permission hygiene (B40/B61), security audit accuracy (S15c/S38/S59),
# and public-repo privacy rules.
# =============================================================================

set -uo pipefail

if [ "${EUID:-$(id -u)}" -eq 0 ]; then
    echo "ERROR: Refusing to run tests/run-tests.sh as root (UID 0). Run as an unprivileged user." >&2
    exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PASS_COUNT=0
SKIP_COUNT=0
FAIL_COUNT=0

pass() {
    echo "  [PASS] $1"
    PASS_COUNT=$((PASS_COUNT + 1))
}

skip() {
    echo "  [SKIP] $1"
    SKIP_COUNT=$((SKIP_COUNT + 1))
}

fail() {
    echo "  [FAIL] $1"
    FAIL_COUNT=$((FAIL_COUNT + 1))
}

echo "================================================================="
echo " Running hestiacp-useful-tools Test Suite"
echo "================================================================="

# -----------------------------------------------------------------------------
# 1. Bash Syntax Check (bash -n)
# -----------------------------------------------------------------------------
echo ""
echo "[1/7] Checking Bash syntax across all shell scripts..."
syntax_errors=0
while IFS= read -r -d '' sh_file; do
    if head -n 1 "$sh_file" 2>/dev/null | grep -qE '^#!.*(ba)?sh'; then
        if ! bash -n "$sh_file" 2>/dev/null; then
            fail "Syntax error in ${sh_file#$REPO_ROOT/}"
            syntax_errors=$((syntax_errors + 1))
        fi
    fi
done < <(find "$REPO_ROOT" -type f \( -name "*.sh" -o -path "*/scripts/*/v-*" -o -path "*/scripts/*/bin/v-*" -o -path "*/scripts/*/hooks/v-*" \) -print0)

if [ "$syntax_errors" -eq 0 ]; then
    pass "All shell scripts passed 'bash -n' syntax check"
fi

# -----------------------------------------------------------------------------
# 2. Fail2Ban <-> iptables Partial Drift (>20%) Detection in v-harden-server
# -----------------------------------------------------------------------------
echo ""
echo "[2/7] Testing Fail2Ban <-> iptables drift detection (check_f2b_desync_count)..."

SAND_BASE="${TMPDIR:-/tmp}"
for cand_dir in /run /dev/shm "${TMPDIR:-/tmp}" /tmp; do
    [ -d "$cand_dir" ] && [ -w "$cand_dir" ] || continue
    probe_f=$(mktemp "${cand_dir}/.hestia-exec-probe.XXXXXX" 2>/dev/null || true)
    [ -n "$probe_f" ] || continue
    printf '#!/bin/sh\nexit 0\n' > "$probe_f"
    chmod +x "$probe_f" 2>/dev/null || true
    if "$probe_f" >/dev/null 2>&1; then
        rm -f "$probe_f"
        SAND_BASE="$cand_dir"
        break
    fi
    rm -f "$probe_f"
done
SAND_DIR=$(mktemp -d "${SAND_BASE}/hestia-test.XXXXXX")
trap 'rm -rf "$SAND_DIR"' EXIT

supports_posix_chmod() {
    local probe mode
    probe=$(mktemp "${SAND_DIR}/chmod-probe.XXXXXX" 2>/dev/null) || return 1
    chmod 0640 "$probe" 2>/dev/null || { rm -f "$probe"; return 1; }
    mode=$(stat -c '%a' "$probe" 2>/dev/null || echo "")
    rm -f "$probe"
    [ "$mode" = "640" ]
}

HAS_POSIX_CHMOD=false
if supports_posix_chmod; then
    HAS_POSIX_CHMOD=true
fi

supports_posix_symlinks() {
    local tdir
    tdir=$(mktemp -d "${SAND_DIR}/symlink-probe.XXXXXX" 2>/dev/null) || return 1
    printf 'ok\n' > "$tdir/target"
    ln -s "$tdir/target" "$tdir/link" 2>/dev/null || { rm -rf "$tdir"; return 1; }
    [ -L "$tdir/link" ]
    local rc=$?
    rm -rf "$tdir"
    return $rc
}

HAS_POSIX_SYMLINKS=false
if supports_posix_symlinks; then
    HAS_POSIX_SYMLINKS=true
fi

mkdir -p "$SAND_DIR/bin"
cat > "$SAND_DIR/bin/systemctl" << 'EOF'
#!/bin/bash
exit 0
EOF
chmod +x "$SAND_DIR/bin/systemctl"

# Extract check_f2b_desync_count from v-harden-server
F2B_FN_SCRIPT="$SAND_DIR/f2b_fn.sh"
sed -n '/^check_f2b_desync_count()/,/^}/p' "$REPO_ROOT/scripts/server-hardening/v-harden-server" > "$F2B_FN_SCRIPT"

# Mock fail2ban-client & iptables for Case A: 170 banned in ssh-iptables, 134 rules in fail2ban-SSH (>20% drift)
cat > "$SAND_DIR/bin/fail2ban-client" << 'EOF'
#!/bin/bash
if [ "$1" = "status" ] && [ "${2:-}" = "ssh-iptables" ]; then
    echo "Status for the jail: ssh-iptables"
    echo "|- Filter"
    echo "\`- Actions"
    echo "   |- Currently banned: 170"
    echo "   \`- Banned IP list: 192.0.2.1 192.0.2.2"
    exit 0
elif [ "$1" = "status" ] && [ "${2:-}" = "dovecot-iptables" ]; then
    echo "   |- Currently banned: 2"
    exit 0
elif [ "$1" = "status" ] && [ "${2:-}" = "exim-iptables" ]; then
    echo "   |- Currently banned: 10"
    exit 0
fi
exit 1
EOF
chmod +x "$SAND_DIR/bin/fail2ban-client"

cat > "$SAND_DIR/bin/iptables" << 'EOF'
#!/bin/bash
if [ "$1" = "-L" ] && [ "${2:-}" = "fail2ban-SSH" ]; then
    for i in $(seq 1 "${MOCK_SSH_RULES:-134}"); do
        echo "DROP all -- 192.0.2.$((i % 250 + 1)) 0.0.0.0/0"
    done
    exit 0
elif [ "$1" = "-L" ] && [ "${2:-}" = "fail2ban-MAIL" ]; then
    for i in $(seq 1 12); do
        echo "DROP all -- 198.51.100.$i 0.0.0.0/0"
    done
    exit 0
fi
exit 0
EOF
chmod +x "$SAND_DIR/bin/iptables"

drift_count=$(PATH="$SAND_DIR/bin:$PATH" MOCK_SSH_RULES=134 bash -c "source '$F2B_FN_SCRIPT'; check_f2b_desync_count")
if [ "$drift_count" = "1" ]; then
    pass "Detects partial >20% drift (170 Fail2Ban bans vs 134 iptables rules)"
else
    fail "Expected check_f2b_desync_count=1 for 170 vs 134 drift, got '$drift_count'"
fi

sync_count=$(PATH="$SAND_DIR/bin:$PATH" MOCK_SSH_RULES=170 bash -c "source '$F2B_FN_SCRIPT'; check_f2b_desync_count")
if [ "$sync_count" = "0" ]; then
    pass "Reports 0 desync when ssh-iptables (170) matches fail2ban-SSH (170) and shared MAIL chain has 12 rules"
else
    fail "Expected check_f2b_desync_count=0 when synced, got '$sync_count'"
fi

# -----------------------------------------------------------------------------
# 3. Post-Reboot banlist.conf Stale Entry Healing (heal_f2b_desync)
# -----------------------------------------------------------------------------
echo ""
echo "[3/7] Testing post-reboot banlist.conf <-> iptables healing..."

HEAL_FN_SCRIPT="$SAND_DIR/heal_fn.sh"
sed -n '/^heal_f2b_desync()/,/^}/p' "$REPO_ROOT/scripts/server-hardening/v-harden-server" > "$HEAL_FN_SCRIPT"

if [ ! -s "$HEAL_FN_SCRIPT" ]; then
    fail "heal_f2b_desync() function is missing from v-harden-server"
else
    mkdir -p "$SAND_DIR/hestia/data/firewall" "$SAND_DIR/hestia/bin"
    # Simulate 192.0.2.50 already left in banlist.conf from before reboot, while 192.0.2.99 is excluded
    echo "IP='192.0.2.50' CHAIN='SSH' TIME='00:00:00' DATE='2026-01-01'" > "$SAND_DIR/hestia/data/firewall/banlist.conf"
    : > "$SAND_DIR/iptables_live.txt"

    # Stock v-add-firewall-ban exits early if IP is already in banlist.conf OR if IP is excluded (192.0.2.99)
    cat > "$SAND_DIR/hestia/bin/v-add-firewall-ban" << EOF
#!/bin/bash
ip="\$1"
chain="\$2"
[ "\$ip" = "192.0.2.99" ] && exit 0
if grep -q "IP='\$ip' CHAIN='\$chain'" "$SAND_DIR/hestia/data/firewall/banlist.conf" 2>/dev/null; then
    exit 0
fi
echo "IP='\$ip' CHAIN='\$chain'" >> "$SAND_DIR/hestia/data/firewall/banlist.conf"
echo "fail2ban-\$chain \$ip" >> "$SAND_DIR/iptables_live.txt"
EOF
    cat > "$SAND_DIR/hestia/bin/v-add-firewall-chain" << 'EOF'
#!/bin/bash
exit 0
EOF
    chmod +x "$SAND_DIR/hestia/bin/v-add-firewall-ban" "$SAND_DIR/hestia/bin/v-add-firewall-chain"

    cat > "$SAND_DIR/bin/fail2ban-client" << 'EOF'
#!/bin/bash
if [ "$1" = "status" ] && [ "${2:-}" = "ssh-iptables" ]; then
    echo "   |- Currently banned: 2"
    echo "   \`- Banned IP list: 192.0.2.50 192.0.2.99"
    exit 0
fi
exit 1
EOF
    cat > "$SAND_DIR/bin/iptables" << EOF
#!/bin/bash
if [ "\$1" = "-C" ]; then
    chain="\$2"
    ip="\$4"
    grep -q "^\$chain \$ip\$" "$SAND_DIR/iptables_live.txt" 2>/dev/null
    exit \$?
elif [ "\$1" = "-I" ]; then
    chain="\$2"
    ip="\$5"
    echo "\$chain \$ip" >> "$SAND_DIR/iptables_live.txt"
    exit 0
fi
exit 0
EOF
    chmod +x "$SAND_DIR/bin/fail2ban-client" "$SAND_DIR/bin/iptables"

    PATH="$SAND_DIR/bin:$PATH" HESTIA="$SAND_DIR/hestia" bash -c "source '$F2B_FN_SCRIPT'; source '$HEAL_FN_SCRIPT'; heal_f2b_desync"
    if grep -q "^fail2ban-SSH 192.0.2.50$" "$SAND_DIR/iptables_live.txt" && ! grep -q "192.0.2.99" "$SAND_DIR/iptables_live.txt"; then
        pass "heal_f2b_desync() re-inserts stale banlist.conf IP (192.0.2.50) into iptables while respecting excluded IPs"
    else
        fail "heal_f2b_desync() did not properly reconcile iptables_live.txt (contents: $(tr '\n' ',' < "$SAND_DIR/iptables_live.txt"))"
    fi
fi

# -----------------------------------------------------------------------------
# 4. Web Log Hygiene (B61 0-byte debug.log & B40 world-readable *.log files)
# -----------------------------------------------------------------------------
echo ""
echo "[4/7] Testing web log permission & debug.log hygiene (B40 / B61)..."

WEB_FN_SCRIPT="$SAND_DIR/web_log_hygiene.sh"
sed -n '/^sanitize_tenant_web_logs()/,/^}/p' "$REPO_ROOT/scripts/server-hardening/v-harden-server" > "$WEB_FN_SCRIPT"

if [ ! -s "$WEB_FN_SCRIPT" ]; then
    fail "sanitize_tenant_web_logs() function is missing from v-harden-server"
elif ! command -v python3 >/dev/null 2>&1; then
    skip "sanitize_tenant_web_logs() B40/B61 tests skipped (python3 not installed)"
else
    mkdir -p "$SAND_DIR/home/user1/web/example.com/public_html/wp-content/uploads/wc-logs" \
             "$SAND_DIR/home/user1/web/example.com/public_html/wp-content/yaymail-logs" \
             "$SAND_DIR/home/user1/web/example.org/public_html/wp-content"

    # 1. Empty 0-byte debug.log (0644) -> should be removed
    : > "$SAND_DIR/home/user1/web/example.com/public_html/wp-content/debug.log"
    chmod 0644 "$SAND_DIR/home/user1/web/example.com/public_html/wp-content/debug.log"

    # 2. Non-empty debug.log (0644) -> should be kept and clamped to 0640
    echo "PHP Notice: test" > "$SAND_DIR/home/user1/web/example.org/public_html/wp-content/debug.log"
    chmod 0644 "$SAND_DIR/home/user1/web/example.org/public_html/wp-content/debug.log"

    # 3. World-readable WooCommerce & plugin logs (0644) -> should be clamped to 0640
    echo "wc log entry" > "$SAND_DIR/home/user1/web/example.com/public_html/wp-content/uploads/wc-logs/fatal-errors.log"
    chmod 0644 "$SAND_DIR/home/user1/web/example.com/public_html/wp-content/uploads/wc-logs/fatal-errors.log"
    echo "yaymail entry" > "$SAND_DIR/home/user1/web/example.com/public_html/wp-content/yaymail-logs/yaymail.log"
    chmod 0644 "$SAND_DIR/home/user1/web/example.com/public_html/wp-content/yaymail-logs/yaymail.log"

    : > "$SAND_DIR/chmod_calls.txt"
    cat > "$SAND_DIR/bin/chmod" << EOF
#!/bin/bash
for arg in "\$@"; do
    echo "\$1 \$arg" >> "$SAND_DIR/chmod_calls.txt"
done
/usr/bin/chmod "\$@" 2>/dev/null || /bin/chmod "\$@" 2>/dev/null || true
EOF
    chmod +x "$SAND_DIR/bin/chmod"

    PATH="$SAND_DIR/bin:$PATH" HESTIA_HOME_ROOT="$SAND_DIR/home" bash -c "source '$WEB_FN_SCRIPT'; sanitize_tenant_web_logs"

    if [ ! -e "$SAND_DIR/home/user1/web/example.com/public_html/wp-content/debug.log" ]; then
        pass "Removes 0-byte wp-content/debug.log automatically (fixes B61 FAIL)"
    else
        fail "0-byte wp-content/debug.log was not removed"
    fi

    if [ "$HAS_POSIX_CHMOD" != true ]; then
        skip "Clamping non-empty *.log files to 0640 skipped (host filesystem lacks POSIX chmod bits)"
    else
        nonempty_perm=$(stat -c '%a' "$SAND_DIR/home/user1/web/example.org/public_html/wp-content/debug.log" 2>/dev/null || echo "missing")
        wc_perm=$(stat -c '%a' "$SAND_DIR/home/user1/web/example.com/public_html/wp-content/uploads/wc-logs/fatal-errors.log" 2>/dev/null || echo "missing")
        ym_perm=$(stat -c '%a' "$SAND_DIR/home/user1/web/example.com/public_html/wp-content/yaymail-logs/yaymail.log" 2>/dev/null || echo "missing")

        if { [ "$nonempty_perm" = "640" ] && [ "$wc_perm" = "640" ] && [ "$ym_perm" = "640" ]; } || \
           { grep -q "0640 .*example.org/public_html/wp-content/debug.log" "$SAND_DIR/chmod_calls.txt" && \
             grep -q "0640 .*wc-logs/fatal-errors.log" "$SAND_DIR/chmod_calls.txt" && \
             grep -q "0640 .*yaymail-logs/yaymail.log" "$SAND_DIR/chmod_calls.txt"; }; then
            pass "Clamps non-empty debug.log and world-readable *.log files in public_html to 0640 (fixes B40 WARN)"
        else
            fail "Expected 640 on non-empty logs, got debug.log=$nonempty_perm wc=$wc_perm yaymail=$ym_perm"
        fi
    fi
fi

if grep -q "CLEAN_WEB_LOGS" "$REPO_ROOT/scripts/clean-garbage/v-clean-garbage" && \
   grep -q "CLEAN_WEB_LOGS" "$REPO_ROOT/scripts/clean-garbage/clean-garbage.conf.sample"; then
    pass "v-clean-garbage and clean-garbage.conf.sample include CLEAN_WEB_LOGS hygiene task"
else
    fail "v-clean-garbage or clean-garbage.conf.sample is missing CLEAN_WEB_LOGS"
fi

if grep -q 'NOTIFY_ON_SUCCESS="TRUE"' "$REPO_ROOT/scripts/clean-garbage/v-clean-garbage" && \
   grep -q 'NOTIFY_ON_SUCCESS="TRUE"' "$REPO_ROOT/scripts/clean-garbage/clean-garbage.conf.sample" && \
   grep -q -- '--force-notification' "$REPO_ROOT/scripts/clean-garbage/v-clean-garbage"; then
    pass "v-clean-garbage and clean-garbage.conf.sample support NOTIFY_ON_SUCCESS and --force-notification"
else
    fail "v-clean-garbage or clean-garbage.conf.sample is missing NOTIFY_ON_SUCCESS / --force-notification"
fi

if grep -q '^_ensure_user_top_dir()' "$REPO_ROOT/scripts/github-mirror/v-github-mirror" && \
   grep -q 'git/repo|overwrite' "$REPO_ROOT/scripts/github-mirror/github-mirror.conf.sample"; then
    pass "v-github-mirror defines O_NOFOLLOW _ensure_user_top_dir() and recommends git/<repo> layout"
else
    fail "v-github-mirror or github-mirror.conf.sample missing _ensure_user_top_dir() / git/<repo> defaults"
fi

if grep -q '^_summarize_git_err()' "$REPO_ROOT/scripts/github-mirror/v-github-mirror" && \
   grep -q '^audit_github_drift()' "$REPO_ROOT/scripts/github-mirror/v-github-mirror" && \
   grep -q '^_mirror_id()' "$REPO_ROOT/scripts/github-mirror/v-github-mirror" && \
   grep -q '^_is_mirror_due()' "$REPO_ROOT/scripts/github-mirror/v-github-mirror" && \
   grep -q -- '--audit' "$REPO_ROOT/scripts/github-mirror/v-github-mirror" && \
   grep -q -- '--scheduled' "$REPO_ROOT/scripts/github-mirror/v-github-mirror" && \
   grep -q 'FINAL_STATUS="FAILED"' "$REPO_ROOT/scripts/github-mirror/v-github-mirror" && \
   grep -q 'exit 1' "$REPO_ROOT/scripts/github-mirror/v-github-mirror" && \
   grep -q 'ALLOW_USER_MIRRORS="true"' "$REPO_ROOT/scripts/github-mirror/v-github-mirror" && \
   grep -q 'ALLOW_USER_MIRRORS="true"' "$REPO_ROOT/scripts/github-mirror/github-mirror.settings.sample" && \
   grep -q 'DEFAULT_SCHEDULE="daily"' "$REPO_ROOT/scripts/github-mirror/github-mirror.settings.sample" && \
   [ -f "$REPO_ROOT/scripts/github-mirror/v-github-mirror-ctl" ] && \
   [ -f "$REPO_ROOT/scripts/github-mirror/lib/vault.py" ] && \
   [ -f "$REPO_ROOT/scripts/github-mirror/web/custom_scripts/github-mirror-ui.php" ] && \
   [ -f "$REPO_ROOT/scripts/github-mirror/web/list_backup_github/index.php" ] && \
   [ -f "$REPO_ROOT/scripts/github-mirror/web/templates/list_backup_github.php" ] && \
   grep -q 'list_backup_github.php' "$REPO_ROOT/scripts/github-mirror/install.sh"; then
    pass "v-github-mirror, v-github-mirror-ctl, vault.py, Backups Web UI, and hybrid defaults are present"
else
    fail "Missing hybrid GitHub mirror, vault, Web UI, or settings sample contracts"
fi

if command -v php >/dev/null 2>&1; then
    if php -l "$REPO_ROOT/scripts/github-mirror/web/custom_scripts/github-mirror-ui.php" >/dev/null 2>&1 && \
       php -l "$REPO_ROOT/scripts/github-mirror/web/list_backup_github/index.php" >/dev/null 2>&1 && \
       php -l "$REPO_ROOT/scripts/github-mirror/web/templates/list_backup_github.php" >/dev/null 2>&1; then
        pass "GitHub Mirrors Backups Web UI PHP files passed 'php -l' syntax checks"
    else
        fail "PHP syntax error in GitHub Mirrors Backups Web UI files"
    fi
else
    skip "GitHub Mirrors Web UI PHP syntax check skipped (php not installed)"
fi

GM_TEST_DIR="$SAND_DIR/gm_test"
mkdir -p "$GM_TEST_DIR/hestia/web/inc"
GM_FN_SCRIPT="$GM_TEST_DIR/mirror_fns.sh"
{
    sed -n '/^html_escape()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_cleanup_mirror_stage()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_send_fatal_email_mirror()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^log()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^send_html_email()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^sanitize_repo_url()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_sanitize_notice_detail()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_read_user_panel_bell()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_list_unread_panel_ids()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_delete_panel_ids()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_dedup_panel_topic()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_resolve_admin_user()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_resolve_panel_notify_user()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_emit_panel_notification()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_dispatch_panel_notification()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_state_check_alert_cooldown()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_state_record_alert_cooldown()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_state_clear_alert_cooldown()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_summarize_git_err()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_mirror_id()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_resolve_schedule()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_is_mirror_due()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_resolve_vault_lib()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_load_readonly_token()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_load_scope_token()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_prepare_admin_vault_ssh_key()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^strip_https_userinfo()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^log_git_output()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_state_revert_sync()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_state_revert_sync_nonce()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_on_exit_mirror()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_state_update_mirror()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_state_record_drift()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_is_ssh_only_repo_url()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_parse_ls_remote_output()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^resolve_remote_ref()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_ensure_user_top_dir()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_read_zip_commit_sha()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^_install_zip_atomic()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^sync_zip_archive()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
    sed -n '/^audit_github_drift()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
} > "$GM_FN_SCRIPT"

if bash -n "$GM_FN_SCRIPT" >/dev/null 2>&1; then
    pass "Extracted v-github-mirror functions pass 'bash -n' cleanly"
else
    fail "Extracted v-github-mirror functions failed 'bash -n'"
fi

gm_sched_ok=false
if bash -c "
    source '$GM_FN_SCRIPT'
    id1=\$(_mirror_id 'admin' 'user1' 'git/repo-a')
    id2=\$(_mirror_id 'user' 'user1' 'git/repo-a')
    [ \"\${#id1}\" -eq 12 ] && [ \"\$id1\" != \"\$id2\" ] || exit 1
    [ \"\$(_resolve_schedule 'inherit')\" = 'daily' ] || exit 1
    ! _is_mirror_due 'manual' 0 1000000 || exit 1
    _is_mirror_due 'daily' 0 1000000 || exit 1
    ! _is_mirror_due 'daily' 990000 1000000 || exit 1
    _is_mirror_due 'daily' 900000 1000000 || exit 1
    _is_mirror_due '6h' 970000 1000000 || exit 1
    ! _is_mirror_due 'weekly' 800000 1000000 || exit 1
    _is_mirror_due 'weekly' 200000 1000000 || exit 1
"; then
    gm_sched_ok=true
fi
if [ "$gm_sched_ok" = true ]; then
    pass "_mirror_id(), _resolve_schedule(), and _is_mirror_due() enforce deterministic IDs and due intervals"
else
    fail "_mirror_id() / _is_mirror_due() unit test failed"
fi

gm_err_summary=$(bash -c "
    source '$GM_FN_SCRIPT'
    raw=\$'Cloning into bare repository...\nAuthorization: Basic dG9rZW4xMjM=\nfatal: unable to access '\''https://x-access-token:secret123@github.com/example-org/private-repo.git/'\'': The requested URL returned error: 403'
    _summarize_git_err \"\$raw\"
")
gm_long_err=$(bash -c "
    source '$GM_FN_SCRIPT'
    long_msg='fatal: '$(printf 'a%.0s' {1..260})
    _summarize_git_err \"\$long_msg\"
")
if printf '%s' "$gm_err_summary" | grep -q 'fatal: unable to access' && \
   printf '%s' "$gm_err_summary" | grep -q 'https://\*\*\*@github.com/example-org/private-repo.git/' && \
   ! printf '%s' "$gm_err_summary" | grep -q 'secret123' && \
   ! printf '%s' "$gm_err_summary" | grep -q 'dG9rZW4xMjM=' && \
   [ "${#gm_long_err}" -eq 220 ] && [[ "$gm_long_err" == *"..." ]]; then
    pass "_summarize_git_err() extracts fatal line, redacts credentials, and truncates long errors to 220 chars"
else
    fail "_summarize_git_err() failed (summary='$gm_err_summary', len=${#gm_long_err})"
fi

cat > "$GM_TEST_DIR/hestia/web/inc/mail-wrapper.php" << EOF
#!/bin/sh
printf '%s\n' "\$*" > "$GM_TEST_DIR/email_args.txt"
cat > "$GM_TEST_DIR/email_body.html"
EOF
chmod +x "$GM_TEST_DIR/hestia/web/inc/mail-wrapper.php"

HESTIA="$GM_TEST_DIR/hestia" bash -c "
    source '$GM_FN_SCRIPT'
    REPOS_SUCCESS=('user1/https://github.com/example-org/ok-repo.git (Updated: 2026-01-01 00:00 - abc1234)')
    REPOS_WARNINGS=(\"Renamed or transferred: configured 'example-org/<script>old' now resolves to 'example-org/new'\")
    REPOS_FAILED=()
    send_html_email 'WARNING' 'admin@example.com'
"
if grep -q 'GitHub Mirror Report - .* - WARNING' "$GM_TEST_DIR/email_args.txt" && \
   grep -q 'COMPLETED WITH WARNINGS' "$GM_TEST_DIR/email_body.html" && \
   grep -q 'Warnings &amp; Drift (1)' "$GM_TEST_DIR/email_body.html" && \
   grep -q '&lt;script&gt;old' "$GM_TEST_DIR/email_body.html" && \
   ! grep -q '<script>old' "$GM_TEST_DIR/email_body.html"; then
    pass "send_html_email() renders WARNING reports, escapes HTML, and includes Warnings & Drift section"
else
    fail "send_html_email() WARNING rendering failed"
fi

if ! command -v python3 >/dev/null 2>&1; then
    skip "audit_github_drift() mock HTTP API tests skipped (python3 not installed)"
else
    cat > "$GM_TEST_DIR/mirror.conf" << 'EOF'
admin|https://github.com/example-org/old-name.git|main|git/old-name|overwrite
admin|git@github.com:example-org/archived-repo.git|main|git/archived-repo|overwrite
admin|https://github.com/example-org/ok-repo.git|main|git/ok-repo|overwrite
EOF
    cat > "$GM_TEST_DIR/mock_api.py" << 'EOF'
import datetime, http.server, json, os, sys

port_file = sys.argv[1]
exp_str = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=2)).strftime("%Y-%m-%d %H:%M:%S UTC")

REPOS = {
    "/repos/example-org/old-name": {
        "full_name": "example-org/new-name",
        "archived": False,
        "disabled": False,
        "owner": {"login": "example-org", "type": "Organization"},
    },
    "/repos/example-org/archived-repo": {
        "full_name": "example-org/archived-repo",
        "archived": True,
        "disabled": False,
        "owner": {"login": "example-org", "type": "Organization"},
    },
    "/repos/example-org/ok-repo": {
        "full_name": "example-org/ok-repo",
        "archived": False,
        "disabled": False,
        "owner": {"login": "example-org", "type": "Organization"},
    },
}

ORG_REPOS = [
    {"name": "new-name", "full_name": "example-org/new-name", "archived": False, "fork": False, "disabled": False, "default_branch": "main"},
    {"name": "archived-repo", "full_name": "example-org/archived-repo", "archived": True, "fork": False, "disabled": False, "default_branch": "main"},
    {"name": "ok-repo", "full_name": "example-org/ok-repo", "archived": False, "fork": False, "disabled": False, "default_branch": "main"},
    {"name": "ignored-repo", "full_name": "example-org/ignored-repo", "archived": False, "fork": False, "disabled": False, "default_branch": "main"},
    {"name": "some-fork", "full_name": "example-org/some-fork", "archived": False, "fork": True, "disabled": False, "default_branch": "main"},
    {"name": "missing-active-repo", "full_name": "example-org/missing-active-repo", "archived": False, "fork": False, "disabled": False, "default_branch": "main"},
]

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in REPOS:
            code, payload = 200, REPOS[path]
        elif path == "/orgs/example-org/repos":
            code, payload = 200, ORG_REPOS
        else:
            code, payload = 404, {"message": "Not Found"}
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("github-authentication-token-expiration", exp_str)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, format, *args):
        return

srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
tmp_port = port_file + ".tmp"
with open(tmp_port, "w", encoding="utf-8") as fh:
    fh.write(str(srv.server_address[1]))
os.replace(tmp_port, port_file)
srv.serve_forever()
EOF
    python3 "$GM_TEST_DIR/mock_api.py" "$GM_TEST_DIR/api.port" &
    GM_API_PID=$!
    gm_wait=0
    while [ ! -s "$GM_TEST_DIR/api.port" ] && [ "$gm_wait" -lt 40 ]; do
        sleep 0.1
        gm_wait=$((gm_wait + 1))
    done
    gm_port=$(cat "$GM_TEST_DIR/api.port" 2>/dev/null || echo "")

    if [ -z "$gm_port" ]; then
        kill "$GM_API_PID" 2>/dev/null || true
        wait "$GM_API_PID" 2>/dev/null || true
        fail "audit_github_drift() mock HTTP server failed to start"
    else
        gm_audit_rc=0
        gm_audit_out=$(bash -c "
            source '$GM_FN_SCRIPT'
            CONFIG_FILE='$GM_TEST_DIR/mirror.conf'
            VAULT_DIR='$GM_TEST_DIR/empty_vault'
            VAULT_KEY_FILE='$GM_TEST_DIR/empty_vault.key'
            GITHUB_API_BASE='http://127.0.0.1:$gm_port'
            AUDIT_UNMIRRORED_ORG_REPOS='true'
            AUDIT_IGNORE_REPOS='example-org/ignored-repo'
            TOKEN_EXPIRY_WARN_DAYS=14
            REPOS_WARNINGS=()
            _load_readonly_token() { printf '%s' 'mock_pat_token_value_123'; }
            log() { printf '%s\n' \"\$1\"; }
            audit_github_drift
            printf 'WARN_COUNT=%d\n' \"\${#REPOS_WARNINGS[@]}\"
        " 2>&1) || gm_audit_rc=$?
        kill "$GM_API_PID" 2>/dev/null || true
        wait "$GM_API_PID" 2>/dev/null || true

        if [ "$gm_audit_rc" -eq 0 ] && \
           printf '%s' "$gm_audit_out" | grep -q "WARN_COUNT=4" && \
           printf '%s' "$gm_audit_out" | grep -q "Renamed or transferred: configured 'example-org/old-name' now resolves to 'example-org/new-name'" && \
           printf '%s' "$gm_audit_out" | grep -q "Archived repository: 'example-org/archived-repo' is archived on GitHub" && \
           printf '%s' "$gm_audit_out" | grep -q "Unmirrored active org repository: 'example-org/missing-active-repo'" && \
           printf '%s' "$gm_audit_out" | grep -q "GitHub PAT expires in " && \
           ! printf '%s' "$gm_audit_out" | grep -q "ignored-repo" && \
           ! printf '%s' "$gm_audit_out" | grep -q "some-fork" && \
           ! printf '%s' "$gm_audit_out" | grep -q "mock_pat_token_value_123"; then
            pass "audit_github_drift() detects renamed, archived, unmirrored org repos, and expiring PAT without token leaks"
        else
            fail "audit_github_drift() mock HTTP test failed (rc=$gm_audit_rc, out=$gm_audit_out)"
        fi
    fi

    if command -v python3 >/dev/null 2>&1; then
        GM_PERM_TEST_DIR="$GM_TEST_DIR/vault_perm_test"
        mkdir -p "$GM_PERM_TEST_DIR/fake_etc"
        if python3 - "$REPO_ROOT/scripts/github-mirror/lib/vault.py" "$GM_PERM_TEST_DIR" << 'PYEOF'
import importlib.util, os, stat, sys
vpath, tdir = sys.argv[1:3]
spec = importlib.util.spec_from_file_location("gm_vault_perm", vpath)
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

fake_etc = os.path.join(tdir, "fake_etc")
os.chmod(fake_etc, 0o755)
mirror_d = os.path.join(fake_etc, "hestiacp-github-mirror.d")
vault_d = os.path.join(mirror_d, "vault")

v._ensure_secure_dir(mirror_d)
v._ensure_secure_dir(vault_d)

assert stat.S_IMODE(os.lstat(fake_etc).st_mode) == 0o755, f"Parent mode modified: {oct(stat.S_IMODE(os.lstat(fake_etc).st_mode))}"
assert stat.S_IMODE(os.lstat(mirror_d).st_mode) == 0o700
assert stat.S_IMODE(os.lstat(vault_d).st_mode) == 0o700

for sys_dir in ("/", "/etc", "/var", "/usr", "/home", "/opt", "/tmp", "/run"):
    try:
        v._ensure_secure_dir(sys_dir)
        raise AssertionError(f"Expected VaultError for protected system directory: {sys_dir}")
    except v.VaultError:
        pass
PYEOF
        then
            pass "vault.py _ensure_secure_dir preserves parent 0755 permissions and refuses system directories"
        else
            fail "vault.py parent permission / system directory regression test failed"
        fi
    fi

    if command -v git >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
        GM_ZIP_DIR="$GM_TEST_DIR/zip_archive_test"
        mkdir -p "$GM_ZIP_DIR/src/bin" "$GM_ZIP_DIR/home" "$GM_ZIP_DIR/stage"
        chmod 0755 "$GM_ZIP_DIR/home"

        if bash -c "
            set -e
            cd '$GM_ZIP_DIR/src'
            git init -q
            git checkout -q -b main
            printf '#!/bin/sh\necho hi\n' > bin/payload.sh
            chmod 0755 bin/payload.sh
            printf 'hello\n' > README.md
            chmod 0644 README.md
            ln -s /etc/passwd evil_link
            git -c user.name='Test' -c user.email='test@example.com' add evil_link bin/payload.sh README.md
            git -c user.name='Test' -c user.email='test@example.com' commit -q -m 'add test repo'
            SRC_SHA=\$(git rev-parse HEAD)

            STAGE_BASE='$GM_ZIP_DIR/stage'
            LOG_FILE='$GM_ZIP_DIR/mirror.log'
            GIT_NET_SSH='/bin/false'
            REMOTE_REF=''
            REMOTE_HEAD=''
            LAST_GIT_ERR=''
            SYNC_SKIPPED='false'
            SYNC_COMMIT_SHA=''
            SYNC_COMMIT_SHORT=''
            SYNC_COMMIT_DATE=''
            SYNC_COMMIT_MSG=''
            source '$GM_FN_SCRIPT'
            _load_scope_token() { return 1; }
            _prepare_admin_vault_ssh_key() { return 1; }
            log() { :; }

            curr_user=\$(id -un)
            curr_group=\$(id -gn)
            _ensure_user_top_dir '$GM_ZIP_DIR/home' 'git/demo' \"\$curr_user\"

            # Reject unsafe file://, ext::, and non-github.com user URLs when not in test mode
            HESTIA_MIRROR_TEST_MODE=0
            ! sync_zip_archive \"\$curr_user\" \"\$curr_group\" '$GM_ZIP_DIR/home' \"file://$GM_ZIP_DIR/src\" 'main' 'git/demo.zip' 'demo' 'admin' 'true'
            ! sync_zip_archive \"\$curr_user\" \"\$curr_group\" '$GM_ZIP_DIR/home' 'ext::sh -c id' 'main' 'git/demo.zip' 'demo' 'admin' 'true'
            ! sync_zip_archive \"\$curr_user\" \"\$curr_group\" '$GM_ZIP_DIR/home' 'https://evil.example/org/repo.git' 'main' 'git/demo.zip' 'demo' 'user' 'true'

            export HESTIA_MIRROR_TEST_MODE=1
            sync_zip_archive \"\$curr_user\" \"\$curr_group\" '$GM_ZIP_DIR/home' \"file://$GM_ZIP_DIR/src\" 'main' 'git/demo.zip' 'demo' 'admin' 'true'
            [ \"\$SYNC_SKIPPED\" = 'false' ]
            [ \"\$SYNC_COMMIT_SHA\" = \"\$SRC_SHA\" ]

            read_sha=\$(_read_zip_commit_sha '$GM_ZIP_DIR/home/git/demo.zip')
            [ \"\$read_sha\" = \"\$SRC_SHA\" ]

            sync_zip_archive \"\$curr_user\" \"\$curr_group\" '$GM_ZIP_DIR/home' \"file://$GM_ZIP_DIR/src\" 'main' 'git/demo.zip' 'demo' 'admin' 'true'
            [ \"\$SYNC_SKIPPED\" = 'true' ]
        " && python3 - "$GM_ZIP_DIR" << 'PYEOF'
import os, stat, subprocess, sys, zipfile

zdir = sys.argv[1]
home_dir = os.path.join(zdir, "home")
git_dir = os.path.join(home_dir, "git")
zip_path = os.path.join(git_dir, "demo.zip")

assert stat.S_IMODE(os.lstat(home_dir).st_mode) == 0o755
assert stat.S_IMODE(os.lstat(git_dir).st_mode) == 0o700
assert os.listdir(git_dir) == ["demo.zip"], f"Unexpected files in git dir: {os.listdir(git_dir)}"

st = os.lstat(zip_path)
assert stat.S_ISREG(st.st_mode)
assert stat.S_IMODE(st.st_mode) == 0o600

expected_sha = subprocess.check_output(["git", "-C", os.path.join(zdir, "src"), "rev-parse", "HEAD"], text=True).strip()
with zipfile.ZipFile(zip_path, "r") as zf:
    assert zf.testzip() is None
    names = set(zf.namelist())
    assert "demo/README.md" in names
    assert "demo/bin/payload.sh" in names
    assert "demo/evil_link" in names
    assert zf.comment.decode("ascii").strip() == expected_sha
PYEOF
        then
            pass "v-github-mirror creates inert 0600 .zip archives, leaves zero unpacked files, and skips unchanged commits"
        else
            fail "v-github-mirror ZIP archive creation/skip test failed"
        fi
    fi

    if command -v openssl >/dev/null 2>&1; then
        GM_VAULT_TEST_DIR="$GM_TEST_DIR/vault_test"
        mkdir -p "$GM_VAULT_TEST_DIR"
        if python3 - "$REPO_ROOT/scripts/github-mirror/lib/vault.py" "$GM_VAULT_TEST_DIR" << 'PYEOF'
import importlib.util, json, os, sys
vpath, tdir = sys.argv[1:3]
spec = importlib.util.spec_from_file_location("gm_vault", vpath)
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

vdir = os.path.join(tdir, "vault")
kfile = os.path.join(tdir, ".vault.key")
leg = os.path.join(tdir, "legacy.token")

with open(leg, "w", encoding="utf-8") as fh:
    fh.write("legacy_pat_secret_abc\n")
os.chmod(leg, 0o600)

assert v.read_slot("admin", vault_dir=vdir, master_key_file=kfile, legacy_token_file=leg)["pat"] == "legacy_pat_secret_abc"
assert v.read_slot("user", "user1", vault_dir=vdir, master_key_file=kfile, legacy_token_file=leg)["pat"] == ""

mig = v.migrate_legacy_admin_token(vault_dir=vdir, master_key_file=kfile, legacy_token_file=leg)
assert mig["migrated"] is True
assert not os.path.exists(leg)
assert v.read_slot("admin", vault_dir=vdir, master_key_file=kfile, legacy_token_file=leg)["pat"] == "legacy_pat_secret_abc"

v.write_slot("user", "user1", pat="user1_secret_xyz", label="User1 Key", vault_dir=vdir, master_key_file=kfile, legacy_token_file="")
assert v.read_slot("user", "user1", vault_dir=vdir, master_key_file=kfile, legacy_token_file="")["pat"] == "user1_secret_xyz"
assert v.read_slot("user", "user2", vault_dir=vdir, master_key_file=kfile, legacy_token_file="")["pat"] == ""

# Tamper check must fail closed
enc_path = os.path.join(vdir, "user-user1.enc")
os.chmod(enc_path, 0o600)
with open(enc_path, "r", encoding="utf-8") as fh:
    env = json.load(fh)
env["ct"] = "A" + env["ct"][1:]
with open(enc_path, "w", encoding="utf-8") as fh:
    json.dump(env, fh)
os.chmod(enc_path, 0o400)
try:
    v.read_slot("user", "user1", vault_dir=vdir, master_key_file=kfile, legacy_token_file="")
    raise AssertionError("Tampered ciphertext should raise VaultError")
except v.VaultError:
    pass
PYEOF
        then
            pass "vault.py AES-256 + HMAC-SHA256 encrypts/decrypts, migrates legacy token, isolates user slots, and rejects tampering"
        else
            fail "vault.py functional test failed"
        fi
    else
        skip "vault.py OpenSSL encryption tests skipped (openssl not installed)"
    fi

    # Functional RBAC, isolation, live repos catalog, and log filtering tests for v-github-mirror-ctl
    GM_CTL_DIR="$GM_TEST_DIR/ctl_test"
    mkdir -p "$GM_CTL_DIR/hestia/data/users/admin" \
             "$GM_CTL_DIR/hestia/data/users/user1" \
             "$GM_CTL_DIR/hestia/data/users/user2" \
             "$GM_CTL_DIR/etc/users" \
             "$GM_CTL_DIR/etc/vault" \
             "$GM_CTL_DIR/state/cache" \
             "$GM_CTL_DIR/home/user1/web/example.com/private" \
             "$GM_CTL_DIR/home/user2"
    printf "ROLE='admin'\nSUSPENDED='no'\n" > "$GM_CTL_DIR/hestia/data/users/admin/user.conf"
    printf "ROLE='user'\nSUSPENDED='no'\n" > "$GM_CTL_DIR/hestia/data/users/user1/user.conf"
    printf "DOMAIN='example.com'\n" > "$GM_CTL_DIR/hestia/data/users/user1/web.conf"
    printf "ROLE='user'\nSUSPENDED='no'\n" > "$GM_CTL_DIR/hestia/data/users/user2/user.conf"
    : > "$GM_CTL_DIR/etc/mirror.conf"
    cat > "$GM_CTL_DIR/state/github-mirror.log" << 'EOF'
2026-12-07 01:30:01 - [user=user1][scope=admin][id=111111111111] SUCCESS: Updated https://github.com/example-org/admin-repo.git
2026-12-07 01:30:02 - [user=user2][scope=user][id=222222222222] SUCCESS: Updated https://github.com/example-org/user2-repo.git
EOF

    python3 "$GM_TEST_DIR/mock_api.py" "$GM_CTL_DIR/api.port" &
    GM_CTL_API_PID=$!
    gm_wait=0
    while [ ! -s "$GM_CTL_DIR/api.port" ] && [ "$gm_wait" -lt 40 ]; do
        sleep 0.1
        gm_wait=$((gm_wait + 1))
    done
    gm_ctl_port=$(cat "$GM_CTL_DIR/api.port" 2>/dev/null || echo "")

    if [ -z "$gm_ctl_port" ]; then
        kill "$GM_CTL_API_PID" 2>/dev/null || true
        wait "$GM_CTL_API_PID" 2>/dev/null || true
        fail "v-github-mirror-ctl mock HTTP server failed to start"
    else
        ctl_ok=false
        if env \
            HESTIA_MIRROR_CTL_TEST_MODE=1 \
            HESTIA="$GM_CTL_DIR/hestia" \
            CONFIG_FILE="$GM_CTL_DIR/etc/mirror.conf" \
            SETTINGS_FILE="$GM_CTL_DIR/etc/mirror.settings" \
            TOKEN_FILE="$GM_CTL_DIR/etc/legacy.token" \
            USER_CONF_DIR="$GM_CTL_DIR/etc/users" \
            VAULT_DIR="$GM_CTL_DIR/etc/vault" \
            VAULT_KEY_FILE="$GM_CTL_DIR/etc/.vault.key" \
            VAULT_LIB="$REPO_ROOT/scripts/github-mirror/lib/vault.py" \
            STATE_FILE="$GM_CTL_DIR/state/state.json" \
            CACHE_DIR="$GM_CTL_DIR/state/cache" \
            LOG_FILE="$GM_CTL_DIR/state/github-mirror.log" \
            HOME_ROOT="$GM_CTL_DIR/home" \
            GITHUB_API_BASE="http://127.0.0.1:$gm_ctl_port" \
            bash -c '
                set -e
                CTL="'"$REPO_ROOT"'/scripts/github-mirror/v-github-mirror-ctl"
                admin_add=$("$CTL" add --actor admin --user user1 --repo https://github.com/example-org/admin-repo.git --branch main --dest git/admin-repo)
                admin_id=$(printf "%s" "$admin_add" | python3 -c "import json,sys; print(json.load(sys.stdin)[\"mirror\"][\"id\"])")

                # User1 sees admin mirror as read-only
                u1_list=$("$CTL" list --json --actor user1)
                printf "%s" "$u1_list" | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert len(d[\"mirrors\"]) == 1
m = d[\"mirrors\"][0]
assert m[\"managed_by\"] == \"admin\" and m[\"can_edit\"] is False and m[\"can_delete\"] is False
"

                # User1 cannot edit, delete, or collide with admin mirror
                ! "$CTL" edit --actor user1 --id "$admin_id" --branch dev >/dev/null 2>&1
                ! "$CTL" delete --actor user1 --id "$admin_id" >/dev/null 2>&1
                ! "$CTL" add --actor user1 --user user1 --repo https://github.com/example-org/x.git --branch main --dest git/admin-repo >/dev/null 2>&1

                # User1 cannot escape exclusive git/ paths, target user2, or use SSH/SSRF URLs
                ! "$CTL" add --actor user1 --user user1 --repo https://github.com/example-org/x.git --branch main --dest web/example.com/public_html/x >/dev/null 2>&1
                ! "$CTL" add --actor user1 --user user1 --repo https://github.com/example-org/x.git --branch main --dest web/example.com/private/ok-repo >/dev/null 2>&1
                ! "$CTL" add --actor user1 --user user2 --repo https://github.com/example-org/x.git --branch main --dest git/x >/dev/null 2>&1
                ! "$CTL" add --actor user1 --user user1 --repo git@github.com:example-org/x.git --branch main --dest git/x >/dev/null 2>&1
                ! "$CTL" add --actor user1 --user user1 --repo https://127.0.0.1/example-org/x.git --branch main --dest git/x >/dev/null 2>&1
                ! "$CTL" add --actor user1 --user user1 --repo https://127.0.0.1.nip.io/example-org/x.git --branch main --dest git/x >/dev/null 2>&1
                ! "$CTL" add --actor user1 --user user1 --repo https://evil.example/example-org/x.git --branch main --dest git/x >/dev/null 2>&1
                ! "$CTL" add --actor admin --user user1 --repo "ext::sh -c id" --branch main --dest git/x >/dev/null 2>&1

                # settings-set strips shell metacharacters from audit_ignore_repos
                cfg_out=$("$CTL" settings-set --actor admin --audit-ignore-repos "org/a,\$(id),\`whoami\`")
                printf "%s" "$cfg_out" | python3 -c "import json, sys; v=json.load(sys.stdin)[\"settings\"][\"audit_ignore_repos\"]; assert \"$\" not in v and \"\`\" not in v"

                # User1 can add own mirror exclusively into git/<repo>
                u1_add=$("$CTL" add --actor user1 --user user1 --repo https://github.com/example-org/ok-repo.git --branch main --dest git/ok-repo --schedule daily)
                u1_id=$(printf "%s" "$u1_add" | python3 -c "import json,sys; print(json.load(sys.stdin)[\"mirror\"][\"id\"])")

                # Export streams inert .zip bytes and enforces ownership
                mkdir -p "'"$GM_CTL_DIR"'/home/user1/git"
                python3 -c "import zipfile; zf = zipfile.ZipFile(\"'"$GM_CTL_DIR"'/home/user1/git/admin-repo.zip\", \"w\"); zf.writestr(\"admin-repo/README.md\", \"hi\"); zf.close()"
                "$CTL" export --actor admin --id "$admin_id" > "'"$GM_CTL_DIR"'/exported.zip"
                python3 -c "import zipfile; zf = zipfile.ZipFile(\"'"$GM_CTL_DIR"'/exported.zip\", \"r\"); assert zf.testzip() is None and \"admin-repo/README.md\" in zf.namelist()"
                ! "$CTL" export --actor user2 --id "$admin_id" >/dev/null 2>&1

                # Logs are strictly scoped to user1
                u1_logs=$("$CTL" logs --actor user1)
                printf "%s" "$u1_logs" | grep -q "admin-repo"
                ! printf "%s" "$u1_logs" | grep -q "user2-repo"

                # User1 can delete own mirror cleanly
                "$CTL" delete --actor user1 --id "$u1_id" >/dev/null
            '; then
            ctl_ok=true
        fi
        kill "$GM_CTL_API_PID" 2>/dev/null || true
        wait "$GM_CTL_API_PID" 2>/dev/null || true

        if [ "$ctl_ok" = true ]; then
            pass "v-github-mirror-ctl enforces Admin lock, path/SSRF/URL isolation, user CRUD, and scoped log filtering"
        else
            fail "v-github-mirror-ctl RBAC & isolation test failed"
        fi
    fi

    # Regression tests for github-mirror hardening and multi-ID sync lock handling
    GM_SEC_DIR="$GM_TEST_DIR/sec_test"
    mkdir -p "$GM_SEC_DIR/hestia/data/users/admin" \
             "$GM_SEC_DIR/hestia/data/users/user1" \
             "$GM_SEC_DIR/hestia/data/users/user2" \
             "$GM_SEC_DIR/hestia/data/users/victim" \
             "$GM_SEC_DIR/etc/users" \
             "$GM_SEC_DIR/etc/vault" \
             "$GM_SEC_DIR/state/cache" \
             "$GM_SEC_DIR/home/user1/git" \
             "$GM_SEC_DIR/home/user2/git" \
             "$GM_SEC_DIR/home/victim/git" \
             "$GM_SEC_DIR/outside"
    printf "ROLE='admin'\nSUSPENDED='no'\n" > "$GM_SEC_DIR/hestia/data/users/admin/user.conf"
    printf "ROLE='user'\nSUSPENDED='no'\n" > "$GM_SEC_DIR/hestia/data/users/user1/user.conf"
    printf "ROLE='user'\nSUSPENDED='no'\n" > "$GM_SEC_DIR/hestia/data/users/user2/user.conf"
    printf "ROLE='user'\nSUSPENDED='no'\n" > "$GM_SEC_DIR/hestia/data/users/victim/user.conf"
    : > "$GM_SEC_DIR/etc/mirror.conf"

    # 1. Vault legacy token unlink after write_slot('admin', ...) & STAGE_BASE 0700 checks
    if grep -q 'install -d -o root -g root -m 0700 /var/lib/hestiacp-github-mirror' "$REPO_ROOT/scripts/github-mirror/install.sh" && \
       ! grep -q '0711' "$REPO_ROOT/scripts/github-mirror/install.sh" "$REPO_ROOT/scripts/github-mirror/v-github-mirror" "$REPO_ROOT/scripts/github-mirror/v-github-mirror-ctl" && \
       python3 - "$REPO_ROOT/scripts/github-mirror/lib/vault.py" "$GM_SEC_DIR" << 'PYEOF'
import importlib.util, os, sys
vpath, tdir = sys.argv[1:3]
spec = importlib.util.spec_from_file_location("gm_vault_sec", vpath)
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

vdir = os.path.join(tdir, "etc", "vault")
kfile = os.path.join(tdir, "etc", ".vault.key")
leg1 = os.path.join(tdir, "etc", "leg1.token")
with open(leg1, "w", encoding="utf-8") as fh:
    fh.write("old_legacy_pat\n")
os.chmod(leg1, 0o600)
v.write_slot("admin", pat="rotated_admin_pat", vault_dir=vdir, master_key_file=kfile, legacy_token_file=leg1)
assert not os.path.exists(leg1), "Legacy plaintext token must be unlinked after admin PAT rotation"
assert v.read_slot("admin", vault_dir=vdir, master_key_file=kfile, legacy_token_file="")["pat"] == "rotated_admin_pat"

leg2 = os.path.join(tdir, "etc", "leg2.token")
vdir2 = os.path.join(tdir, "etc", "vault2")
kfile2 = os.path.join(tdir, "etc", ".vault2.key")
with open(leg2, "w", encoding="utf-8") as fh:
    fh.write("kept_legacy_pat\n")
os.chmod(leg2, 0o600)
v.write_slot("admin", ssh_key="-----BEGIN OPENSSH PRIVATE KEY-----\nabcdef123456\n-----END OPENSSH PRIVATE KEY-----\n", vault_dir=vdir2, master_key_file=kfile2, legacy_token_file=leg2)
assert not os.path.exists(leg2), "Legacy plaintext token must be unlinked after admin SSH key write"
slot2 = v.read_slot("admin", vault_dir=vdir2, master_key_file=kfile2, legacy_token_file="")
assert slot2["pat"] == "kept_legacy_pat" and "OPENSSH PRIVATE KEY" in slot2["ssh_key"]
PYEOF
    then
        pass "vault.py unlinks legacy plaintext token on admin slot writes and STAGE_BASE uses 0700"
    else
        fail "vault.py legacy token cleanup or STAGE_BASE 0700 check failed"
    fi

    # 2. SUDO_USER requires explicit --actor, root env pinning, and SSH leading-dash / git redirect checks
    if env -i PATH="$PATH" \
        HESTIA_MIRROR_CTL_TEST_MODE=1 \
        SUDO_USER="hestiaweb" \
        HESTIA="$GM_SEC_DIR/hestia" \
        CONFIG_FILE="$GM_SEC_DIR/etc/mirror.conf" \
        SETTINGS_FILE="$GM_SEC_DIR/etc/mirror.settings" \
        USER_CONF_DIR="$GM_SEC_DIR/etc/users" \
        VAULT_DIR="$GM_SEC_DIR/etc/vault" \
        VAULT_KEY_FILE="$GM_SEC_DIR/etc/.vault.key" \
        VAULT_LIB="$REPO_ROOT/scripts/github-mirror/lib/vault.py" \
        STATE_FILE="$GM_SEC_DIR/state/state.json" \
        CACHE_DIR="$GM_SEC_DIR/state/cache" \
        LOG_FILE="$GM_SEC_DIR/state/github-mirror.log" \
        HOME_ROOT="$GM_SEC_DIR/home" \
        bash -c '
            set -e
            CTL="'"$REPO_ROOT"'/scripts/github-mirror/v-github-mirror-ctl"
            # Missing --actor must fail when SUDO_USER is set
            err_out=$("$CTL" list --json 2>&1 || true)
            printf "%s" "$err_out" | grep -q -- "--actor is required"
            ! "$CTL" list --json >/dev/null 2>&1

            # Leading-dash SSH hosts/users rejected in validate_repo_url
            ! "$CTL" add --actor admin --user user1 --repo "git@-evil.example:org/repo.git" --branch main --dest git/dash1 >/dev/null 2>&1
            ! "$CTL" add --actor admin --user user1 --repo "ssh://-evil.example/org/repo.git" --branch main --dest git/dash2 >/dev/null 2>&1
            ! "$CTL" add --actor admin --user user1 --repo "ssh://-user@example.com/org/repo.git" --branch main --dest git/dash3 >/dev/null 2>&1
        ' && \
       grep -q 'if \[ "${EUID:-\$(id -u)}" -eq 0 \]' "$REPO_ROOT/scripts/github-mirror/v-github-mirror" && \
       grep -q '_IS_ROOT = os.geteuid() == 0' "$REPO_ROOT/scripts/github-mirror/v-github-mirror-ctl" && \
       grep -q 'http.followRedirects=false ls-remote' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"; then
        pass "SUDO_USER requires --actor, root env pinning is enforced, and SSH leading-dash / admin redirect protections are active"
    else
        fail "SUDO_USER / env pinning / SSH host validation test failed"
    fi

    # 3. Log spoofing, CR/control stripping, global URL + Authorization redaction, and anchored --view-user filtering
    if bash -c "
        set -e
        source '$GM_FN_SCRIPT'
        LOG_FILE='$GM_SEC_DIR/state/sec-mirror.log'
        : > \"\$LOG_FILE\"
        log_prefix='[user=user1][scope=user][id=aaaa1111bbbb]'
        spoofed=\$'\rremote: [user=victim][scope=user][id=999999999999] SPOOFED\nAuthorization: Bearer topsecret_bearer_tok\nhttps://u1:p1@github.com/a/b.git and https://u2:p2@github.com/c/d.git'
        log_git_output \"\$spoofed\"
        cat >> \"\$LOG_FILE\" << 'EOF'
2026-12-08 01:00:01 - [user=user2][scope=user][id=cccc2222dddd] SUCCESS: Updated https://github.com/org/u2.git
2026-12-08 01:00:02 - [user=victim][scope=user][id=999999999999] SUCCESS: Updated https://github.com/org/vic.git
EOF
    " && env \
        HESTIA_MIRROR_CTL_TEST_MODE=1 \
        HESTIA="$GM_SEC_DIR/hestia" \
        CONFIG_FILE="$GM_SEC_DIR/etc/mirror.conf" \
        SETTINGS_FILE="$GM_SEC_DIR/etc/mirror.settings" \
        USER_CONF_DIR="$GM_SEC_DIR/etc/users" \
        VAULT_DIR="$GM_SEC_DIR/etc/vault" \
        VAULT_KEY_FILE="$GM_SEC_DIR/etc/.vault.key" \
        VAULT_LIB="$REPO_ROOT/scripts/github-mirror/lib/vault.py" \
        STATE_FILE="$GM_SEC_DIR/state/state.json" \
        CACHE_DIR="$GM_SEC_DIR/state/cache" \
        LOG_FILE="$GM_SEC_DIR/state/sec-mirror.log" \
        HOME_ROOT="$GM_SEC_DIR/home" \
        python3 - "$REPO_ROOT/scripts/github-mirror/v-github-mirror-ctl" "$GM_SEC_DIR/state/sec-mirror.log" << 'PYEOF'
import json, subprocess, sys

ctl, log_path = sys.argv[1:3]
raw_log = open(log_path, "r", encoding="utf-8").read()
assert "topsecret_bearer_tok" not in raw_log
assert "p1@" not in raw_log and "p2@" not in raw_log
assert "\r" not in raw_log
for line in raw_log.splitlines():
    assert "SPOOFED" not in line or line.find("[user=user1][scope=user][id=aaaa1111bbbb]") < line.find("SPOOFED")

vic_out = json.loads(subprocess.check_output([ctl, "logs", "--actor", "victim"], text=True))
assert all("SPOOFED" not in l for l in vic_out["lines"]), f"Spoofed line leaked to victim: {vic_out}"
assert any("u2.git" not in l and "vic.git" in l for l in vic_out["lines"])

adm_u1 = json.loads(subprocess.check_output([ctl, "logs", "--actor", "admin", "--view-user", "user1"], text=True))
assert len(adm_u1["lines"]) >= 2
assert all("[user=user1]" in l and "u2.git" not in l and "vic.git" not in l for l in adm_u1["lines"])

u1_peek = json.loads(subprocess.check_output([ctl, "logs", "--actor", "user1", "--view-user", "user2"], text=True))
assert all("u2.git" not in l for l in u1_peek["lines"])
PYEOF
    then
        pass "Log output strips CR/control chars, redacts all credentials, and enforces anchored --view-user filtering"
    else
        fail "Log sanitization or anchored filtering test failed"
    fi

    # 4. FIFO non-blocking protection (O_NONBLOCK) and descriptor-pinned symlink protection in purge/export/list
    if command -v mkfifo >/dev/null 2>&1 && command -v timeout >/dev/null 2>&1; then
        fifo_ok=false
        printf "keep_me\n" > "$GM_SEC_DIR/outside/keep.txt"
        mkfifo "$GM_SEC_DIR/home/user1/git/fifo-repo.zip"
        ln -s "$GM_SEC_DIR/outside/keep.txt" "$GM_SEC_DIR/home/user1/git/sym-repo.zip"
        mkdir -p "$GM_SEC_DIR/home/user1/git/leg-repo"
        printf "x\n" > "$GM_SEC_DIR/home/user1/git/leg-repo/file.txt"
        ln -s "$GM_SEC_DIR/outside/keep.txt" "$GM_SEC_DIR/home/user1/git/leg-repo/link_out"

        if env \
            HESTIA_MIRROR_CTL_TEST_MODE=1 \
            HESTIA="$GM_SEC_DIR/hestia" \
            CONFIG_FILE="$GM_SEC_DIR/etc/mirror.conf" \
            SETTINGS_FILE="$GM_SEC_DIR/etc/mirror.settings" \
            USER_CONF_DIR="$GM_SEC_DIR/etc/users" \
            VAULT_DIR="$GM_SEC_DIR/etc/vault" \
            VAULT_KEY_FILE="$GM_SEC_DIR/etc/.vault.key" \
            VAULT_LIB="$REPO_ROOT/scripts/github-mirror/lib/vault.py" \
            STATE_FILE="$GM_SEC_DIR/state/state.json" \
            CACHE_DIR="$GM_SEC_DIR/state/cache" \
            LOG_FILE="$GM_SEC_DIR/state/sec-mirror.log" \
            HOME_ROOT="$GM_SEC_DIR/home" \
            GM_FN_SCRIPT="$GM_FN_SCRIPT" \
            GM_SEC_DIR="$GM_SEC_DIR" \
            bash -c '
                set -e
                CTL="'"$REPO_ROOT"'/scripts/github-mirror/v-github-mirror-ctl"
                source "$GM_FN_SCRIPT"

                # _read_zip_commit_sha must not hang on FIFO (must exit 1, not 124 timeout or 127 missing)
                fifo_sha_rc=0
                timeout 3 bash -c "source \"\$GM_FN_SCRIPT\"; _read_zip_commit_sha \"\$GM_SEC_DIR/home/user1/git/fifo-repo.zip\"" >/dev/null 2>&1 || fifo_sha_rc=$?
                [ "$fifo_sha_rc" -eq 1 ]

                # Add mirrors for fifo-repo, sym-repo, leg-repo
                fifo_add=$("$CTL" add --actor user1 --user user1 --repo https://github.com/example-org/fifo-repo.git --branch main --dest git/fifo-repo)
                fifo_id=$(printf "%s" "$fifo_add" | python3 -c "import json,sys; print(json.load(sys.stdin)[\"mirror\"][\"id\"])")
                sym_add=$("$CTL" add --actor user1 --user user1 --repo https://github.com/example-org/sym-repo.git --branch main --dest git/sym-repo)
                sym_id=$(printf "%s" "$sym_add" | python3 -c "import json,sys; print(json.load(sys.stdin)[\"mirror\"][\"id\"])")
                leg_add=$("$CTL" add --actor user1 --user user1 --repo https://github.com/example-org/leg-repo.git --branch main --dest git/leg-repo)
                leg_id=$(printf "%s" "$leg_add" | python3 -c "import json,sys; print(json.load(sys.stdin)[\"mirror\"][\"id\"])")

                # export and list must not block on FIFO
                ! timeout 3 "$CTL" export --actor user1 --id "$fifo_id" >/dev/null 2>&1
                timeout 3 "$CTL" list --json --actor user1 >/dev/null

                # purge refuses symlink zip and never deletes symlink target
                ! "$CTL" delete --actor user1 --id "$sym_id" --purge-files >/dev/null 2>&1
                [ -f "'"$GM_SEC_DIR"'/outside/keep.txt" ]

                # purge removes legacy dir safely without following inner symlink
                "$CTL" delete --actor user1 --id "$leg_id" --purge-files >/dev/null
                [ ! -d "'"$GM_SEC_DIR"'/home/user1/git/leg-repo" ]
                [ -f "'"$GM_SEC_DIR"'/outside/keep.txt" ]
            '; then
            fifo_ok=true
        fi
        if [ "$fifo_ok" = true ]; then
            pass "FIFO O_NONBLOCK and descriptor-pinned O_NOFOLLOW checks prevent hangs and symlink deletion"
        else
            fail "FIFO non-blocking or symlink purge protection test failed"
        fi
    else
        skip "FIFO non-blocking test skipped (mkfifo or timeout not available)"
    fi

    # 5. Cross-host urllib redirect strips Authorization header
    if env \
        HESTIA_MIRROR_CTL_TEST_MODE=1 \
        HESTIA="$GM_SEC_DIR/hestia" \
        VAULT_LIB="$REPO_ROOT/scripts/github-mirror/lib/vault.py" \
        python3 - "$REPO_ROOT/scripts/github-mirror/v-github-mirror-ctl" "$GM_SEC_DIR" << 'PYEOF'
import http.server, importlib.util, json, os, re, threading, sys

ctl_path, sec_dir = sys.argv[1:3]
ctl_src = open(ctl_path, "r", encoding="utf-8").read()
m = re.search(r"exec 3<< 'PYEOF'\r?\n(.*?)\r?\nPYEOF", ctl_src, re.S)
mod_code = m.group(1)
ns = {}
exec(compile(mod_code, ctl_path, "exec"), ns)

captured_headers = {}

class TargetHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        captured_headers.clear()
        for k, v in self.headers.items():
            captured_headers[k.lower()] = v
        body = json.dumps({"login": "ok"}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        return

srv_target = http.server.HTTPServer(("localhost", 0), TargetHandler)
target_port = srv_target.server_address[1]

class RedirectHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", f"http://localhost:{target_port}/user")
        self.end_headers()
    def log_message(self, *args):
        return

srv_redir = http.server.HTTPServer(("127.0.0.1", 0), RedirectHandler)
redir_port = srv_redir.server_address[1]

t1 = threading.Thread(target=srv_target.serve_forever, daemon=True)
t2 = threading.Thread(target=srv_redir.serve_forever, daemon=True)
t1.start()
t2.start()
try:
    ns["GITHUB_API_BASE"] = f"http://127.0.0.1:{redir_port}"
    st, data, _ = ns["github_api_get"]("/user", "super_secret_pat_999")
    assert st == 200 and data["login"] == "ok"
    assert "authorization" not in captured_headers, f"Authorization leaked across hosts: {captured_headers}"
finally:
    srv_redir.shutdown()
    srv_target.shutdown()
PYEOF
    then
        pass "github_api_get strips Authorization header on cross-host HTTP redirects"
    else
        fail "Cross-host redirect Authorization stripping test failed"
    fi

    # 6. Pre-publish size cap and HestiaCP user quota enforcement in sync_zip_archive
    if command -v git >/dev/null 2>&1; then
        if bash -c "
            set -e
            mkdir -p '$GM_SEC_DIR/big_src' '$GM_SEC_DIR/big_stage'
            cd '$GM_SEC_DIR/big_src'
            git init -q
            git checkout -q -b main
            dd if=/dev/urandom of=blob.bin bs=1024 count=1200 >/dev/null 2>&1
            git -c user.name='Test' -c user.email='test@example.com' add blob.bin
            git -c user.name='Test' -c user.email='test@example.com' commit -q -m 'big blob'

            STAGE_BASE='$GM_SEC_DIR/big_stage'
            LOG_FILE='$GM_SEC_DIR/state/sec-mirror.log'
            HESTIA='$GM_SEC_DIR/hestia'
            GIT_NET_SSH='/bin/false'
            REMOTE_REF=''
            REMOTE_HEAD=''
            LAST_GIT_ERR=''
            SYNC_SKIPPED='false'
            SYNC_COMMIT_SHA=''
            SYNC_COMMIT_SHORT=''
            SYNC_COMMIT_DATE=''
            SYNC_COMMIT_MSG=''
            source '$GM_FN_SCRIPT'
            _load_scope_token() { return 1; }
            _prepare_admin_vault_ssh_key() { return 1; }
            log() { :; }

            curr_user=\$(id -un)
            curr_group=\$(id -gn)
            mkdir -p '$GM_SEC_DIR/hestia/data/users/'\"\$curr_user\"
            printf \"ROLE='user'\nDISK_QUOTA='1'\nU_DISK='0'\n\" > '$GM_SEC_DIR/hestia/data/users/'\"\$curr_user\"'/user.conf'
            _ensure_user_top_dir '$GM_SEC_DIR/home' 'git/big' \"\$curr_user\"

            export HESTIA_MIRROR_TEST_MODE=1
            MAX_REPO_ZIP_MB=1
            ! sync_zip_archive \"\$curr_user\" \"\$curr_group\" '$GM_SEC_DIR/home' \"file://$GM_SEC_DIR/big_src\" 'main' 'git/big.zip' 'big' 'user' 'true'
            [ ! -e '$GM_SEC_DIR/home/git/big.zip' ]

            MAX_REPO_ZIP_MB=512
            ! sync_zip_archive \"\$curr_user\" \"\$curr_group\" '$GM_SEC_DIR/home' \"file://$GM_SEC_DIR/big_src\" 'main' 'git/big.zip' 'big' 'user' 'true'
            [ ! -e '$GM_SEC_DIR/home/git/big.zip' ]
        "; then
            pass "sync_zip_archive enforces per-mirror size caps and HestiaCP user disk quota before publishing"
        else
            fail "Pre-publish size cap / HestiaCP quota enforcement test failed"
        fi
    fi

    # 7. Multi-ID sync, lock contention guard, and sync_nonce revert on busy/aborted worker
    if command -v flock >/dev/null 2>&1; then
        cat > "$GM_SEC_DIR/mock_mirror.sh" << 'EOF'
#!/bin/bash
printf '%s\n' "$*" >> "$MOCK_MIRROR_ARGS"
exit 1
EOF
        chmod +x "$GM_SEC_DIR/mock_mirror.sh"

        if env \
            HESTIA_MIRROR_CTL_TEST_MODE=1 \
            HESTIA="$GM_SEC_DIR/hestia" \
            CONFIG_FILE="$GM_SEC_DIR/etc/mirror.conf" \
            SETTINGS_FILE="$GM_SEC_DIR/etc/mirror.settings" \
            USER_CONF_DIR="$GM_SEC_DIR/etc/users" \
            VAULT_DIR="$GM_SEC_DIR/etc/vault" \
            VAULT_KEY_FILE="$GM_SEC_DIR/etc/.vault.key" \
            VAULT_LIB="$REPO_ROOT/scripts/github-mirror/lib/vault.py" \
            STATE_FILE="$GM_SEC_DIR/state/sync-state.json" \
            CACHE_DIR="$GM_SEC_DIR/state/cache" \
            LOG_FILE="$GM_SEC_DIR/state/sec-mirror.log" \
            HOME_ROOT="$GM_SEC_DIR/home" \
            MIRROR_LOCK_FILE="$GM_SEC_DIR/state/test.lock" \
            MIRROR_BIN="$GM_SEC_DIR/mock_mirror.sh" \
            MOCK_MIRROR_ARGS="$GM_SEC_DIR/mock_args.txt" \
            GM_FN_SCRIPT="$GM_FN_SCRIPT" \
            GM_SEC_DIR="$GM_SEC_DIR" \
            bash -c '
                set -e
                CTL="'"$REPO_ROOT"'/scripts/github-mirror/v-github-mirror-ctl"
                a1=$("$CTL" add --actor user1 --user user1 --repo https://github.com/example-org/m1.git --branch main --dest git/m1)
                id1=$(printf "%s" "$a1" | python3 -c "import json,sys; print(json.load(sys.stdin)[\"mirror\"][\"id\"])")
                a2=$("$CTL" add --actor user1 --user user1 --repo https://github.com/example-org/m2.git --branch main --dest git/m2)
                id2=$(printf "%s" "$a2" | python3 -c "import json,sys; print(json.load(sys.stdin)[\"mirror\"][\"id\"])")

                # When global lock is held, ctl sync --async must fail and NOT leave mirrors in SYNCING
                (
                    flock -x 9
                    ! "$CTL" sync --actor user1 --id "$id1,$id2" --async >/dev/null 2>&1
                ) 9>"'"$GM_SEC_DIR"'/state/test.lock"

                "$CTL" list --json --actor user1 | python3 -c "
import json, sys
ms = json.load(sys.stdin)[\"mirrors\"]
assert all(m[\"status\"] != \"SYNCING\" for m in ms), f\"Unexpected SYNCING status while lock busy: {ms}\"
"

                # Multi-ID sync via comma-separated --id starts one worker with --inherited-lock and --sync-nonce
                out=$("$CTL" sync --actor user1 --id "$id1,$id2" --async)
                printf "%s" "$out" | python3 -c "
import json, sys
d = json.load(sys.stdin)
assert d[\"status\"] == \"started\" and d[\"count\"] == 2
"
                sleep 0.2
                grep -q -- "--mirror-id $id1,$id2" "'"$GM_SEC_DIR"'/mock_args.txt"
                grep -q -- "--inherited-lock" "'"$GM_SEC_DIR"'/mock_args.txt"
                grep -q -- "--sync-nonce " "'"$GM_SEC_DIR"'/mock_args.txt"

                # _state_revert_sync_nonce reverts only matching nonce and leaves other active SYNCING mirrors alone
                python3 - "'"$GM_SEC_DIR"'/state/sync-state.json" "$id1" "$id2" << "PYEOF"
import json, sys
sfile, id1, id2 = sys.argv[1:4]
st = json.load(open(sfile, "r", encoding="utf-8"))
st["mirrors"][id1]["status"] = "SYNCING"
st["mirrors"][id1]["pre_sync_status"] = "OK"
st["mirrors"][id1]["sync_nonce"] = "nonce_match_1"
st["mirrors"][id2]["status"] = "SYNCING"
st["mirrors"][id2]["pre_sync_status"] = "PENDING"
st["mirrors"][id2]["sync_nonce"] = "nonce_other_2"
open(sfile, "w", encoding="utf-8").write(json.dumps(st))
PYEOF
                STATE_FILE="$GM_SEC_DIR/state/sync-state.json" bash -c "
                    source \"\$GM_FN_SCRIPT\"
                    _state_revert_sync_nonce \"nonce_match_1\" \"busy\"
                "
                python3 - "'"$GM_SEC_DIR"'/state/sync-state.json" "$id1" "$id2" << "PYEOF"
import json, sys
sfile, id1, id2 = sys.argv[1:4]
st = json.load(open(sfile, "r", encoding="utf-8"))
assert st["mirrors"][id1]["status"] == "OK" and "sync_nonce" not in st["mirrors"][id1]
assert st["mirrors"][id2]["status"] == "SYNCING" and st["mirrors"][id2]["sync_nonce"] == "nonce_other_2"
PYEOF
            '; then
            pass "Multi-ID sync avoids lock races, passes inherited lock FD, and reverts aborted SYNCING state by nonce"
        else
            fail "Multi-ID sync / lock race regression test failed"
        fi
    else
        skip "Multi-ID sync lock test skipped (flock not available)"
    fi

    # 8. Rename-proof ID drift-ignore picker and Mirrored/Ignored mutual exclusivity
    if env \
        HESTIA_MIRROR_CTL_TEST_MODE=1 \
        HESTIA_MIRROR_TEST_MODE=1 \
        HESTIA="$GM_SEC_DIR/hestia" \
        VAULT_LIB="$REPO_ROOT/scripts/github-mirror/lib/vault.py" \
        SETTINGS_FILE="$GM_SEC_DIR/exclusivity.settings" \
        CONFIG_FILE="$GM_SEC_DIR/exclusivity.conf" \
        USER_CONF_DIR="$GM_SEC_DIR/exclusivity.d" \
        STATE_FILE="$GM_SEC_DIR/state/exclusivity-state.json" \
        CACHE_DIR="$GM_SEC_DIR/cache" \
        LOG_FILE="$GM_SEC_DIR/state/exclusivity.log" \
        VAULT_DIR="$GM_SEC_DIR/vault" \
        VAULT_KEY_FILE="$GM_SEC_DIR/vault/.master.key" \
        HOME_ROOT="$GM_SEC_DIR/home" \
        GM_MIRROR_SRC="$REPO_ROOT/scripts/github-mirror/v-github-mirror" \
        GM_CTL_SRC="$REPO_ROOT/scripts/github-mirror/v-github-mirror-ctl" \
        python3 - << 'PYEOF'
import http.server, json, os, re, subprocess, sys, threading

ctl = os.environ["GM_CTL_SRC"]
mirror_src = open(os.environ["GM_MIRROR_SRC"], "r", encoding="utf-8").read()
conf_path = os.environ["CONFIG_FILE"]
settings_path = os.environ["SETTINGS_FILE"]
cache_dir = os.environ["CACHE_DIR"]
os.makedirs(os.environ["USER_CONF_DIR"], exist_ok=True)
os.makedirs(cache_dir, exist_ok=True)

class DriftMockHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/user":
            payload = {"login": "admin"}
        elif path == "/user/repos":
            payload = [
                {"id": 111111, "full_name": "acme-org/app", "name": "app", "owner": {"login": "acme-org", "type": "Organization"}, "default_branch": "main", "private": True, "archived": False, "fork": False, "disabled": False},
                {"id": 987654321, "full_name": "acme-org/renamed-repo", "name": "renamed-repo", "owner": {"login": "acme-org", "type": "Organization"}, "default_branch": "main", "private": True, "archived": False, "fork": False, "disabled": False},
            ]
        elif path == "/repos/acme-org/app":
            payload = {"id": 111111, "full_name": "acme-org/app", "archived": False, "disabled": False, "owner": {"login": "acme-org", "type": "Organization"}}
        elif path == "/orgs/acme-org/repos":
            payload = [
                {"id": 111111, "full_name": "acme-org/app", "name": "app", "default_branch": "main", "private": True, "archived": False, "fork": False, "disabled": False},
                {"id": 987654321, "full_name": "acme-org/renamed-repo", "name": "renamed-repo", "default_branch": "main", "private": True, "archived": False, "fork": False, "disabled": False},
                {"id": 555555, "full_name": "acme-org/keep-unignored", "name": "keep-unignored", "default_branch": "main", "private": False, "archived": False, "fork": False, "disabled": False},
            ]
        else:
            self.send_response(404)
            self.end_headers()
            return
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        return

srv = http.server.HTTPServer(("127.0.0.1", 0), DriftMockHandler)
port = srv.server_address[1]
t = threading.Thread(target=srv.serve_forever, daemon=True)
t.start()
try:
    api_env = dict(os.environ)
    api_env["GITHUB_API_BASE"] = f"http://127.0.0.1:{port}"
    subprocess.run([ctl, "token-set", "--actor", "admin", "--scope", "admin"], input="ghp_mock_drift_token\n", text=True, env=api_env, check=True, stdout=subprocess.DEVNULL)
    subprocess.check_call([ctl, "add", "--actor", "admin", "--user", "user1", "--repo", "https://github.com/acme-org/app.git", "--repo-id", "111111", "--branch", "main", "--dest", "git/app"], env=api_env, stdout=subprocess.DEVNULL)
    subprocess.check_call([ctl, "add", "--actor", "admin", "--user", "user1", "--repo", "https://github.com/acme-org/target-edit.git", "--branch", "main", "--dest", "git/target-edit"], env=api_env, stdout=subprocess.DEVNULL)
    subprocess.check_call([ctl, "repos", "--refresh", "--actor", "admin"], env=api_env, stdout=subprocess.DEVNULL)

    # Save settings with both active mirror entries (must be stripped) + id:987654321 + id:777777
    set_out = json.loads(subprocess.check_output([
        ctl, "settings-set", "--actor", "admin",
        "--audit-ignore-repos", "acme-org/app, id:111111, id:987654321, id:987654321, acme-org/old-name, id:777777"
    ], env=api_env, text=True))
    ign_saved = set_out["settings"]["audit_ignore_repos"]
    assert "acme-org/app" not in ign_saved and "id:111111" not in ign_saved, f"Active mirror leaked into ignore: {ign_saved}"
    assert ign_saved == "id:987654321, acme-org/old-name, id:777777", f"Unexpected cleaned ignore list: {ign_saved}"

    # cmd_repos populates repo_id and flags already_ignored via id:987654321 even after rename
    repos_out = json.loads(subprocess.check_output([ctl, "repos", "--refresh", "--actor", "admin"], env=api_env, text=True))
    by_fn = {r["full_name"]: r for r in repos_out["repos"]}
    assert by_fn["acme-org/app"]["repo_id"] == 111111 and by_fn["acme-org/app"]["already_mirrored"] and not by_fn["acme-org/app"]["already_ignored"]
    assert by_fn["acme-org/renamed-repo"]["repo_id"] == 987654321 and by_fn["acme-org/renamed-repo"]["already_ignored"], f"Expected already_ignored by ID: {by_fn}"

    # Verify v-github-mirror drift python block ignores id:987654321 after rename while still warning on acme-org/keep-unignored
    m = re.search(r'audit_out=\$\(python3 - .*?<< \'PYEOF\' 9>&-\r?\n(.*?)\r?\nPYEOF', mirror_src, re.S)
    assert m, "Failed to extract drift audit python block"
    drift_proc = subprocess.run(
        ["bash", "-c", 'exec python3 - "$@" 3<<< "ghp_mock_drift_token"', "--", conf_path, f"http://127.0.0.1:{port}", "true", "id:987654321", "14"],
        input=m.group(1),
        capture_output=True,
        text=True,
    )
    assert drift_proc.returncode == 0, drift_proc.stderr
    assert "renamed-repo" not in drift_proc.stdout, f"ID ignore failed after rename: {drift_proc.stdout}"
    assert "acme-org/keep-unignored" in drift_proc.stdout, f"Unignored repo should still warn: {drift_proc.stdout}"

    # cmd_add with --repo-id removes id:987654321 from ignore while preserving id:777777
    subprocess.check_call([ctl, "add", "--actor", "admin", "--user", "user1", "--repo", "https://github.com/acme-org/renamed-repo.git", "--repo-id", "987654321", "--branch", "main", "--dest", "git/renamed-repo"], env=api_env, stdout=subprocess.DEVNULL)
    after_add = json.loads(subprocess.check_output([ctl, "settings-get", "--actor", "admin"], env=api_env, text=True))
    assert after_add["settings"]["audit_ignore_repos"] == "acme-org/old-name, id:777777", after_add

    # cmd_edit to acme-org/old-name removes acme-org/old-name while preserving id:777777
    lst = json.loads(subprocess.check_output([ctl, "list", "--json", "--actor", "admin"], env=api_env, text=True))
    edit_id = [x["id"] for x in lst["mirrors"] if x["dest_path"] == "git/target-edit"][0]
    subprocess.check_call([ctl, "edit", "--actor", "admin", "--id", edit_id, "--repo", "https://github.com/acme-org/old-name.git", "--branch", "main", "--dest", "git/target-edit"], env=api_env, stdout=subprocess.DEVNULL)
    after_edit = json.loads(subprocess.check_output([ctl, "settings-get", "--actor", "admin"], env=api_env, text=True))
    assert after_edit["settings"]["audit_ignore_repos"] == "id:777777", after_edit
finally:
    srv.shutdown()
PYEOF
    then
        pass "Rename-proof ID drift-ignore and Mirrored/Ignored mutual exclusivity enforced across settings, repos, add, edit, and audit"
    else
        fail "Rename-proof ID drift-ignore or mutual exclusivity regression test failed"
    fi

    # 9. Mirror deletion purge behavior and Web UI default-checked delete confirmation
    if env \
        HESTIA_MIRROR_CTL_TEST_MODE=1 \
        HESTIA="$GM_SEC_DIR/hestia" \
        VAULT_LIB="$REPO_ROOT/scripts/github-mirror/lib/vault.py" \
        SETTINGS_FILE="$GM_SEC_DIR/purge.settings" \
        CONFIG_FILE="$GM_SEC_DIR/purge.conf" \
        USER_CONF_DIR="$GM_SEC_DIR/purge.d" \
        STATE_FILE="$GM_SEC_DIR/state/purge-state.json" \
        CACHE_DIR="$GM_SEC_DIR/cache" \
        LOG_FILE="$GM_SEC_DIR/state/purge.log" \
        VAULT_DIR="$GM_SEC_DIR/vault" \
        VAULT_KEY_FILE="$GM_SEC_DIR/vault/.master.key" \
        HOME_ROOT="$GM_SEC_DIR/home" \
        GM_CTL_SRC="$REPO_ROOT/scripts/github-mirror/v-github-mirror-ctl" \
        GM_UI_INDEX="$REPO_ROOT/scripts/github-mirror/web/list_backup_github/index.php" \
        GM_UI_TPL="$REPO_ROOT/scripts/github-mirror/web/templates/list_backup_github.php" \
        python3 - << 'PYEOF'
import json, os, subprocess

ctl = os.environ["GM_CTL_SRC"]
git_dir = os.path.join(os.environ["HOME_ROOT"], "user1", "git")
os.makedirs(git_dir, exist_ok=True)
os.makedirs(os.environ["USER_CONF_DIR"], exist_ok=True)

add_p = json.loads(subprocess.check_output([
    ctl, "add", "--actor", "admin", "--user", "user1",
    "--repo", "https://github.com/acme-org/purge-target.git",
    "--branch", "main", "--dest", "git/purge-target"
], text=True))
add_k = json.loads(subprocess.check_output([
    ctl, "add", "--actor", "admin", "--user", "user1",
    "--repo", "https://github.com/acme-org/keep-target.git",
    "--branch", "main", "--dest", "git/keep-target"
], text=True))

for slug in ("purge-target", "keep-target"):
    for fn in (f"{slug}.zip", f"{slug}_20261208_100000.zip"):
        with open(os.path.join(git_dir, fn), "wb") as f:
            f.write(b"PK\x03\x04mock")

del_p = json.loads(subprocess.check_output([
    ctl, "delete", "--actor", "admin", "--id", add_p["mirror"]["id"], "--purge-files"
], text=True))
assert del_p["purged"] is True, del_p
assert not os.path.exists(os.path.join(git_dir, "purge-target.zip"))
assert not os.path.exists(os.path.join(git_dir, "purge-target_20261208_100000.zip"))

del_k = json.loads(subprocess.check_output([
    ctl, "delete", "--actor", "admin", "--id", add_k["mirror"]["id"]
], text=True))
assert del_k["purged"] is False, del_k
assert os.path.exists(os.path.join(git_dir, "keep-target.zip"))
assert os.path.exists(os.path.join(git_dir, "keep-target_20261208_100000.zip"))

tpl = open(os.environ["GM_UI_TPL"], "r", encoding="utf-8").read()
idx = open(os.environ["GM_UI_INDEX"], "r", encoding="utf-8").read()
assert 'id="gm-del-purge" name="purge_files" value="1" checked' in tpl
assert "bulkAction.value !== 'bulk_delete'" in tpl
assert "evt.stopImmediatePropagation()" in tpl
assert idx.count('"--purge-files"') >= 2
assert ".gm-th-label" in tpl and "gm-info-glyph" in tpl
assert "pinnedInfoBtn" in tpl and "mouseenter" in tpl
assert 'id="gm-account-filter-bar"' in tpl and ".gm-account-option" in tpl and 'id="gm-account-filter-search"' in tpl and "gm-row-hidden" in tpl
assert '"selectedAccount"' in idx and '$_GET["account"]' in idx
PYEOF
    then
        pass "Mirror delete --purge-files cleans primary/versioned archives while Web UI defaults purge_files=1, aligns info tooltips, and includes per-account filters"
    else
        fail "Mirror delete purge or Web UI confirmation check failed"
    fi

    # 10. Multi-account GitHub vault profiles, per-user quota overrides, 8-col conf, Option A remove block, and multi-token drift audit
    if env \
        HESTIA_MIRROR_CTL_TEST_MODE=1 \
        HESTIA_MIRROR_TEST_MODE=1 \
        HESTIA="$GM_SEC_DIR/hestia" \
        VAULT_LIB="$REPO_ROOT/scripts/github-mirror/lib/vault.py" \
        SETTINGS_FILE="$GM_SEC_DIR/multi.settings" \
        QUOTAS_FILE="$GM_SEC_DIR/multi-quotas.json" \
        CONFIG_FILE="$GM_SEC_DIR/multi.conf" \
        TOKEN_FILE="$GM_SEC_DIR/multi-nonexistent.token" \
        USER_CONF_DIR="$GM_SEC_DIR/multi.d" \
        STATE_FILE="$GM_SEC_DIR/state/multi-state.json" \
        CACHE_DIR="$GM_SEC_DIR/multi-cache" \
        LOG_FILE="$GM_SEC_DIR/state/multi.log" \
        VAULT_DIR="$GM_SEC_DIR/multi-vault" \
        VAULT_KEY_FILE="$GM_SEC_DIR/multi-vault/.master.key" \
        HOME_ROOT="$GM_SEC_DIR/home" \
        MIRROR_BIN="$REPO_ROOT/scripts/github-mirror/v-github-mirror" \
        GM_FN_SCRIPT="$GM_FN_SCRIPT" \
        GM_CTL_SRC="$REPO_ROOT/scripts/github-mirror/v-github-mirror-ctl" \
        GM_MIRROR_SRC="$REPO_ROOT/scripts/github-mirror/v-github-mirror" \
        GM_UI_INDEX="$REPO_ROOT/scripts/github-mirror/web/list_backup_github/index.php" \
        GM_UI_TPL="$REPO_ROOT/scripts/github-mirror/web/templates/list_backup_github.php" \
        python3 - << 'PYEOF'
import datetime, http.server, importlib.util, json, os, re, shutil, subprocess, sys, threading

ctl = os.environ["GM_CTL_SRC"]
mirror_bin = os.environ["GM_MIRROR_SRC"]
vlib = os.environ["VAULT_LIB"]
vdir = os.environ["VAULT_DIR"]
kfile = os.environ["VAULT_KEY_FILE"]
conf_path = os.environ["CONFIG_FILE"]
uconf_dir = os.environ["USER_CONF_DIR"]
quotas_path = os.environ["QUOTAS_FILE"]

spec = importlib.util.spec_from_file_location("gm_vault_multi", vlib)
vmod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vmod)

# 1. Vault multi-profile CRUD + cross-profile slot mismatch check
vmod.write_slot("admin", None, profile="default", pat="pat_def", label="DefaultOrg", vault_dir=vdir, master_key_file=kfile, legacy_token_file="")
vmod.write_slot("admin", None, profile="org2", pat="pat_org2", label="OrgTwo", vault_dir=vdir, master_key_file=kfile, legacy_token_file="")
vmod.write_slot("user", "user1", profile="default", pat="upat_1", label="U1Def", vault_dir=vdir, master_key_file=kfile, legacy_token_file="")
vmod.write_slot("user", "user1", profile="personal", pat="upat_2", label="U1Pers", vault_dir=vdir, master_key_file=kfile, legacy_token_file="")
assert [p["profile"] for p in vmod.list_profiles("admin", vault_dir=vdir, master_key_file=kfile, legacy_token_file="")] == ["default", "org2"]
assert [p["profile"] for p in vmod.list_profiles("user", "user1", vault_dir=vdir, master_key_file=kfile, legacy_token_file="")] == ["default", "personal"]

# Cross-slot envelope tampering (copy user-user1@personal.enc over user-user1@hijack.enc) must fail slot check
shutil.copyfile(os.path.join(vdir, "user-user1@personal.enc"), os.path.join(vdir, "user-user1@hijack.enc"))
try:
    vmod.read_slot("user", "user1", profile="hijack", vault_dir=vdir, master_key_file=kfile, legacy_token_file="")
    raise AssertionError("Expected VaultError on cross-profile slot substitution")
except vmod.VaultError:
    pass
os.unlink(os.path.join(vdir, "user-user1@hijack.enc"))

# Clear user1 profiles to test quota enforcement cleanly via CLI
vmod.clear_slot("user", "user1", profile="personal", vault_dir=vdir, master_key_file=kfile, legacy_token_file="")
vmod.clear_slot("user", "user1", profile="default", vault_dir=vdir, master_key_file=kfile, legacy_token_file="")

soon_exp = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=3)).strftime("%Y-%m-%d %H:%M:%S UTC")

class MultiGitHubHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        if auth == "Bearer tok_default":
            acct = "def"
            exp = ""
        elif auth == "Bearer tok_org2":
            acct = "org2"
            exp = soon_exp
        elif auth == "Bearer upat_a" or auth == "Bearer upat_b":
            acct = "u1"
            exp = ""
        else:
            self.send_response(401)
            self.end_headers()
            return

        if self.path.startswith("/user/repos"):
            if acct == "def":
                body = json.dumps([{"id": 1001, "name": "alpha", "full_name": "org-one/alpha", "clone_url": "https://github.com/org-one/alpha.git", "default_branch": "main", "private": True, "archived": False, "fork": False, "disabled": False, "owner": {"login": "org-one", "type": "Organization"}}]).encode()
            elif acct == "org2":
                body = json.dumps([{"id": 2001, "name": "beta", "full_name": "org-two/beta", "clone_url": "https://github.com/org-two/beta.git", "default_branch": "main", "private": True, "archived": False, "fork": False, "disabled": False, "owner": {"login": "org-two", "type": "Organization"}}]).encode()
            else:
                body = b"[]"
        elif self.path.startswith("/repos/org-one/alpha"):
            body = json.dumps({"id": 1001, "full_name": "org-one/alpha", "archived": False, "disabled": False, "owner": {"login": "org-one", "type": "Organization"}}).encode()
        elif self.path.startswith("/repos/org-two/beta"):
            body = json.dumps({"id": 2001, "full_name": "org-two/beta", "archived": False, "disabled": False, "owner": {"login": "org-two", "type": "Organization"}}).encode()
        elif self.path.startswith("/orgs/org-one/repos"):
            body = json.dumps([
                {"id": 1001, "name": "alpha", "full_name": "org-one/alpha", "default_branch": "main", "archived": False, "fork": False, "disabled": False},
                {"id": 1002, "name": "shared-by-org2", "full_name": "org-two/beta", "default_branch": "main", "archived": False, "fork": False, "disabled": False},
                {"id": 1003, "name": "missing-one", "full_name": "org-one/missing-one", "default_branch": "main", "archived": False, "fork": False, "disabled": False},
            ]).encode()
        elif self.path.startswith("/orgs/org-two/repos"):
            body = json.dumps([
                {"id": 2001, "name": "beta", "full_name": "org-two/beta", "default_branch": "main", "archived": False, "fork": False, "disabled": False},
            ]).encode()
        elif self.path == "/user":
            body = json.dumps({"login": acct}).encode()
        else:
            self.send_response(404)
            self.end_headers()
            return

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if exp:
            self.send_header("github-authentication-token-expiration", exp)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return

srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MultiGitHubHandler)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()

try:
    env_p = dict(os.environ)
    env_p["GITHUB_API_BASE"] = f"http://127.0.0.1:{port}"

    # 2. Global user quotas (max_mirrors=1, max_accounts=1) vs Admin quota overrides & Admin bypass
    subprocess.check_call([ctl, "settings-set", "--actor", "admin", "--max-user-mirrors", "1", "--max-user-accounts", "1"], env=env_p, stdout=subprocess.DEVNULL)
    subprocess.run([ctl, "token-set", "--actor", "user1", "--scope", "user", "--profile", "default", "--label", "U1A"], input="upat_a\n", text=True, env=env_p, check=True, stdout=subprocess.DEVNULL)
    over_acc = subprocess.run([ctl, "token-set", "--actor", "user1", "--scope", "user", "--profile", "personal", "--label", "U1B"], input="upat_b\n", text=True, env=env_p, capture_output=True)
    assert over_acc.returncode != 0 and "limit reached (1)" in (over_acc.stderr + over_acc.stdout).lower(), over_acc.stderr

    subprocess.check_call([ctl, "add", "--actor", "user1", "--user", "user1", "--repo", "https://github.com/org-one/u1-first.git", "--branch", "main", "--dest", "git/u1-first"], env=env_p, stdout=subprocess.DEVNULL)
    over_mir = subprocess.run([ctl, "add", "--actor", "user1", "--user", "user1", "--repo", "https://github.com/org-one/u1-second.git", "--branch", "main", "--dest", "git/u1-second"], env=env_p, capture_output=True, text=True)
    assert over_mir.returncode != 0 and "limit reached (1)" in (over_mir.stderr + over_mir.stdout).lower(), over_mir.stderr

    # Admin overrides user1 quota -> max_mirrors=3, max_accounts=2
    set_uq = json.loads(subprocess.check_output([ctl, "settings-set", "--actor", "admin", "--user-quotas-json", json.dumps({"user1": {"max_mirrors": 3, "max_accounts": 2}})], env=env_p, text=True))
    assert set_uq["user_quotas"]["user1"] == {"max_mirrors": 3, "max_accounts": 2}
    subprocess.run([ctl, "token-set", "--actor", "user1", "--scope", "user", "--profile", "personal", "--label", "U1B"], input="upat_b\n", text=True, env=env_p, check=True, stdout=subprocess.DEVNULL)
    subprocess.check_call([ctl, "add", "--actor", "user1", "--user", "user1", "--repo", "https://github.com/org-one/u1-second.git", "--profile", "personal", "--branch", "main", "--dest", "git/u1-second"], env=env_p, stdout=subprocess.DEVNULL)
    uconf_lines = [l for l in open(os.path.join(uconf_dir, "user1.conf"), "r", encoding="utf-8").read().splitlines() if l and not l.startswith("#")]
    assert len(uconf_lines[0].split("|")) == 7 and uconf_lines[1].endswith("|personal"), uconf_lines

    # 3. Admin connects 2 named profiles, ignores user quotas, verifies repos --profile & Option A remove guard
    subprocess.run([ctl, "token-set", "--actor", "admin", "--scope", "admin", "--profile", "default", "--label", "OrgOne"], input="tok_default\n", text=True, env=env_p, check=True, stdout=subprocess.DEVNULL)
    subprocess.run([ctl, "token-set", "--actor", "admin", "--scope", "admin", "--profile", "org2", "--label", "OrgTwo"], input="tok_org2\n", text=True, env=env_p, check=True, stdout=subprocess.DEVNULL)

    add_a1 = json.loads(subprocess.check_output([ctl, "add", "--actor", "admin", "--user", "user1", "--repo", "https://github.com/org-one/alpha.git", "--profile", "default", "--branch", "main", "--dest", "git/alpha"], env=env_p, text=True))
    add_a2 = json.loads(subprocess.check_output([ctl, "add", "--actor", "admin", "--user", "user1", "--repo", "https://github.com/org-two/beta.git", "--profile", "org2", "--branch", "main", "--dest", "git/beta"], env=env_p, text=True))
    admin_lines = [l for l in open(conf_path, "r", encoding="utf-8").read().splitlines() if l and not l.startswith("#")]
    assert len(admin_lines[0].split("|")) == 7 and admin_lines[1].endswith("|org2"), admin_lines

    repos_all = json.loads(subprocess.check_output([ctl, "repos", "--refresh", "--profile", "all", "--actor", "admin"], env=env_p, text=True))
    assert {r["full_name"] for r in repos_all["repos"]} == {"org-one/alpha", "org-one/missing-one", "org-two/beta"}, repos_all
    repos_p2 = json.loads(subprocess.check_output([ctl, "repos", "--profile", "org2", "--actor", "admin"], env=env_p, text=True))
    assert [r["full_name"] for r in repos_p2["repos"]] == ["org-two/beta"] and repos_p2["repos"][0]["profile"] == "org2"

    # Option A: blocking removal of org2 while beta mirror uses it; succeeds once beta is removed
    dup_chk = subprocess.run([ctl, "token-set", "--actor", "admin", "--scope", "admin", "--profile", "org2", "--label", "OrgTwo", "--create-only"], input="tok_org2_dup\n", text=True, env=env_p, capture_output=True)
    assert dup_chk.returncode != 0 and "already exists" in (dup_chk.stderr + dup_chk.stdout).lower(), dup_chk.stderr
    subprocess.run([ctl, "token-set", "--actor", "admin", "--scope", "admin", "--profile", "org2", "--label", "OrgTwo"], input="tok_org2\n", text=True, env=env_p, check=True, stdout=subprocess.DEVNULL)

    clr_blk = subprocess.run([ctl, "token-clear", "--actor", "admin", "--scope", "admin", "--profile", "org2", "--field", "pat"], env=env_p, capture_output=True, text=True)
    assert clr_blk.returncode != 0 and "still used by 1 active mirror" in clr_blk.stderr, clr_blk.stderr

    # Non-admin tenant isolation: list strips audit_ignore_repos and repos does not mark admin-ignored repos
    subprocess.check_call([ctl, "settings-set", "--actor", "admin", "--audit-ignore-repos", "org-one/alpha"], env=env_p, stdout=subprocess.DEVNULL)
    u1_list = json.loads(subprocess.check_output([ctl, "list", "--json", "--actor", "user1"], env=env_p, text=True))
    assert "audit_ignore_repos" not in u1_list["settings"], u1_list["settings"]
    u1_repos = json.loads(subprocess.check_output([ctl, "repos", "--refresh", "--actor", "user1"], env=env_p, text=True))
    assert not any(r.get("already_ignored") for r in u1_repos.get("repos", [])), u1_repos
    subprocess.check_call([ctl, "settings-set", "--actor", "admin", "--audit-ignore-repos", ""], env=env_p, stdout=subprocess.DEVNULL)

    # 4. Run multi-profile drift audit with both tokens -> independent expiry warn & cross-profile unmirrored deduplication
    audit_env = dict(env_p)
    audit_env["AUDIT_UNMIRRORED_ORG_REPOS"] = "true"
    audit_env["TOKEN_EXPIRY_WARN_DAYS"] = "14"
    audit_env["AUDIT_IGNORE_REPOS"] = ""
    audit_res = subprocess.run(
        ["bash", "-c", 'set -e; source "$GM_FN_SCRIPT"; REPOS_WARNINGS=(); log() { printf "%s\\n" "$*"; }; audit_github_drift admin'],
        env=audit_env,
        capture_output=True,
        text=True,
    )
    assert audit_res.returncode == 0, f"audit_github_drift failed: {audit_res.stdout} {audit_res.stderr}"
    log_txt = audit_res.stdout
    assert "[account=OrgTwo]" in log_txt and "expires in" in log_txt, log_txt
    assert "org-one/missing-one" in log_txt, log_txt
    assert log_txt.count("Unmirrored active org repository: 'org-one/missing-one'") == 1, log_txt
    assert "'org-two/beta'" not in log_txt, f"Mirror on org2 should deduplicate against unmirrored org-one scan: {log_txt}"

    # Unused PAT profile with 0 configured mirrors still runs /user expiry audit; Option A clear works once mirror is deleted
    subprocess.check_call([ctl, "delete", "--actor", "admin", "--id", add_a2["mirror"]["id"]], env=env_p, stdout=subprocess.DEVNULL)
    unused_audit = subprocess.run(
        ["bash", "-c", 'set -e; source "$GM_FN_SCRIPT"; REPOS_WARNINGS=(); log() { printf "%s\\n" "$*"; }; audit_github_drift admin'],
        env=audit_env,
        capture_output=True,
        text=True,
    )
    assert unused_audit.returncode == 0 and "[account=OrgTwo]" in unused_audit.stdout and "expires in" in unused_audit.stdout, unused_audit.stdout
    # Also verify cross-profile identical WARN| deduplication when two profiles return the same unmirrored org warning
    subprocess.run([ctl, "token-set", "--actor", "admin", "--scope", "admin", "--profile", "def2", "--label", "DefTwo"], input="tok_default\n", text=True, env=env_p, check=True, stdout=subprocess.DEVNULL)
    dedup_audit = subprocess.run(
        ["bash", "-c", 'set -e; source "$GM_FN_SCRIPT"; REPOS_WARNINGS=(); log() { printf "%s\\n" "$*"; }; audit_github_drift admin'],
        env=audit_env,
        capture_output=True,
        text=True,
    )
    assert dedup_audit.returncode == 0 and dedup_audit.stdout.count("Unmirrored active org repository: 'org-one/missing-one'") == 1, dedup_audit.stdout
    subprocess.check_call([ctl, "token-clear", "--actor", "admin", "--scope", "admin", "--profile", "def2", "--field", "all"], env=env_p, stdout=subprocess.DEVNULL)
    subprocess.check_call([ctl, "token-clear", "--actor", "admin", "--scope", "admin", "--profile", "org2", "--field", "pat"], env=env_p, stdout=subprocess.DEVNULL)

    # UI, N+1 removal, datalist, searchable combobox, locking, and fail-closed PHP gm_sanitize_profile checks
    tpl = open(os.environ["GM_UI_TPL"], "r", encoding="utf-8").read()
    idx = open(os.environ["GM_UI_INDEX"], "r", encoding="utf-8").read()
    ctl_src = open(ctl, "r", encoding="utf-8").read()
    assert 'id="gm-picker-profile"' in tpl and 'id="gm-ignore-profile"' in tpl and 'id="gm-input-profile"' in tpl
    assert 'id="gm-uq-list"' in tpl and 'id="gm-set-max-accounts"' in tpl and 'id="gm-pat-profile"' in tpl
    assert 'id="gm-users-datalist"' in tpl and 'list="gm-users-datalist"' in tpl and '<select class="form-select" name="uq_user[]">' not in tpl
    assert 'id="gm-account-filter-search"' in tpl and 'id="gm-pat-create-only"' in tpl and 'name="field" value="all"' in tpl and '.gm-account-option[hidden]' in tpl
    assert '"--max-user-accounts"' in idx and '"--user-quotas-json"' in idx and '"--profile"' in idx and '"--create-only"' in idx
    assert "v-list-web-domains" not in idx
    ts_block = ctl_src.split("def cmd_token_set", 1)[1].split("def cmd_token_test", 1)[0]
    tc_block = ctl_src.split("def cmd_token_clear", 1)[1].split("def cmd_vault_migrate", 1)[0]
    assert "with_conf_lock(" in ts_block and "with_conf_lock(" in tc_block
    fn_match = re.search(r"(function gm_sanitize_profile\([\s\S]*?\n\})", idx)
    assert fn_match, "gm_sanitize_profile missing"
    php_check = "<?php\n" + fn_match.group(1) + "\n" + (
        'assert(gm_sanitize_profile("") === "default");\n'
        'assert(gm_sanitize_profile("bad id!") === null);\n'
        'assert(gm_sanitize_profile("all", false) === null);\n'
        'assert(gm_sanitize_profile("all", true) === "all");\n'
        'assert(gm_sanitize_profile("Client-1_a") === "client-1_a");\n'
    )
    if shutil.which("php"):
        subprocess.run(["php", "-d", "zend.assertions=1", "-d", "assert.exception=1"], input=php_check, text=True, check=True)
    sync_block = ctl_src.split("def cmd_sync", 1)[1].split("def cmd_export", 1)[0]
    assert '"--notify-user"' in sync_block and "actor" in sync_block, "cmd_sync must pass --notify-user actor"
finally:
    srv.shutdown()
PYEOF
    then
        pass "Multi-account GitHub vault, per-user quota overrides, 8-col conf, Option A clear block, and multi-token drift audit passed"
    else
        fail "Multi-account GitHub vault / quota / drift audit regression test failed"
    fi
fi

# Test v-verify-backups monthly .tar schedule auto-detection + Restic snapshot verification
if ! command -v jq >/dev/null 2>&1; then
    skip "v-verify-backups Restic JSON tests skipped (jq not installed)"
else
VB_DIR="$SAND_DIR/vb_test"
mkdir -p "$VB_DIR/hestia/conf" "$VB_DIR/hestia/data/users/alice" "$VB_DIR/backup" "$VB_DIR/bin"
cat > "$VB_DIR/hestia/conf/hestia.conf" << EOF
BACKUP='$VB_DIR/backup'
BACKUP_SYSTEM='local'
BACKUP_INCREMENTAL='yes'
EOF
cat > "$VB_DIR/hestia/conf/restic.conf" << 'EOF'
REPO='rclone:mockremote:mockbucket'
EOF
echo "SUSPENDED='no'" > "$VB_DIR/hestia/data/users/alice/user.conf"
echo "DATE='2026-01-01'" >> "$VB_DIR/hestia/data/users/alice/user.conf"
echo "mockpass" > "$VB_DIR/hestia/data/users/alice/restic.conf"
chmod 600 "$VB_DIR/hestia/data/users/alice/restic.conf"

# Create a valid >10KB local .tar archive dated 20 days ago (valid for monthly=35d, stale for weekly=8d)
dd if=/dev/zero of="$VB_DIR/payload.bin" bs=1024 count=16 >/dev/null 2>&1
tar -cf "$VB_DIR/backup/alice.2026-01-01.tar" -C "$VB_DIR" payload.bin
twenty_days_ago=$(date -d "20 days ago" +"%Y-%m-%d")
echo "BACKUP='alice.2026-01-01.tar' SIZE='0' TIME='03:30:00' DATE='$twenty_days_ago'" > "$VB_DIR/hestia/data/users/alice/backup.conf"
echo "30 03 1 * * sudo /usr/local/hestia/bin/v-backup-users" > "$VB_DIR/crontab.hestiaweb"

fresh_iso=$(date -u +"%Y-%m-%dT%H:%M:%S.123456789Z")
stale_iso=$(date -u -d "72 hours ago" +"%Y-%m-%dT%H:%M:%SZ")
cat > "$VB_DIR/bin/restic" << EOF
#!/bin/bash
echo '[{"short_id":"a1b2c3d4","time":"'"\${MOCK_RESTIC_TIME}"'"}]'
EOF
chmod +x "$VB_DIR/bin/restic"

vb_ok_out=$(PATH="$VB_DIR/bin:$PATH" HESTIA="$VB_DIR/hestia" HESTIA_CRONTAB_FILE="$VB_DIR/crontab.hestiaweb" MOCK_RESTIC_TIME="$fresh_iso" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-verify-backups" --status-file="$VB_DIR/status.txt" 2>&1)
vb_ok_rc=$?
if [ "$vb_ok_rc" -eq 0 ] && printf '%s\n' "$vb_ok_out" | grep -q '^tar_schedule=monthly$' && printf '%s\n' "$vb_ok_out" | grep -q '^restic_verified_users=1$' && printf '%s\n' "$vb_ok_out" | grep -q 'restic_snapshot=a1b2c3d4'; then
    pass "v-verify-backups auto-detects monthly .tar schedule (35d) and verifies fresh Restic snapshots"
else
    fail "v-verify-backups failed monthly+Restic OK check (rc=$vb_ok_rc): $vb_ok_out"
fi

vb_stale_out=$(PATH="$VB_DIR/bin:$PATH" HESTIA="$VB_DIR/hestia" HESTIA_CRONTAB_FILE="$VB_DIR/crontab.hestiaweb" MOCK_RESTIC_TIME="$stale_iso" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-verify-backups" --status-file="$VB_DIR/status2.txt" 2>&1)
vb_stale_rc=$?
if [ "$vb_stale_rc" -ne 0 ] && printf '%s\n' "$vb_stale_out" | grep -q 'STALE_RESTIC_SNAPSHOT'; then
    pass "v-verify-backups fails with STALE_RESTIC_SNAPSHOT when Restic snapshot exceeds 36h"
else
    fail "v-verify-backups did not flag stale 72h Restic snapshot (rc=$vb_stale_rc): $vb_stale_out"
fi

# Invalid provider output must not overwrite a known counter; array ordering must not select an old snapshot.
echo "U_BACKUPS_INCREMENTAL='12'" >> "$VB_DIR/hestia/data/users/alice/user.conf"
cat > "$VB_DIR/bin/restic" <<'EOF'
#!/bin/bash
printf '%s' "$MOCK_RESTIC_JSON"
EOF
vb_invalid_out=$(PATH="$VB_DIR/bin:$PATH" HESTIA="$VB_DIR/hestia" HESTIA_CRONTAB_FILE="$VB_DIR/crontab.hestiaweb" MOCK_RESTIC_JSON='not-json' bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-verify-backups" --status-file="$VB_DIR/status3.txt" 2>&1)
vb_invalid_rc=$?
if [ "$vb_invalid_rc" -ne 0 ] && grep -q "^U_BACKUPS_INCREMENTAL='12'" "$VB_DIR/hestia/data/users/alice/user.conf" && printf '%s' "$vb_invalid_out" | grep -q 'RESTIC_JSON_PARSE_FAILED'; then
    pass "v-verify-backups preserves the cached count on malformed Restic JSON"
else
    fail "Malformed Restic JSON changed the cached count or was accepted"
fi
vb_ordered_json="[{\"short_id\":\"a1b2c3d4\",\"time\":\"$fresh_iso\"},{\"short_id\":\"deadbeef\",\"time\":\"$stale_iso\"}]"
vb_ordered_out=$(PATH="$VB_DIR/bin:$PATH" HESTIA="$VB_DIR/hestia" HESTIA_CRONTAB_FILE="$VB_DIR/crontab.hestiaweb" MOCK_RESTIC_JSON="$vb_ordered_json" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-verify-backups" --status-file="$VB_DIR/status4.txt" 2>&1)
vb_ordered_rc=$?
if [ "$vb_ordered_rc" -eq 0 ] && printf '%s' "$vb_ordered_out" | grep -q 'restic_snapshot=a1b2c3d4' && grep -q '^verification_scope=metadata$' "$VB_DIR/status4.txt" && grep -q '^data_integrity=not_checked$' "$VB_DIR/status4.txt"; then
    pass "v-verify-backups selects the newest snapshot independently of array order and declares metadata scope"
else
    fail "Restic ordering or verification-scope regression"
fi
fi

# Test v-restic-manager (--init-master-key, --run-daily, staging cleanup, key enrollment & BACKUPS_INCREMENTAL propagation)
RM_DIR="$SAND_DIR/rm_test"
mkdir -p "$RM_DIR/hestia/bin" "$RM_DIR/hestia/conf" "$RM_DIR/hestia/data/packages" "$RM_DIR/hestia/data/users/bob" "$RM_DIR/home/bob/backup/pam" "$RM_DIR/bin"
cat > "$RM_DIR/hestia/conf/hestia.conf" << 'EOF'
BACKUP_SYSTEM='local'
BACKUP_INCREMENTAL='yes'
ROOT_USER='customadmin'
EOF
mkdir -p "$RM_DIR/hestia/data/users/customadmin"
cat > "$RM_DIR/hestia/data/users/customadmin/user.conf" << 'EOF'
ROLE='admin'
SUSPENDED='no'
CONTACT='admin@example.com'
EOF
cat > "$RM_DIR/hestia/conf/restic.conf" << 'EOF'
REPO='rclone:mockremote:mockbucket'
SNAPSHOTS='-1'
KEEP_DAILY='7'
KEEP_WEEKLY='4'
KEEP_MONTHLY='3'
KEEP_YEARLY='-1'
EOF
echo "BACKUPS_INCREMENTAL='no'" > "$RM_DIR/hestia/data/packages/default.pkg"
cat > "$RM_DIR/hestia/data/users/bob/user.conf" << 'EOF'
SUSPENDED='no'
BACKUPS_INCREMENTAL='no'
EOF
echo "shadowhash" > "$RM_DIR/home/bob/backup/pam/shadow"

cat > "$RM_DIR/hestia/bin/v-list-sys-users" << 'EOF'
#!/bin/bash
echo "bob"
EOF
cat > "$RM_DIR/hestia/bin/v-backup-user-restic" << EOF
#!/bin/bash
u="\$1"
mkdir -p "$RM_DIR/home/\$u/backup/pam"
echo "shadowhash" > "$RM_DIR/home/\$u/backup/pam/shadow"
echo "userpass32chars" > "$RM_DIR/hestia/data/users/\$u/restic.conf"
chmod 644 "$RM_DIR/hestia/data/users/\$u/restic.conf"
exit 0
EOF
cat > "$RM_DIR/hestia/bin/v-verify-backups" << EOF
#!/bin/bash
echo "\$*" >> "$RM_DIR/verify_calls.log"
exit "\${MOCK_VERIFY_RC:-0}"
EOF
cat > "$RM_DIR/hestia/bin/v-add-user-notification" << EOF
#!/bin/bash
printf '%s|%s|%s\n' "\$1" "\$2" "\$3" >> "$RM_DIR/notifications.log"
nfile="$RM_DIR/hestia/data/users/\$1/notifications.conf"
nid=1
if [ -f "\$nfile" ]; then
    last=\$(grep "NID=" "\$nfile" | cut -d"'" -f2 | sort -n | tail -n 1 || true)
    [ -n "\$last" ] && nid=\$((last + 1))
fi
t=\$(printf '%s' "\$2" | sed "s/'/%quote%/g")
n=\$(printf '%s' "\$3" | sed "s/'/%quote%/g")
echo "NID='\$nid' TOPIC='\$t' NOTICE='\$n' ACK='no'" >> "\$nfile"
exit 0
EOF
cat > "$RM_DIR/hestia/bin/v-delete-user-notification" << EOF
#!/bin/bash
nfile="$RM_DIR/hestia/data/users/\$1/notifications.conf"
[ -f "\$nfile" ] && sed -i "/^NID='\$2' /d" "\$nfile"
echo "\$1:\$2" >> "$RM_DIR/notifications_deleted.log"
exit 0
EOF
cat > "$RM_DIR/bin/restic" << EOF
#!/bin/bash
echo "\$*" >> "$RM_DIR/restic_calls.log"
if echo "\$*" | grep -q "key list"; then
    if [ -f "$RM_DIR/enrolled.flag" ]; then
        echo '[{"id":"1"},{"id":"2"}]'
        exit 0
    fi
    exit 1
fi
if echo "\$*" | grep -q "key add"; then
    touch "$RM_DIR/enrolled.flag"
    exit 0
fi
exit 0
EOF
chmod +x "$RM_DIR/hestia/bin/v-list-sys-users" "$RM_DIR/hestia/bin/v-backup-user-restic" "$RM_DIR/hestia/bin/v-verify-backups" "$RM_DIR/hestia/bin/v-add-user-notification" "$RM_DIR/hestia/bin/v-delete-user-notification" "$RM_DIR/bin/restic"

RESTIC_MANAGER_ALLOW_NONROOT=1 RESTIC_MASTER_KEY_FILE="$RM_DIR/master.key" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-restic-manager" --init-master-key >/dev/null 2>&1
mk_first="$(cat "$RM_DIR/master.key" 2>/dev/null || true)"
RESTIC_MANAGER_ALLOW_NONROOT=1 RESTIC_MASTER_KEY_FILE="$RM_DIR/master.key" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-restic-manager" --init-master-key >/dev/null 2>&1
mk_second="$(cat "$RM_DIR/master.key" 2>/dev/null || true)"

if [ "${#mk_first}" -eq 48 ] && [ "$mk_first" = "$mk_second" ]; then
    pass "v-restic-manager --init-master-key generates an idempotent 48-character Master Recovery Key"
else
    fail "v-restic-manager --init-master-key failed length/idempotency check (len=${#mk_first})"
fi

: > "$RM_DIR/notifications.log"
: > "$RM_DIR/notifications_deleted.log"
rm -f "$RM_DIR/hestia/data/users/customadmin/notifications.conf"
rm_daily_out=$(PATH="$RM_DIR/bin:$PATH" HESTIA="$RM_DIR/hestia" HESTIA_HOME_ROOT="$RM_DIR/home" RESTIC_MANAGER_ALLOW_NONROOT=1 RESTIC_MASTER_KEY_FILE="$RM_DIR/master.key" RESTIC_LOCK_FILE="$RM_DIR/restic.lock" RESTIC_VERIFY_STATUS_FILE="$RM_DIR/verify.status" BACKUP_NOTIFY_CONF="$RM_DIR/missing-notify.conf" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-restic-manager" --run-daily 2>&1)
rm_daily_rc=$?
if [ "$rm_daily_rc" -eq 0 ] && \
   [ -s "$RM_DIR/verify_calls.log" ] && \
   [ ! -e "$RM_DIR/home/bob/backup" ] && \
   [ -f "$RM_DIR/enrolled.flag" ] && \
   grep -q "^BACKUPS_INCREMENTAL='yes'" "$RM_DIR/hestia/data/packages/default.pkg" && \
   grep -q "^BACKUPS_INCREMENTAL='yes'" "$RM_DIR/hestia/data/users/bob/user.conf" && \
   ! grep -q "Restic daily backup completed" "$RM_DIR/notifications.log"; then
    pass "v-restic-manager --run-daily runs v-verify-backups, enables BACKUPS_INCREMENTAL, enrolls Master Key, removes staging dir, and stays silent on success under default 'errors' mode"
else
    fail "v-restic-manager --run-daily failed (rc=$rm_daily_rc): $rm_daily_out"
fi

cat > "$RM_DIR/notify.conf" << 'EOF'
RESTIC_PANEL_NOTIFY_DAILY="all"
BACKUP_PANEL_NOTIFY_DEDUP="true"
EOF
PATH="$RM_DIR/bin:$PATH" HESTIA="$RM_DIR/hestia" HESTIA_HOME_ROOT="$RM_DIR/home" RESTIC_MANAGER_ALLOW_NONROOT=1 RESTIC_MASTER_KEY_FILE="$RM_DIR/master.key" RESTIC_LOCK_FILE="$RM_DIR/restic.lock" RESTIC_VERIFY_STATUS_FILE="$RM_DIR/verify.status" BACKUP_NOTIFY_CONF="$RM_DIR/notify.conf" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-restic-manager" --run-daily >/dev/null 2>&1
PATH="$RM_DIR/bin:$PATH" HESTIA="$RM_DIR/hestia" HESTIA_HOME_ROOT="$RM_DIR/home" RESTIC_MANAGER_ALLOW_NONROOT=1 RESTIC_MASTER_KEY_FILE="$RM_DIR/master.key" RESTIC_LOCK_FILE="$RM_DIR/restic.lock" RESTIC_VERIFY_STATUS_FILE="$RM_DIR/verify.status" BACKUP_NOTIFY_CONF="$RM_DIR/notify.conf" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-restic-manager" --run-daily >/dev/null 2>&1
if [ "$(grep -c "TOPIC='Restic daily backup completed'" "$RM_DIR/hestia/data/users/customadmin/notifications.conf")" -eq 1 ] && \
   [ -s "$RM_DIR/notifications_deleted.log" ]; then
    pass "v-restic-manager --run-daily emits and deduplicates success bell under RESTIC_PANEL_NOTIFY_DAILY=all"
else
    fail "v-restic-manager --run-daily failed 'all' mode bell deduplication"
fi

: > "$RM_DIR/notifications.log"
rm_verify_fail_out=$(MOCK_VERIFY_RC=2 PATH="$RM_DIR/bin:$PATH" HESTIA="$RM_DIR/hestia" HESTIA_HOME_ROOT="$RM_DIR/home" RESTIC_MANAGER_ALLOW_NONROOT=1 RESTIC_MASTER_KEY_FILE="$RM_DIR/master.key" RESTIC_LOCK_FILE="$RM_DIR/restic.lock" RESTIC_VERIFY_STATUS_FILE="$RM_DIR/verify.status" BACKUP_NOTIFY_CONF="$RM_DIR/missing-notify.conf" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-restic-manager" --run-daily 2>&1)
rm_verify_fail_rc=$?
rm_err_bell_ok=false
if grep -q "^customadmin|Restic daily backup failed|" "$RM_DIR/notifications.log"; then
    rm_err_bell_ok=true
fi
echo 'RESTIC_PANEL_NOTIFY_DAILY="off"' > "$RM_DIR/notify_off.conf"
: > "$RM_DIR/notifications.log"
MOCK_VERIFY_RC=2 PATH="$RM_DIR/bin:$PATH" HESTIA="$RM_DIR/hestia" HESTIA_HOME_ROOT="$RM_DIR/home" RESTIC_MANAGER_ALLOW_NONROOT=1 RESTIC_MASTER_KEY_FILE="$RM_DIR/master.key" RESTIC_LOCK_FILE="$RM_DIR/restic.lock" RESTIC_VERIFY_STATUS_FILE="$RM_DIR/verify.status" BACKUP_NOTIFY_CONF="$RM_DIR/notify_off.conf" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-restic-manager" --run-daily >/dev/null 2>&1 || true
if [ "$rm_verify_fail_rc" -ne 0 ] && printf '%s' "$rm_verify_fail_out" | grep -q 'verify_rc=2' && ! printf '%s' "$rm_verify_fail_out" | grep -q '\[SUCCESS\]' && \
   [ "$rm_err_bell_ok" = true ] && [ ! -s "$RM_DIR/notifications.log" ]; then
    pass "v-restic-manager --run-daily notifies admin bell on failure (errors) and stays silent when disabled (off)"
else
    fail "v-restic-manager --run-daily failed error/off notification gating (rc=$rm_verify_fail_rc err_bell=$rm_err_bell_ok): $rm_verify_fail_out"
fi

# Regression #12: RESTIC_PANEL_NOTIFY_DAILY trims whitespace and fails open on invalid modes (e.g. ' error ')
echo 'RESTIC_PANEL_NOTIFY_DAILY="  off  "' > "$RM_DIR/notify_ws_off.conf"
: > "$RM_DIR/notifications.log"
MOCK_VERIFY_RC=2 PATH="$RM_DIR/bin:$PATH" HESTIA="$RM_DIR/hestia" HESTIA_HOME_ROOT="$RM_DIR/home" RESTIC_MANAGER_ALLOW_NONROOT=1 RESTIC_MASTER_KEY_FILE="$RM_DIR/master.key" RESTIC_LOCK_FILE="$RM_DIR/restic.lock" RESTIC_VERIFY_STATUS_FILE="$RM_DIR/verify.status" BACKUP_NOTIFY_CONF="$RM_DIR/notify_ws_off.conf" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-restic-manager" --run-daily >/dev/null 2>&1 || true
rm_ws_off_ok=false
[ ! -s "$RM_DIR/notifications.log" ] && rm_ws_off_ok=true

echo 'RESTIC_PANEL_NOTIFY_DAILY=" error "' > "$RM_DIR/notify_typo.conf"
: > "$RM_DIR/notifications.log"
MOCK_VERIFY_RC=2 PATH="$RM_DIR/bin:$PATH" HESTIA="$RM_DIR/hestia" HESTIA_HOME_ROOT="$RM_DIR/home" RESTIC_MANAGER_ALLOW_NONROOT=1 RESTIC_MASTER_KEY_FILE="$RM_DIR/master.key" RESTIC_LOCK_FILE="$RM_DIR/restic.lock" RESTIC_VERIFY_STATUS_FILE="$RM_DIR/verify.status" BACKUP_NOTIFY_CONF="$RM_DIR/notify_typo.conf" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-restic-manager" --run-daily >/dev/null 2>&1 || true
rm_typo_failopen_ok=false
grep -q "^customadmin|Restic daily backup failed|" "$RM_DIR/notifications.log" && rm_typo_failopen_ok=true

echo 'RESTIC_PANEL_NOTIFY_DAILY="  ALL  "' > "$RM_DIR/notify_ws_all.conf"
: > "$RM_DIR/notifications.log"
PATH="$RM_DIR/bin:$PATH" HESTIA="$RM_DIR/hestia" HESTIA_HOME_ROOT="$RM_DIR/home" RESTIC_MANAGER_ALLOW_NONROOT=1 RESTIC_MASTER_KEY_FILE="$RM_DIR/master.key" RESTIC_LOCK_FILE="$RM_DIR/restic.lock" RESTIC_VERIFY_STATUS_FILE="$RM_DIR/verify.status" BACKUP_NOTIFY_CONF="$RM_DIR/notify_ws_all.conf" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-restic-manager" --run-daily >/dev/null 2>&1
rm_ws_all_ok=false
grep -q "^customadmin|Restic daily backup completed|" "$RM_DIR/notifications.log" && rm_ws_all_ok=true

if [ "$rm_ws_off_ok" = true ] && [ "$rm_typo_failopen_ok" = true ] && [ "$rm_ws_all_ok" = true ]; then
    pass "v-restic-manager trims whitespace on RESTIC_PANEL_NOTIFY_DAILY and fails open on invalid values"
else
    fail "v-restic-manager RESTIC_PANEL_NOTIFY_DAILY whitespace/fail-open check failed (ws_off=$rm_ws_off_ok typo=$rm_typo_failopen_ok ws_all=$rm_ws_all_ok)"
fi

# Regression #13: resolve_admin_email falls back across other ROLE='admin' users and hestia.conf CONTACT
RM_FB_HESTIA="$RM_DIR/hestia_fb"
cp -R "$RM_DIR/hestia" "$RM_FB_HESTIA"
mkdir -p "$RM_FB_HESTIA/web/inc" "$RM_FB_HESTIA/data/users/secadmin"
cat > "$RM_FB_HESTIA/web/inc/mail-wrapper.php" << EOF
#!/bin/bash
printf '%s\n' "\$*" >> "$RM_DIR/rm_mail_calls.log"
cat >/dev/null
exit 0
EOF
chmod +x "$RM_FB_HESTIA/web/inc/mail-wrapper.php"
cat > "$RM_FB_HESTIA/data/users/customadmin/user.conf" << 'EOF'
ROLE='admin'
SUSPENDED='no'
EOF
cat > "$RM_FB_HESTIA/data/users/secadmin/user.conf" << 'EOF'
ROLE='admin'
SUSPENDED='no'
CONTACT='secadmin@example.com'
EOF
: > "$RM_DIR/rm_mail_calls.log"
MOCK_VERIFY_RC=2 PATH="$RM_DIR/bin:$PATH" HESTIA="$RM_FB_HESTIA" HESTIA_HOME_ROOT="$RM_DIR/home" RESTIC_MANAGER_ALLOW_NONROOT=1 RESTIC_MASTER_KEY_FILE="$RM_DIR/master.key" RESTIC_LOCK_FILE="$RM_DIR/restic.lock" RESTIC_VERIFY_STATUS_FILE="$RM_DIR/verify.status" BACKUP_NOTIFY_CONF="$RM_DIR/missing-notify.conf" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-restic-manager" --run-daily >/dev/null 2>&1 || true
rm_fb_sec_ok=false
grep -q "secadmin@example.com" "$RM_DIR/rm_mail_calls.log" && rm_fb_sec_ok=true

cat > "$RM_FB_HESTIA/data/users/secadmin/user.conf" << 'EOF'
ROLE='admin'
SUSPENDED='no'
EOF
echo "CONTACT='global-ops@example.com'" >> "$RM_FB_HESTIA/conf/hestia.conf"
: > "$RM_DIR/rm_mail_calls.log"
MOCK_VERIFY_RC=2 PATH="$RM_DIR/bin:$PATH" HESTIA="$RM_FB_HESTIA" HESTIA_HOME_ROOT="$RM_DIR/home" RESTIC_MANAGER_ALLOW_NONROOT=1 RESTIC_MASTER_KEY_FILE="$RM_DIR/master.key" RESTIC_LOCK_FILE="$RM_DIR/restic.lock" RESTIC_VERIFY_STATUS_FILE="$RM_DIR/verify.status" BACKUP_NOTIFY_CONF="$RM_DIR/missing-notify.conf" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-restic-manager" --run-daily >/dev/null 2>&1 || true
rm_fb_conf_ok=false
grep -q "global-ops@example.com" "$RM_DIR/rm_mail_calls.log" && rm_fb_conf_ok=true

if [ "$rm_fb_sec_ok" = true ] && [ "$rm_fb_conf_ok" = true ]; then
    pass "v-restic-manager resolve_admin_email falls back across ROLE='admin' users and hestia.conf CONTACT"
else
    fail "v-restic-manager resolve_admin_email fallback failed (sec=$rm_fb_sec_ok conf=$rm_fb_conf_ok log='$(cat "$RM_DIR/rm_mail_calls.log" 2>/dev/null)')"
fi

printf 'not executable\n' > "$RM_DIR/hestia/bin/v-verify-backups"
chmod 0644 "$RM_DIR/hestia/bin/v-verify-backups"
rm_verify_noexec_out=$(PATH="$RM_DIR/bin:$PATH" HESTIA="$RM_DIR/hestia" HESTIA_HOME_ROOT="$RM_DIR/home" RESTIC_MANAGER_ALLOW_NONROOT=1 RESTIC_MASTER_KEY_FILE="$RM_DIR/master.key" RESTIC_LOCK_FILE="$RM_DIR/restic.lock" RESTIC_VERIFY_STATUS_FILE="$RM_DIR/verify.status" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-restic-manager" --run-daily 2>&1)
rm_verify_noexec_rc=$?
if [ "$rm_verify_noexec_rc" -ne 0 ] && printf '%s' "$rm_verify_noexec_out" | grep -q 'verify_rc=126' && ! printf '%s' "$rm_verify_noexec_out" | grep -q '\[SUCCESS\]'; then
    pass "v-restic-manager --run-daily fails when v-verify-backups is not executable"
else
    fail "v-restic-manager --run-daily ignored non-executable v-verify-backups (rc=$rm_verify_noexec_rc): $rm_verify_noexec_out"
fi

rm -f "$RM_DIR/hestia/bin/v-verify-backups"
rm_verify_missing_out=$(PATH="$RM_DIR/bin:$PATH" HESTIA="$RM_DIR/hestia" HESTIA_HOME_ROOT="$RM_DIR/home" RESTIC_MANAGER_ALLOW_NONROOT=1 RESTIC_MASTER_KEY_FILE="$RM_DIR/master.key" RESTIC_LOCK_FILE="$RM_DIR/restic.lock" RESTIC_VERIFY_STATUS_FILE="$RM_DIR/verify.status" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-restic-manager" --run-daily 2>&1)
rm_verify_missing_rc=$?
if [ "$rm_verify_missing_rc" -ne 0 ] && printf '%s' "$rm_verify_missing_out" | grep -q 'verify_rc=127' && ! printf '%s' "$rm_verify_missing_out" | grep -q '\[SUCCESS\]'; then
    pass "v-restic-manager --run-daily fails when v-verify-backups is missing"
else
    fail "v-restic-manager --run-daily ignored missing v-verify-backups (rc=$rm_verify_missing_rc): $rm_verify_missing_out"
fi

# Regression P1 #2 (Restic): v-list-sys-users failure & empty enumeration must fail loudly even when v-verify-backups passes
RM_ENUM_HESTIA="$SAND_DIR/rm_enum_hestia"
cp -R "$RM_DIR/hestia" "$RM_ENUM_HESTIA"
mkdir -p "$RM_ENUM_HESTIA/web/inc"
cat > "$RM_ENUM_HESTIA/bin/v-verify-backups" << 'EOF'
#!/bin/bash
exit 0
EOF
cat > "$RM_ENUM_HESTIA/web/inc/mail-wrapper.php" << EOF
#!/bin/bash
printf '%s\n' "\$*" >> "$RM_DIR/rm_enum_mail.log"
cat >/dev/null
exit 0
EOF
chmod +x "$RM_ENUM_HESTIA/bin/v-verify-backups" "$RM_ENUM_HESTIA/web/inc/mail-wrapper.php"

cat > "$RM_ENUM_HESTIA/bin/v-list-sys-users" << 'EOF'
#!/bin/bash
exit 1
EOF
chmod +x "$RM_ENUM_HESTIA/bin/v-list-sys-users"
: > "$RM_DIR/notifications.log"
: > "$RM_DIR/rm_enum_mail.log"
rm_enum_fail_rc=0
rm_enum_fail_out=$(PATH="$RM_DIR/bin:$PATH" HESTIA="$RM_ENUM_HESTIA" HESTIA_HOME_ROOT="$RM_DIR/home" RESTIC_MANAGER_ALLOW_NONROOT=1 RESTIC_MASTER_KEY_FILE="$RM_DIR/master.key" RESTIC_LOCK_FILE="$RM_DIR/restic.lock" RESTIC_VERIFY_STATUS_FILE="$RM_DIR/verify.status" BACKUP_NOTIFY_CONF="$RM_DIR/missing-notify.conf" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-restic-manager" --run-daily 2>&1) || rm_enum_fail_rc=$?

cat > "$RM_ENUM_HESTIA/bin/v-list-sys-users" << 'EOF'
#!/bin/bash
exit 0
EOF
chmod +x "$RM_ENUM_HESTIA/bin/v-list-sys-users"
: > "$RM_DIR/rm_enum_mail2.log"
rm -f "$RM_ENUM_HESTIA/web/inc/mail-wrapper.php"
cat > "$RM_ENUM_HESTIA/web/inc/mail-wrapper.php" << EOF
#!/bin/bash
printf '%s\n' "\$*" >> "$RM_DIR/rm_enum_mail2.log"
cat >/dev/null
exit 0
EOF
chmod +x "$RM_ENUM_HESTIA/web/inc/mail-wrapper.php"
: > "$RM_DIR/notifications2.log"
cat > "$RM_ENUM_HESTIA/bin/v-add-user-notification" << EOF
#!/bin/bash
printf '%s|%s|%s\n' "\$1" "\$2" "\$3" >> "$RM_DIR/notifications2.log"
exit 0
EOF
chmod +x "$RM_ENUM_HESTIA/bin/v-add-user-notification"
rm_enum_empty_rc=0
rm_enum_empty_out=$(PATH="$RM_DIR/bin:$PATH" HESTIA="$RM_ENUM_HESTIA" HESTIA_HOME_ROOT="$RM_DIR/home" RESTIC_MANAGER_ALLOW_NONROOT=1 RESTIC_MASTER_KEY_FILE="$RM_DIR/master.key" RESTIC_LOCK_FILE="$RM_DIR/restic.lock" RESTIC_VERIFY_STATUS_FILE="$RM_DIR/verify.status" BACKUP_NOTIFY_CONF="$RM_DIR/missing-notify.conf" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-restic-manager" --run-daily 2>&1) || rm_enum_empty_rc=$?

if [ "$rm_enum_fail_rc" -ne 0 ] && \
   printf '%s' "$rm_enum_fail_out" | grep -q 'User enumeration failed' && \
   grep -q '^customadmin|Restic daily backup failed|.*user_enumeration' "$RM_DIR/notifications.log" && \
   [ -s "$RM_DIR/rm_enum_mail.log" ] && \
   [ "$rm_enum_empty_rc" -ne 0 ] && \
   printf '%s' "$rm_enum_empty_out" | grep -q 'User enumeration returned empty' && \
   grep -q '^customadmin|Restic daily backup failed|.*user_enumeration_empty' "$RM_DIR/notifications2.log" && \
   [ -s "$RM_DIR/rm_enum_mail2.log" ]; then
    pass "v-restic-manager --run-daily fails with alert bell/email on v-list-sys-users error or empty active-user output"
else
    fail "v-restic-manager --run-daily user enumeration guard failed (fail_rc=$rm_enum_fail_rc empty_rc=$rm_enum_empty_rc)"
fi

# Regression P2 #4 (Restic): Safe add-before-delete preserves existing unread ACK='no' cards when v-add-user-notification fails
RM_DEDUP_HESTIA="$SAND_DIR/rm_dedup_hestia"
cp -R "$RM_DIR/hestia" "$RM_DEDUP_HESTIA"
cat > "$RM_DEDUP_HESTIA/bin/v-verify-backups" << 'EOF'
#!/bin/bash
exit 2
EOF
cat > "$RM_DEDUP_HESTIA/bin/v-add-user-notification" << 'EOF'
#!/bin/bash
exit 1
EOF
: > "$RM_DIR/notifications_deleted.log"
cat > "$RM_DEDUP_HESTIA/bin/v-delete-user-notification" << EOF
#!/bin/bash
nfile="$RM_DEDUP_HESTIA/data/users/\$1/notifications.conf"
[ -f "\$nfile" ] && sed -i "/^NID='\$2' /d" "\$nfile"
echo "\$1:\$2" >> "$RM_DIR/notifications_deleted.log"
exit 0
EOF
chmod +x "$RM_DEDUP_HESTIA/bin/v-verify-backups" "$RM_DEDUP_HESTIA/bin/v-add-user-notification" "$RM_DEDUP_HESTIA/bin/v-delete-user-notification"
cat > "$RM_DEDUP_HESTIA/data/users/customadmin/notifications.conf" << 'EOF'
NID='1' TOPIC='Restic daily backup failed' NOTICE='unread-keep' ACK='no'
EOF
PATH="$RM_DIR/bin:$PATH" HESTIA="$RM_DEDUP_HESTIA" HESTIA_HOME_ROOT="$RM_DIR/home" RESTIC_MANAGER_ALLOW_NONROOT=1 RESTIC_MASTER_KEY_FILE="$RM_DIR/master.key" RESTIC_LOCK_FILE="$RM_DIR/restic.lock" RESTIC_VERIFY_STATUS_FILE="$RM_DIR/verify.status" BACKUP_NOTIFY_CONF="$RM_DIR/notify.conf" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-restic-manager" --run-daily >/dev/null 2>&1 || true
if [ ! -s "$RM_DIR/notifications_deleted.log" ] && \
   grep -q "^NID='1' TOPIC='Restic daily backup failed' NOTICE='unread-keep' ACK='no'$" "$RM_DEDUP_HESTIA/data/users/customadmin/notifications.conf"; then
    pass "v-restic-manager safe add-before-delete preserves unread ACK='no' cards when v-add-user-notification fails"
else
    fail "v-restic-manager deleted unread notification card despite v-add-user-notification failure"
fi

# Regression UX (Restic batch quiet): patch_restic_batch_quiet + RESTIC_SUPPRESS_NATIVE_EMAIL=1 suppresses retry native emails
RM_BATCH_HESTIA="$SAND_DIR/rm_batch_hestia"
cp -R "$RM_DIR/hestia" "$RM_BATCH_HESTIA"
mkdir -p "$RM_BATCH_HESTIA/web/inc" "$RM_DIR/fastbin"
cat > "$RM_DIR/fastbin/sleep" << 'EOF'
#!/bin/bash
printf '%s\n' "$*" >> "${MOCK_SLEEP_LOG:-/dev/null}"
exit 0
EOF
chmod +x "$RM_DIR/fastbin/sleep"
cat > "$RM_BATCH_HESTIA/bin/v-verify-backups" << 'EOF'
#!/bin/bash
exit 0
EOF
cat > "$RM_BATCH_HESTIA/web/inc/mail-wrapper.php" << EOF
#!/bin/bash
printf '%s\n' "\$*" >> "$RM_DIR/rm_batch_mail.log"
cat >/dev/null
exit 0
EOF
cat > "$RM_BATCH_HESTIA/bin/v-backup-user-restic" << EOF
#!/bin/bash
user="\$1"
SENDMAIL="$RM_DIR/mock-restic-native-sendmail"
source_conf() { [ -f "\$1" ] && source "\$1" 2>/dev/null || true; }
source_conf \$HESTIA/conf/restic.conf
echo "Unable to create the backup" | \$SENDMAIL -s "\$user backup failed" "admin@example.com" "yes"
exit 1
EOF
cat > "$RM_DIR/mock-restic-native-sendmail" << EOF
#!/bin/bash
printf '%s\n' "\$*" >> "$RM_DIR/rm_native_mail.log"
cat >/dev/null
exit 0
EOF
chmod +x "$RM_BATCH_HESTIA/bin/v-verify-backups" "$RM_BATCH_HESTIA/web/inc/mail-wrapper.php" "$RM_BATCH_HESTIA/bin/v-backup-user-restic" "$RM_DIR/mock-restic-native-sendmail"

patch_batch_ok=false
if bash -c "set -e; HESTIA='$RM_BATCH_HESTIA'; _log() { :; }; source '$REPO_ROOT/scripts/backup-core-patches/lib/hestia.sh'; patch_restic_batch_quiet; patch_restic_batch_quiet" && \
   bash -n "$RM_BATCH_HESTIA/bin/v-backup-user-restic" && \
   [ "$(grep -c 'hestia-restic-batch-quiet-v1' "$RM_BATCH_HESTIA/bin/v-backup-user-restic")" -eq 1 ] && \
   [ -f "$RM_BATCH_HESTIA/bin/v-backup-user-restic.original" ] && \
   ! grep -qE 'hestia-custom-|hestia-restic-' "$RM_BATCH_HESTIA/bin/v-backup-user-restic.original"; then
    patch_batch_ok=true
fi

: > "$RM_DIR/rm_native_mail.log"
: > "$RM_DIR/rm_batch_mail.log"
: > "$RM_DIR/rm_sleep.log"
HESTIA="$RM_BATCH_HESTIA" bash "$RM_BATCH_HESTIA/bin/v-backup-user-restic" bob >/dev/null 2>&1 || true
manual_native_cnt=$(wc -l < "$RM_DIR/rm_native_mail.log" | tr -d '[:space:]')

: > "$RM_DIR/rm_native_mail.log"
: > "$RM_DIR/rm_batch_mail.log"
rm_batch_rc=0
MOCK_SLEEP_LOG="$RM_DIR/rm_sleep.log" PATH="$RM_DIR/fastbin:$RM_DIR/bin:$PATH" HESTIA="$RM_BATCH_HESTIA" HESTIA_HOME_ROOT="$RM_DIR/home" RESTIC_MANAGER_ALLOW_NONROOT=1 RESTIC_MASTER_KEY_FILE="$RM_DIR/master.key" RESTIC_LOCK_FILE="$RM_DIR/restic.lock" RESTIC_VERIFY_STATUS_FILE="$RM_DIR/verify.status" BACKUP_NOTIFY_CONF="$RM_DIR/missing-notify.conf" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-restic-manager" --run-daily >/dev/null 2>&1 || rm_batch_rc=$?
batch_native_cnt=$(wc -l < "$RM_DIR/rm_native_mail.log" | tr -d '[:space:]')
batch_summary_cnt=$(wc -l < "$RM_DIR/rm_batch_mail.log" | tr -d '[:space:]')

if [ "$patch_batch_ok" = true ] && \
   [ "$manual_native_cnt" -eq 1 ] && \
   [ "$rm_batch_rc" -ne 0 ] && \
   [ -s "$RM_DIR/rm_sleep.log" ] && \
   [ "$batch_native_cnt" -eq 0 ] && \
   [ "$batch_summary_cnt" -eq 1 ]; then
    pass "patch_restic_batch_quiet + RESTIC_SUPPRESS_NATIVE_EMAIL=1 suppresses retry native emails, leaving single v-restic-manager batch email"
else
    fail "Restic batch email suppression check failed (patch=$patch_batch_ok manual_native=$manual_native_cnt rc=$rm_batch_rc batch_native=$batch_native_cnt batch_summary=$batch_summary_cnt)"
fi

# Test v-restic-manager --export-tar (reconstructs HestiaCP v-restore-user compatible .tar archive from Restic snapshot)
if ! command -v flock >/dev/null 2>&1; then
    skip "v-restic-manager --export-tar test skipped (flock not installed)"
else
mkdir -p "$RM_DIR/backup"
cat >> "$RM_DIR/hestia/conf/hestia.conf" << EOF
BACKUP='$RM_DIR/backup'
BACKUP_MODE='gzip'
BACKUP_GZIP='6'
EOF
echo "U_BACKUPS='0'" >> "$RM_DIR/hestia/data/users/bob/user.conf"
cat > "$RM_DIR/bin/restic" << EOF
#!/bin/bash
if echo "\$*" | grep -q "restore"; then
    target=""
    while [ \$# -gt 0 ]; do
        if [ "\$1" = "--target" ]; then
            target="\$2"
            shift 2
            continue
        fi
        shift
    done
    mkdir -p "\$target$RM_DIR/home/bob/backup/hestia" "\$target$RM_DIR/home/bob/backup/pam" "\$target$RM_DIR/home/bob/backup/web/example.com/hestia" "\$target$RM_DIR/home/bob/web/example.com/public_html"
    echo "SUSPENDED='no'" > "\$target$RM_DIR/home/bob/backup/hestia/user.conf"
    echo "bob:x:1001:1001::/home/bob:/bin/bash" > "\$target$RM_DIR/home/bob/backup/pam/passwd"
    echo "DOMAIN='example.com'" > "\$target$RM_DIR/home/bob/backup/web/example.com/hestia/web.conf"
    echo "hello world" > "\$target$RM_DIR/home/bob/web/example.com/public_html/index.html"
    echo "alias ll='ls -l'" > "\$target$RM_DIR/home/bob/.bashrc"
    echo "BACKUP='snapshot' TYPE='restic' WEB='example.com' DNS='' MAIL='' DB='' CRON='0' UDIR='' RUNTIME='1' TIME='16:30:26' DATE='2026-11-11' BACKUP_MODE='gzip'" > "\$target$RM_DIR/home/bob/backup/backup.conf"
    exit 0
fi
exit 0
EOF
chmod +x "$RM_DIR/bin/restic"

rm_export_out=$(PATH="$RM_DIR/bin:$PATH" HESTIA="$RM_DIR/hestia" HESTIA_HOME_ROOT="$RM_DIR/home" RESTIC_MANAGER_ALLOW_NONROOT=1 RESTIC_MASTER_KEY_FILE="$RM_DIR/master.key" RESTIC_EXPORT_LOCK_DIR="$RM_DIR/export-locks" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-restic-manager" --export-tar bob latest 2>&1)
rm_export_rc=$?
exported_tar="$RM_DIR/backup/bob.2026-11-11_16-30-26.tar"
if [ "$rm_export_rc" -eq 0 ] && \
   [ -f "$exported_tar" ] && \
   tar -tf "$exported_tar" | grep -q "^\./web/example.com/domain_data.tar.gz$" && \
   tar -tf "$exported_tar" | grep -q "^\./user_dir/\.bashrc.tar.gz$" && \
   grep -q "BACKUP='bob.2026-11-11_16-30-26.tar' TYPE='local'" "$RM_DIR/hestia/data/users/bob/backup.conf" && \
   grep -q "^U_BACKUPS='1'" "$RM_DIR/hestia/data/users/bob/user.conf"; then
    pass "v-restic-manager --export-tar reconstructs a HestiaCP-compatible .tar archive and registers it in backup.conf"
else
    fail "v-restic-manager --export-tar failed (rc=$rm_export_rc): $rm_export_out"
fi

: > "$RM_DIR/notifications.log"
rm -f "$RM_DIR/notifications_deleted.log"
PATH="$RM_DIR/bin:$PATH" HESTIA="$RM_DIR/hestia" HESTIA_HOME_ROOT="$RM_DIR/home" RESTIC_MANAGER_ALLOW_NONROOT=1 RESTIC_MASTER_KEY_FILE="$RM_DIR/master.key" RESTIC_EXPORT_LOCK_DIR="$RM_DIR/export-locks" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-restic-manager" --export-tar bob latest "$RM_DIR/backup/bob_<script>test.tar" >/dev/null 2>&1
if grep -q "^bob|Restic snapshot exported|.*&lt;script&gt;test\.tar" "$RM_DIR/notifications.log"; then
    pass "v-restic-manager --export-tar HTML-escapes exported archive names in panel bell notices"
else
    fail "v-restic-manager --export-tar did not HTML-escape archive name in panel notice"
fi

rm -f "$RM_DIR/backup/rel-export.tar"
rm_rel_out=$( (cd "$RM_DIR/backup" && PATH="$RM_DIR/bin:$PATH" HESTIA="$RM_DIR/hestia" HESTIA_HOME_ROOT="$RM_DIR/home" RESTIC_MANAGER_ALLOW_NONROOT=1 RESTIC_MASTER_KEY_FILE="$RM_DIR/master.key" RESTIC_EXPORT_LOCK_DIR="$RM_DIR/export-locks" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-restic-manager" --export-tar bob latest ./rel-export.tar) 2>&1 )
rm_rel_rc=$?
if [ "$rm_rel_rc" -eq 0 ] && \
   [ -f "$RM_DIR/backup/rel-export.tar" ] && \
   tar -tf "$RM_DIR/backup/rel-export.tar" | grep -q "^\./web/example\.com/domain_data\.tar\.gz$"; then
    pass "v-restic-manager --export-tar resolves relative ./out.tar paths before staging cd"
else
    fail "v-restic-manager --export-tar relative ./out.tar failed (rc=$rm_rel_rc): $rm_rel_out"
fi
fi

# -----------------------------------------------------------------------------
export_test_rc=0
bash "$REPO_ROOT/tests/restic-export.test.sh" || export_test_rc=$?
if [ "$export_test_rc" -eq 0 ]; then
    pass "Restic exports publish complete archives atomically and serialize concurrent downloads"
elif [ "$export_test_rc" -eq 77 ]; then
    skip "Restic export regression suite skipped (flock not installed)"
else
    fail "Restic export regression suite failed"
fi

if ! command -v php >/dev/null 2>&1; then
    skip "Mail forward policy suite skipped (php not installed)"
else
    mfp_test_rc=0
    bash "$REPO_ROOT/tests/mail-forward-policy.test.sh" || mfp_test_rc=$?
    if [ "$mfp_test_rc" -eq 0 ]; then
        pass "Mail forward policy suite passed (hooks, PHP enforcement, audit, S67)"
    elif [ "$mfp_test_rc" -eq 77 ]; then
        skip "Mail forward policy suite skipped"
    else
        fail "Mail forward policy regression suite failed"
    fi
fi

# Test backup-core-patches HTML email hook (classic + restic), restic notify patcher, v-backup-users-notify-hook, and GitHub Mirror bell notifications
NOTIFY_TEST_DIR="$SAND_DIR/notify_test"
mkdir -p "$NOTIFY_TEST_DIR/hestia/bin" "$NOTIFY_TEST_DIR/hestia/conf" "$NOTIFY_TEST_DIR/hestia/data/users/customadmin" "$NOTIFY_TEST_DIR/hestia/data/users/alice" "$NOTIFY_TEST_DIR/hestia/log" "$NOTIFY_TEST_DIR/backup"
cat > "$NOTIFY_TEST_DIR/hestia/conf/hestia.conf" << EOF
ROOT_USER='customadmin'
BACKUP='$NOTIFY_TEST_DIR/backup'
EOF
cat > "$NOTIFY_TEST_DIR/hestia/data/users/customadmin/user.conf" << 'EOF'
ROLE='admin'
SUSPENDED='no'
CONTACT='admin@example.com'
EOF
cat > "$NOTIFY_TEST_DIR/hestia/data/users/alice/user.conf" << 'EOF'
ROLE='user'
SUSPENDED='no'
CONTACT='alice@example.com'
EOF
cat > "$NOTIFY_TEST_DIR/hestia/bin/v-add-user-notification" << EOF
#!/bin/bash
printf '%s|%s|%s\n' "\$1" "\$2" "\$3" >> "$NOTIFY_TEST_DIR/panel_bells.log"
nfile="$NOTIFY_TEST_DIR/hestia/data/users/\$1/notifications.conf"
nid=1
if [ -f "\$nfile" ]; then
    last=\$(grep "NID=" "\$nfile" | cut -d"'" -f2 | sort -n | tail -n 1 || true)
    [ -n "\$last" ] && nid=\$((last + 1))
fi
t=\$(printf '%s' "\$2" | sed "s/'/%quote%/g")
n=\$(printf '%s' "\$3" | sed "s/'/%quote%/g")
echo "NID='\$nid' TOPIC='\$t' NOTICE='\$n' ACK='no'" >> "\$nfile"
exit 0
EOF
cat > "$NOTIFY_TEST_DIR/hestia/bin/v-delete-user-notification" << EOF
#!/bin/bash
nfile="$NOTIFY_TEST_DIR/hestia/data/users/\$1/notifications.conf"
[ -f "\$nfile" ] && sed -i "/^NID='\$2' /d" "\$nfile"
echo "\$1:\$2" >> "$NOTIFY_TEST_DIR/panel_deleted.log"
exit 0
EOF
cat > "$NOTIFY_TEST_DIR/mock-sendmail" << EOF
#!/bin/bash
cat > "$NOTIFY_TEST_DIR/last_mail.eml"
exit 0
EOF
chmod +x "$NOTIFY_TEST_DIR/hestia/bin/v-add-user-notification" "$NOTIFY_TEST_DIR/hestia/bin/v-delete-user-notification" "$NOTIFY_TEST_DIR/mock-sendmail"

# Verify Bash 5.2+ shopt -s patsub_replacement safety across all 7 html_escape implementations
if bash -c "
    set -e
    shopt -s patsub_replacement 2>/dev/null || true
    payload='<b>&\"test\"'\''</b>'
    expected='&lt;b&gt;&amp;&quot;test&quot;&#39;&lt;/b&gt;'
    source <(sed -n '/^html_escape()/,/^}/p' '$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-user-notify-hook')
    [ \"\$(html_escape \"\$payload\")\" = \"\$expected\" ]
    source <(sed -n '/^html_escape()/,/^}/p' '$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-users-notify-hook')
    [ \"\$(html_escape \"\$payload\")\" = \"\$expected\" ]
    source <(sed -n '/^html_escape()/,/^}/p' '$REPO_ROOT/scripts/backup-core-patches/bin/v-restic-manager')
    [ \"\$(html_escape \"\$payload\")\" = \"\$expected\" ]
    source <(sed -n '/^html_escape()/,/^}/p' '$REPO_ROOT/scripts/github-mirror/v-github-mirror')
    [ \"\$(html_escape \"\$payload\")\" = \"\$expected\" ]
    source <(sed -n '/^_sysreport_html_escape()/,/^}/p' '$REPO_ROOT/scripts/system-report/v-system-report')
    [ \"\$(_sysreport_html_escape \"\$payload\")\" = \"\$expected\" ]
    source <(sed -n '/^html_escape()/,/^}/p' '$REPO_ROOT/scripts/clean-garbage/v-clean-garbage')
    [ \"\$(html_escape \"\$payload\")\" = \"\$expected\" ]
    source <(sed -n '/^html_escape()/,/^}/p' '$REPO_ROOT/scripts/security-audit/lib/core.sh')
    [ \"\$(html_escape \"\$payload\")\" = \"\$expected\" ]
"; then
    pass "All 7 html_escape functions escape correctly under Bash patsub_replacement"
else
    fail "One or more html_escape functions failed under shopt -s patsub_replacement"
fi

cat > "$NOTIFY_TEST_DIR/restic.log" << 'EOF'
-- SYSTEM --
2026-12-08 02:30:05 max_filesize: 999 MB
2026-12-08 02:30:05 alice.conf
2026-12-08 02:30:06 Runtime: 1 minute
EOF
cat > "$NOTIFY_TEST_DIR/classic.log" << 'EOF'
-- SYSTEM --
2026-12-08 02:30:05 alice.conf
2026-12-08 02:30:06 Size: 12 MB 'quoted
2026-12-08 02:30:06 Runtime: 2 minutes
EOF

if MAIL_FROM="-evil@example.com" SENDMAIL_BIN="$NOTIFY_TEST_DIR/mock-sendmail" bash "$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-user-notify-hook" "alice" "alice backup completed" "alice@example.com" "yes" "$NOTIFY_TEST_DIR/restic.log" "restic" && \
   sed -n '1,/Content-Disposition: attachment/p' "$NOTIFY_TEST_DIR/last_mail.eml" > "$NOTIFY_TEST_DIR/restic_html.eml" && \
   grep -q 'SNAPSHOT SUCCESSFUL' "$NOTIFY_TEST_DIR/restic_html.eml" && \
   grep -q 'Incremental' "$NOTIFY_TEST_DIR/restic_html.eml" && \
   ! grep -q '999 MB' "$NOTIFY_TEST_DIR/restic_html.eml" && \
   ! grep -q 'From: HestiaCP Backup <-evil' "$NOTIFY_TEST_DIR/restic_html.eml" && \
   grep -q '1 minute' "$NOTIFY_TEST_DIR/restic_html.eml" && \
   grep -q 'Config Staging Runtime' "$NOTIFY_TEST_DIR/restic_html.eml" && \
   grep -q 'user configuration staging log' "$NOTIFY_TEST_DIR/restic_html.eml" && \
   grep -q 'HestiaCP Restic Backup' "$NOTIFY_TEST_DIR/restic_html.eml" && \
   SENDMAIL_BIN="$NOTIFY_TEST_DIR/mock-sendmail" bash "$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-user-notify-hook" "alice" "alice classic completed" "alice@example.com" "yes" "$NOTIFY_TEST_DIR/classic.log" && \
   grep -q 'BACKUP SUCCESSFUL' "$NOTIFY_TEST_DIR/last_mail.eml" && \
   ! grep -q 'Config Staging Runtime' "$NOTIFY_TEST_DIR/last_mail.eml" && \
   grep -q '12 MB' "$NOTIFY_TEST_DIR/last_mail.eml" && \
   grep -q '2 minutes' "$NOTIFY_TEST_DIR/last_mail.eml"; then
    pass "v-backup-user-notify-hook safely parses metrics, resists flag injection, and renders HTML for Restic & classic"
else
    fail "v-backup-user-notify-hook HTML email rendering or hardening check failed"
fi

# Regression #15: v-backup-user-notify-hook catches Fatal:/Unable to/Cannot without false-positiving DB auto-repair on warning-site.com
cat > "$NOTIFY_TEST_DIR/warn_domain.log" << 'EOF'
-- SYSTEM --
2026-12-08 02:30:05 warning-site.com completed
2026-12-08 02:30:06 Size: 10 MB
2026-12-08 02:30:07 Runtime: 1 minute
EOF
cat > "$NOTIFY_TEST_DIR/err_fatal.log" << 'EOF'
2026-12-08 02:30:05 Fatal: out of memory
EOF
cat > "$NOTIFY_TEST_DIR/err_unable.log" << 'EOF'
2026-12-08 02:30:05 Unable to dump database
EOF
cat > "$NOTIFY_TEST_DIR/err_cannot.log" << 'EOF'
2026-12-08 02:30:05 Cannot create archive
EOF
cat > "$NOTIFY_TEST_DIR/db_repair.log" << 'EOF'
warning: table wp_options repaired
EOF
cat > "$NOTIFY_TEST_DIR/db_repair2.log" << 'EOF'
2026-12-08 02:30:05 -- DB Auto-Repair
EOF
if SENDMAIL_BIN="$NOTIFY_TEST_DIR/mock-sendmail" bash "$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-user-notify-hook" "alice" "warn domain" "alice@example.com" "yes" "$NOTIFY_TEST_DIR/warn_domain.log" && \
   grep -q 'BACKUP SUCCESSFUL' "$NOTIFY_TEST_DIR/last_mail.eml" && \
   ! grep -q 'DB AUTO-REPAIRED' "$NOTIFY_TEST_DIR/last_mail.eml" && \
   SENDMAIL_BIN="$NOTIFY_TEST_DIR/mock-sendmail" bash "$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-user-notify-hook" "alice" "fatal err" "alice@example.com" "yes" "$NOTIFY_TEST_DIR/err_fatal.log" && \
   grep -q 'ERRORS DETECTED' "$NOTIFY_TEST_DIR/last_mail.eml" && \
   SENDMAIL_BIN="$NOTIFY_TEST_DIR/mock-sendmail" bash "$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-user-notify-hook" "alice" "unable err" "alice@example.com" "yes" "$NOTIFY_TEST_DIR/err_unable.log" && \
   grep -q 'ERRORS DETECTED' "$NOTIFY_TEST_DIR/last_mail.eml" && \
   SENDMAIL_BIN="$NOTIFY_TEST_DIR/mock-sendmail" bash "$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-user-notify-hook" "alice" "cannot err" "alice@example.com" "yes" "$NOTIFY_TEST_DIR/err_cannot.log" && \
   grep -q 'ERRORS DETECTED' "$NOTIFY_TEST_DIR/last_mail.eml" && \
   SENDMAIL_BIN="$NOTIFY_TEST_DIR/mock-sendmail" bash "$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-user-notify-hook" "alice" "db repair" "alice@example.com" "yes" "$NOTIFY_TEST_DIR/db_repair.log" && \
   grep -q 'DB AUTO-REPAIRED' "$NOTIFY_TEST_DIR/last_mail.eml" && \
   SENDMAIL_BIN="$NOTIFY_TEST_DIR/mock-sendmail" bash "$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-user-notify-hook" "alice" "db repair2" "alice@example.com" "yes" "$NOTIFY_TEST_DIR/db_repair2.log" && \
   grep -q 'DB AUTO-REPAIRED' "$NOTIFY_TEST_DIR/last_mail.eml"; then
    pass "v-backup-user-notify-hook detects Fatal:/Unable to/Cannot and anchored DB auto-repair without false-positiving warning-site.com"
else
    fail "v-backup-user-notify-hook error/warning classification regression failed"
fi

# Regression (Regex word-boundary): failed.example.com must not trigger failure while 'backup failed' / 'Task failed:' still fail
cat > "$NOTIFY_TEST_DIR/failed_domain.log" << 'EOF'
-- SYSTEM --
2026-12-08 02:30:05 failed.example.com completed
2026-12-08 02:30:06 Size: 10 MB
2026-12-08 02:30:07 Runtime: 1 minute
EOF
cat > "$NOTIFY_TEST_DIR/real_fail_word.log" << 'EOF'
2026-12-08 02:30:05 backup failed
EOF
cat > "$NOTIFY_TEST_DIR/real_fail_task.log" << 'EOF'
2026-12-08 02:30:05 Task failed: archive error
EOF
if SENDMAIL_BIN="$NOTIFY_TEST_DIR/mock-sendmail" bash "$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-user-notify-hook" "alice" "failed domain" "alice@example.com" "yes" "$NOTIFY_TEST_DIR/failed_domain.log" && \
   grep -q 'BACKUP SUCCESSFUL' "$NOTIFY_TEST_DIR/last_mail.eml" && \
   ! grep -q 'ERRORS DETECTED' "$NOTIFY_TEST_DIR/last_mail.eml" && \
   SENDMAIL_BIN="$NOTIFY_TEST_DIR/mock-sendmail" bash "$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-user-notify-hook" "alice" "real fail word" "alice@example.com" "yes" "$NOTIFY_TEST_DIR/real_fail_word.log" && \
   grep -q 'ERRORS DETECTED' "$NOTIFY_TEST_DIR/last_mail.eml" && \
   SENDMAIL_BIN="$NOTIFY_TEST_DIR/mock-sendmail" bash "$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-user-notify-hook" "alice" "real fail task" "alice@example.com" "yes" "$NOTIFY_TEST_DIR/real_fail_task.log" && \
   grep -q 'ERRORS DETECTED' "$NOTIFY_TEST_DIR/last_mail.eml"; then
    pass "v-backup-user-notify-hook ignores failed.example.com while catching 'backup failed' and 'Task failed:'"
else
    fail "v-backup-user-notify-hook domain-name vs failed-keyword regex regression failed"
fi

cat > "$NOTIFY_TEST_DIR/hestia/bin/v-backup-user-restic" << 'EOF'
#!/bin/bash
echo "Unable to open restic backup" | $SENDMAIL -s "$subj" "$email" "yes"
echo "Unable to create the backup" | $SENDMAIL -s "$subj" "$email" "yes"
if [ -e "$BACKUP/$user.log" ] && [ "$notify" = "yes" ]; then
	cat $BACKUP/$user.log | $SENDMAIL -s "$subj" "$email" "$notify"
	$BIN/v-add-user-notification "$user" "Snapshot created successfully" "Snap shot"
fi
exit 0
EOF
if bash -c "set -e; HESTIA='$NOTIFY_TEST_DIR/hestia'; _log() { :; }; source '$REPO_ROOT/scripts/backup-core-patches/lib/hestia.sh'; patch_v_backup_user_restic_notify; patch_v_backup_user_restic_notify" && \
   bash -n "$NOTIFY_TEST_DIR/hestia/bin/v-backup-user-restic" && \
   [ "$(grep -c 'hestia-custom-notify-hook' "$NOTIFY_TEST_DIR/hestia/bin/v-backup-user-restic")" -eq 1 ] && \
   grep -q 'v-backup-user-notify-hook "\$user" "\$subj" "\$email" "\$notify" "\$BACKUP/\$user.log" "restic"' "$NOTIFY_TEST_DIR/hestia/bin/v-backup-user-restic" && \
   [ "$(grep -c 'echo "Unable to' "$NOTIFY_TEST_DIR/hestia/bin/v-backup-user-restic")" -eq 2 ]; then
    pass "patch_v_backup_user_restic_notify injects Restic HTML email hook cleanly and idempotently"
else
    fail "patch_v_backup_user_restic_notify failed to patch v-backup-user-restic safely"
fi

# Regression #14: HestiaCP upgrade preserves clean .original when patch_v_backup_user_restic_notify and patch_restic_read_and_delete run sequentially
printf '#!/bin/bash\n# OLD_UPSTREAM_MARKER\n' > "$NOTIFY_TEST_DIR/hestia/bin/v-backup-user-restic.original"
cat > "$NOTIFY_TEST_DIR/hestia/bin/v-backup-user-restic" << 'EOF'
#!/bin/bash
# UPSTREAM_V2_MARKER
restic --repo "${REPO%/}/$user" --password-file $USER_DATA/restic.conf --json snapshots >/dev/null
if [ -e "$BACKUP/$user.log" ] && [ "$notify" = "yes" ]; then
	cat $BACKUP/$user.log | $SENDMAIL -s "$subj" "$email" "$notify"
	$BIN/v-add-user-notification "$user" "Snapshot created successfully" "Snap shot"
fi
log_event "$OK" "$ARGUMENTS"
exit 0
EOF
if bash -c "set -e; HESTIA='$NOTIFY_TEST_DIR/hestia'; _log() { :; }; source '$REPO_ROOT/scripts/backup-core-patches/lib/hestia.sh'; patch_v_backup_user_restic_notify; patch_restic_read_and_delete" && \
   bash -n "$NOTIFY_TEST_DIR/hestia/bin/v-backup-user-restic" && \
   grep -q 'hestia-custom-notify-hook' "$NOTIFY_TEST_DIR/hestia/bin/v-backup-user-restic" && \
   grep -q 'hestia-restic-cache-inv-v1' "$NOTIFY_TEST_DIR/hestia/bin/v-backup-user-restic" && \
   grep -q 'UPSTREAM_V2_MARKER' "$NOTIFY_TEST_DIR/hestia/bin/v-backup-user-restic.original" && \
   ! grep -qE 'hestia-custom-|hestia-restic-' "$NOTIFY_TEST_DIR/hestia/bin/v-backup-user-restic.original"; then
    pass "lib/hestia.sh refreshes clean .original on HestiaCP upgrade and preserves it across sequential Restic patches"
else
    fail "lib/hestia.sh failed to preserve clean .original across sequential Restic patches"
fi

TODAY_STR=$(date +"%Y-%m-%d")
cat > "$NOTIFY_TEST_DIR/hestia/data/users/alice/backup.conf" << EOF
BACKUP='alice.${TODAY_STR}_03-30-00.tar' TYPE='local' SIZE='25' WEB='example.com' DNS='' MAIL='' DB='' CRON='0' UDIR='' RUNTIME='2' TIME='03:30:00' DATE='${TODAY_STR}'
EOF
mkdir -p "$NOTIFY_TEST_DIR/hestia/data/users/newuser" "$NOTIFY_TEST_DIR/hestia/data/users/suspuser"
cat > "$NOTIFY_TEST_DIR/hestia/data/users/newuser/user.conf" << 'EOF'
ROLE='user'
SUSPENDED='no'
EOF
cat > "$NOTIFY_TEST_DIR/hestia/data/users/suspuser/user.conf" << 'EOF'
ROLE='user'
SUSPENDED='yes'
EOF
# False-positive test on failover & failed.example.com domain logs + suspended user skip + first-backup failure on newuser without backup.conf
cat > "$NOTIFY_TEST_DIR/backup/alice.log" << 'EOF'
2026-12-08 03:30:00 failover.example.com completed cleanly
2026-12-08 03:30:01 failed.example.com completed cleanly
EOF
printf '%s Error: suspended should be ignored\n' "$(date '+%Y-%m-%d %H:%M:%S')" > "$NOTIFY_TEST_DIR/backup/suspuser.log"

: > "$NOTIFY_TEST_DIR/panel_bells.log"
rm -f "$NOTIFY_TEST_DIR/hestia/data/users/customadmin/notifications.conf"
HESTIA="$NOTIFY_TEST_DIR/hestia" SENDMAIL_BIN="$NOTIFY_TEST_DIR/mock-sendmail" BACKUP_NOTIFY_CONF="$NOTIFY_TEST_DIR/missing-bn.conf" bash "$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-users-notify-hook"
if [ ! -s "$NOTIFY_TEST_DIR/panel_bells.log" ] && grep -q "ALL SUCCESSFUL" "$NOTIFY_TEST_DIR/last_mail.eml"; then
    pass "v-backup-users-notify-hook stays silent on bell under default 'errors' mode and skips suspended/false-positive logs"
else
    fail "v-backup-users-notify-hook default 'errors' or log filter check failed"
fi

# New user without backup.conf failing + v-verify-backups failing
printf '%s Error: first backup failed\n' "$(date '+%Y-%m-%d %H:%M:%S')" > "$NOTIFY_TEST_DIR/backup/newuser.log"
cat > "$NOTIFY_TEST_DIR/hestia/bin/v-verify-backups" << 'EOF'
#!/bin/bash
echo "status=BACKUP_VERIFY_FAILED"
exit 1
EOF
chmod +x "$NOTIFY_TEST_DIR/hestia/bin/v-verify-backups"
: > "$NOTIFY_TEST_DIR/panel_bells.log"
HESTIA="$NOTIFY_TEST_DIR/hestia" SENDMAIL_BIN="$NOTIFY_TEST_DIR/mock-sendmail" BACKUP_NOTIFY_CONF="$NOTIFY_TEST_DIR/missing-bn.conf" bash "$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-users-notify-hook"
HESTIA="$NOTIFY_TEST_DIR/hestia" SENDMAIL_BIN="$NOTIFY_TEST_DIR/mock-sendmail" BACKUP_NOTIFY_CONF="$NOTIFY_TEST_DIR/missing-bn.conf" bash "$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-users-notify-hook"
if grep -q "^customadmin|Global backup completed with errors|" "$NOTIFY_TEST_DIR/panel_bells.log" && \
   [ "$(grep -c "TOPIC='Global backup completed with errors'" "$NOTIFY_TEST_DIR/hestia/data/users/customadmin/notifications.conf")" -eq 1 ] && \
   grep -q "newuser" "$NOTIFY_TEST_DIR/last_mail.eml" && \
   grep -q "v-verify-backups" "$NOTIFY_TEST_DIR/last_mail.eml" && \
   grep -q "CONTAINS ERRORS" "$NOTIFY_TEST_DIR/last_mail.eml"; then
    pass "v-backup-users-notify-hook catches first-time user failures & v-verify-backups failures and deduplicates unread error bells"
else
    fail "v-backup-users-notify-hook failed new-user failure, verify propagation, or dedup check"
fi

# Verify BACKUP_PANEL_NOTIFY_GLOBAL='all' emits success summary and 'off' suppresses
rm -f "$NOTIFY_TEST_DIR/backup/newuser.log" "$NOTIFY_TEST_DIR/hestia/bin/v-verify-backups"
cat > "$NOTIFY_TEST_DIR/bn_all.conf" << 'EOF'
BACKUP_PANEL_NOTIFY_GLOBAL="all"
BACKUP_PANEL_NOTIFY_DEDUP="true"
EOF
: > "$NOTIFY_TEST_DIR/panel_bells.log"
HESTIA="$NOTIFY_TEST_DIR/hestia" SENDMAIL_BIN="$NOTIFY_TEST_DIR/mock-sendmail" BACKUP_NOTIFY_CONF="$NOTIFY_TEST_DIR/bn_all.conf" bash "$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-users-notify-hook"
if grep -q "^customadmin|Global backup completed successfully|" "$NOTIFY_TEST_DIR/panel_bells.log"; then
    pass "v-backup-users-notify-hook emits success summary panel bell under BACKUP_PANEL_NOTIFY_GLOBAL=all"
else
    fail "v-backup-users-notify-hook failed to emit success summary panel bell"
fi

cat > "$NOTIFY_TEST_DIR/bn_off.conf" << 'EOF'
BACKUP_PANEL_NOTIFY_GLOBAL="off"
BACKUP_PANEL_NOTIFY_DEDUP="true"
EOF
printf '%s Error: off-mode error check\n' "$(date '+%Y-%m-%d %H:%M:%S')" > "$NOTIFY_TEST_DIR/backup/newuser.log"
: > "$NOTIFY_TEST_DIR/panel_bells.log"
HESTIA="$NOTIFY_TEST_DIR/hestia" SENDMAIL_BIN="$NOTIFY_TEST_DIR/mock-sendmail" BACKUP_NOTIFY_CONF="$NOTIFY_TEST_DIR/bn_off.conf" bash "$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-users-notify-hook"
if [ ! -s "$NOTIFY_TEST_DIR/panel_bells.log" ] && grep -q "CONTAINS ERRORS" "$NOTIFY_TEST_DIR/last_mail.eml"; then
    pass "v-backup-users-notify-hook suppresses admin panel bell under BACKUP_PANEL_NOTIFY_GLOBAL=off even on errors"
else
    fail "v-backup-users-notify-hook did not suppress panel bell under BACKUP_PANEL_NOTIFY_GLOBAL=off"
fi
rm -f "$NOTIFY_TEST_DIR/backup/newuser.log"

# Regressions #15, #16, #17, #19 on v-backup-users-notify-hook:
# - #16/#15: same-day failure in $USER.log after earlier success (backup.conf exists) + Fatal: trigger
# - #19: verify failure badge (+verify) in Users summary card
# - #17: ACK='yes' notifications preserved during dedup while ACK='no' duplicates are removed
cat > "$NOTIFY_TEST_DIR/backup/alice.log" << 'EOF'
2026-12-08 04:00:00 Fatal: same-day retry failed after earlier backup.conf success
EOF
cat > "$NOTIFY_TEST_DIR/hestia/bin/v-verify-backups" << 'EOF'
#!/bin/bash
echo "status=BACKUP_VERIFY_FAILED"
exit 1
EOF
chmod +x "$NOTIFY_TEST_DIR/hestia/bin/v-verify-backups"
cat > "$NOTIFY_TEST_DIR/hestia/data/users/customadmin/notifications.conf" << 'EOF'
NID='1' TOPIC='Global backup completed with errors' NOTICE='acked-old' ACK='yes'
NID='2' TOPIC='Global backup completed with errors' NOTICE='unread-old' ACK='no'
EOF
cat > "$NOTIFY_TEST_DIR/bn_err_dedup.conf" << 'EOF'
BACKUP_PANEL_NOTIFY_GLOBAL="errors"
BACKUP_PANEL_NOTIFY_DEDUP="true"
EOF
: > "$NOTIFY_TEST_DIR/panel_bells.log"
: > "$NOTIFY_TEST_DIR/panel_deleted.log"
HESTIA="$NOTIFY_TEST_DIR/hestia" SENDMAIL_BIN="$NOTIFY_TEST_DIR/mock-sendmail" BACKUP_NOTIFY_CONF="$NOTIFY_TEST_DIR/bn_err_dedup.conf" bash "$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-users-notify-hook"
if grep -q "CONTAINS ERRORS" "$NOTIFY_TEST_DIR/last_mail.eml" && \
   grep -q "(+verify)" "$NOTIFY_TEST_DIR/last_mail.eml" && \
   grep -q "alice" "$NOTIFY_TEST_DIR/last_mail.eml" && \
   ! grep -q "SUCCESS" "$NOTIFY_TEST_DIR/last_mail.eml" && \
   grep -q "^NID='1' .*ACK='yes'" "$NOTIFY_TEST_DIR/hestia/data/users/customadmin/notifications.conf" && \
   ! grep -q "^customadmin:1$" "$NOTIFY_TEST_DIR/panel_deleted.log" && \
   grep -q "^customadmin:2$" "$NOTIFY_TEST_DIR/panel_deleted.log" && \
   [ "$(grep -c "TOPIC='Global backup completed with errors'" "$NOTIFY_TEST_DIR/hestia/data/users/customadmin/notifications.conf")" -eq 2 ]; then
    pass "v-backup-users-notify-hook catches same-day post-success Fatal logs, shows (+verify) badge, and preserves ACK='yes' during dedup"
else
    fail "v-backup-users-notify-hook failed same-day failure / (+verify) / ACK='yes' dedup check"
fi
rm -f "$NOTIFY_TEST_DIR/backup/alice.log" "$NOTIFY_TEST_DIR/hestia/bin/v-verify-backups" "$NOTIFY_TEST_DIR/panel_deleted.log"

# Regression (Regex word-boundary in v-backup-users-notify-hook): real 'Task failed:' triggers failure even with valid backup.conf
cat > "$NOTIFY_TEST_DIR/backup/alice.log" << 'EOF'
2026-12-08 04:05:00 Task failed: archive aborted
EOF
if HESTIA="$NOTIFY_TEST_DIR/hestia" SENDMAIL_BIN="$NOTIFY_TEST_DIR/mock-sendmail" BACKUP_NOTIFY_CONF="$NOTIFY_TEST_DIR/missing-bn.conf" bash "$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-users-notify-hook" && \
   grep -q "CONTAINS ERRORS" "$NOTIFY_TEST_DIR/last_mail.eml"; then
    pass "v-backup-users-notify-hook ignores failed.example.com while catching real 'Task failed:' lines"
else
    fail "v-backup-users-notify-hook failed real 'Task failed:' check"
fi
rm -f "$NOTIFY_TEST_DIR/backup/alice.log"

# Regression P1 #2 (Classic): BACKUP_RUN_FAIL_FILE catches early v-backup-user exit without $USER.log despite same-day backup.conf LATEST
CLASSIC_FAIL_DIR="$SAND_DIR/classic_fail_test"
mkdir -p "$CLASSIC_FAIL_DIR/hestia/bin" "$CLASSIC_FAIL_DIR/hestia/conf" "$CLASSIC_FAIL_DIR/hestia/data/users/customadmin" "$CLASSIC_FAIL_DIR/hestia/data/users/alice" "$CLASSIC_FAIL_DIR/hestia/log" "$CLASSIC_FAIL_DIR/backup" "$CLASSIC_FAIL_DIR/bin"
cat > "$CLASSIC_FAIL_DIR/hestia/conf/hestia.conf" << EOF
ROOT_USER='customadmin'
BACKUP='$CLASSIC_FAIL_DIR/backup'
EOF
cat > "$CLASSIC_FAIL_DIR/hestia/data/users/customadmin/user.conf" << 'EOF'
ROLE='admin'
SUSPENDED='no'
CONTACT='admin@example.com'
EOF
cat > "$CLASSIC_FAIL_DIR/hestia/data/users/alice/user.conf" << 'EOF'
ROLE='user'
SUSPENDED='no'
CONTACT='alice@example.com'
EOF
cat > "$CLASSIC_FAIL_DIR/hestia/data/users/alice/backup.conf" << EOF
BACKUP='alice.${TODAY_STR}_01-00-00.tar' TYPE='local' SIZE='25' WEB='example.com' DNS='' MAIL='' DB='' CRON='0' UDIR='' RUNTIME='2' TIME='01:00:00' DATE='${TODAY_STR}'
EOF
cat > "$CLASSIC_FAIL_DIR/bin/nice" << 'EOF'
#!/bin/bash
while [ "$#" -gt 0 ]; do
    case "$1" in
        -n) shift 2 ;;
        *) break ;;
    esac
done
exec "$@"
EOF
cat > "$CLASSIC_FAIL_DIR/bin/ionice" << 'EOF'
#!/bin/bash
while [ "$#" -gt 0 ]; do
    case "$1" in
        -c*|-n*) shift ;;
        *) break ;;
    esac
done
exec "$@"
EOF
cat > "$CLASSIC_FAIL_DIR/hestia/bin/v-backup-user" << 'EOF'
#!/bin/bash
exit 1
EOF
cat > "$CLASSIC_FAIL_DIR/hestia/bin/v-backup-users.original" << 'EOF'
#!/bin/bash
BIN="$HESTIA/bin"
log="$HESTIA/log/backup.log"
for user in alice; do
    nice -n 19 ionice -c2 -n7 $BIN/v-backup-user $user >> $log 2>&1
done
EOF
cat > "$CLASSIC_FAIL_DIR/hestia/bin/v-backup-users" << 'EOF'
#!/bin/bash
BIN="$HESTIA/bin"
log="$HESTIA/log/backup.log"
for user in alice; do
    # hestia-custom-interactive
    nice -n 19 ionice -c2 -n7 $BIN/v-backup-user $user >> $log 2>&1
done
EOF
cp "$NOTIFY_TEST_DIR/hestia/bin/v-add-user-notification" "$CLASSIC_FAIL_DIR/hestia/bin/v-add-user-notification"
cat > "$CLASSIC_FAIL_DIR/hestia/bin/v-add-user-notification" << EOF
#!/bin/bash
printf '%s|%s|%s\n' "\$1" "\$2" "\$3" >> "$CLASSIC_FAIL_DIR/panel_bells.log"
exit 0
EOF
chmod +x "$CLASSIC_FAIL_DIR/bin/nice" "$CLASSIC_FAIL_DIR/bin/ionice" "$CLASSIC_FAIL_DIR/hestia/bin/v-backup-user" "$CLASSIC_FAIL_DIR/hestia/bin/v-backup-users" "$CLASSIC_FAIL_DIR/hestia/bin/v-add-user-notification"

patch_vbu_ok=false
if bash -c "set -e; HESTIA='$CLASSIC_FAIL_DIR/hestia'; _log() { :; }; source '$REPO_ROOT/scripts/backup-core-patches/lib/hestia.sh'; patch_v_backup_users_interactive; patch_v_backup_users_interactive" && \
   bash -n "$CLASSIC_FAIL_DIR/hestia/bin/v-backup-users" && \
   [ "$(grep -c 'hestia-custom-interactive-v2' "$CLASSIC_FAIL_DIR/hestia/bin/v-backup-users")" -eq 1 ]; then
    patch_vbu_ok=true
fi

CLASSIC_FAIL_FILE="$CLASSIC_FAIL_DIR/failed.list"
PATH="$CLASSIC_FAIL_DIR/bin:$PATH" HESTIA="$CLASSIC_FAIL_DIR/hestia" BACKUP_RUN_FAIL_FILE="$CLASSIC_FAIL_FILE" bash "$CLASSIC_FAIL_DIR/hestia/bin/v-backup-users" </dev/null >/dev/null 2>&1 || true
: > "$CLASSIC_FAIL_DIR/panel_bells.log"
rm -f "$CLASSIC_FAIL_DIR/last_mail.eml"
cat > "$CLASSIC_FAIL_DIR/mock-sendmail" << EOF
#!/bin/bash
cat > "$CLASSIC_FAIL_DIR/last_mail.eml"
exit 0
EOF
chmod +x "$CLASSIC_FAIL_DIR/mock-sendmail"
HESTIA="$CLASSIC_FAIL_DIR/hestia" SENDMAIL_BIN="$CLASSIC_FAIL_DIR/mock-sendmail" BACKUP_RUN_FAIL_FILE="$CLASSIC_FAIL_FILE" BACKUP_NOTIFY_CONF="$CLASSIC_FAIL_DIR/missing.conf" bash "$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-users-notify-hook"

if [ "$patch_vbu_ok" = true ] && \
   [ -f "$CLASSIC_FAIL_FILE" ] && \
   [ "$(head -n 1 "$CLASSIC_FAIL_FILE")" = "# DATE=${TODAY_STR}" ] && \
   grep -Fxq "alice" "$CLASSIC_FAIL_FILE" && \
   [ ! -e "$CLASSIC_FAIL_DIR/backup/alice.log" ] && \
   grep -q "CONTAINS ERRORS" "$CLASSIC_FAIL_DIR/last_mail.eml" && \
   grep -q 'color:#F44336.*>1<' "$CLASSIC_FAIL_DIR/last_mail.eml" && \
   grep -q 'color:#4CAF50.*>0<' "$CLASSIC_FAIL_DIR/last_mail.eml" && \
   grep -q "^customadmin|Global backup completed with errors|.*Failed:</span> 1" "$CLASSIC_FAIL_DIR/panel_bells.log"; then
    pass "lib/hestia.sh interactive-v2 + BACKUP_RUN_FAIL_FILE catches early v-backup-user failures without \$USER.log despite same-day backup.conf"
else
    fail "Classic BACKUP_RUN_FAIL_FILE / interactive-v2 check failed (patch=$patch_vbu_ok bells='$(cat "$CLASSIC_FAIL_DIR/panel_bells.log" 2>/dev/null)')"
fi

# Regression P2 #4 (v-backup-users-notify-hook): Safe add-before-delete preserves unread ACK='no' cards when v-add-user-notification fails
cp "$NOTIFY_TEST_DIR/hestia/bin/v-add-user-notification" "$NOTIFY_TEST_DIR/v-add-user-notification.saved"
cat > "$NOTIFY_TEST_DIR/hestia/bin/v-add-user-notification" << 'EOF'
#!/bin/bash
exit 1
EOF
chmod +x "$NOTIFY_TEST_DIR/hestia/bin/v-add-user-notification"
cat > "$NOTIFY_TEST_DIR/hestia/data/users/customadmin/notifications.conf" << 'EOF'
NID='1' TOPIC='Global backup completed with errors' NOTICE='unread-keep' ACK='no'
EOF
printf '%s Error: dedup fail preservation check\n' "$(date '+%Y-%m-%d %H:%M:%S')" > "$NOTIFY_TEST_DIR/backup/newuser.log"
: > "$NOTIFY_TEST_DIR/panel_deleted.log"
HESTIA="$NOTIFY_TEST_DIR/hestia" SENDMAIL_BIN="$NOTIFY_TEST_DIR/mock-sendmail" BACKUP_NOTIFY_CONF="$NOTIFY_TEST_DIR/bn_err_dedup.conf" bash "$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-users-notify-hook"
if [ ! -s "$NOTIFY_TEST_DIR/panel_deleted.log" ] && \
   grep -q "^NID='1' TOPIC='Global backup completed with errors' NOTICE='unread-keep' ACK='no'$" "$NOTIFY_TEST_DIR/hestia/data/users/customadmin/notifications.conf"; then
    pass "v-backup-users-notify-hook safe add-before-delete preserves unread ACK='no' cards when v-add-user-notification fails"
else
    fail "v-backup-users-notify-hook deleted unread notification card despite v-add-user-notification failure"
fi
mv -f "$NOTIFY_TEST_DIR/v-add-user-notification.saved" "$NOTIFY_TEST_DIR/hestia/bin/v-add-user-notification"
chmod +x "$NOTIFY_TEST_DIR/hestia/bin/v-add-user-notification"
rm -f "$NOTIFY_TEST_DIR/backup/newuser.log" "$NOTIFY_TEST_DIR/panel_deleted.log"

# Wave 1 Backup Core Patches (#91) Regressions:
BCP_DIR="$SAND_DIR/bcp_wave1"
mkdir -p "$BCP_DIR/hestia/bin" "$BCP_DIR/hestia/conf" "$BCP_DIR/hestia/func" "$BCP_DIR/hestia/data/users/alice" "$BCP_DIR/backup" "$BCP_DIR/bin"
sed -e "s|/run/patch-|${BCP_DIR}/patch-|g" "$REPO_ROOT/scripts/backup-core-patches/lib/hestia.sh" > "$BCP_DIR/hestia_lib_sb.sh"

# #83-1: b2_backup() regex without {n} intervals (mawk 1.3.4 compatible) + patch_b2_functions
cat > "$BCP_DIR/hestia/func/backup.sh" << 'EOF'
#!/bin/bash
b2_backup() {
    echo "stub"
}
b2_download() {
    echo "stub"
}
b2_delete() {
    echo "stub"
}
EOF
cat > "$BCP_DIR/hestia/conf/b2.backup.conf" << 'EOF'
BUCKET='mock-bkt'
B2_KEYID='mock-id'
B2_KEY='mock-key'
EOF
cat > "$BCP_DIR/bin/b2" << EOF
#!/bin/bash
if [ "\$1" = "file" ] || [ "\$1" = "upload-file" ]; then
    exit 0
elif [ "\$1" = "ls" ]; then
    echo "4_z1_old uploaded 2026-12-07 12:00:00 100 2026/12_DECEMBER/alice/alice.2026-12-07_12-00-00.tar"
    echo "4_z1_new uploaded 2026-12-08 12:00:00 100 2026/12_DECEMBER/alice/alice.2026-12-08_12-00-00.tar"
    echo "4_z1_other uploaded 2026-12-01 12:00:00 100 2026/12_DECEMBER/alice/not-matching.tar"
    exit 0
elif [ "\$1" = "delete-file-version" ]; then
    printf '%s|%s\n' "\$2" "\$3" >> "$BCP_DIR/b2_deleted.log"
    exit 0
fi
exit 0
EOF
chmod +x "$BCP_DIR/bin/b2"
: > "$BCP_DIR/b2_deleted.log"
b2_awk_has_braces=0
sed -n '/^b2_backup()/,/^}/p' "$REPO_ROOT/scripts/backup-core-patches/lib/hestia.sh" | grep -E '\$NF ~' | grep -qE '\{[0-9]+,?\}' && b2_awk_has_braces=1 || true
if [ "$b2_awk_has_braces" -eq 0 ] && \
   bash -c "set -e; HESTIA='$BCP_DIR/hestia'; _log() { :; }; source '$BCP_DIR/hestia_lib_sb.sh'; patch_b2_functions" && \
   PATH="$BCP_DIR/bin:$PATH" bash -c "
       set -e
       HESTIA='$BCP_DIR/hestia'
       BACKUP='$BCP_DIR/backup'
       user='alice'
       backup_new_date='2026-12-08_12-00-00'
       localbackup='yes'
       BACKUPS='1'
       source_conf() { [ -f \"\$1\" ] && source \"\$1\" || true; }
       check_result() { exit \"\$1\"; }
       source '$BCP_DIR/hestia/func/backup.sh'
       b2_backup
   " && \
   grep -Fxq "2026/12_DECEMBER/alice/alice.2026-12-07_12-00-00.tar|4_z1_old" "$BCP_DIR/b2_deleted.log" && \
   ! grep -q "2026-12-08_12-00-00" "$BCP_DIR/b2_deleted.log" && \
   ! grep -q "not-matching.tar" "$BCP_DIR/b2_deleted.log"; then
    pass "lib/hestia.sh b2_backup() matches user/user.YYYY-MM-DD_HH-MM-SS.tar without {n} regex intervals"
else
    fail "lib/hestia.sh b2_backup() mawk-compatible regex test failed (braces=$b2_awk_has_braces log='$(cat "$BCP_DIR/b2_deleted.log" 2>/dev/null)')"
fi

# #83-2 & #83-5: v-prune-backups grep -c 0-match (U_BACKUPS='0') & list_rclone empty BPATH
PRUNE_DIR="$BCP_DIR/prune"
mkdir -p "$PRUNE_DIR/hestia/conf" "$PRUNE_DIR/hestia/data/users/alice" "$PRUNE_DIR/backup" "$PRUNE_DIR/bin"
cat > "$PRUNE_DIR/prune.conf" << 'EOF'
RETENTION_ENABLED="TRUE"
RETENTION_DRY_RUN="FALSE"
RETENTION_BACKENDS="local"
KEEP_DAILY_FOR_DAYS=14
KEEP_WEEKLY_FOR_WEEKS=0
KEEP_MONTHLY_FOR_MONTHS=0
KEEP_YEARLY_FOR_YEARS=0
RETENTION_DELETE_RELATED_LOGS="TRUE"
EOF
cat > "$PRUNE_DIR/hestia/data/users/alice/backup.conf" << 'EOF'
BACKUP='alice.2020-01-01_00-00-00.tar' TYPE='local' SIZE='1' DATE='2020-01-01' TIME='00:00:00'
EOF
cat > "$PRUNE_DIR/hestia/data/users/alice/user.conf" << 'EOF'
U_BACKUPS='1'
EOF
printf 'old' > "$PRUNE_DIR/backup/alice.2020-01-01_00-00-00.tar"
printf 'new' > "$PRUNE_DIR/backup/alice.2026-12-08_00-00-00.tar"
HESTIA="$PRUNE_DIR/hestia" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-prune-backups" --apply --backend=local --local-root="$PRUNE_DIR/backup" --config="$PRUNE_DIR/prune.conf" >/dev/null 2>&1
cat > "$PRUNE_DIR/hestia/conf/rclone.backup.conf" << 'EOF'
HOST='myremote'
BPATH=''
EOF
cat > "$PRUNE_DIR/bin/rclone" << EOF
#!/bin/bash
if [ "\$1" = "lsf" ]; then
    echo "alice/alice.2020-01-01_00-00-00.tar"
    echo "alice/alice.2026-12-08_00-00-00.tar"
    exit 0
elif [ "\$1" = "deletefile" ]; then
    printf '%s\n' "\$2" >> "$PRUNE_DIR/rclone_deleted.log"
    exit 0
fi
exit 0
EOF
chmod +x "$PRUNE_DIR/bin/rclone"
: > "$PRUNE_DIR/rclone_deleted.log"
PATH="$PRUNE_DIR/bin:$PATH" HESTIA="$PRUNE_DIR/hestia" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-prune-backups" --apply --backend=rclone --config="$PRUNE_DIR/prune.conf" >/dev/null 2>&1
if [ ! -e "$PRUNE_DIR/backup/alice.2020-01-01_00-00-00.tar" ] && \
   [ -f "$PRUNE_DIR/backup/alice.2026-12-08_00-00-00.tar" ] && \
   [ "$(grep -c "^U_BACKUPS='0'$" "$PRUNE_DIR/hestia/data/users/alice/user.conf")" -eq 1 ] && \
   [ "$(wc -l < "$PRUNE_DIR/hestia/data/users/alice/user.conf" | tr -d '[:space:]')" -eq 1 ] && \
   grep -Fxq "myremote:alice/alice.2020-01-01_00-00-00.tar" "$PRUNE_DIR/rclone_deleted.log" && \
   ! grep -q "myremote:/" "$PRUNE_DIR/rclone_deleted.log"; then
    pass "v-prune-backups handles grep -c 0-match (U_BACKUPS='0') and list_rclone empty BPATH without leading '/'"
else
    fail "v-prune-backups 0-match or empty BPATH test failed (uconf='$(cat "$PRUNE_DIR/hestia/data/users/alice/user.conf")' rclone='$(cat "$PRUNE_DIR/rclone_deleted.log")')"
fi

# #83-2 & #83-3: v-verify-backups newest BACKUP= selection over appended older Restic export & grep -c 0-match reconciliation
VB_ORD_DIR="$BCP_DIR/vb_order"
mkdir -p "$VB_ORD_DIR/hestia/conf" "$VB_ORD_DIR/hestia/data/users/alice" "$VB_ORD_DIR/backup"
cat > "$VB_ORD_DIR/hestia/conf/hestia.conf" << EOF
BACKUP='$VB_ORD_DIR/backup'
BACKUP_SYSTEM='local'
BACKUP_INCREMENTAL='no'
EOF
echo "SUSPENDED='no'" > "$VB_ORD_DIR/hestia/data/users/alice/user.conf"
echo "DATE='2026-01-01'" >> "$VB_ORD_DIR/hestia/data/users/alice/user.conf"
echo "U_BACKUPS='2'" >> "$VB_ORD_DIR/hestia/data/users/alice/user.conf"
dd if=/dev/zero of="$VB_ORD_DIR/payload.bin" bs=1024 count=16 >/dev/null 2>&1
tar -cf "$VB_ORD_DIR/backup/alice.today.tar" -C "$VB_ORD_DIR" payload.bin
tar -cf "$VB_ORD_DIR/backup/alice.old_export.tar" -C "$VB_ORD_DIR" payload.bin
vb_today=$(date +"%Y-%m-%d")
cat > "$VB_ORD_DIR/hestia/data/users/alice/backup.conf" << EOF
BACKUP='alice.today.tar' TYPE='local' SIZE='1' TIME='12:00:00' DATE='$vb_today'
BACKUP='alice.old_export.tar' TYPE='local' SIZE='1' TIME='01:00:00' DATE='2020-01-01'
EOF
vb_ord_out=$(HESTIA="$VB_ORD_DIR/hestia" HESTIA_CRONTAB_FILE="$VB_ORD_DIR/missing.crontab" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-verify-backups" --status-file="$VB_ORD_DIR/status.txt" 2>&1)
vb_ord_rc=$?
cat > "$VB_ORD_DIR/hestia/data/users/alice/backup.conf" << 'EOF'
BACKUP='alice.missing1.tar' TYPE='local' SIZE='1' TIME='01:00:00' DATE='2026-01-01'
BACKUP='alice.missing2.tar' TYPE='local' SIZE='1' TIME='02:00:00' DATE='2026-01-02'
EOF
vb_zero_rc=0
vb_zero_out=$(HESTIA="$VB_ORD_DIR/hestia" HESTIA_CRONTAB_FILE="$VB_ORD_DIR/missing.crontab" bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-verify-backups" --status-file="$VB_ORD_DIR/status_zero.txt" 2>&1) || vb_zero_rc=$?
if [ "$vb_ord_rc" -eq 0 ] && \
   printf '%s\n' "$vb_ord_out" | grep -q '^verified_users=1$' && \
   ! printf '%s\n' "$vb_ord_out" | grep -q 'STALE_TAR' && \
   [ "$vb_zero_rc" -ne 0 ] && \
   ! printf '%s\n' "$vb_zero_out" | grep -q 'integer expression expected'; then
    pass "v-verify-backups selects newest BACKUP= row over appended older export and avoids 0-match grep -c error"
else
    fail "v-verify-backups newest BACKUP= or 0-match grep -c failed (ord_rc=$vb_ord_rc zero_rc=$vb_zero_rc)"
fi

# #83-8: v-backup-user-notify-hook RESTIC_SUPPRESS_NATIVE_EMAIL=1 suppresses restic emails while preserving classic emails
rm -f "$NOTIFY_TEST_DIR/last_mail.eml"
sup_restic_rc=0
RESTIC_SUPPRESS_NATIVE_EMAIL=1 SENDMAIL_BIN="$NOTIFY_TEST_DIR/mock-sendmail" bash "$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-user-notify-hook" "alice" "alice backup completed" "alice@example.com" "yes" "$NOTIFY_TEST_DIR/restic.log" "restic" || sup_restic_rc=$?
restic_suppressed=false
[ ! -e "$NOTIFY_TEST_DIR/last_mail.eml" ] && restic_suppressed=true
sup_classic_rc=0
RESTIC_SUPPRESS_NATIVE_EMAIL=1 SENDMAIL_BIN="$NOTIFY_TEST_DIR/mock-sendmail" bash "$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-user-notify-hook" "alice" "alice classic completed" "alice@example.com" "yes" "$NOTIFY_TEST_DIR/classic.log" "classic" || sup_classic_rc=$?
if [ "$sup_restic_rc" -eq 0 ] && [ "$restic_suppressed" = true ] && \
   [ "$sup_classic_rc" -eq 0 ] && [ -s "$NOTIFY_TEST_DIR/last_mail.eml" ]; then
    pass "v-backup-user-notify-hook honors RESTIC_SUPPRESS_NATIVE_EMAIL=1 for restic only"
else
    fail "v-backup-user-notify-hook RESTIC_SUPPRESS_NATIVE_EMAIL=1 failed (restic_rc=$sup_restic_rc suppressed=$restic_suppressed classic_rc=$sup_classic_rc)"
fi

# #83-9, #83-6: v-backup-users-notify-hook valid VERIFY_BADGE HTML, /backup/<archive>.log scan, and v-backup-user-hook cloud fail scan
rm -f "$NOTIFY_TEST_DIR/backup/alice.log" "$NOTIFY_TEST_DIR/backup/newuser.log"
cat > "$NOTIFY_TEST_DIR/backup/alice.${TODAY_STR}_03-30-00.log" << 'EOF'
2026-12-08 03:30:10 Fatal: archive upload aborted
EOF
cat > "$NOTIFY_TEST_DIR/hestia/bin/v-verify-backups" << 'EOF'
#!/bin/bash
echo "status=BACKUP_VERIFY_FAILED"
exit 1
EOF
chmod +x "$NOTIFY_TEST_DIR/hestia/bin/v-verify-backups"
: > "$NOTIFY_TEST_DIR/last_mail.eml"
HESTIA="$NOTIFY_TEST_DIR/hestia" SENDMAIL_BIN="$NOTIFY_TEST_DIR/mock-sendmail" BACKUP_NOTIFY_CONF="$NOTIFY_TEST_DIR/missing-bn.conf" bash "$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-users-notify-hook"
badge_ok=false
arch_log_ok=false
grep -Fq '<span style="color:#F44336; font-size:11px;">(+verify)</span>' "$NOTIFY_TEST_DIR/last_mail.eml" && badge_ok=true
grep -q "CONTAINS ERRORS" "$NOTIFY_TEST_DIR/last_mail.eml" && grep -q "alice" "$NOTIFY_TEST_DIR/last_mail.eml" && arch_log_ok=true
rm -f "$NOTIFY_TEST_DIR/backup/alice.${TODAY_STR}_03-30-00.log" "$NOTIFY_TEST_DIR/hestia/bin/v-verify-backups"

symlink_escape_ok=true
if [ "$HAS_POSIX_SYMLINKS" = true ]; then
    printf '2026-12-08 03:30:10 Fatal: outside backup root\n' > "$BCP_DIR/outside_fatal.log"
    ln -s "$BCP_DIR/outside_fatal.log" "$NOTIFY_TEST_DIR/backup/alice.${TODAY_STR}_03-30-00.log"
    HESTIA="$NOTIFY_TEST_DIR/hestia" SENDMAIL_BIN="$NOTIFY_TEST_DIR/mock-sendmail" BACKUP_NOTIFY_CONF="$NOTIFY_TEST_DIR/missing-bn.conf" bash "$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-users-notify-hook"
    grep -q "ALL SUCCESSFUL" "$NOTIFY_TEST_DIR/last_mail.eml" || symlink_escape_ok=false
    rm -f "$NOTIFY_TEST_DIR/backup/alice.${TODAY_STR}_03-30-00.log"
fi

sed "s|^BACKUP_DIR=\"/backup\"|BACKUP_DIR=\"$BCP_DIR/cloud_bkp\"|" "$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-user-hook" > "$BCP_DIR/v-backup-user-hook-sb"
mkdir -p "$BCP_DIR/cloud_bkp"
printf '2026-12-08 03:30:10 Fatal: B2 upload failed\n' > "$BCP_DIR/cloud_bkp/alice.log"
printf '2026-12-08 03:30:10 B2 upload aborted\n' > "$BCP_DIR/cloud_bkp/alice.${TODAY_STR}_03-30-00.log"
CLOUD_FAIL_FILE="$BCP_DIR/cloud_failed.list"
rm -f "$CLOUD_FAIL_FILE"
BACKUP_RUN_FAIL_FILE="$CLOUD_FAIL_FILE" bash "$BCP_DIR/v-backup-user-hook-sb" "alice" "alice.${TODAY_STR}_03-30-00.tar"
if [ "$badge_ok" = true ] && [ "$arch_log_ok" = true ] && [ "$symlink_escape_ok" = true ] && \
   [ -f "$CLOUD_FAIL_FILE" ] && grep -Fxq "alice" "$CLOUD_FAIL_FILE" && \
   [ ! -e "$BCP_DIR/cloud_bkp/alice.log" ] && [ ! -e "$BCP_DIR/cloud_bkp/alice.${TODAY_STR}_03-30-00.log" ]; then
    pass "v-backup-users-notify-hook renders valid VERIFY_BADGE HTML, scans <archive>.log, and v-backup-user-hook records cloud-only failures"
else
    fail "v-backup-users-notify-hook / v-backup-user-hook regression failed (badge=$badge_ok arch=$arch_log_ok sym=$symlink_escape_ok)"
fi

# #83-7 & #83-10: lib/hestia.sh ls -- separator, PHP folder leading '/' guard, and .log symlink cleanup (v3)
cat > "$BCP_DIR/hestia/bin/v-list-user-files-restic" << 'EOF'
#!/bin/bash
# hestia-restic-nolock-v1: read-only file listing without remote B2 lock
restic --no-lock --repo "${REPO%/}/$user" --password-file "$USER_DATA/restic.conf" --json ls "$snapshot" "$folder"
EOF
cat > "$BCP_DIR/hestia/bin/v-delete-user-backup" << 'EOF'
#!/bin/bash
backup_folder="$BACKUP"
rm -f "$backup_folder/$2"
EOF
chmod +x "$BCP_DIR/hestia/bin/v-list-user-files-restic" "$BCP_DIR/hestia/bin/v-delete-user-backup"

ls_patch_ok=false
if bash -c "set -e; HESTIA='$BCP_DIR/hestia'; _log() { :; }; source '$BCP_DIR/hestia_lib_sb.sh'; patch_restic_read_and_delete; patch_restic_read_and_delete; patch_delete_command; patch_delete_command" && \
   bash -n "$BCP_DIR/hestia/bin/v-list-user-files-restic" && \
   bash -n "$BCP_DIR/hestia/bin/v-delete-user-backup" && \
   grep -q -- '--no-lock --repo .* --json ls -- "\$snapshot"' "$BCP_DIR/hestia/bin/v-list-user-files-restic" && \
   grep -q 'hestia-backup-symlink-handler-v3' "$BCP_DIR/hestia/bin/v-delete-user-backup" && \
   grep -q 'rm -f -- "\$backup_folder/\${2%.tar}\.log"' "$BCP_DIR/hestia/bin/v-delete-user-backup" && \
   grep -q 'substr(\$_GET\["folder"\], 0, 1) !== "/"' "$REPO_ROOT/scripts/backup-core-patches/lib/hestia.sh"; then
    ls_patch_ok=true
fi

php_folder_ok=true
if command -v php >/dev/null 2>&1; then
    php_folder_ok=false
    if php -r '
        $src = file_get_contents($argv[1]);
        assert(preg_match("/if \(!is_string\(\$_GET\[\"folder\"\]\).*?exit\(\);\s*\}/s", $src, $m) === 1);
        $check = function($val) use ($m) {
            $_GET["folder"] = $val;
            $code = str_replace(["header(\"Location: /list/backup/incremental/\");", "exit();"], ["return \"BLOCKED\";", ""], $m[0]);
            $fn = eval("return function() { " . $code . " return \"OK\"; };");
            return $fn();
        };
        assert($check("relative/path") === "BLOCKED");
        assert($check("/home/alice\0/evil") === "BLOCKED");
        assert($check("/home/alice") === "OK");
    ' "$REPO_ROOT/scripts/backup-core-patches/lib/hestia.sh"; then
        php_folder_ok=true
    fi
fi

del_sym_ok=true
if [ "$HAS_POSIX_SYMLINKS" = true ]; then
    mkdir -p "$BCP_DIR/del_bkp/2026/12_DECEMBER/alice"
    printf 'tar' > "$BCP_DIR/del_bkp/2026/12_DECEMBER/alice/alice.2026-12-08.tar"
    printf 'log' > "$BCP_DIR/del_bkp/2026/12_DECEMBER/alice/alice.2026-12-08.log"
    ln -s "$BCP_DIR/del_bkp/2026/12_DECEMBER/alice/alice.2026-12-08.tar" "$BCP_DIR/del_bkp/alice.2026-12-08.tar"
    ln -s "$BCP_DIR/del_bkp/2026/12_DECEMBER/alice/alice.2026-12-08.log" "$BCP_DIR/del_bkp/alice.2026-12-08.log"
    BACKUP="$BCP_DIR/del_bkp" bash "$BCP_DIR/hestia/bin/v-delete-user-backup" "alice" "alice.2026-12-08.tar"
    if [ -e "$BCP_DIR/del_bkp/alice.2026-12-08.tar" ] || [ -e "$BCP_DIR/del_bkp/alice.2026-12-08.log" ] || \
       [ -e "$BCP_DIR/del_bkp/2026/12_DECEMBER/alice/alice.2026-12-08.log" ]; then
        del_sym_ok=false
    fi
fi

if [ "$ls_patch_ok" = true ] && [ "$php_folder_ok" = true ] && [ "$del_sym_ok" = true ]; then
    pass "lib/hestia.sh adds --json ls -- separator, validates PHP folder leading '/', and cleans .log symlinks (v3)"
else
    fail "lib/hestia.sh ls -- / PHP folder / .log symlink test failed (ls=$ls_patch_ok php=$php_folder_ok sym=$del_sym_ok)"
fi

# Verify v-github-mirror redaction (#20) and scheduled vs manual fatal/panel bell gating (#6) (pure Bash)
: > "$NOTIFY_TEST_DIR/panel_bells.log"
: > "$NOTIFY_TEST_DIR/gm_redact.log"
if bash -c "
    set -e
    HESTIA='$NOTIFY_TEST_DIR/hestia'
    PREFS_FILE='$NOTIFY_TEST_DIR/missing-prefs.json'
    STATE_FILE='$NOTIFY_TEST_DIR/gm_state_bash.json'
    LOG_FILE='$NOTIFY_TEST_DIR/gm_redact.log'
    ADMIN_EMAIL=''
    FATAL_HANDLED='false'
    source '$GM_FN_SCRIPT'

    # #20: Redact Authorization: token ..., ssh://user:pass@, and bare ghp_/github_pat_ across log, _summarize_git_err, log_git_output, and panel notices
    raw_secret='fatal: ssh://git:sshPass99@github.com/org/priv.git Authorization: token ghp_HdrTok111 ghp_BareTok222 github_pat_11ABC_Secret333'
    log_out=\$(log \"\$raw_secret\")
    sum_out=\$(_summarize_git_err \"\$raw_secret\")
    log_git_output \"\$raw_secret\" '[test]'
    [ \"\$log_out\" != \"\$raw_secret\" ]
    ! printf '%s\n%s\n' \"\$log_out\" \"\$sum_out\" | grep -qE 'sshPass99|ghp_HdrTok111|ghp_BareTok222|github_pat_11ABC_Secret333'
    printf '%s\n' \"\$log_out\" | grep -q 'ssh://\*\*\*@github.com'
    printf '%s\n' \"\$log_out\" | grep -q 'Authorization: token \*\*\*'
    REPOS_SUCCESS=()
    REPOS_WARNINGS=()
    REPOS_FAILED=(\"\$raw_secret\")
    OPT_NOTIFY_USER=''
    OPT_SCHEDULED_ONLY='false'
    PANEL_NOTIFY_SCHEDULED='warnings'
    PANEL_NOTIFY_DEDUP='false'
    _dispatch_panel_notification 'FAILED'

    # #6: Scheduled vs manual gating in _dispatch_panel_notification and _send_fatal_email_mirror
    OPT_SCHEDULED_ONLY='true'
    PANEL_NOTIFY_SCHEDULED='off'
    sched_off_rc=0
    _dispatch_panel_notification 'FAILED' 'scheduled-off-bell' || sched_off_rc=\$?
    [ \"\$sched_off_rc\" -eq 2 ]
    _send_fatal_email_mirror 1 42
    OPT_SCHEDULED_ONLY='false'
    _send_fatal_email_mirror 1 43

    # P2 #4 (v-github-mirror): Safe add-before-delete preserves unread ACK='no' cards when v-add-user-notification fails
    mkdir -p '$NOTIFY_TEST_DIR/hestia/data/users/alice'
    printf \"NID='1' TOPIC='GitHub Mirror sync failed' NOTICE='unread-keep' ACK='no'\n\" > '$NOTIFY_TEST_DIR/hestia/data/users/alice/notifications.conf'
    cp '$NOTIFY_TEST_DIR/hestia/bin/v-add-user-notification' '$NOTIFY_TEST_DIR/v-add-user-notification.gm_saved'
    printf '#!/bin/bash\nexit 1\n' > '$NOTIFY_TEST_DIR/hestia/bin/v-add-user-notification'
    chmod +x '$NOTIFY_TEST_DIR/hestia/bin/v-add-user-notification'
    : > '$NOTIFY_TEST_DIR/panel_deleted.log'
    emit_fail_rc=0
    _emit_panel_notification 'alice' 'GitHub Mirror sync failed' '<p>fail</p>' 'true' || emit_fail_rc=\$?
    [ \"\$emit_fail_rc\" -eq 1 ]
    OPT_NOTIFY_USER='alice'
    OPT_SCHEDULED_ONLY='false'
    disp_fail_rc=0
    _dispatch_panel_notification 'FAILED' || disp_fail_rc=\$?
    [ \"\$disp_fail_rc\" -eq 1 ]
    [ ! -s '$NOTIFY_TEST_DIR/panel_deleted.log' ]
    grep -q \"^NID='1' TOPIC='GitHub Mirror sync failed' NOTICE='unread-keep' ACK='no'\\\$\" '$NOTIFY_TEST_DIR/hestia/data/users/alice/notifications.conf'
    mv -f '$NOTIFY_TEST_DIR/v-add-user-notification.gm_saved' '$NOTIFY_TEST_DIR/hestia/bin/v-add-user-notification'
    chmod +x '$NOTIFY_TEST_DIR/hestia/bin/v-add-user-notification'
" && \
   ! grep -qE 'sshPass99|ghp_HdrTok111|ghp_BareTok222|github_pat_11ABC_Secret333' "$NOTIFY_TEST_DIR/gm_redact.log" && \
   ! grep -qE 'sshPass99|ghp_HdrTok111|ghp_BareTok222|github_pat_11ABC_Secret333' "$NOTIFY_TEST_DIR/panel_bells.log" && \
   grep -q 'Authorization: token \*\*\*' "$NOTIFY_TEST_DIR/gm_redact.log" && \
   grep -q 'ssh://\*\*\*@github.com' "$NOTIFY_TEST_DIR/gm_redact.log" && \
   ! grep -q 'scheduled-off-bell' "$NOTIFY_TEST_DIR/panel_bells.log" && \
   ! grep -q 'line 42' "$NOTIFY_TEST_DIR/panel_bells.log" && \
   grep -q 'GitHub Mirror sync crashed.*line 43' "$NOTIFY_TEST_DIR/panel_bells.log"; then
    pass "v-github-mirror redacts token/ssh/PAT secrets (#20), honors OPT_SCHEDULED_ONLY (#6), and preserves unread cards on add failure"
else
    fail "v-github-mirror Bash redaction (#20), OPT_SCHEDULED_ONLY (#6), or safe add-before-delete test failed"
fi

# Wave 1 GitHub Mirror (#94 #81-2): SSH routing for ssh://, git@gitlab.com:..., and git@github.com:... with vault SSH key (pure Bash)
GM_SSH_DIR="$SAND_DIR/gm_ssh_test"
mkdir -p "$GM_SSH_DIR/bin" "$GM_SSH_DIR/stage" "$GM_SSH_DIR/home"
cat > "$GM_SSH_DIR/bin/git" << EOF
#!/bin/bash
if [ "\$1" = "init" ]; then
    shift
    /usr/bin/git init "\$@" 2>/dev/null || git.exe init "\$@" 2>/dev/null || true
    exit 0
fi
printf 'SSH=%s|HDR=%s|ARGS=%s\n' "\${GIT_SSH_COMMAND:-}" "\${GIT_CONFIG_VALUE_0:-}" "\$*" >> "$GM_SSH_DIR/git_calls.log"
if printf '%s\n' "\$*" | grep -q 'ls-remote'; then
    printf '0123456789abcdef0123456789abcdef01234567\trefs/heads/main\n'
    exit 0
fi
exit 1
EOF
chmod +x "$GM_SSH_DIR/bin/git"
: > "$GM_SSH_DIR/git_calls.log"
if PATH="$GM_SSH_DIR/bin:$PATH" bash -c "
    set -e
    STAGE_BASE='$GM_SSH_DIR/stage'
    MIN_STAGE_FREE_MB=0
    GIT_NET_SSH='ssh -o BatchMode=yes'
    source '$GM_FN_SCRIPT'
    _is_ssh_only_repo_url 'ssh://git@github.com/org/priv.git'
    _is_ssh_only_repo_url 'git@gitlab.com:org/priv.git'
    ! _is_ssh_only_repo_url 'git@github.com:org/priv.git'
    ! _is_ssh_only_repo_url 'https://github.com/org/priv.git'

    _load_scope_token() { printf 'ghp_admin_pat_123'; return 0; }
    _prepare_admin_vault_ssh_key() { return 1; }
    resolve_remote_ref 'ssh://git@github.com/org/priv.git' 'main' 'admin' '' 'default'
    resolve_remote_ref 'git@gitlab.com:org/priv.git' 'main' 'admin' '' 'default'
    REMOTE_REF='refs/heads/main'
    sync_zip_archive 'alice' 'alice' '$GM_SSH_DIR/home' 'git@gitlab.com:org/priv.git' 'main' 'git/priv.zip' 'org/priv' 'admin' 'false' 'default' || true

    # When vault SSH key IS configured, git@github.com:... must use SSH instead of PAT HTTPS
    _prepare_admin_vault_ssh_key() { : > \"\$1\"; return 0; }
    resolve_remote_ref 'git@github.com:org/priv.git' 'main' 'admin' '' 'default'

    # When vault SSH key is absent and PAT exists, git@github.com:... falls back to HTTPS PAT
    _prepare_admin_vault_ssh_key() { return 1; }
    resolve_remote_ref 'git@github.com:org/priv.git' 'main' 'admin' '' 'default'
" && \
   [ "$(grep -c 'protocol.ssh.allow=always.*ls-remote -- ssh://git@github.com/org/priv.git' "$GM_SSH_DIR/git_calls.log")" -eq 1 ] && \
   [ "$(grep -c 'protocol.ssh.allow=always.*ls-remote -- git@gitlab.com:org/priv.git' "$GM_SSH_DIR/git_calls.log")" -ge 1 ] && \
   [ "$(grep -c 'protocol.ssh.allow=always.*fetch .*-- git@gitlab.com:org/priv.git' "$GM_SSH_DIR/git_calls.log")" -eq 1 ] && \
   grep -q 'SSH=ssh -i .*/ssh\..*\.key .*ls-remote -- git@github.com:org/priv.git' "$GM_SSH_DIR/git_calls.log" && \
   grep -q 'HDR=Authorization: Basic .*https://github.com/org/priv.git' "$GM_SSH_DIR/git_calls.log" && \
   ! grep -q 'HDR=Authorization:.*ssh://\|HDR=Authorization:.*git@gitlab\.com' "$GM_SSH_DIR/git_calls.log"; then
    pass "v-github-mirror routes ssh://, non-GitHub SSH, and vault-key git@github.com via SSH without falling into PAT HTTPS"
else
    fail "v-github-mirror SSH routing test failed: $(cat "$GM_SSH_DIR/git_calls.log" 2>/dev/null)"
fi

if ! command -v python3 >/dev/null 2>&1; then
    skip "v-github-mirror Python-backed prefs/cooldown/ctl/UI regression tests skipped (python3 not installed)"
else
# Verify v-github-mirror panel bell dispatch, per-user prefs, redaction, 24h cooldown, and v-github-mirror-ctl prefs-set
: > "$NOTIFY_TEST_DIR/panel_bells.log"
: > "$NOTIFY_TEST_DIR/panel_deleted.log"
rm -f "$NOTIFY_TEST_DIR/hestia/data/users/customadmin/notifications.conf" "$NOTIFY_TEST_DIR/hestia/data/users/alice/notifications.conf"
cat > "$NOTIFY_TEST_DIR/prefs.json" << 'EOF'
{
  "alice": { "panel_bell": "errors" },
  "bob": { "panel_bell": "off" }
}
EOF
mkdir -p "$NOTIFY_TEST_DIR/hestia/data/users/bob"
cat > "$NOTIFY_TEST_DIR/hestia/data/users/bob/user.conf" << 'EOF'
ROLE='user'
SUSPENDED='no'
CONTACT='bob@example.com'
EOF
rm -f "$NOTIFY_TEST_DIR/hestia/data/users/bob/notifications.conf"
if bash -c "
    set -e
    HESTIA='$NOTIFY_TEST_DIR/hestia'
    PREFS_FILE='$NOTIFY_TEST_DIR/prefs.json'
    STATE_FILE='$NOTIFY_TEST_DIR/gm_state.json'
    ADMIN_EMAIL=''
    FATAL_HANDLED='false'
    source '$GM_FN_SCRIPT'

    # 1. Manual UI sync for alice with panel_bell=errors skips SUCCESS & WARNING (#5, rc=2), notifies+dedups FAILED, and redacts Bearer token
    NOTIFY_ON_SUCCESS='false'
    NOTIFY_ON_WARNINGS='false'
    PANEL_NOTIFY_SCHEDULED='warnings'
    PANEL_NOTIFY_DEDUP='true'
    ALERT_COOLDOWN_HOURS=24
    OPT_NOTIFY_USER='alice'
    OPT_SCHEDULED_ONLY='false'
    REPOS_SUCCESS=('alice/repo1')
    REPOS_WARNINGS=('alice/warn1')
    REPOS_FAILED=()
    rc=0; _dispatch_panel_notification 'SUCCESS' || rc=\$?; [ \"\$rc\" -eq 2 ]
    rc=0; _dispatch_panel_notification 'WARNING' || rc=\$?; [ \"\$rc\" -eq 2 ]
    REPOS_FAILED=('alice/https://tok:secret123@github.com/org/fail Authorization: Bearer ghp_bearer_tok')
    _dispatch_panel_notification 'FAILED'
    _dispatch_panel_notification 'FAILED'

    # 2. Scheduled run with PANEL_NOTIFY_SCHEDULED=warnings skips SUCCESS (rc=2), notifies+dedups WARNING twice, and cooldown blocks identical duplicate
    OPT_NOTIFY_USER=''
    OPT_SCHEDULED_ONLY='true'
    rc=0; _dispatch_panel_notification 'SUCCESS' || rc=\$?; [ \"\$rc\" -eq 2 ]
    REPOS_WARNINGS=('<b>warning</b> with & ampersand')
    REPOS_FAILED=()
    _dispatch_panel_notification 'WARNING'
    _dispatch_panel_notification 'WARNING'
    _state_check_alert_cooldown 'WARNING'
    ! _state_check_alert_cooldown 'WARNING'
    _state_clear_alert_cooldown
    _state_check_alert_cooldown 'WARNING'

    # 3. Manual-only panel_bell policy: scheduled runs follow PANEL_NOTIFY_SCHEDULED even when user panel_bell='errors' or 'off',
    #    while manual runs honor panel_bell='off' (including crash bells)
    PANEL_NOTIFY_SCHEDULED='all'
    OPT_NOTIFY_USER='alice'
    _dispatch_panel_notification 'WARNING'
    PANEL_NOTIFY_SCHEDULED='errors'
    OPT_NOTIFY_USER='bob'
    REPOS_FAILED=('bob/fail-sched')
    _dispatch_panel_notification 'FAILED'
    _send_fatal_email_mirror 1 51
    OPT_SCHEDULED_ONLY='false'
    rc=0; _dispatch_panel_notification 'FAILED' || rc=\$?; [ \"\$rc\" -eq 2 ]
    _send_fatal_email_mirror 1 52

    # Non-admin missing-config override hides internal /etc path
    OPT_NOTIFY_USER='alice'
    OPT_SCHEDULED_ONLY='false'
    _dispatch_panel_notification 'FAILED' 'Mirror configuration is missing; contact administrator.'
" && \
   ! grep -q "^alice|GitHub Mirror sync completed|" "$NOTIFY_TEST_DIR/panel_bells.log" && \
   grep -q "^alice|GitHub Mirror sync completed with warnings|" "$NOTIFY_TEST_DIR/panel_bells.log" && \
   grep -q "^alice|GitHub Mirror sync failed|" "$NOTIFY_TEST_DIR/panel_bells.log" && \
   grep -q "^bob|GitHub Mirror sync failed|.*fail-sched" "$NOTIFY_TEST_DIR/panel_bells.log" && \
   [ "$(grep -c "^bob|GitHub Mirror sync failed|" "$NOTIFY_TEST_DIR/panel_bells.log")" -eq 1 ] && \
   grep -q "^bob|GitHub Mirror sync crashed|.*line 51" "$NOTIFY_TEST_DIR/panel_bells.log" && \
   ! grep -q "^bob|GitHub Mirror sync crashed|.*line 52" "$NOTIFY_TEST_DIR/panel_bells.log" && \
   grep -q "^alice:1$" "$NOTIFY_TEST_DIR/panel_deleted.log" && \
   [ "$(grep -c "TOPIC='GitHub Mirror sync failed'" "$NOTIFY_TEST_DIR/hestia/data/users/alice/notifications.conf")" -eq 1 ] && \
   grep -q "^alice|GitHub Mirror sync failed|.*Mirror configuration is missing; contact administrator." "$NOTIFY_TEST_DIR/panel_bells.log" && \
   ! grep -q "/etc/hestiacp-github-mirror.conf" "$NOTIFY_TEST_DIR/panel_bells.log" && \
   ! grep -q "secret123" "$NOTIFY_TEST_DIR/panel_bells.log" && \
   ! grep -q "ghp_bearer_tok" "$NOTIFY_TEST_DIR/panel_bells.log" && \
   ! grep -q "^customadmin|GitHub Mirror sync completed|" "$NOTIFY_TEST_DIR/panel_bells.log" && \
   grep -q "^customadmin|GitHub Mirror sync completed with warnings|.*&lt;b&gt;warning&lt;/b&gt;" "$NOTIFY_TEST_DIR/panel_bells.log" && \
   [ "$(grep -c "TOPIC='GitHub Mirror sync completed with warnings'" "$NOTIFY_TEST_DIR/hestia/data/users/customadmin/notifications.conf")" -eq 1 ]; then
    pass "v-github-mirror enforces manual-only personal panel_bell (#5), scheduled PANEL_NOTIFY_SCHEDULED precedence (#6), dedups unread bells, tracks cooldown, and redacts Bearer tokens"
else
    fail "v-github-mirror panel bell / prefs / cooldown test failed: $(cat "$NOTIFY_TEST_DIR/panel_bells.log")"
fi

# Regressions #2, #3, #4: Cooldown fingerprint normalization, mixed-schedule state.json preservation, and exit code 10 vs Python I/O error (1)
touch "$NOTIFY_TEST_DIR/not_a_dir"
if bash -c "
    set -e
    STATE_FILE='$NOTIFY_TEST_DIR/gm_cd_state.json'
    source '$GM_FN_SCRIPT'
    ALERT_COOLDOWN_HOURS=24
    REPOS_FAILED=()

    # #2: version YYYYMMDD_HHMMSS and in N day(s) normalize to identical fingerprint
    REPOS_WARNINGS=('backup archive version 20261208_010203 expires in 5 days')
    _state_check_alert_cooldown 'WARNING'
    REPOS_WARNINGS=('backup archive version 20261208_235959 expires in 4 day(s)')
    rc=0
    _state_check_alert_cooldown 'WARNING' || rc=\$?
    [ \"\$rc\" -eq 10 ]

    # #3: mixed-schedule state.json preserves cooldown when another mirror is still ERROR or SYNCING(WARNING)
    python3 - \"\$STATE_FILE\" << 'PYINNER'
import json, sys
p = sys.argv[1]
d = json.load(open(p, 'r', encoding='utf-8'))
d['mirrors'] = {
    'm1': {'status': 'OK'},
    'm2': {'status': 'ERROR'},
}
json.dump(d, open(p, 'w', encoding='utf-8'))
PYINNER
    _state_clear_alert_cooldown
    rc=0
    _state_check_alert_cooldown 'WARNING' || rc=\$?
    [ \"\$rc\" -eq 10 ]

    python3 - \"\$STATE_FILE\" << 'PYINNER'
import json, sys
p = sys.argv[1]
d = json.load(open(p, 'r', encoding='utf-8'))
d['mirrors']['m2'] = {'status': 'SYNCING', 'pre_sync_status': 'WARNING'}
json.dump(d, open(p, 'w', encoding='utf-8'))
PYINNER
    _state_clear_alert_cooldown
    rc=0
    _state_check_alert_cooldown 'WARNING' || rc=\$?
    [ \"\$rc\" -eq 10 ]

    # Once all mirrors are OK, _state_clear_alert_cooldown clears cooldown
    python3 - \"\$STATE_FILE\" << 'PYINNER'
import json, sys
p = sys.argv[1]
d = json.load(open(p, 'r', encoding='utf-8'))
d['mirrors']['m2'] = {'status': 'OK'}
json.dump(d, open(p, 'w', encoding='utf-8'))
PYINNER
    _state_clear_alert_cooldown
    _state_check_alert_cooldown 'WARNING'

    # #4: Python I/O error returns non-10 (exit 1) and does NOT trigger ALERT_COOLDOWN_SUPPRESSED='true'
    STATE_FILE='$NOTIFY_TEST_DIR/not_a_dir/state.json'
    io_rc=0
    _state_check_alert_cooldown 'FAILED' 2>/dev/null || io_rc=\$?
    [ \"\$io_rc\" -ne 0 ] && [ \"\$io_rc\" -ne 10 ]
    ALERT_COOLDOWN_SUPPRESSED='false'
    if [ \"\$io_rc\" -eq 10 ]; then
        ALERT_COOLDOWN_SUPPRESSED='true'
    fi
    [ \"\$ALERT_COOLDOWN_SUPPRESSED\" = 'false' ]

    # P2 #3 unit check: check mode does not write state.json; record mode persists cooldown
    STATE_FILE='$NOTIFY_TEST_DIR/gm_cd_split_state.json'
    REPOS_FAILED=('Config: missing')
    REPOS_WARNINGS=()
    _state_check_alert_cooldown 'FAILED' 'check'
    [ ! -f \"\$STATE_FILE\" ]
    _state_record_alert_cooldown 'FAILED'
    [ -f \"\$STATE_FILE\" ]
    rc=0
    _state_check_alert_cooldown 'FAILED' 'check' || rc=\$?
    [ \"\$rc\" -eq 10 ]
" && grep -q '\[ "\$rc" -eq 10 \]' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"; then
    pass "v-github-mirror normalizes cooldown fingerprints (#2), preserves mixed-schedule cooldowns (#3), distinguishes exit 10 vs I/O errors (#4), and separates check/record modes"
else
    fail "v-github-mirror cooldown normalization (#2), mixed-schedule (#3), exit-10 (#4), or check/record check failed"
fi

# Regressions P1 #1 & P2 #3 (End-to-end lock FD inheritance and missing-config/delivery-failure cooldown)
if command -v flock >/dev/null 2>&1; then
    GM_E2E_DIR="$SAND_DIR/gm_e2e"
    mkdir -p "$GM_E2E_DIR/hestia/bin" "$GM_E2E_DIR/hestia/conf" "$GM_E2E_DIR/hestia/data/users/customadmin" "$GM_E2E_DIR/hestia/web/inc" "$GM_E2E_DIR/home" "$GM_E2E_DIR/uconfs" "$GM_E2E_DIR/vault" "$GM_E2E_DIR/cache"
    cat > "$GM_E2E_DIR/hestia/conf/hestia.conf" << 'EOF'
ROOT_USER='customadmin'
EOF
    cat > "$GM_E2E_DIR/hestia/data/users/customadmin/user.conf" << 'EOF'
ROLE='admin'
SUSPENDED='no'
CONTACT='admin@example.com'
EOF
    # Create sandboxed v-github-mirror neutralizing only the EUID=0 root gate and /etc/profile
    sed -e 's/^if \[ "\${EUID:-\$(id -u)}" -ne 0 \]; then$/if false; then/' -e 's|^source /etc/profile$|:|' \
        "$REPO_ROOT/scripts/github-mirror/v-github-mirror" > "$GM_E2E_DIR/v-github-mirror-sandbox"
    chmod +x "$GM_E2E_DIR/v-github-mirror-sandbox"

    # P1 #1 Part A: v-github-mirror --inherited-lock-fd validation & direct non-9 FD inheritance
    inv_fd1_rc=0; bash "$REPO_ROOT/scripts/github-mirror/v-github-mirror" --inherited-lock-fd 2 >/dev/null 2>&1 || inv_fd1_rc=$?
    inv_fd2_rc=0; bash "$REPO_ROOT/scripts/github-mirror/v-github-mirror" --inherited-lock-fd abc >/dev/null 2>&1 || inv_fd2_rc=$?
    : > "$GM_E2E_DIR/empty.conf"
    cat > "$GM_E2E_DIR/e2e.settings" << 'EOF'
PANEL_NOTIFY_SCHEDULED="errors"
PANEL_NOTIFY_DEDUP="true"
ALERT_COOLDOWN_HOURS=24
EOF
    e2e_fd11_rc=0
    (
        exec 11>"$GM_E2E_DIR/fd11.lock"
        HESTIA="$GM_E2E_DIR/hestia" CONFIG_FILE="$GM_E2E_DIR/empty.conf" SETTINGS_FILE="$GM_E2E_DIR/e2e.settings" \
        PREFS_FILE="$GM_E2E_DIR/missing-prefs.json" STATE_FILE="$GM_E2E_DIR/fd_state.json" LOG_FILE="$GM_E2E_DIR/fd11.log" \
        VAULT_DIR="$GM_E2E_DIR/vault" VAULT_KEY_FILE="$GM_E2E_DIR/.vkey" MIRROR_LOCK_FILE="$GM_E2E_DIR/fd11.lock" \
        bash "$GM_E2E_DIR/v-github-mirror-sandbox" --inherited-lock-fd 11 --scheduled >/dev/null 2>&1
    ) || e2e_fd11_rc=$?

    e2e_fd13_rc=0
    (
        exec 13>"$GM_E2E_DIR/fd13.lock"
        HESTIA="$GM_E2E_DIR/hestia" CONFIG_FILE="$GM_E2E_DIR/empty.conf" SETTINGS_FILE="$GM_E2E_DIR/e2e.settings" \
        PREFS_FILE="$GM_E2E_DIR/missing-prefs.json" STATE_FILE="$GM_E2E_DIR/fd_state.json" LOG_FILE="$GM_E2E_DIR/fd13.log" \
        VAULT_DIR="$GM_E2E_DIR/vault" VAULT_KEY_FILE="$GM_E2E_DIR/.vkey" MIRROR_LOCK_FILE="$GM_E2E_DIR/fd13.lock" \
        bash "$GM_E2E_DIR/v-github-mirror-sandbox" --inherited-lock-fd 13 --scheduled >/dev/null 2>&1
    ) || e2e_fd13_rc=$?

    cat > "$GM_E2E_DIR/fd_closed_state.json" << 'EOF'
{"mirrors":{"m1":{"status":"SYNCING","pre_sync_status":"OK","sync_nonce":"nonce1234"}},"updated_at":"2026-12-08T00:00:00Z"}
EOF
    e2e_fd12_closed_rc=0
    HESTIA="$GM_E2E_DIR/hestia" CONFIG_FILE="$GM_E2E_DIR/empty.conf" SETTINGS_FILE="$GM_E2E_DIR/e2e.settings" \
    PREFS_FILE="$GM_E2E_DIR/missing-prefs.json" STATE_FILE="$GM_E2E_DIR/fd_closed_state.json" LOG_FILE="$GM_E2E_DIR/fd12.log" \
    VAULT_DIR="$GM_E2E_DIR/vault" VAULT_KEY_FILE="$GM_E2E_DIR/.vkey" MIRROR_LOCK_FILE="$GM_E2E_DIR/fd12.lock" \
    bash "$GM_E2E_DIR/v-github-mirror-sandbox" --inherited-lock-fd 12 --sync-nonce nonce1234 --scheduled >/dev/null 2>&1 12>&- || e2e_fd12_closed_rc=$?

    if [ "$inv_fd1_rc" -eq 2 ] && [ "$inv_fd2_rc" -eq 2 ] && \
       [ "$e2e_fd11_rc" -eq 0 ] && ! grep -q "Another instance is already running" "$GM_E2E_DIR/fd11.log" && \
       [ "$e2e_fd13_rc" -eq 0 ] && ! grep -q "Another instance is already running" "$GM_E2E_DIR/fd13.log" && \
       [ "$e2e_fd12_closed_rc" -eq 0 ] && grep -q "Another instance is already running" "$GM_E2E_DIR/fd12.log" && \
       grep -q '"status": "OK"' "$GM_E2E_DIR/fd_closed_state.json"; then
        pass "v-github-mirror --inherited-lock-fd validates bounds, accepts non-9 FDs (11, 13), and reverts nonce on closed FD"
    else
        fail "v-github-mirror --inherited-lock-fd direct check failed (inv1=$inv_fd1_rc inv2=$inv_fd2_rc fd11=$e2e_fd11_rc fd13=$e2e_fd13_rc fd12=$e2e_fd12_closed_rc)"
    fi

    # #81-7: --audit skips sync lock acquisition even while MIRROR_LOCK_FILE is exclusively locked
    : > "$GM_E2E_DIR/audit_lock.log"
    printf 'ghp_dummy1234567890\n' > "$GM_E2E_DIR/audit.tok"
    chmod 600 "$GM_E2E_DIR/audit.tok"
    audit_lock_rc=0
    (
        flock -x 9
        HESTIA="$GM_E2E_DIR/hestia" CONFIG_FILE="$GM_E2E_DIR/empty.conf" SETTINGS_FILE="$GM_E2E_DIR/e2e.settings" \
        PREFS_FILE="$GM_E2E_DIR/missing-prefs.json" STATE_FILE="$GM_E2E_DIR/audit_lock_state.json" LOG_FILE="$GM_E2E_DIR/audit_lock.log" \
        VAULT_DIR="$GM_E2E_DIR/vault" VAULT_KEY_FILE="$GM_E2E_DIR/.vkey" VAULT_LIB="$REPO_ROOT/scripts/github-mirror/lib/vault.py" \
        TOKEN_FILE="$GM_E2E_DIR/audit.tok" GITHUB_API_AUDIT="false" GITHUB_API_BASE="disabled://127.0.0.1" \
        MIRROR_LOCK_FILE="$GM_E2E_DIR/audit.lock" \
        bash "$GM_E2E_DIR/v-github-mirror-sandbox" --audit >/dev/null 2>&1
    ) 9>"$GM_E2E_DIR/audit.lock" || audit_lock_rc=$?
    if [ "$audit_lock_rc" -eq 0 ] && ! grep -q "Another instance is already running" "$GM_E2E_DIR/audit_lock.log"; then
        pass "v-github-mirror --audit skips sync lock acquisition while another sync holds MIRROR_LOCK_FILE"
    else
        fail "v-github-mirror --audit unexpectedly blocked on MIRROR_LOCK_FILE (rc=$audit_lock_rc)"
    fi

    # P1 #1 Part B: v-github-mirror-ctl sync --async spawns real child inheriting non-9 FD > 9 without preexec_fn FD 9 dup
    if python3 - "$REPO_ROOT/scripts/github-mirror/v-github-mirror-ctl" "$GM_E2E_DIR" << 'PYEOF'
import json, os, subprocess, sys, time

ctl, edir = sys.argv[1:3]
env = dict(os.environ)
env["HESTIA"] = os.path.join(edir, "hestia")
env["HOME_ROOT"] = os.path.join(edir, "home")
env["CONFIG_FILE"] = os.path.join(edir, "async.conf")
env["SETTINGS_FILE"] = os.path.join(edir, "e2e.settings")
env["QUOTAS_FILE"] = os.path.join(edir, "async-quotas.json")
env["PREFS_FILE"] = os.path.join(edir, "async-prefs.json")
env["USER_CONF_DIR"] = os.path.join(edir, "uconfs")
env["VAULT_DIR"] = os.path.join(edir, "vault")
env["VAULT_KEY_FILE"] = os.path.join(edir, ".vkey")
env["STATE_FILE"] = os.path.join(edir, "async-state.json")
env["CACHE_DIR"] = os.path.join(edir, "cache")
env["LOG_FILE"] = os.path.join(edir, "async.log")
env["MIRROR_LOCK_FILE"] = os.path.join(edir, "async.lock")
env["HESTIA_MIRROR_CTL_TEST_MODE"] = "1"
open(env["CONFIG_FILE"], "w").close()

ready_flag = os.path.join(edir, "worker.ready")
stop_flag = os.path.join(edir, "worker.stop")
result_file = os.path.join(edir, "worker.result")
for p in (ready_flag, stop_flag, result_file):
    if os.path.exists(p):
        os.unlink(p)

worker_path = os.path.join(edir, "async-mock-worker")
with open(worker_path, "w", encoding="utf-8") as fh:
    fh.write(f"""#!/bin/bash
lfd=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --inherited-lock-fd) lfd="$2"; shift 2 ;;
        *) shift ;;
    esac
done
fd9_open=0
if (: >&9) 2>/dev/null; then
    fd9_open=1
fi
flock_ok=0
if [ -n "$lfd" ] && [ "$lfd" -gt 9 ] 2>/dev/null; then
    if eval "exec 9>&${{lfd}}" 2>/dev/null && eval "exec ${{lfd}}>&-" 2>/dev/null && flock -n 9 2>/dev/null; then
        flock_ok=1
    fi
fi
printf 'lfd=%s fd9_open=%s flock_ok=%s\\n' "$lfd" "$fd9_open" "$flock_ok" > "{result_file}"
touch "{ready_flag}"
for _ in $(seq 1 50); do
    [ -f "{stop_flag}" ] && break
    sleep 0.1
done
exit 0
""")
os.chmod(worker_path, 0o755)
env["MIRROR_BIN"] = worker_path

add_res = json.loads(subprocess.check_output([
    ctl, "add", "--actor", "customadmin", "--user", "customadmin",
    "--repo", "https://github.com/org/async-demo.git", "--branch", "main", "--dest", "git/async-demo"
], env=env, text=True))
mid = add_res["mirror"]["id"]

# Hold FDs 4..10 open across ctl spawn so ctl's os.open(MIRROR_LOCK_FILE) gets an FD > 9
held_fds = []
try:
    devnull_r = os.open(os.devnull, os.O_RDONLY)
    held_fds.append(devnull_r)
    for target_fd in range(4, 11):
        try:
            os.fstat(target_fd)
        except OSError:
            os.dup2(devnull_r, target_fd)
            held_fds.append(target_fd)
    start_res = json.loads(subprocess.check_output(
        [ctl, "sync", "--id", mid, "--actor", "customadmin", "--async"],
        env=env, text=True, close_fds=False
    ))
    assert start_res.get("status") == "started" and start_res.get("async") is True, start_res
finally:
    for fd in set(held_fds):
        try:
            os.close(fd)
        except OSError:
            pass

for _ in range(50):
    if os.path.exists(ready_flag):
        break
    time.sleep(0.1)
assert os.path.exists(ready_flag), "Async mock worker did not become ready"

# While worker holds the inherited lock FD, a second async sync must see the lock held
busy_res = subprocess.run([ctl, "sync", "--id", mid, "--actor", "customadmin", "--async"], env=env, capture_output=True, text=True)
open(stop_flag, "w").close()
assert busy_res.returncode != 0 and "already running" in (busy_res.stderr + busy_res.stdout).lower(), busy_res.stderr

res_txt = open(result_file, "r", encoding="utf-8").read().strip()
kv = dict(part.split("=", 1) for part in res_txt.split())
assert int(kv["lfd"]) > 9, f"Expected non-9 FD > 9, got {res_txt}"
assert kv["fd9_open"] == "0", f"FD 9 should not be pre-duplicated via preexec_fn: {res_txt}"
assert kv["flock_ok"] == "1", f"flock -n on inherited non-9 FD failed: {res_txt}"
PYEOF
    then
        pass "v-github-mirror-ctl sync --async passes non-9 lock FD > 9 via pass_fds without preexec_fn FD 9 dup"
    else
        fail "v-github-mirror-ctl sync --async lock FD inheritance test failed"
    fi

    # P2 #3: Scheduled run with missing CONFIG_FILE respects 24h cooldown AND delivery failure does NOT record cooldown
    cat > "$GM_E2E_DIR/hestia/web/inc/mail-wrapper.php" << EOF
#!/bin/bash
printf '%s\n' "\$*" >> "$GM_E2E_DIR/cd_mail.log"
cat >/dev/null
exit "\${MOCK_MAIL_RC:-0}"
EOF
    cat > "$GM_E2E_DIR/hestia/bin/v-add-user-notification" << EOF
#!/bin/bash
printf '%s|%s|%s\n' "\$1" "\$2" "\$3" >> "$GM_E2E_DIR/cd_bell.log"
exit "\${MOCK_BELL_RC:-0}"
EOF
    chmod +x "$GM_E2E_DIR/hestia/web/inc/mail-wrapper.php" "$GM_E2E_DIR/hestia/bin/v-add-user-notification"

    : > "$GM_E2E_DIR/cd_mail.log"
    : > "$GM_E2E_DIR/cd_bell.log"
    rm -f "$GM_E2E_DIR/cd_state.json" "$GM_E2E_DIR/cd.log"
    cd1_rc=0
    HESTIA="$GM_E2E_DIR/hestia" CONFIG_FILE="$GM_E2E_DIR/does-not-exist.conf" SETTINGS_FILE="$GM_E2E_DIR/e2e.settings" \
    PREFS_FILE="$GM_E2E_DIR/missing-prefs.json" STATE_FILE="$GM_E2E_DIR/cd_state.json" LOG_FILE="$GM_E2E_DIR/cd.log" \
    VAULT_DIR="$GM_E2E_DIR/vault" VAULT_KEY_FILE="$GM_E2E_DIR/.vkey" MIRROR_LOCK_FILE="$GM_E2E_DIR/cd.lock" \
    bash "$GM_E2E_DIR/v-github-mirror-sandbox" --scheduled >/dev/null 2>&1 || cd1_rc=$?
    cd1_mails=$(wc -l < "$GM_E2E_DIR/cd_mail.log" | tr -d '[:space:]')
    cd1_bells=$(wc -l < "$GM_E2E_DIR/cd_bell.log" | tr -d '[:space:]')

    cd2_rc=0
    HESTIA="$GM_E2E_DIR/hestia" CONFIG_FILE="$GM_E2E_DIR/does-not-exist.conf" SETTINGS_FILE="$GM_E2E_DIR/e2e.settings" \
    PREFS_FILE="$GM_E2E_DIR/missing-prefs.json" STATE_FILE="$GM_E2E_DIR/cd_state.json" LOG_FILE="$GM_E2E_DIR/cd.log" \
    VAULT_DIR="$GM_E2E_DIR/vault" VAULT_KEY_FILE="$GM_E2E_DIR/.vkey" MIRROR_LOCK_FILE="$GM_E2E_DIR/cd.lock" \
    bash "$GM_E2E_DIR/v-github-mirror-sandbox" --scheduled >/dev/null 2>&1 || cd2_rc=$?
    cd2_mails=$(wc -l < "$GM_E2E_DIR/cd_mail.log" | tr -d '[:space:]')
    cd2_bells=$(wc -l < "$GM_E2E_DIR/cd_bell.log" | tr -d '[:space:]')

    # Delivery failure case: both mail & bell fail -> state.json lacks cooldown fingerprint -> recovery run delivers
    rm -f "$GM_E2E_DIR/cd_state.json" "$GM_E2E_DIR/cd_fail.log"
    : > "$GM_E2E_DIR/cd_mail.log"
    : > "$GM_E2E_DIR/cd_bell.log"
    cd3_rc=0
    MOCK_MAIL_RC=1 MOCK_BELL_RC=1 \
    HESTIA="$GM_E2E_DIR/hestia" CONFIG_FILE="$GM_E2E_DIR/does-not-exist.conf" SETTINGS_FILE="$GM_E2E_DIR/e2e.settings" \
    PREFS_FILE="$GM_E2E_DIR/missing-prefs.json" STATE_FILE="$GM_E2E_DIR/cd_state.json" LOG_FILE="$GM_E2E_DIR/cd_fail.log" \
    VAULT_DIR="$GM_E2E_DIR/vault" VAULT_KEY_FILE="$GM_E2E_DIR/.vkey" MIRROR_LOCK_FILE="$GM_E2E_DIR/cd.lock" \
    bash "$GM_E2E_DIR/v-github-mirror-sandbox" --scheduled >/dev/null 2>&1 || cd3_rc=$?
    no_cd_recorded=false
    if [ ! -f "$GM_E2E_DIR/cd_state.json" ] || ! grep -q '"scheduled_alert_cooldowns"' "$GM_E2E_DIR/cd_state.json"; then
        no_cd_recorded=true
    fi

    : > "$GM_E2E_DIR/cd_mail.log"
    : > "$GM_E2E_DIR/cd_bell.log"
    cd4_rc=0
    MOCK_MAIL_RC=0 MOCK_BELL_RC=0 \
    HESTIA="$GM_E2E_DIR/hestia" CONFIG_FILE="$GM_E2E_DIR/does-not-exist.conf" SETTINGS_FILE="$GM_E2E_DIR/e2e.settings" \
    PREFS_FILE="$GM_E2E_DIR/missing-prefs.json" STATE_FILE="$GM_E2E_DIR/cd_state.json" LOG_FILE="$GM_E2E_DIR/cd_fail.log" \
    VAULT_DIR="$GM_E2E_DIR/vault" VAULT_KEY_FILE="$GM_E2E_DIR/.vkey" MIRROR_LOCK_FILE="$GM_E2E_DIR/cd.lock" \
    bash "$GM_E2E_DIR/v-github-mirror-sandbox" --scheduled >/dev/null 2>&1 || cd4_rc=$?
    cd4_mails=$(wc -l < "$GM_E2E_DIR/cd_mail.log" | tr -d '[:space:]')
    cd4_bells=$(wc -l < "$GM_E2E_DIR/cd_bell.log" | tr -d '[:space:]')

    if [ "$cd1_rc" -eq 1 ] && [ "$cd1_mails" -eq 1 ] && [ "$cd1_bells" -eq 1 ] && \
       [ "$cd2_rc" -eq 1 ] && [ "$cd2_mails" -eq 1 ] && [ "$cd2_bells" -eq 1 ] && \
       grep -q "Suppressing duplicate scheduled alert" "$GM_E2E_DIR/cd.log" && \
       [ "$cd3_rc" -eq 1 ] && [ "$no_cd_recorded" = true ] && \
       [ "$cd4_rc" -eq 1 ] && [ "$cd4_mails" -eq 1 ] && [ "$cd4_bells" -eq 1 ] && \
       grep -q '"scheduled_alert_cooldowns"' "$GM_E2E_DIR/cd_state.json"; then
        pass "v-github-mirror enforces 24h cooldown on missing CONFIG_FILE and avoids recording cooldown when email/bell delivery fails"
    else
        fail "v-github-mirror missing-config/delivery-failure cooldown test failed (cd1=$cd1_rc/$cd1_mails/$cd1_bells cd2=$cd2_rc/$cd2_mails/$cd2_bells no_cd=$no_cd_recorded cd4=$cd4_rc/$cd4_mails/$cd4_bells)"
    fi
else
    skip "v-github-mirror --inherited-lock-fd and missing-config cooldown e2e tests skipped (flock not installed)"
fi

if python3 - "$REPO_ROOT/scripts/github-mirror/v-github-mirror-ctl" "$NOTIFY_TEST_DIR" << 'PYEOF'
import json, os, shlex, subprocess
ctl, tdir = __import__("sys").argv[1:3]
env = dict(os.environ)
env["HESTIA"] = os.path.join(tdir, "hestia")
env["HOME_ROOT"] = os.path.join(tdir, "home")
env["CONFIG_FILE"] = os.path.join(tdir, "gm.conf")
env["SETTINGS_FILE"] = os.path.join(tdir, "gm.settings")
env["QUOTAS_FILE"] = os.path.join(tdir, "quotas.json")
env["PREFS_FILE"] = os.path.join(tdir, "prefs2.json")
env["USER_CONF_DIR"] = os.path.join(tdir, "uconfs")
env["VAULT_DIR"] = os.path.join(tdir, "vault")
env["VAULT_KEY_FILE"] = os.path.join(tdir, ".vkey")
env["STATE_FILE"] = os.path.join(tdir, "state2.json")
env["CACHE_DIR"] = os.path.join(tdir, "cache")
env["LOG_FILE"] = os.path.join(tdir, "gm.log")
env["HESTIA_MIRROR_CTL_TEST_MODE"] = "1"
open(env["CONFIG_FILE"], "w").close()
os.makedirs(env["USER_CONF_DIR"], exist_ok=True)
res = json.loads(subprocess.check_output([ctl, "prefs-set", "--actor", "alice", "--panel-bell", "off"], env=env, text=True))
assert res == {"status": "ok", "actor": "alice", "panel_bell": "off"}, res
lst = json.loads(subprocess.check_output([ctl, "list", "--json", "--actor", "alice"], env=env, text=True))
assert lst.get("user_prefs") == {"panel_bell": "off"}, lst
st_out = json.loads(subprocess.check_output([ctl, "settings-set", "--actor", "customadmin", "--panel-notify-scheduled", "errors"], env=env, text=True))
assert st_out["settings"]["panel_notify_scheduled"] == "errors", st_out

# Regression #1: load_settings/save_settings preserves all 6 Smart Backup Retention keys and custom extra keys
with open(env["SETTINGS_FILE"], "w", encoding="utf-8") as fh:
    fh.write(
        'DEFAULT_SCHEDULE="daily"\n'
        'ENABLE_DAILY_BACKUPS="true"\n'
        'DAILY_BACKUPS_COUNT=14\n'
        'ENABLE_WEEKLY_BACKUPS="true"\n'
        'WEEKLY_BACKUPS_COUNT=8\n'
        'ENABLE_MONTHLY_BACKUPS="true"\n'
        'MONTHLY_BACKUPS_COUNT=6\n'
        'CUSTOM_EXTRA_KEY="keep me"\n'
    )
st_keep = json.loads(subprocess.check_output([ctl, "settings-set", "--actor", "customadmin", "--default-schedule", "weekly"], env=env, text=True))
assert st_keep["settings"]["default_schedule"] == "weekly"
assert st_keep["settings"]["enable_daily_backups"] is True and st_keep["settings"]["daily_backups_count"] == 14
assert st_keep["settings"]["enable_weekly_backups"] is True and st_keep["settings"]["weekly_backups_count"] == 8
assert st_keep["settings"]["enable_monthly_backups"] is True and st_keep["settings"]["monthly_backups_count"] == 6
raw_saved = open(env["SETTINGS_FILE"], "r", encoding="utf-8").read()
assert 'ENABLE_DAILY_BACKUPS="true"' in raw_saved and "DAILY_BACKUPS_COUNT=14" in raw_saved
assert 'ENABLE_WEEKLY_BACKUPS="true"' in raw_saved and "WEEKLY_BACKUPS_COUNT=8" in raw_saved
assert 'ENABLE_MONTHLY_BACKUPS="true"' in raw_saved and "MONTHLY_BACKUPS_COUNT=6" in raw_saved
extra_vals = [ln.split("=", 1)[1] for ln in raw_saved.splitlines() if ln.startswith("CUSTOM_EXTRA_KEY=")]
assert len(extra_vals) == 1 and shlex.split(extra_vals[0]) == ["keep me"], raw_saved

# Regression #5: synchronous cmd_sync passes --notify-user <actor>
mock_mirror = os.path.join(tdir, "mock-v-github-mirror")
sync_log = os.path.join(tdir, "sync_args.log")
with open(mock_mirror, "w", encoding="utf-8") as fh:
    fh.write(f'#!/bin/bash\nprintf "%s\\n" "$*" > "{sync_log}"\nexit 0\n')
os.chmod(mock_mirror, 0o755)
env_sync = dict(env)
env_sync["MIRROR_BIN"] = mock_mirror
add_m = json.loads(subprocess.check_output([ctl, "add", "--actor", "alice", "--user", "alice", "--repo", "https://github.com/org/demo.git", "--branch", "main", "--dest", "git/demo"], env=env_sync, text=True))
subprocess.check_call([ctl, "sync", "--id", add_m["mirror"]["id"], "--actor", "alice"], env=env_sync, stdout=subprocess.DEVNULL)
sync_args = open(sync_log, "r", encoding="utf-8").read()
assert "--notify-user alice" in sync_args and add_m["mirror"]["id"] in sync_args, sync_args

# Regression #8: --impersonated forces non-admin on ROLE='admin' target
imp_list = json.loads(subprocess.check_output([ctl, "--impersonated", "list", "--json", "--actor", "customadmin"], env=env, text=True))
assert imp_list.get("is_admin") is False, imp_list
imp_set = subprocess.run([ctl, "--impersonated", "settings-set", "--actor", "customadmin", "--default-schedule", "daily"], env=env, capture_output=True, text=True)
assert imp_set.returncode != 0, imp_set.stdout

# Regression #10: resolve_actor(None) resolves renamed ROOT_USER from hestia.conf/user.conf and falls back across ROLE='admin'
ctl_raw = open(ctl, "r", encoding="utf-8").read()
py_body = ctl_raw.split("exec 3<< 'PYEOF'\n", 1)[1].split("\nPYEOF\n", 1)[0]
r10_dir = os.path.join(tdir, "r10_hestia")
os.makedirs(os.path.join(r10_dir, "conf"), exist_ok=True)
os.makedirs(os.path.join(r10_dir, "data", "users", "renamedadmin"), exist_ok=True)
os.makedirs(os.path.join(r10_dir, "data", "users", "secadmin"), exist_ok=True)
open(os.path.join(r10_dir, "conf", "hestia.conf"), "w").write("ROOT_USER='renamedadmin'\n")
open(os.path.join(r10_dir, "data", "users", "renamedadmin", "user.conf"), "w").write("ROLE='admin'\nSUSPENDED='no'\n")
open(os.path.join(r10_dir, "data", "users", "secadmin", "user.conf"), "w").write("ROLE='admin'\nSUSPENDED='no'\n")
ns = {"__name__": "test_ctl"}
old_euid = os.geteuid
old_su = os.environ.pop("SUDO_USER", None)
old_sid = os.environ.pop("SUDO_UID", None)
old_vault_lib = os.environ.get("VAULT_LIB")
old_gm_dir = os.environ.get("GM_CTL_SCRIPT_DIR")
try:
    os.geteuid = lambda: 65534
    os.environ["VAULT_LIB"] = os.path.join(os.path.dirname(ctl), "lib", "vault.py")
    os.environ["GM_CTL_SCRIPT_DIR"] = os.path.dirname(ctl)
    exec(compile(py_body, ctl, "exec"), ns)
    os.geteuid = lambda: 0
    ns["HESTIA"] = r10_dir
    ns["IMPERSONATED_MODE"] = False
    assert ns["resolve_actor"](None) == ("renamedadmin", True), ns["resolve_actor"](None)
    ns["IMPERSONATED_MODE"] = True
    assert ns["resolve_actor"](None) == ("renamedadmin", False), ns["resolve_actor"](None)
    ns["IMPERSONATED_MODE"] = False
    open(os.path.join(r10_dir, "data", "users", "renamedadmin", "user.conf"), "w").write("ROLE='admin'\nSUSPENDED='yes'\n")
    assert ns["resolve_actor"](None) == ("secadmin", True), ns["resolve_actor"](None)
finally:
    os.geteuid = old_euid
    if old_su is not None:
        os.environ["SUDO_USER"] = old_su
    if old_sid is not None:
        os.environ["SUDO_UID"] = old_sid
    if old_vault_lib is None:
        os.environ.pop("VAULT_LIB", None)
    else:
        os.environ["VAULT_LIB"] = old_vault_lib
    if old_gm_dir is None:
        os.environ.pop("GM_CTL_SCRIPT_DIR", None)
    else:
        os.environ["GM_CTL_SCRIPT_DIR"] = old_gm_dir

# Regression #11: cmd_prefs_set fails closed on corrupt prefs.json instead of wiping other users
for bad_payload in ("{corrupt json", "[]"):
    with open(env["PREFS_FILE"], "w", encoding="utf-8") as fh:
        fh.write(bad_payload)
    bad_res = subprocess.run([ctl, "prefs-set", "--actor", "alice", "--panel-bell", "off"], env=env, capture_output=True, text=True)
    assert bad_res.returncode != 0 and "corrupt" in (bad_res.stderr + bad_res.stdout).lower(), bad_res.stderr
    assert open(env["PREFS_FILE"], "r", encoding="utf-8").read() == bad_payload
PYEOF
then
    pass "v-github-mirror-ctl regressions (#1 retention/extra keys, #5 sync --notify-user, #8 --impersonated, #10 ROOT_USER, #11 corrupt prefs) passed"
else
    fail "v-github-mirror-ctl Wave 1 regression test failed"
fi

# Wave 1 GitHub Mirror (#94) Python-backed regressions: scoped drift clearing, non-nonce SYNCING revert,
# non-admin AUDIT_IGNORE_REPOS isolation, URLError/403 skipping 60s cache, and vault.py atomic ensure_master_key
GM_W1_DIR="$SAND_DIR/gm_wave1_py"
mkdir -p "$GM_W1_DIR/state" "$GM_W1_DIR/vault" "$GM_W1_DIR/cache" "$GM_W1_DIR/uconfs" "$GM_W1_DIR/home/admin" "$GM_W1_DIR/home/alice" "$GM_W1_DIR/hestia/conf" "$GM_W1_DIR/hestia/data/users/admin" "$GM_W1_DIR/hestia/data/users/alice"
cat > "$GM_W1_DIR/hestia/conf/hestia.conf" << 'EOF'
ROOT_USER='admin'
EOF
cat > "$GM_W1_DIR/hestia/data/users/admin/user.conf" << 'EOF'
ROLE='admin'
SUSPENDED='no'
EOF
cat > "$GM_W1_DIR/hestia/data/users/alice/user.conf" << 'EOF'
ROLE='user'
SUSPENDED='no'
EOF
if bash -c "
    set -e
    STATE_FILE='$GM_W1_DIR/state/drift-state.json'
    STAGE_BASE='$GM_W1_DIR/stage'
    OPT_SCOPE='admin'
    source '$GM_FN_SCRIPT'
    cat > \"\$STATE_FILE\" << 'JSONEOF'
{
  \"mirrors\": {
    \"m_admin_resolved\": {\"managed_by\": \"admin\", \"user\": \"alice\", \"repo_url\": \"https://github.com/org/resolved.git\", \"status\": \"WARNING\", \"warnings\": [\"stale warn\"]},
    \"m_admin_still\": {\"managed_by\": \"admin\", \"user\": \"bob\", \"repo_url\": \"https://github.com/org/still.git\", \"status\": \"WARNING\", \"warnings\": [\"old\"]},
    \"m_user_other\": {\"managed_by\": \"user\", \"user\": \"charlie\", \"repo_url\": \"https://github.com/org/charlie.git\", \"status\": \"WARNING\", \"warnings\": [\"charlie warn\"]},
    \"m_non_nonce\": {\"managed_by\": \"admin\", \"user\": \"alice\", \"repo_url\": \"https://github.com/org/nonnonce.git\", \"status\": \"SYNCING\", \"pre_sync_status\": \"OK\"},
    \"m_other_nonce\": {\"managed_by\": \"admin\", \"user\": \"bob\", \"repo_url\": \"https://github.com/org/other.git\", \"status\": \"SYNCING\", \"pre_sync_status\": \"WARNING\", \"sync_nonce\": \"keepme\"}
  }
}
JSONEOF
    drift_lines='{\"mirror_id\":\"m_admin_still\",\"scope\":\"admin\",\"user\":\"bob\",\"slug\":\"org/still\",\"msg\":\"Archived repository\"}'
    audited_mids=\$'m_admin_resolved\nm_admin_still'
    _state_record_drift \"\$drift_lines\" 'admin' \"\$audited_mids\" '1'
    _state_update_mirror 'm_admin_still' 'admin' 'bob' 'https://github.com/org/still.git' 'main' 'git/still' 'overwrite' '1' 'daily' 'daily' 'OK' '' '' '' '0' '1' ''
    CURRENT_SYNC_MIRROR_ID='m_non_nonce'
    CURRENT_SYNC_PRE_STATUS='OK'
    OPT_SYNC_NONCE=''
    ADMIN_EMAIL=''
    FATAL_HANDLED='false'
    _on_exit_mirror 1 123
" && python3 - "$GM_W1_DIR/state/drift-state.json" "$REPO_ROOT/scripts/github-mirror/v-github-mirror-ctl" "$REPO_ROOT/scripts/github-mirror/lib/vault.py" "$GM_W1_DIR" << 'PYEOF'
import http.server, importlib.util, json, os, stat, subprocess, sys, threading

state_path, ctl, vpath, wdir = sys.argv[1:5]
st = json.load(open(state_path, "r", encoding="utf-8"))["mirrors"]
assert st["m_admin_resolved"]["status"] == "OK" and st["m_admin_resolved"]["warnings"] == [], st["m_admin_resolved"]
assert st["m_admin_still"]["status"] == "OK" and st["m_admin_still"]["warnings"] == [], st["m_admin_still"]
assert st["m_user_other"]["status"] == "WARNING" and st["m_user_other"]["warnings"] == ["charlie warn"], st["m_user_other"]
assert st["m_non_nonce"]["status"] == "OK", st["m_non_nonce"]
assert st["m_other_nonce"]["status"] == "SYNCING" and st["m_other_nonce"]["sync_nonce"] == "keepme", st["m_other_nonce"]

# vault.py ensure_master_key atomic creation & no leftover .tmp files
spec = importlib.util.spec_from_file_location("gm_vault_w1", vpath)
vmod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vmod)
kfile = os.path.join(wdir, "vault", ".atomic.key")
vdir = os.path.join(wdir, "vault", "slots")
k1 = vmod.ensure_master_key(master_key_file=kfile, vault_dir=vdir)
k2 = vmod.ensure_master_key(master_key_file=kfile, vault_dir=vdir)
assert len(k1) == 32 and k1 == k2
assert (stat.S_IMODE(os.stat(kfile).st_mode) & 0o777) == 0o400
assert not [fn for fn in os.listdir(os.path.dirname(kfile)) if ".atomic.key.tmp." in fn]

# Non-admin add/edit does NOT remove global AUDIT_IGNORE_REPOS & HTTP 403/URLError skips 60s catalog cache
class ErrHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(403)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"message":"Forbidden"}')
    def log_message(self, *args):
        return

srv = http.server.HTTPServer(("127.0.0.1", 0), ErrHandler)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
try:
    env = dict(os.environ)
    env["HESTIA"] = os.path.join(wdir, "hestia")
    env["HOME_ROOT"] = os.path.join(wdir, "home")
    env["CONFIG_FILE"] = os.path.join(wdir, "gm.conf")
    env["SETTINGS_FILE"] = os.path.join(wdir, "gm.settings")
    env["QUOTAS_FILE"] = os.path.join(wdir, "quotas.json")
    env["PREFS_FILE"] = os.path.join(wdir, "prefs.json")
    env["USER_CONF_DIR"] = os.path.join(wdir, "uconfs")
    env["VAULT_DIR"] = vdir
    env["VAULT_KEY_FILE"] = kfile
    env["STATE_FILE"] = os.path.join(wdir, "ctl-state.json")
    env["CACHE_DIR"] = os.path.join(wdir, "cache")
    env["LOG_FILE"] = os.path.join(wdir, "gm.log")
    env["HESTIA_MIRROR_CTL_TEST_MODE"] = "1"
    open(env["CONFIG_FILE"], "w").close()

    subprocess.check_call([ctl, "settings-set", "--actor", "admin", "--audit-ignore-repos", "org/keep-ignored"], env=env, stdout=subprocess.DEVNULL)
    subprocess.check_call([ctl, "add", "--actor", "alice", "--user", "alice", "--repo", "https://github.com/org/keep-ignored.git", "--branch", "main", "--dest", "git/keep-ignored"], env=env, stdout=subprocess.DEVNULL)
    after_u = json.loads(subprocess.check_output([ctl, "settings-get", "--actor", "admin"], env=env, text=True))
    assert after_u["settings"]["audit_ignore_repos"] == "org/keep-ignored", after_u

    env["GITHUB_API_BASE"] = f"http://127.0.0.1:{port}"
    subprocess.run([ctl, "token-set", "--actor", "admin", "--scope", "admin"], input="ghp_test_403\n", text=True, env=env, check=True, stdout=subprocess.DEVNULL)
    repos_403 = json.loads(subprocess.check_output([ctl, "repos", "--refresh", "--actor", "admin"], env=env, text=True))
    assert "403" in (repos_403.get("error") or ""), repos_403
    assert not [fn for fn in os.listdir(env["CACHE_DIR"]) if fn.endswith(".json")], os.listdir(env["CACHE_DIR"])

    # URLError in cmd_token_test returns valid:false JSON cleanly without caching or crashing
    srv.shutdown()
    tok_urlerr = json.loads(subprocess.check_output([ctl, "token-test", "--actor", "admin", "--scope", "admin"], env=env, text=True))
    assert tok_urlerr["valid"] is False and "failed" in tok_urlerr["error"].lower(), tok_urlerr
    repos_urlerr = json.loads(subprocess.check_output([ctl, "repos", "--refresh", "--actor", "admin"], env=env, text=True))
    assert "failed to contact" in (repos_urlerr.get("error") or "").lower(), repos_urlerr
    assert not [fn for fn in os.listdir(env["CACHE_DIR"]) if fn.endswith(".json")], os.listdir(env["CACHE_DIR"])
finally:
    try:
        srv.shutdown()
    except Exception:
        pass
PYEOF
then
    pass "Wave 1 GitHub Mirror Python regressions (scoped drift clear, non-nonce revert, non-admin ignore isolation, 403/URLError cache skip, atomic master key) passed"
else
    fail "Wave 1 GitHub Mirror Python regressions failed"
fi

# Regressions #7, #8, #9, #18, Wave1 #81-1: Web UI index.php & list_backup_github.php structural checks
if python3 - "$REPO_ROOT/scripts/github-mirror/web/list_backup_github/index.php" "$REPO_ROOT/scripts/github-mirror/web/templates/list_backup_github.php" << 'PYEOF'
import sys
idx_src = open(sys.argv[1], "r", encoding="utf-8").read()
tpl_src = open(sys.argv[2], "r", encoding="utf-8").read()

# #7: settings_set only passes --user-allowed-schedules when submitted
assert 'isset($_POST["user_allowed_schedules"]) && is_array($_POST["user_allowed_schedules"]) && count($_POST["user_allowed_schedules"]) > 0' in idx_src

# #8: gm_run_ctl and export prepend --impersonated when $gm_is_impersonating is true
assert 'if (!empty($gm_is_impersonating))' in idx_src and '$prefix[] = "--impersonated";' in idx_src
assert 'if ($gm_is_impersonating)' in idx_src and '$cmd[] = "--impersonated";' in idx_src

# #9: fail-closed JSON decode on initial list, audit, ajax=logs, ajax=download, and fetchLogs()
assert 'if ($gm_list_res["rc"] !== 0 || !is_array($gm_payload))' in idx_src
assert 'if (!is_array($decoded) || !is_array($decoded["warnings"] ?? null))' in idx_src
assert 'if (!is_array($decoded_logs) || !is_array($decoded_logs["lines"] ?? null))' in idx_src
assert 'if ($list_res["rc"] === 0 && is_array($list_data))' in idx_src
assert '!res.ok || !data || typeof data !== \'object\'' in tpl_src and 'pre.textContent' in tpl_src

# #18 & #81-1: Bell toolbar dropdown gated, expected_actor / expected_is_admin / expected_scope, and 409 polling stop
assert '!$gm_read_only && ($gm_is_admin || $gm_allow_user)' in tpl_src
assert 'Bell: Off (Manual)' in tpl_src
assert 'name="expected_actor"' in tpl_src
assert 'name="expected_is_admin"' in tpl_src
assert 'name="expected_scope"' in tpl_src
assert 'function gm_expected_context_ok(' in idx_src
assert 'http_response_code(409);' in idx_src and 'r.status === 409' in tpl_src
PYEOF
then
    pass "GitHub Mirror Web UI structural checks (#7, #8, #9, #18, #81-1) passed"
else
    fail "GitHub Mirror Web UI structural checks (#7, #8, #9, #18, #81-1) failed"
fi
fi

# Runtime PHP CLI checks for index.php (#7, #8, #9, #81-1) when php is installed
if ! command -v php >/dev/null 2>&1; then
    skip "GitHub Mirror Web UI PHP runtime checks (#7, #8, #9, #81-1) skipped (php not installed)"
else
    PHP_UI_DIR="$SAND_DIR/php_ui_test"
    mkdir -p "$PHP_UI_DIR/inc"
    cat > "$PHP_UI_DIR/inc/main.php" << 'EOF'
<?php
namespace Hestiacp\quoteshellarg {
    function quoteshellarg($s) { return escapeshellarg((string)$s); }
}
namespace {
    if (!function_exists('_')) {
        function _($s) { return $s; }
    }
    function tohtml($s) { return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); }
    function render_page($user, $tab, $page) {
        $GLOBALS['__gm_rendered'] = true;
    }
    define('HESTIA_CMD', 'echo ');
    $user = $_SESSION['user'] ?? 'customadmin';
    $read_only = false;
}
EOF
    cat > "$PHP_UI_DIR/mock-sudo" << 'EOF'
#!/bin/bash
printf '%s\n' "$*" > "$MOCK_SUDO_LOG"
case "${MOCK_CTL_MODE:-ok_list}" in
    bad_json)
        printf 'not-valid-json\n'
        exit 0
        ;;
    fail_rc)
        printf 'ERROR: ctl failed\n' >&2
        exit 1
        ;;
    *)
        printf '{"actor":"alice","is_admin":false,"view_user":"alice","settings":{"default_schedule":"daily","panel_notify_scheduled":"warnings","allow_user_mirrors":true,"max_user_mirrors":10,"user_allowed_schedules":["daily","weekly","manual"]},"user_prefs":{"panel_bell":"all"},"vault":{"active":{"configured":false}},"mirrors":[],"summary":{"total":0,"ok":0,"warning":0,"error":0,"syncing":0,"pending":0,"disk_bytes":0}}\n'
        exit 0
        ;;
esac
EOF
    chmod +x "$PHP_UI_DIR/mock-sudo"
    sed "s|/usr/bin/sudo|$PHP_UI_DIR/mock-sudo|g" "$REPO_ROOT/scripts/github-mirror/web/list_backup_github/index.php" > "$PHP_UI_DIR/index.php"

    if php -d zend.assertions=1 -d assert.exception=1 -r '
        $dir = $argv[1];
        $log = $dir . "/sudo.log";
        $run = function(array $env, string $setup) use ($dir, $log) {
            @unlink($log);
            $code = "<?php\n"
                . "\$_SERVER[\"DOCUMENT_ROOT\"] = " . var_export($dir, true) . ";\n"
                . "\$_SERVER[\"REQUEST_URI\"] = \"/list/backup/github/\";\n"
                . "register_shutdown_function(function() { echo \"\\n__STATE__\" . json_encode([\"err\" => \$_SESSION[\"gm_error_msg\"] ?? null, \"ok\" => \$_SESSION[\"ok_msg\"] ?? null, \"code\" => http_response_code(), \"payload_err\" => isset(\$GLOBALS[\"gm_payload\"]) ? count(\$GLOBALS[\"gm_payload\"][\"mirrors\"] ?? []) : -1]); });\n"
                . $setup . "\n"
                . "include " . var_export($dir . "/index.php", true) . ";\n";
            $tmp = $dir . "/case.php";
            file_put_contents($tmp, $code);
            $proc_env = array_merge($_ENV, ["MOCK_SUDO_LOG" => $log], $env);
            $spec = [0 => ["pipe", "r"], 1 => ["pipe", "w"], 2 => ["pipe", "w"]];
            $p = proc_open(["php", $tmp], $spec, $pipes, null, $proc_env);
            fclose($pipes[0]);
            $out = stream_get_contents($pipes[1]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            proc_close($p);
            $args = is_file($log) ? trim(file_get_contents($log)) : "";
            @unlink($log);
            $parts = explode("\n__STATE__", $out);
            $state = json_decode(end($parts), true);
            return ["out" => $parts[0], "state" => $state, "args" => $args];
        };

        // #7: settings_set omits --user-allowed-schedules when not submitted, passes when submitted
        $r7a = $run(["MOCK_CTL_MODE" => "ok_list"], "\$_SESSION=[\"userContext\"=>\"admin\",\"user\"=>\"customadmin\",\"token\"=>\"tok\"]; \$_SERVER[\"REQUEST_METHOD\"]=\"POST\"; \$_POST=[\"token\"=>\"tok\",\"action\"=>\"settings_set\",\"expected_actor\"=>\"customadmin\",\"expected_is_admin\"=>\"1\",\"default_schedule\"=>\"daily\"];");
        assert(strpos($r7a["args"], "settings-set --actor customadmin") !== false && strpos($r7a["args"], "--user-allowed-schedules") === false, "unexpected settings_set args: " . $r7a["args"]);
        $r7b = $run(["MOCK_CTL_MODE" => "ok_list"], "\$_SESSION=[\"userContext\"=>\"admin\",\"user\"=>\"customadmin\",\"token\"=>\"tok\"]; \$_SERVER[\"REQUEST_METHOD\"]=\"POST\"; \$_POST=[\"token\"=>\"tok\",\"action\"=>\"settings_set\",\"expected_actor\"=>\"customadmin\",\"expected_is_admin\"=>\"1\",\"default_schedule\"=>\"daily\",\"user_allowed_schedules\"=>[\"daily\",\"manual\"]];");
        assert(strpos($r7b["args"], "--user-allowed-schedules daily,manual") !== false, "missing --user-allowed-schedules: " . $r7b["args"]);

        // #8: impersonated session prepends --impersonated
        $r8 = $run(["MOCK_CTL_MODE" => "ok_list"], "\$_SESSION=[\"userContext\"=>\"admin\",\"user\"=>\"customadmin\",\"look\"=>\"alice\",\"token\"=>\"tok\"]; \$_SERVER[\"REQUEST_METHOD\"]=\"GET\";");
        assert(strpos($r8["args"], "--impersonated list --json --actor alice --view-user alice") !== false, "missing --impersonated: " . $r8["args"]);

        // #9: fail-closed JSON decode on initial list, audit, and ajax=logs
        $r9a = $run(["MOCK_CTL_MODE" => "bad_json"], "\$_SESSION=[\"userContext\"=>\"user\",\"user\"=>\"alice\",\"token\"=>\"tok\"]; \$_SERVER[\"REQUEST_METHOD\"]=\"GET\";");
        assert(!empty($r9a["state"]["err"]) && $r9a["state"]["payload_err"] === 0, "list bad json did not fail closed");
        $r9b = $run(["MOCK_CTL_MODE" => "bad_json"], "\$_SESSION=[\"userContext\"=>\"user\",\"user\"=>\"alice\",\"token\"=>\"tok\"]; \$_SERVER[\"REQUEST_METHOD\"]=\"POST\"; \$_POST=[\"token\"=>\"tok\",\"action\"=>\"audit\",\"expected_actor\"=>\"alice\",\"expected_is_admin\"=>\"0\"];");
        assert(!empty($r9b["state"]["err"]) && strpos($r9b["args"], "audit --json --actor alice") !== false, "audit bad json did not invoke audit or set gm_error_msg: " . $r9b["args"]);
        $r9c = $run(["MOCK_CTL_MODE" => "bad_json"], "\$_SESSION=[\"userContext\"=>\"user\",\"user\"=>\"alice\",\"token\"=>\"tok\"]; \$_SERVER[\"REQUEST_METHOD\"]=\"GET\"; \$_GET=[\"ajax\"=>\"logs\",\"token\"=>\"tok\",\"expected_actor\"=>\"alice\",\"expected_is_admin\"=>\"0\"];");
        $j9c = json_decode($r9c["out"], true);
        assert($r9c["state"]["code"] === 500 && is_array($j9c) && !empty($j9c["error"]), "ajax=logs bad json did not return 500");
        $r9d = $run(["MOCK_CTL_MODE" => "bad_json"], "\$_SESSION=[\"userContext\"=>\"user\",\"user\"=>\"alice\",\"token\"=>\"tok\"]; \$_SERVER[\"REQUEST_METHOD\"]=\"GET\"; \$_GET=[\"ajax\"=>\"logs\",\"download\"=>\"1\",\"token\"=>\"tok\",\"expected_actor\"=>\"alice\",\"expected_is_admin\"=>\"0\"];");
        assert($r9d["state"]["code"] === 500 && strpos($r9d["out"], "Failed to parse logs") !== false, "ajax=logs download bad json did not return 500");

        // P2 #5 & #81-1: expected_actor / expected_is_admin / expected_scope checks across POST & AJAX
        $r_stale = $run(["MOCK_CTL_MODE" => "ok_list"], "\$_SESSION=[\"userContext\"=>\"admin\",\"user\"=>\"admin\",\"token\"=>\"tok\"]; \$_SERVER[\"REQUEST_METHOD\"]=\"POST\"; \$_POST=[\"token\"=>\"tok\",\"action\"=>\"prefs_set\",\"expected_actor\"=>\"alice\",\"expected_is_admin\"=>\"0\",\"panel_bell\"=>\"off\"];");
        assert(!empty($r_stale["state"]["err"]) && strpos($r_stale["args"], "prefs-set") === false, "stale expected_actor unexpectedly called prefs-set: " . $r_stale["args"]);

        $r_prefs_ok = $run(["MOCK_CTL_MODE" => "ok_list"], "\$_SESSION=[\"userContext\"=>\"user\",\"user\"=>\"alice\",\"token\"=>\"tok\"]; \$_SERVER[\"REQUEST_METHOD\"]=\"POST\"; \$_POST=[\"token\"=>\"tok\",\"action\"=>\"prefs_set\",\"expected_actor\"=>\"alice\",\"expected_is_admin\"=>\"0\",\"panel_bell\"=>\"off\"];");
        assert(empty($r_prefs_ok["state"]["err"]) && strpos($r_prefs_ok["args"], "prefs-set --actor alice --panel-bell off") !== false, "matching expected_actor/expected_is_admin failed to invoke prefs-set: " . $r_prefs_ok["args"]);

        // #81-1: token_set stale-tab / scope=admin PAT leak blocked when impersonating or non-admin
        $r_tok_stale_imp = $run(["MOCK_CTL_MODE" => "ok_list"], "\$_SESSION=[\"userContext\"=>\"admin\",\"user\"=>\"customadmin\",\"look\"=>\"alice\",\"token\"=>\"tok\"]; \$_SERVER[\"REQUEST_METHOD\"]=\"POST\"; \$_POST=[\"token\"=>\"tok\",\"action\"=>\"token_set\",\"expected_actor\"=>\"customadmin\",\"expected_is_admin\"=>\"1\",\"scope\"=>\"admin\",\"expected_scope\"=>\"admin\",\"pat\"=>\"ghp_leak_guard\"];");
        assert(!empty($r_tok_stale_imp["state"]["err"]) && strpos($r_tok_stale_imp["args"], "token-set") === false, "stale impersonated token_set leaked PAT: " . $r_tok_stale_imp["args"]);

        $r_tok_scope_mismatch = $run(["MOCK_CTL_MODE" => "ok_list"], "\$_SESSION=[\"userContext\"=>\"user\",\"user\"=>\"alice\",\"token\"=>\"tok\"]; \$_SERVER[\"REQUEST_METHOD\"]=\"POST\"; \$_POST=[\"token\"=>\"tok\",\"action\"=>\"token_set\",\"expected_actor\"=>\"alice\",\"expected_is_admin\"=>\"0\",\"scope\"=>\"admin\",\"expected_scope\"=>\"user\",\"pat\"=>\"ghp_leak_guard\"];");
        assert(!empty($r_tok_scope_mismatch["state"]["err"]) && strpos($r_tok_scope_mismatch["args"], "token-set") === false, "scope/expected_scope mismatch unexpectedly called token-set: " . $r_tok_scope_mismatch["args"]);

        $r_tok_nonadmin_adm = $run(["MOCK_CTL_MODE" => "ok_list"], "\$_SESSION=[\"userContext\"=>\"user\",\"user\"=>\"alice\",\"token\"=>\"tok\"]; \$_SERVER[\"REQUEST_METHOD\"]=\"POST\"; \$_POST=[\"token\"=>\"tok\",\"action\"=>\"token_set\",\"expected_actor\"=>\"alice\",\"expected_is_admin\"=>\"0\",\"scope\"=>\"admin\",\"expected_scope\"=>\"admin\",\"pat\"=>\"ghp_leak_guard\"];");
        assert(!empty($r_tok_nonadmin_adm["state"]["err"]) && strpos($r_tok_nonadmin_adm["args"], "token-set") === false, "non-admin scope=admin unexpectedly called token-set: " . $r_tok_nonadmin_adm["args"]);

        $r_tok_user_ok = $run(["MOCK_CTL_MODE" => "ok_list"], "\$_SESSION=[\"userContext\"=>\"user\",\"user\"=>\"alice\",\"token\"=>\"tok\"]; \$_SERVER[\"REQUEST_METHOD\"]=\"POST\"; \$_POST=[\"token\"=>\"tok\",\"action\"=>\"token_set\",\"expected_actor\"=>\"alice\",\"expected_is_admin\"=>\"0\",\"scope\"=>\"user\",\"expected_scope\"=>\"user\",\"pat\"=>\"ghp_user_ok\"];");
        assert(empty($r_tok_user_ok["state"]["err"]) && strpos($r_tok_user_ok["args"], "token-set --actor alice --scope user") !== false, "valid user token_set failed: " . $r_tok_user_ok["args"]);

        // #81-1: stale add & sync_all blocked; matching sync_all allowed
        $r_add_stale = $run(["MOCK_CTL_MODE" => "ok_list"], "\$_SESSION=[\"userContext\"=>\"admin\",\"user\"=>\"customadmin\",\"look\"=>\"alice\",\"token\"=>\"tok\"]; \$_SERVER[\"REQUEST_METHOD\"]=\"POST\"; \$_POST=[\"token\"=>\"tok\",\"action\"=>\"add\",\"expected_actor\"=>\"customadmin\",\"expected_is_admin\"=>\"1\",\"repo_url\"=>\"https://github.com/org/demo.git\",\"dest_slug\"=>\"demo\"];");
        assert(!empty($r_add_stale["state"]["err"]) && $r_add_stale["args"] === "", "stale add unexpectedly invoked ctl: " . $r_add_stale["args"]);

        $r_syncall_stale = $run(["MOCK_CTL_MODE" => "ok_list"], "\$_SESSION=[\"userContext\"=>\"admin\",\"user\"=>\"customadmin\",\"token\"=>\"tok\"]; \$_SERVER[\"REQUEST_METHOD\"]=\"POST\"; \$_POST=[\"token\"=>\"tok\",\"action\"=>\"sync_all\",\"expected_actor\"=>\"alice\",\"expected_is_admin\"=>\"0\"];");
        assert(!empty($r_syncall_stale["state"]["err"]) && $r_syncall_stale["args"] === "", "stale sync_all unexpectedly invoked ctl: " . $r_syncall_stale["args"]);

        $r_syncall_ok = $run(["MOCK_CTL_MODE" => "ok_list"], "\$_SESSION=[\"userContext\"=>\"admin\",\"user\"=>\"customadmin\",\"token\"=>\"tok\"]; \$_SERVER[\"REQUEST_METHOD\"]=\"POST\"; \$_POST=[\"token\"=>\"tok\",\"action\"=>\"sync_all\",\"expected_actor\"=>\"customadmin\",\"expected_is_admin\"=>\"1\"];");
        assert(empty($r_syncall_ok["state"]["err"]) && strpos($r_syncall_ok["args"], "sync --actor customadmin --all --async") !== false, "valid sync_all failed: " . $r_syncall_ok["args"]);

        // #81-1: AJAX endpoints return HTTP 409 JSON on stale context (and 303 + error on download)
        foreach (["status", "repos", "logs"] as $ajax_ep) {
            $r_409 = $run(["MOCK_CTL_MODE" => "ok_list"], "\$_SESSION=[\"userContext\"=>\"admin\",\"user\"=>\"customadmin\",\"look\"=>\"alice\",\"token\"=>\"tok\"]; \$_SERVER[\"REQUEST_METHOD\"]=\"GET\"; \$_GET=[\"ajax\"=>\"$ajax_ep\",\"token\"=>\"tok\",\"expected_actor\"=>\"customadmin\",\"expected_is_admin\"=>\"1\"];");
            $j_409 = json_decode($r_409["out"], true);
            assert($r_409["state"]["code"] === 409 && is_array($j_409) && !empty($j_409["error"]) && $r_409["args"] === "", "ajax=$ajax_ep stale context did not return 409: code=" . $r_409["state"]["code"] . " out=" . $r_409["out"]);
        }
        $r_dl_stale = $run(["MOCK_CTL_MODE" => "ok_list"], "\$_SESSION=[\"userContext\"=>\"user\",\"user\"=>\"alice\",\"token\"=>\"tok\"]; \$_SERVER[\"REQUEST_METHOD\"]=\"GET\"; \$_GET=[\"ajax\"=>\"download\",\"id\"=>\"abcdef12\",\"token\"=>\"tok\",\"expected_actor\"=>\"customadmin\",\"expected_is_admin\"=>\"1\"];");
        assert(!empty($r_dl_stale["state"]["err"]) && $r_dl_stale["args"] === "", "ajax=download stale context did not block");
    ' "$PHP_UI_DIR"; then
        pass "GitHub Mirror Web UI PHP CLI runtime checks (#7, #8, #9, P2 #5, #81-1 stale-tab context) passed"
    else
        fail "GitHub Mirror Web UI PHP CLI runtime checks (#7, #8, #9, P2 #5, #81-1) failed"
    fi
fi

if bash "$REPO_ROOT/tests/mcp-integration.test.sh"; then
    pass "MCP integration suite passed (manifest check, v-system-report --no-email, install.sh lock-busy)"
else
    fail "MCP integration regression suite failed"
fi

# Wave 1 Ops Scripts (#92) Regressions:
OPS_DIR="$SAND_DIR/ops_wave1"
mkdir -p "$OPS_DIR/bin" "$OPS_DIR/lr/logrotate.d" "$OPS_DIR/lr/bak"

# #80-1 & #80-2: v-optimize-logrotate logrotate -d false "error" rollback & nginx postrotate without /run/nginx.pid
sed \
    -e 's|^if \[ "\$(id -u)" -ne 0 \]; then$|if false; then|' \
    -e "s|/etc/logrotate\.d|$OPS_DIR/lr/logrotate.d|g" \
    -e "s|/var/backups/hestiacp-useful-tools/logrotate-optimize|$OPS_DIR/lr/bak|g" \
    -e "s|/var/log/apache2/domains|$OPS_DIR/lr/apache_domains|g" \
    -e "s|/var/log|$OPS_DIR/lr/varlog|g" \
    -e "s|/run/nginx.pid|$OPS_DIR/lr/missing_nginx.pid|g" \
    "$REPO_ROOT/scripts/logrotate-optimize/v-optimize-logrotate" > "$OPS_DIR/v-optimize-logrotate-sb"
chmod +x "$OPS_DIR/v-optimize-logrotate-sb"
mkdir -p "$OPS_DIR/lr/varlog" "$OPS_DIR/lr/apache_domains"
printf 'orig-nginx\n' > "$OPS_DIR/lr/logrotate.d/nginx"
cat > "$OPS_DIR/bin/install" << 'EOF'
#!/bin/bash
if [ "$1" = "-d" ]; then
    mkdir -p "${@: -1}"
else
    cp -f "${@: -2:1}" "${@: -1}"
fi
EOF
cat > "$OPS_DIR/bin/nginx" << 'EOF'
#!/bin/bash
exit 0
EOF
cat > "$OPS_DIR/bin/logrotate" << 'EOF'
#!/bin/bash
if [ "${MOCK_LR_MODE:-ok_with_error_path}" = "real_error" ]; then
    echo "error: nginx:1 unknown option 'badopt'" >&2
    exit 1
fi
echo "reading config file $2"
echo "considering log /var/log/nginx/error.log" >&2
exit 0
EOF
chmod +x "$OPS_DIR/bin/install" "$OPS_DIR/bin/nginx" "$OPS_DIR/bin/logrotate"
lr_ok_out=$(LC_ALL=C PATH="$OPS_DIR/bin:$PATH" MOCK_LR_MODE=ok_with_error_path bash "$OPS_DIR/v-optimize-logrotate-sb" 2>&1)
lr_ok_rc=$?
postrot_rc=0
sh -c '[ ! -f "'"$OPS_DIR"'/lr/missing_nginx.pid" ] || kill -USR1 $(cat "'"$OPS_DIR"'/lr/missing_nginx.pid")' >/dev/null 2>&1 || postrot_rc=$?
rm -rf "$OPS_DIR/lr/bak"/*
printf 'orig-nginx\n' > "$OPS_DIR/lr/logrotate.d/nginx"
lr_bad_rc=0
lr_bad_out=$(LC_ALL=C PATH="$OPS_DIR/bin:$PATH" MOCK_LR_MODE=real_error bash "$OPS_DIR/v-optimize-logrotate-sb" 2>&1) || lr_bad_rc=$?
if [ "$lr_ok_rc" -eq 0 ] && \
   printf '%s\n' "$lr_ok_out" | grep -q 'is valid' && \
   ! printf '%s\n' "$lr_ok_out" | grep -q 'Restoring backups' && \
   [ "$postrot_rc" -eq 0 ] && \
   grep -q '\[ ! -f /run/nginx.pid \] || kill -USR1' "$REPO_ROOT/scripts/logrotate-optimize/v-optimize-logrotate" && \
   [ "$lr_bad_rc" -ne 0 ] && \
   printf '%s\n' "$lr_bad_out" | grep -q '\[RESTORED\]' && \
   grep -Fxq 'orig-nginx' "$OPS_DIR/lr/logrotate.d/nginx"; then
    pass "v-optimize-logrotate accepts /var/log/nginx/error.log in logrotate -d, keeps postrotate rc=0 without PID, and rolls back on real error:"
else
    fail "v-optimize-logrotate regression failed (ok_rc=$lr_ok_rc postrot=$postrot_rc bad_rc=$lr_bad_rc)"
fi

# #80-3 & #80-4: v-harden-server Nginx ..\|%2e%2e alternation regex & Fail2Ban actionban grep -Fq
harden_regex_ok=false
ng_uri_line=$(grep -F 'if ($request_uri ~* ' "$REPO_ROOT/scripts/server-hardening/v-harden-server" | head -n 1)
if command -v node >/dev/null 2>&1; then
    if node -e '
        const line = process.argv[1];
        const m = line.match(/~\*\s+"(.*)"\)/);
        if (!m) process.exit(1);
        const unescaped = m[1].replace(/\\\\/g, "\\").replace(/\\"/g, "\"");
        const re = new RegExp(unescaped, "i");
        if (!re.test("/wp-config.php")) process.exit(2);
        if (!re.test("/../etc/passwd")) process.exit(3);
        if (!re.test("/..\\etc/passwd")) process.exit(4);
        if (!re.test("/%2e%2e/etc/passwd")) process.exit(5);
        if (re.test("/normal/index.html")) process.exit(6);
    ' "$ng_uri_line"; then
        harden_regex_ok=true
    fi
elif command -v python3 >/dev/null 2>&1; then
    if python3 - "$ng_uri_line" << 'PYEOF'
import re, sys
m = re.search(r'~\*\s+"(.*)"\)', sys.argv[1])
assert m
unesc = m.group(1).replace("\\\\", "\\").replace('\\"', '"')
rx = re.compile(unesc, re.IGNORECASE)
assert rx.search("/wp-config.php") and rx.search("/../etc/passwd") and rx.search("/..\\etc/passwd") and rx.search("/%2e%2e/etc/passwd")
assert not rx.search("/normal/index.html")
PYEOF
    then
        harden_regex_ok=true
    fi
else
    grep -Fq '\.\.\\\\|%2e%2e' "$REPO_ROOT/scripts/server-hardening/v-harden-server" && harden_regex_ok=true
fi

HBAN_DIR="$OPS_DIR/hban"
mkdir -p "$HBAN_DIR/hestia/bin" "$HBAN_DIR/hestia/data/firewall" "$HBAN_DIR/bin"
printf "IP='192.0.2.44' CHAIN='SSH' TIME='00:00:00' DATE='2026-01-01'\n" > "$HBAN_DIR/hestia/data/firewall/banlist.conf"
cat > "$HBAN_DIR/hestia/bin/v-add-firewall-ban" << 'EOF'
#!/bin/bash
exit 0
EOF
cat > "$HBAN_DIR/bin/iptables" << EOF
#!/bin/bash
if [ "\$1" = "-C" ]; then
    exit 1
elif [ "\$1" = "-I" ]; then
    printf '%s\n' "\$*" >> "$HBAN_DIR/ipt_insert.log"
    exit 0
fi
exit 0
EOF
chmod +x "$HBAN_DIR/hestia/bin/v-add-firewall-ban" "$HBAN_DIR/bin/iptables"
: > "$HBAN_DIR/ipt_insert.log"
actionban_line=$(grep -F 'actionban = ' "$REPO_ROOT/scripts/server-hardening/v-harden-server" | head -n 1)
actionban_cmd=${actionban_line#*actionban = /usr/bin/flock -w 30 /run/hestia-firewall.lock /bin/sh -c }
actionban_cmd=${actionban_cmd//\/usr\/local\/hestia/$HBAN_DIR/hestia}
actionban_cmd=${actionban_cmd/PATH=\"/PATH=\"$HBAN_DIR/bin:}
actionban_cmd=${actionban_cmd//<ip>/192.0.2.44}
actionban_cmd=${actionban_cmd//<name>/SSH}
PATH="$HBAN_DIR/bin:$PATH" eval "/bin/sh -c $actionban_cmd"
if [ "$harden_regex_ok" = true ] && \
   grep -Fq "grep -Fq \"IP='\\''<ip>'\\'' CHAIN='\\''<name>'\\''\"" "$REPO_ROOT/scripts/server-hardening/v-harden-server" && \
   grep -Fxq -- "-I fail2ban-SSH 1 -s 192.0.2.44 -j DROP" "$HBAN_DIR/ipt_insert.log"; then
    pass "v-harden-server fixes Nginx ..\\|%2e%2e alternation regex and Fail2Ban actionban grep -Fq matching"
else
    fail "v-harden-server regex/actionban test failed (regex=$harden_regex_ok ipt='$(cat "$HBAN_DIR/ipt_insert.log" 2>/dev/null)')"
fi

# #80-5, #80-6, #80-7: v-system-report symlink/FIFO error_log safety, native log dates, & send_html_email rc
SR_DIR="$OPS_DIR/sysrep"
mkdir -p "$SR_DIR/home/alice/web/ok.com/public_html" "$SR_DIR/home/alice/web/fifo.com/public_html" \
         "$SR_DIR/home/alice/web/sym.com/public_html" "$SR_DIR/var/log" \
         "$SR_DIR/hestia/web/inc" "$SR_DIR/empty_pybin"
sr_fpm_today=$(LC_ALL=C date +%d-%b-%Y)
sr_iso_today=$(LC_ALL=C date +%Y-%m-%d)
sr_ng_today=$(LC_ALL=C date +%Y/%m/%d)
sr_ctime_today=$(LC_ALL=C date '+%a %b %e')
printf '[%s 10:00:00] ERROR: PHP Fatal error: fpm boom\n' "$sr_fpm_today" > "$SR_DIR/var/log/php8.2-fpm.log"
printf '[%s 10:00:00 UTC] PHP Fatal error: one\n%s PHP Warning: two\n' "$sr_fpm_today" "$sr_iso_today" > "$SR_DIR/home/alice/web/ok.com/public_html/error_log"
if command -v mkfifo >/dev/null 2>&1; then
    mkfifo "$SR_DIR/home/alice/web/fifo.com/public_html/error_log" 2>/dev/null || true
fi
if [ "$HAS_POSIX_SYMLINKS" = true ]; then
    printf '[%s 10:00:00 UTC] PHP Fatal error: symlink-leak\n' "$sr_fpm_today" > "$SR_DIR/sym_target.log"
    ln -s "$SR_DIR/sym_target.log" "$SR_DIR/home/alice/web/sym.com/public_html/error_log"
fi

SR_FN="$SR_DIR/sr_fns.sh"
cat > "$SR_FN" << 'EOF'
BLUE='' GREEN='' YELLOW='' RED='' NC=''
LOG_FILE="/dev/null"
declare -A module_health_level
declare -A detailed_report
log_message() { printf '%s\n' "$*"; }
EOF
sed -n '/^_ctime_day_regex()/,/^}/p' "$REPO_ROOT/scripts/system-report/v-system-report" >> "$SR_FN"
sed -n '/^check_php_errors()/,/^}/p' "$REPO_ROOT/scripts/system-report/v-system-report" | \
    sed -e "s|/etc/php/\*/fpm/php-fpm.conf|$SR_DIR/etc/php/*/fpm/php-fpm.conf|g" \
        -e "s|/var/log/php\${php_version}-fpm.log|$SR_DIR/var/log/php\${php_version}-fpm.log|g" \
        -e "s|/var/log/php\*-fpm.log|$SR_DIR/var/log/php*-fpm.log|g" \
        -e "s|/home/\*/|$SR_DIR/home/*/|g" >> "$SR_FN"

sr_php_bash_out=$(PATH="$SR_DIR/empty_pybin:/usr/bin:/bin" bash -c "
    source '$SR_FN'
    command() { [ \"\$1\" = '-v' ] && [ \"\${2:-}\" = 'python3' ] && return 1; builtin command \"\$@\"; }
    check_php_errors || true
")
sr_php_py_ok=true
if command -v python3 >/dev/null 2>&1; then
    sr_php_py_out=$(bash -c "source '$SR_FN'; check_php_errors || true")
    printf '%s\n' "$sr_php_py_out" | grep -q 'PHP errors in websites today: 2' || sr_php_py_ok=false
fi

sr_ctime_re=$(bash -c "source '$SR_FN'; _ctime_day_regex")
sr_dates_ok=false
if printf '%s [error] test\n' "$sr_ng_today" | grep -Fq "$sr_ng_today" && \
   printf '[%s 01:02:03 2026] [error] apache\n' "$sr_ctime_today" | grep -qE "$sr_ctime_re" && \
   printf '%s 01:02:03 2026 -> Infected files: 0\n' "$sr_ctime_today" | grep -qE "$sr_ctime_re"; then
    sr_dates_ok=true
fi

cat > "$SR_DIR/hestia/web/inc/mail-wrapper.php" << 'EOF'
#!/bin/bash
cat >/dev/null
exit 1
EOF
chmod +x "$SR_DIR/hestia/web/inc/mail-wrapper.php"
cat > "$SR_DIR/rep.log" << 'EOF'
sample log
EOF
SR_MAIL_FN="$SR_DIR/sr_mail_fn.sh"
cat > "$SR_MAIL_FN" << 'EOF'
get_mail_from_address() { printf 'root@example.com'; }
EOF
sed -n '/^_sysreport_html_escape()/,/^}/p' "$REPO_ROOT/scripts/system-report/v-system-report" >> "$SR_MAIL_FN"
awk '
    /^send_html_email\(\) \{/ { cap=1 }
    cap {
        print
        if ($0 ~ /EOFPHP/) in_php = !in_php
        if (!in_php && $0 ~ /^\}$/) exit
    }
' "$REPO_ROOT/scripts/system-report/v-system-report" >> "$SR_MAIL_FN"
sr_mail_fail_rc=0
SEND_EMAIL_REPORT=TRUE HESTIA="$SR_DIR/hestia" LOG_FILE="$SR_DIR/rep.log" SERVER_HOSTNAME="host.example.com" bash -c "
    high_issues=0
    medium_issues=0
    low_issues=0
    declare -A detailed_report module_health_level module_health_score
    source '$SR_MAIL_FN'
    send_html_email 'admin@example.com' 'EXCELLENT' '100'
" >/dev/null 2>&1 || sr_mail_fail_rc=$?

if printf '%s\n' "$sr_php_bash_out" | grep -q 'PHP 8.2: 1 fatal error(s) today' && \
   printf '%s\n' "$sr_php_bash_out" | grep -q 'PHP errors in websites today: 2' && \
   [ "$sr_php_py_ok" = true ] && \
   [ "$sr_dates_ok" = true ] && \
   [ "$sr_mail_fail_rc" -ne 0 ]; then
    pass "v-system-report safely handles FIFO/symlink error_log, matches native log timestamps, and returns non-zero on email failure"
else
    fail "v-system-report regression failed (py_ok=$sr_php_py_ok dates=$sr_dates_ok mail_rc=$sr_mail_fail_rc out='$sr_php_bash_out')"
fi

# #80-9: v-clean-garbage missing lsof/fuser guard
CG_DIR="$OPS_DIR/cg"
mkdir -p "$CG_DIR/logs" "$CG_DIR/nobin"
for tool_cmd in find stat tr sed awk wc du grep cat cut; do
    tpath=$(command -v "$tool_cmd" 2>/dev/null || true)
    [ -n "$tpath" ] && ln -sf "$tpath" "$CG_DIR/nobin/$tool_cmd" 2>/dev/null || cp -f "$tpath" "$CG_DIR/nobin/$tool_cmd" 2>/dev/null || true
done
truncate -s 101M "$CG_DIR/logs/huge.log" 2>/dev/null || dd if=/dev/zero of="$CG_DIR/logs/huge.log" bs=1048576 count=101 >/dev/null 2>&1
CG_FN="$CG_DIR/cg_fn.sh"
sed -n '/^measure_cleanup()/,/^}/p' "$REPO_ROOT/scripts/clean-garbage/v-clean-garbage" > "$CG_FN"
sed -n '/^clean_rotated_logs()/,/^}/p' "$REPO_ROOT/scripts/clean-garbage/v-clean-garbage" >> "$CG_FN"
CG_BASH_BIN=$(command -v bash)
PATH="$CG_DIR/nobin" "$CG_BASH_BIN" -c "source '$CG_FN'; clean_rotated_logs '$CG_DIR/logs' 999 >/dev/null"
if ! grep -q 'find .*! -exec lsof' "$REPO_ROOT/scripts/clean-garbage/v-clean-garbage" && \
   [ -s "$CG_DIR/logs/huge.log" ]; then
    pass "v-clean-garbage skips >100MB log truncation when neither lsof nor fuser is installed"
else
    fail "v-clean-garbage missing lsof/fuser guard failed"
fi

# #80-11: v-mail-forward-policy native 1.11.0+ guard refuses --disable and skips --apply
MFP_NAT_DIR="$OPS_DIR/mfp_native"
mkdir -p "$MFP_NAT_DIR/web/inc"
printf '<?php\nfunction hst_validate_mail_forward_policy() { return null; }\n' > "$MFP_NAT_DIR/web/inc/mail_forward_policy.php"
mfp_dis_rc=0
HESTIA="$MFP_NAT_DIR" bash "$REPO_ROOT/scripts/mail-forward-policy/v-mail-forward-policy" --disable >/dev/null 2>&1 || mfp_dis_rc=$?
mfp_app_rc=0
HESTIA="$MFP_NAT_DIR" bash "$REPO_ROOT/scripts/mail-forward-policy/v-mail-forward-policy" --apply >/dev/null 2>&1 || mfp_app_rc=$?
if [ "$mfp_dis_rc" -ne 0 ] && [ "$mfp_app_rc" -eq 0 ] && \
   grep -q 'hst_validate_mail_forward_policy' "$MFP_NAT_DIR/web/inc/mail_forward_policy.php"; then
    pass "v-mail-forward-policy native 1.11.0+ guard skips --apply and refuses --disable without altering core helper"
else
    fail "v-mail-forward-policy native guard failed (dis_rc=$mfp_dis_rc app_rc=$mfp_app_rc)"
fi

# #80-13a: v-optimize-fail2ban --status handles bt='N/A' without zero-division or arithmetic error
F2B_NA_DIR="$OPS_DIR/f2b_na"
mkdir -p "$F2B_NA_DIR/bin"
sed 's|^if \[ "\$EUID" -ne 0 \]; then$|if false; then|' "$REPO_ROOT/scripts/fail2ban-optimize/v-optimize-fail2ban" > "$F2B_NA_DIR/v-optimize-fail2ban-sb"
cat > "$F2B_NA_DIR/bin/fail2ban-client" << 'EOF'
#!/bin/bash
if [ "$1" = "status" ]; then
    echo "Status for jail $2"
    exit 0
fi
if [ "$1" = "get" ]; then
    echo "N/A"
    exit 0
fi
exit 1
EOF
chmod +x "$F2B_NA_DIR/bin/fail2ban-client"
f2b_na_rc=0
f2b_na_out=$(PATH="$F2B_NA_DIR/bin:$PATH" bash "$F2B_NA_DIR/v-optimize-fail2ban-sb" --status 2>&1) || f2b_na_rc=$?
if [ "$f2b_na_rc" -eq 0 ] && \
   printf '%s\n' "$f2b_na_out" | grep -q 'bantime: .*N/A' && \
   ! printf '%s\n' "$f2b_na_out" | grep -qiE 'division by 0|syntax error'; then
    pass "v-optimize-fail2ban --status handles bt='N/A' and empty banned count without arithmetic failure"
else
    fail "v-optimize-fail2ban bt='N/A' check failed (rc=$f2b_na_rc out='$f2b_na_out')"
fi

# 5. v-security-audit Accuracy (S15c .local filter & S38/S59 ACCOUNTS='0')
# -----------------------------------------------------------------------------
echo ""
echo "[5/7] Testing v-security-audit S15c (.local filter) and S38/S59 (ACCOUNTS='0' skip)..."

if grep -q "wordpress-xmlrpc.local" "$REPO_ROOT/scripts/security-audit/lib/system/firewall.sh"; then
    pass "S15c in firewall.sh checks wordpress-xmlrpc.local as well as wordpress-xmlrpc.conf"
else
    fail "S15c in firewall.sh only checks wordpress-xmlrpc.conf and ignores wordpress-xmlrpc.local"
fi

if grep -q "ACCOUNTS='0'" "$REPO_ROOT/scripts/security-audit/lib/system/mail.sh"; then
    pass "S38/S59 in mail.sh skips inactive mail domains (ACCOUNTS='0' without catchall)"
else
    fail "S38/S59 in mail.sh does not skip inactive ACCOUNTS='0' mail domains"
fi

# Regression check for S18 check_f2b_iptables_sync (shared chain MAIL with dovecot + exim)
S18_TEST_OUT=""
S18_SCRIPT="$SAND_DIR/s18_test.sh"
cat > "$S18_SCRIPT" << 'EOF'
fail_msgs=""
warn_msgs=""
pass_msgs=""
section() { :; }
result_fail() { fail_msgs="${fail_msgs}$1:$2;"; }
result_warn() { warn_msgs="${warn_msgs}$1:$2;"; }
result_pass() { pass_msgs="${pass_msgs}$1:$2;"; }
EOF
sed -n '/^check_f2b_iptables_sync()/,/^}/p' "$REPO_ROOT/scripts/security-audit/lib/system/firewall.sh" >> "$S18_SCRIPT"

cat > "$SAND_DIR/bin/fail2ban-client" << 'EOF'
#!/bin/bash
case "${2:-}" in
    dovecot-iptables) echo "   |- Currently banned: 2"; exit 0 ;;
    exim-iptables) echo "   |- Currently banned: 8"; exit 0 ;;
    wordpress-xmlrpc|ssh-iptables) echo "   |- Currently banned: 0"; exit 0 ;;
esac
exit 1
EOF
chmod +x "$SAND_DIR/bin/fail2ban-client"

cat > "$SAND_DIR/bin/iptables" << 'EOF'
#!/bin/bash
if [ "$1" = "-L" ] && [ "${2:-}" = "fail2ban-MAIL" ]; then
    for i in $(seq 1 "${MOCK_MAIL_RULES:-10}"); do
        echo "DROP all -- 198.51.100.$i 0.0.0.0/0"
    done
    exit 0
fi
exit 0
EOF
chmod +x "$SAND_DIR/bin/iptables"

s18_shared=$(PATH="$SAND_DIR/bin:$PATH" MOCK_MAIL_RULES=10 bash -c "source '$S18_SCRIPT'; check_f2b_iptables_sync; printf 'PASS=%s WARN=%s FAIL=%s' \"\$pass_msgs\" \"\$warn_msgs\" \"\$fail_msgs\"")
s18_zero=$(PATH="$SAND_DIR/bin:$PATH" MOCK_MAIL_RULES=0 bash -c "source '$S18_SCRIPT'; check_f2b_iptables_sync; printf 'PASS=%s WARN=%s FAIL=%s' \"\$pass_msgs\" \"\$warn_msgs\" \"\$fail_msgs\"")

if printf '%s' "$s18_shared" | grep -q 'PASS=S18:' && \
   printf '%s' "$s18_shared" | grep -q 'WARN= FAIL=$' && \
   printf '%s' "$s18_zero" | grep -q 'FAIL=S18:DESYNC'; then
    pass "S18 check_f2b_iptables_sync accepts shared-chain rules (ipt >= f2b) and flags 0-rule desync"
else
    fail "S18 check_f2b_iptables_sync regression (shared='$s18_shared', zero='$s18_zero')"
fi

# Wave 1 Security Audit (#93) Regressions:
SEC_DIR="$SAND_DIR/sec_wave1"
mkdir -p "$SEC_DIR/bin" "$SEC_DIR/docroot" "$SEC_DIR/cron/cron.d" "$SEC_DIR/cron/cron.hourly" "$SEC_DIR/cron/crontabs"

# Helper stub header for sourcing security-audit check functions cleanly
cat > "$SEC_DIR/stub.sh" << 'EOF'
CURRENT_SECTION=""
SCORE=100
TOTAL_CRITICAL=0
TOTAL_FAIL=0
TOTAL_WARN=0
TOTAL_PASS=0
TOTAL_INFO=0
TOTAL_SKIP=0
MODE_QUIET=true
MODE_VERBOSE=true
MODE_NO_COLOR=true
LOG_FILE="/dev/null"
JSON_RESULTS=()
RAW_RESULTS=()
CLEANUP_FILES=()
SKIP_MALWARE=false
RED='' GREEN='' YELLOW='' BLUE='' CYAN='' MAGENTA='' WHITE='' GRAY='' BOLD='' NC=''
command_exists() { command -v "$1" >/dev/null 2>&1; }
is_service_active() { return 1; }
hestia_user_list() { :; }
EOF
sed -n '/^url_encode()/,/^}/p' "$REPO_ROOT/scripts/security-audit/lib/core.sh" >> "$SEC_DIR/stub.sh"
sed -n '/^html_escape()/,/^}/p' "$REPO_ROOT/scripts/security-audit/lib/core.sh" >> "$SEC_DIR/stub.sh"
sed -n '/^section()/,/^}/p' "$REPO_ROOT/scripts/security-audit/lib/core.sh" >> "$SEC_DIR/stub.sh"
sed -n '/^result_pass()/,/^}/p' "$REPO_ROOT/scripts/security-audit/lib/core.sh" >> "$SEC_DIR/stub.sh"
sed -n '/^result_info()/,/^}/p' "$REPO_ROOT/scripts/security-audit/lib/core.sh" >> "$SEC_DIR/stub.sh"
sed -n '/^result_warn()/,/^}/p' "$REPO_ROOT/scripts/security-audit/lib/core.sh" >> "$SEC_DIR/stub.sh"
sed -n '/^result_fail()/,/^}/p' "$REPO_ROOT/scripts/security-audit/lib/core.sh" >> "$SEC_DIR/stub.sh"
sed -n '/^result_critical()/,/^}/p' "$REPO_ROOT/scripts/security-audit/lib/core.sh" >> "$SEC_DIR/stub.sh"
sed -n '/^result_skip()/,/^}/p' "$REPO_ROOT/scripts/security-audit/lib/core.sh" >> "$SEC_DIR/stub.sh"
sed -n '/^json_escape()/,/^}/p' "$REPO_ROOT/scripts/security-audit/lib/core.sh" >> "$SEC_DIR/stub.sh"
sed -n '/^sanitize_raw_field()/,/^}/p' "$REPO_ROOT/scripts/security-audit/lib/core.sh" >> "$SEC_DIR/stub.sh"
sed -n '/^json_add()/,/^}/p' "$REPO_ROOT/scripts/security-audit/lib/core.sh" >> "$SEC_DIR/stub.sh"
sed -n '/^is_more_permissive_than()/,/^}/p' "$REPO_ROOT/scripts/security-audit/lib/core.sh" >> "$SEC_DIR/stub.sh"

# #82-1 & #82-2: P12 failed /wp-login.php NOT CRITICAL & P28 SSRF baseline diff ignoring static/computer
cat > "$SEC_DIR/bin/curl" << 'EOF'
#!/bin/bash
dump_hdrs=false
write_fmt=""
url=""
method="GET"
for arg in "$@"; do
    case "$arg" in
        -D) ;;
        POST) method="POST" ;;
        http://*|https://*) url="$arg" ;;
    esac
done
prev=""
for arg in "$@"; do
    case "$prev" in
        -w) write_fmt="$arg" ;;
    esac
    prev="$arg"
done
if printf '%s' "$*" | grep -q -- '-D -'; then
    dump_hdrs=true
fi
if [[ "$url" == *"/wp-login.php"* ]]; then
    if [ "$method" = "POST" ]; then
        if [ "${MOCK_WP_LOGIN_SUCCESS:-0}" = "1" ]; then
            printf 'HTTP/1.1 302 Found\r\nLocation: https://example.com/wp-admin/\r\nSet-Cookie: wordpress_logged_in_abc=1; path=/\r\n\r\n'
        else
            printf 'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n'
        fi
        exit 0
    fi
    if [ "$write_fmt" = "%{url_effective}" ]; then
        printf '%s' "$url"
        exit 0
    fi
    if [ "$write_fmt" = "%{http_code}" ]; then
        printf '200'
        exit 0
    fi
    printf '<form name="loginform" id="wp-login">wp-admin</form>'
    exit 0
fi
if [ "$write_fmt" = "%{http_code}" ]; then
    printf '404'
    exit 0
fi
if [ "${MOCK_SSRF_HIT:-0}" = "1" ] && [[ "$url" == *"?url="* ]]; then
    printf 'root:x:0:0:root:/root:/bin/bash\n'
    exit 0
fi
if [ "${MOCK_SSRF_BASE_AMI:-0}" = "1" ]; then
    printf '<html><body>ami-12345678</body></html>'
    exit 0
fi
printf '<html><body>static computer nginx hestia</body></html>'
EOF
chmod +x "$SEC_DIR/bin/curl"

p12_p28_res=$(PATH="$SEC_DIR/bin:$PATH" bash -c "
    source '$SEC_DIR/stub.sh'
    source '$REPO_ROOT/scripts/security-audit/lib/pentest/auth.sh'
    source '$REPO_ROOT/scripts/security-audit/lib/pentest/network.sh'
    MOCK_WP_LOGIN_SUCCESS=0 pentest_auth_discovery 'http://example.com' 'example.com' >/dev/null
    p12_fail_crit=\$TOTAL_CRITICAL
    MOCK_WP_LOGIN_SUCCESS=1 pentest_auth_discovery 'http://example.com' 'example.com' >/dev/null
    p12_ok_crit=\$TOTAL_CRITICAL
    TOTAL_CRITICAL=0
    MOCK_SSRF_HIT=0 pentest_ssrf 'http://example.com' 'example.com' >/dev/null
    p28_base_crit=\$TOTAL_CRITICAL
    MOCK_SSRF_BASE_AMI=1 MOCK_SSRF_HIT=0 pentest_ssrf 'http://example.com' 'example.com' >/dev/null
    p28_ami_crit=\$TOTAL_CRITICAL
    MOCK_SSRF_HIT=1 pentest_ssrf 'http://example.com' 'example.com' >/dev/null
    p28_hit_crit=\$TOTAL_CRITICAL
    printf 'p12=%s->%s p28=%s/%s->%s' \"\$p12_fail_crit\" \"\$p12_ok_crit\" \"\$p28_base_crit\" \"\$p28_ami_crit\" \"\$p28_hit_crit\"
")
if [ "$p12_p28_res" = "p12=0->1 p28=0/0->1" ]; then
    pass "P12 avoids false CRITICAL on failed /wp-login.php and P28 baseline diff ignores static/computer/baseline"
else
    fail "P12 / P28 regression failed ($p12_p28_res)"
fi

# #82-3: B24 non-dot symlink probe & --resolve usage
cat > "$SEC_DIR/bin/runuser" << 'EOF'
#!/bin/bash
if [ "$4" = "ln" ]; then
    printf '%s\n' "$7" >> "${B24_LOG}"
    exit 0
fi
exit 0
EOF
cat > "$SEC_DIR/bin/id" << 'EOF'
#!/bin/bash
echo 1001
EOF
cat > "$SEC_DIR/bin/curl_b24" << 'EOF'
#!/bin/bash
printf '%s\n' "$*" >> "${B24_LOG}"
exit 0
EOF
chmod +x "$SEC_DIR/bin/runuser" "$SEC_DIR/bin/id" "$SEC_DIR/bin/curl_b24"
mkdir -p "$SEC_DIR/b24_bin"
cp "$SEC_DIR/bin/runuser" "$SEC_DIR/b24_bin/runuser"
cp "$SEC_DIR/bin/id" "$SEC_DIR/b24_bin/id"
cp "$SEC_DIR/bin/curl_b24" "$SEC_DIR/b24_bin/curl"
chmod +x "$SEC_DIR/b24_bin/runuser" "$SEC_DIR/b24_bin/id" "$SEC_DIR/b24_bin/curl"
: > "$SEC_DIR/b24.log"
B24_LOG="$SEC_DIR/b24.log" PATH="$SEC_DIR/b24_bin:$PATH" bash -c "
    source '$SEC_DIR/stub.sh'
    source '$REPO_ROOT/scripts/security-audit/lib/backend/exposure.sh'
    check_file_exposure '$SEC_DIR/docroot' 'alice' 'example.com' >/dev/null 2>&1
"
if grep -q "symlink_test_audit_.*\.txt" "$SEC_DIR/b24.log" && \
   ! grep -q "\.symlink_test_audit_" "$SEC_DIR/b24.log" && \
   grep -q -- "--resolve example.com:443:" "$SEC_DIR/b24.log"; then
    pass "B24 uses non-dot symlink_test_audit_<tok>.txt probe and --resolve host pinning"
else
    fail "B24 non-dot probe regression failed: $(cat "$SEC_DIR/b24.log" 2>/dev/null)"
fi

# #82-4 & #82-6: S61 kernel CVE profiling & S52 empty perms guard
mkdir -p "$SEC_DIR/kbin"
cat > "$SEC_DIR/kbin/uname" << 'EOF'
#!/bin/bash
if [ "${1:-}" = "-v" ]; then
    printf '%s\n' "${MOCK_UNAME_V:-}"
else
    printf '%s\n' "${MOCK_UNAME_R:-}"
fi
EOF
cat > "$SEC_DIR/kbin/sysctl" << 'EOF'
#!/bin/bash
echo "1"
EOF
cat > "$SEC_DIR/kbin/mount" << 'EOF'
#!/bin/bash
exit 1
EOF
cat > "$SEC_DIR/kbin/stat" << 'EOF'
#!/bin/bash
echo ""
EOF
cat > "$SEC_DIR/kbin/dpkg-query" << 'EOF'
#!/bin/bash
printf '%s\n' "${MOCK_DPKG_VER:-}"
EOF
chmod +x "$SEC_DIR/kbin/uname" "$SEC_DIR/kbin/sysctl" "$SEC_DIR/kbin/mount" "$SEC_DIR/kbin/stat" "$SEC_DIR/kbin/dpkg-query"

S61_FN="$SEC_DIR/s61_fn.sh"
cat "$SEC_DIR/stub.sh" > "$S61_FN"
sed -n '/^check_kernel_hardening()/,/^}/p' "$REPO_ROOT/scripts/security-audit/lib/system/kernel.sh" >> "$S61_FN"
sed -n '/^check_filesystem_security()/,/^}/p' "$REPO_ROOT/scripts/security-audit/lib/system/kernel.sh" | \
    sed -e "s|/etc/crontab|$SEC_DIR/missing_crontab|g" -e "s|/etc/passwd|$SEC_DIR/missing_passwd|g" -e "s|/etc/shadow|$SEC_DIR/missing_shadow|g" -e "s|/usr/local/hestia/bin/|$SEC_DIR/empty_hbin/|g" >> "$S61_FN"
mkdir -p "$SEC_DIR/empty_hbin"

s61_512=$(PATH="$SEC_DIR/kbin:$PATH" MOCK_UNAME_R="5.12.0" MOCK_UNAME_V="#1 SMP" bash -c "source '$S61_FN'; check_kernel_hardening; printf '%s' \"\${RAW_RESULTS[*]}\"")
s61_deb=$(PATH="$SEC_DIR/kbin:$PATH" MOCK_UNAME_R="5.10.0-28-amd64" MOCK_UNAME_V="#1 SMP Debian 5.10.209-2" bash -c "source '$S61_FN'; check_kernel_hardening; printf '%s' \"\${RAW_RESULTS[*]}\"")
s61_ubu_ok=$(PATH="$SEC_DIR/kbin:$PATH" MOCK_UNAME_R="5.15.0-125-generic" MOCK_UNAME_V="#135-Ubuntu SMP" bash -c "source '$S61_FN'; check_kernel_hardening; printf '%s' \"\${RAW_RESULTS[*]}\"")
s61_ubu_vuln=$(PATH="$SEC_DIR/kbin:$PATH" MOCK_UNAME_R="5.15.0-10-generic" MOCK_UNAME_V="#10-Ubuntu SMP" bash -c "source '$S61_FN'; check_kernel_hardening; printf '%s' \"\${RAW_RESULTS[*]}\"")
s52_err=$(PATH="$SEC_DIR/kbin:$PATH" bash -c "
    source '$S61_FN'
    ! is_more_permissive_than '' '600'
    ! is_more_permissive_than 'bad' '600'
    touch '$SEC_DIR/missing_crontab'
    check_filesystem_security
" 2>&1)

if printf '%s' "$s61_512" | grep -q 'S61	' && \
   ! printf '%s' "$s61_deb" | grep -q 'S61	' && \
   ! printf '%s' "$s61_ubu_ok" | grep -q 'S61	' && \
   printf '%s' "$s61_ubu_vuln" | grep -q 'S61	' && \
   ! printf '%s' "$s52_err" | grep -qiE '8#|arithmetic|syntax error|S52'; then
    pass "S61 flags 5.12.0 & 5.15.0-10-generic without false-flagging Debian 5.10.0-28/Ubuntu 5.15.0-125; S52 guards empty perms"
else
    fail "S61/S52 regression failed (512='$s61_512' deb='$s61_deb' ubu_ok='$s61_ubu_ok' s52='$s52_err')"
fi
rm -f "$SEC_DIR/missing_crontab"

# #82-7: B17/B49 single-quoted obfuscation
mkdir -p "$SEC_DIR/mal_docroot"
printf '<?php $GLOBALS['\''\\x61'\''] = 1; ?>\n' > "$SEC_DIR/mal_docroot/g.php"
printf '<?php @include '\''\\x61.php'\''; ?>\n' > "$SEC_DIR/mal_docroot/i.php"
mal_res=$(bash -c "
    source '$SEC_DIR/stub.sh'
    source '$REPO_ROOT/scripts/security-audit/lib/backend/malware.sh'
    source '$REPO_ROOT/scripts/security-audit/lib/backend/permissions.sh'
    check_malware '$SEC_DIR/mal_docroot' 'alice' 'example.com'
    check_permissions '$SEC_DIR/mal_docroot' 'alice' 'example.com'
    printf 'FAIL=%s CRIT=%s\n%s\n' \"\$TOTAL_FAIL\" \"\$TOTAL_CRITICAL\" \"\${RAW_RESULTS[*]}\"
")
if printf '%s' "$mal_res" | grep -q 'B17	.*FAIL' && \
   printf '%s' "$mal_res" | grep -q 'B49	.*CRITICAL'; then
    pass "B17 and B49 detect single-quoted PHP obfuscation patterns"
else
    fail "B17 / B49 single-quote obfuscation test failed: $mal_res"
fi

# #82-15: S35 10.0.0.0/8 clean & comment-ignored
S35_FN="$SEC_DIR/s35_fn.sh"
cat "$SEC_DIR/stub.sh" > "$S35_FN"
cat >> "$S35_FN" << 'EOF'
is_service_active() { [ "$1" = "exim4" ]; }
file_age_days() { echo 1; }
EOF
sed -n '/^check_mail()/,/^}/p' "$REPO_ROOT/scripts/security-audit/lib/system/mail.sh" | \
    sed -e "s|/etc/exim4/exim4.conf.template|$SEC_DIR/exim4.conf.template|g" \
        -e "s|/etc/dovecot/|$SEC_DIR/missing_dovecot/|g" \
        -e "s|/usr/local/hestia/data/users|$SEC_DIR/empty_users|g" >> "$S35_FN"
mkdir -p "$SEC_DIR/empty_users"
printf 'hostlist relay_from_hosts = 10.0.0.0/8 : 127.0.0.1 # 0.0.0.0 comment\n' > "$SEC_DIR/exim4.conf.template"
s35_clean=$(bash -c "source '$S35_FN'; check_mail; printf '%s' \"\${RAW_RESULTS[*]}\"")
printf 'hostlist relay_from_hosts = 127.0.0.1 : 0.0.0.0/0\n' > "$SEC_DIR/exim4.conf.template"
s35_open=$(bash -c "source '$S35_FN'; check_mail; printf '%s' \"\${RAW_RESULTS[*]}\"")
if printf '%s' "$s35_clean" | grep -q 'S35	.*PASS' && \
   ! printf '%s' "$s35_clean" | grep -q 'S35	.*CRITICAL' && \
   printf '%s' "$s35_open" | grep -q 'S35	.*CRITICAL'; then
    pass "S35 accepts 10.0.0.0/8 and comments while flagging real 0.0.0.0/0 open relay"
else
    fail "S35 regression failed (clean='$s35_clean' open='$s35_open')"
fi

# #82-16: S64 docroot non-exec argument & 4755 root script clean, while root-invoked user-writable script triggers CRITICAL
S64_FN="$SEC_DIR/s64_fn.sh"
cat "$SEC_DIR/stub.sh" > "$S64_FN"
cat >> "$S64_FN" << 'EOF'
UID_MIN=1000
EOF
SEC_DIR_RE="${SEC_DIR//\//\\\\/}"
sed -n '/^check_user_accounts()/,/^}/p' "$REPO_ROOT/scripts/security-audit/lib/system/users.sh" | \
    sed -e "s|/etc/passwd|$SEC_DIR/empty_passwd|g" \
        -e "s|/etc/shadow|$SEC_DIR/empty_shadow|g" \
        -e "s|/etc/sudoers.d/|$SEC_DIR/empty_sudoers/|g" \
        -e "s|/etc/sudoers|$SEC_DIR/empty_sudoers_file|g" \
        -e "s|/etc/crontab|$SEC_DIR/cron/crontab|g" \
        -e "s|/etc/cron\.d/\*|$SEC_DIR/cron/cron.d/*|g" \
        -e "s|/etc/cron\.hourly/\*|$SEC_DIR/cron/cron.hourly/*|g" \
        -e "s|/etc/cron\.daily/\*|$SEC_DIR/cron/cron.daily/*|g" \
        -e "s|/etc/cron\.weekly/\*|$SEC_DIR/cron/cron.weekly/*|g" \
        -e "s|/etc/cron\.monthly/\*|$SEC_DIR/cron/cron.monthly/*|g" \
        -e "s|/var/spool/cron/crontabs/root|$SEC_DIR/cron/crontabs/root|g" \
        -e "s|\\\/home\\\/|${SEC_DIR_RE}\\\/mock_home\\\/|g" >> "$S64_FN"
: > "$SEC_DIR/empty_passwd"; : > "$SEC_DIR/empty_shadow"; : > "$SEC_DIR/empty_sudoers_file"
mkdir -p "$SEC_DIR/empty_sudoers" "$SEC_DIR/mock_home/bob/web/example.com/public_html" "$SEC_DIR/s64_bin"
printf 'data\n' > "$SEC_DIR/mock_home/bob/web/example.com/public_html/archive.tar"
printf '#!/bin/sh\necho ok\n' > "$SEC_DIR/mock_home/bob/web/example.com/public_html/suid_ok.sh"
printf '#!/bin/sh\necho pwn\n' > "$SEC_DIR/mock_home/bob/web/example.com/public_html/evil.sh"
chmod +x "$SEC_DIR/mock_home/bob/web/example.com/public_html/suid_ok.sh"
cat > "$SEC_DIR/s64_bin/stat" << 'EOF'
#!/bin/bash
fmt="$2"; target="$3"
if [[ "$target" == *"evil.sh" ]]; then
    [ "$fmt" = "%U" ] && echo "bob" || echo "0755"
else
    [ "$fmt" = "%U" ] && echo "root" || echo "4755"
fi
EOF
chmod +x "$SEC_DIR/s64_bin/stat"
cat > "$SEC_DIR/cron/crontab" << EOF
0 3 * * * www-data /usr/bin/php $SEC_DIR/mock_home/bob/web/example.com/public_html/evil.sh
0 4 * * * root /bin/tar -cf $SEC_DIR/mock_home/bob/web/example.com/public_html/archive.tar /tmp/src
0 5 * * * root $SEC_DIR/mock_home/bob/web/example.com/public_html/suid_ok.sh
EOF
s64_clean=$(PATH="$SEC_DIR/s64_bin:$PATH" bash -c "source '$S64_FN'; check_user_accounts; printf '%s' \"\${RAW_RESULTS[*]}\"")
printf '0 6 * * * root /bin/bash %s/mock_home/bob/web/example.com/public_html/evil.sh\n' "$SEC_DIR" >> "$SEC_DIR/cron/crontab"
s64_vuln=$(PATH="$SEC_DIR/s64_bin:$PATH" bash -c "source '$S64_FN'; check_user_accounts; printf '%s' \"\${RAW_RESULTS[*]}\"")
if printf '%s' "$s64_clean" | grep -q 'S64	.*PASS' && \
   ! printf '%s' "$s64_clean" | grep -q 'S64	.*CRITICAL' && \
   printf '%s' "$s64_vuln" | grep -q 'S64	.*CRITICAL'; then
    pass "S64 ignores non-root/non-exec docroot args and root 4755 scripts while catching root-executed user-writable scripts"
else
    fail "S64 regression failed (clean='$s64_clean' vuln='$s64_vuln')"
fi

# #82-17 & #82-18: RAW_RESULTS sanitization, json_escape control chars, & zero duplicate finding IDs across lib/*.sh
sec_json_raw_ok=false
if bash -c '
    source "'"$SEC_DIR"'/stub.sh"
    esc=$(json_escape $'\''a\x01\b\f\n\r\t"\\z'\'')
    [ "$esc" = '\''a\u0001\b\f\n\r\t\"\\z'\'' ]
    CURRENT_SECTION="SEC"
    json_add "T01" "WARN" $'\''col1\tcol2|pipe\r\nline2'\'' 2
    [ "${#RAW_RESULTS[@]}" -eq 1 ]
    [[ "${RAW_RESULTS[0]}" == *"col1 col2¦pipe  line2"* ]]
    nf=$(printf "%s\n" "${RAW_RESULTS[0]}" | awk -F"\t" "{print NF}")
    [ "$nf" -eq 5 ]
'; then
    sec_json_raw_ok=true
fi
dup_ids=$(grep -rnE 'result_(pass|info|warn|fail|critical|skip) "' "$REPO_ROOT/scripts/security-audit/lib/" | \
    sed -E 's/^([^:]+):[0-9]+:.*result_[a-z]+ "([A-Z0-9]+)".*/\2\t\1/' | \
    sort -u | \
    awk -F'\t' '{cnt[$1]++} END {for (id in cnt) if (cnt[id] > 1) print id}')
if [ "$sec_json_raw_ok" = true ] && [ -z "$dup_ids" ]; then
    pass "Security audit json_escape escapes control chars, RAW_RESULTS sanitizes delimiters, and finding IDs are unique across lib/*.sh"
else
    fail "Security audit json_escape/RAW_RESULTS/duplicate-ID check failed (ok=$sec_json_raw_ok dups='$dup_ids')"
fi

# -----------------------------------------------------------------------------
# 6. Installer Error Propagation, Cron Writes, and APT Hook Behavior
# -----------------------------------------------------------------------------
echo ""
echo "[6/7] Testing install.sh error propagation, cron write checks, and APT hook preservation..."

INST_DIR="$SAND_DIR/install_test"
mkdir -p "$INST_DIR/hestia/bin" "$INST_DIR/hestia/conf" "$INST_DIR/modules/dummy-mod" \
         "$INST_DIR/cron.d" "$INST_DIR/cron-is-a-dir" "$INST_DIR/legacy-cron" \
         "$INST_DIR/log/sec" "$INST_DIR/log/rep" "$INST_DIR/backups" "$INST_DIR/run"
printf "VERSION='1.10.10'\nBACKUP_SYSTEM='local'\n" > "$INST_DIR/hestia/conf/hestia.conf"
cat > "$INST_DIR/modules/dummy-mod/install.sh" << 'EOF'
#!/bin/bash
[ -n "${MOCK_MOD_TRACE:-}" ] && printf 'ran:%s\n' "${MOCK_MOD_RC:-0}" >> "$MOCK_MOD_TRACE"
exit "${MOCK_MOD_RC:-0}"
EOF
chmod +x "$INST_DIR/modules/dummy-mod/install.sh"

run_sandbox_install() {
    local mock_mod_rc="$1"
    local cron_target="$2"
    local extra_env="$3"
    shift 3

    [ "${EUID:-$(id -u)}" -ne 0 ] || return 1
    rm -f "$INST_DIR/mod_trace.log"
    local hestia_root="${SANDBOX_HESTIA:-$INST_DIR/hestia}"
    local crontab_file="${SANDBOX_CRONTAB:-$INST_DIR/nonexistent.crontab}"
    local cmd_args=(
        "MOCK_MOD_RC=$mock_mod_rc"
        "MOCK_MOD_TRACE=$INST_DIR/mod_trace.log"
        "HESTIA=$hestia_root"
        "HESTIA_INSTALL_ALLOW_NONROOT=1"
        "HESTIA_TOOLS_CONF=$INST_DIR/nonexistent.conf"
        "HESTIA_TOOLS_STATE_DIR=$INST_DIR/log"
        "HESTIA_TOOLS_LOCK_DIR=$INST_DIR/run"
        "HESTIA_TOOLS_MODULES_DIR=$INST_DIR/modules"
        "HESTIA_TOOLS_CRON_FILE=$cron_target"
        "HESTIA_TOOLS_LEGACY_CRON_DIR=$INST_DIR/legacy-cron"
        "HESTIA_TOOLS_SECURITY_AUDIT_LOG_DIR=$INST_DIR/log/sec"
        "HESTIA_TOOLS_SYSTEM_REPORT_LOG_DIR=$INST_DIR/log/rep"
        "HESTIA_TOOLS_BACKUP_DIR=$INST_DIR/backups"
        "HESTIA_CRONTAB_FILE=$crontab_file"
    )
    if [ -n "$extra_env" ]; then
        cmd_args+=("$extra_env")
    fi

    if [ -n "${SANDBOX_STDIN:-}" ]; then
        printf '%b' "$SANDBOX_STDIN" | env -u SSH_CONNECTION -u SUDO_USER -u HESTIA_APT_HOOK -u DPKG_FRONTEND_LOCKED -u APT_HOOK_INFO_FD "${cmd_args[@]}" \
            bash "$REPO_ROOT/install.sh" "$@" >/dev/null 2>&1
    else
        env -u SSH_CONNECTION -u SUDO_USER -u HESTIA_APT_HOOK -u DPKG_FRONTEND_LOCKED -u APT_HOOK_INFO_FD "${cmd_args[@]}" \
            bash "$REPO_ROOT/install.sh" "$@" </dev/null >/dev/null 2>&1
    fi
}

# 6a. Normal non-TTY SSH install without flags + failing module -> module runs and install.sh exits non-zero
inst_ssh_rc=0
run_sandbox_install 1 "$INST_DIR/cron.d/hestiacp-custom" "SSH_CONNECTION=192.0.2.1 54321 192.0.2.10 22" || inst_ssh_rc=$?
if [ "$inst_ssh_rc" -ne 0 ] && grep -qx 'ran:1' "$INST_DIR/mod_trace.log" 2>/dev/null; then
    pass "install.sh reaches simulated module and exits non-zero on failure during non-TTY SSH install"
else
    fail "install.sh failed SSH non-TTY error propagation (rc=$inst_ssh_rc trace='$(tr '\n' ',' < "$INST_DIR/mod_trace.log" 2>/dev/null)')"
fi

# 6b. Cron write failure -> MUST exit non-zero AND leave legacy crons intact (not archived)
rm -f "$INST_DIR/cron.d/hestiacp-custom"
printf '# legacy mirror cron\n0 */12 * * * root /usr/local/hestia/bin/v-github-mirror\n' > "$INST_DIR/legacy-cron/hestia-github-mirror"
inst_cron_fail_rc=0
run_sandbox_install 0 "$INST_DIR/cron-is-a-dir" "" --setup-crons || inst_cron_fail_rc=$?
if [ "$inst_cron_fail_rc" -ne 0 ] && \
   grep -qx 'ran:0' "$INST_DIR/mod_trace.log" 2>/dev/null && \
   [ -f "$INST_DIR/legacy-cron/hestia-github-mirror" ] && \
   [ -z "$(ls -A "$INST_DIR/backups" 2>/dev/null)" ]; then
    pass "install.sh --setup-crons exits non-zero on cron write failure and preserves legacy cron intact"
else
    fail "install.sh --setup-crons failed cron-failure preservation check (rc=$inst_cron_fail_rc)"
fi

# 6c. Marker-only cron file (commented out mirror jobs) -> legacy cron MUST NOT be archived
cat > "$INST_DIR/cron.d/hestiacp-markers-only" << 'EOF'
# hestiacp-custom:clean-garbage
# hestiacp-custom:github-mirror-sync
# 0 */12 * * * root /usr/local/hestia/bin/v-github-mirror >> /var/log/hestia/github-mirror.cron.log 2>&1
# hestiacp-custom:github-mirror-weekly-report
# 0 6 * * 0 root /usr/local/hestia/bin/v-github-mirror --force-notification >> /var/log/hestia/github-mirror.cron.log 2>&1
# hestiacp-custom:system-report
# hestiacp-custom:security-audit
# hestiacp-custom:server-hardening-heal
EOF
inst_markers_rc=0
run_sandbox_install 0 "$INST_DIR/cron.d/hestiacp-markers-only" "" --setup-crons || inst_markers_rc=$?
if [ "$inst_markers_rc" -eq 0 ] && \
   grep -qx 'ran:0' "$INST_DIR/mod_trace.log" 2>/dev/null && \
   [ -f "$INST_DIR/legacy-cron/hestia-github-mirror" ] && \
   [ -z "$(ls -A "$INST_DIR/backups" 2>/dev/null)" ]; then
    pass "install.sh --setup-crons keeps legacy mirror cron when replacement file only has marker comments"
else
    fail "install.sh --setup-crons archived legacy mirror cron without active replacement commands (rc=$inst_markers_rc)"
fi

# 6d. Writable cron target -> exits 0, writes active mirror entries, and only then archives legacy cron
inst_cron_ok_rc=0
run_sandbox_install 0 "$INST_DIR/cron.d/hestiacp-custom" "" --setup-crons || inst_cron_ok_rc=$?
archived_legacy="$(find "$INST_DIR/backups" -maxdepth 1 -name 'hestia-github-mirror.*' 2>/dev/null | head -n 1)"
if [ "$inst_cron_ok_rc" -eq 0 ] && \
   grep -qx 'ran:0' "$INST_DIR/mod_trace.log" 2>/dev/null && \
   [ -f "$INST_DIR/cron.d/hestiacp-custom" ] && \
   grep -q '# hestiacp-custom:github-mirror-sync' "$INST_DIR/cron.d/hestiacp-custom" && \
   [ ! -e "$INST_DIR/legacy-cron/hestia-github-mirror" ] && \
   [ -n "$archived_legacy" ] && [ -f "$archived_legacy" ]; then
    pass "install.sh --setup-crons writes active mirror crons, archives legacy cron afterwards, and exits 0"
else
    fail "install.sh --setup-crons failed writable cron / legacy migration check (rc=$inst_cron_ok_rc)"
fi

# 6e. Hybrid .tar schedule guard (write failure, commented-only Restic cron, and active Restic success)
mkdir -p "$INST_DIR/hestia_restic/bin" "$INST_DIR/hestia_restic/conf"
printf "VERSION='1.10.10'\nBACKUP_SYSTEM='local'\nBACKUP_INCREMENTAL='yes'\n" > "$INST_DIR/hestia_restic/conf/hestia.conf"
printf "REPO='local:fixture'\n" > "$INST_DIR/hestia_restic/conf/restic.conf"

seed_hestiaweb_crontab() {
    printf '10 05 * * * sudo /usr/local/hestia/bin/v-backup-users\n' > "$INST_DIR/crontab.hestiaweb"
}

seed_hestiaweb_crontab
inst_restic_fail_rc=0
SANDBOX_HESTIA="$INST_DIR/hestia_restic" SANDBOX_CRONTAB="$INST_DIR/crontab.hestiaweb" \
    run_sandbox_install 0 "$INST_DIR/cron-is-a-dir" "" --setup-crons || inst_restic_fail_rc=$?
if [ "$inst_restic_fail_rc" -ne 0 ] && \
   grep -qx 'ran:0' "$INST_DIR/mod_trace.log" 2>/dev/null && \
   grep -qE '^10 05 \* \* \*.*v-backup-users' "$INST_DIR/crontab.hestiaweb"; then
    pass "install.sh keeps daily .tar schedule when Restic cron file write fails"
else
    fail "install.sh changed .tar schedule despite cron write failure (rc=$inst_restic_fail_rc crontab='$(cat "$INST_DIR/crontab.hestiaweb")')"
fi

seed_hestiaweb_crontab
cat > "$INST_DIR/cron.d/hestiacp-restic-commented" << 'EOF'
# hestiacp-custom:restic-daily
# 30 2 * * * root /usr/local/hestia/bin/v-restic-manager --run-daily >> /var/log/hestia/restic-daily.log 2>&1
EOF
inst_restic_commented_rc=0
SANDBOX_HESTIA="$INST_DIR/hestia_restic" SANDBOX_CRONTAB="$INST_DIR/crontab.hestiaweb" \
    run_sandbox_install 0 "$INST_DIR/cron.d/hestiacp-restic-commented" "" --setup-crons || inst_restic_commented_rc=$?
if [ "$inst_restic_commented_rc" -eq 0 ] && \
   grep -qx 'ran:0' "$INST_DIR/mod_trace.log" 2>/dev/null && \
   grep -qE '^10 05 \* \* \*.*v-backup-users' "$INST_DIR/crontab.hestiaweb"; then
    pass "install.sh keeps daily .tar schedule when Restic daily cron is commented out"
else
    fail "install.sh switched .tar to monthly while Restic daily cron was commented out (rc=$inst_restic_commented_rc crontab='$(cat "$INST_DIR/crontab.hestiaweb")')"
fi

seed_hestiaweb_crontab
cat > "$INST_DIR/cron.d/hestiacp-restic-weekly" << 'EOF'
# hestiacp-custom:restic-daily
30 2 * * 0 root /usr/local/hestia/bin/v-restic-manager --run-daily >> /var/log/hestia/restic-daily.log 2>&1
EOF
inst_restic_weekly_rc=0
SANDBOX_HESTIA="$INST_DIR/hestia_restic" SANDBOX_CRONTAB="$INST_DIR/crontab.hestiaweb" \
    run_sandbox_install 0 "$INST_DIR/cron.d/hestiacp-restic-weekly" "" --setup-crons || inst_restic_weekly_rc=$?
if [ "$inst_restic_weekly_rc" -eq 0 ] && \
   grep -qx 'ran:0' "$INST_DIR/mod_trace.log" 2>/dev/null && \
   grep -qE '^30 2 \* \* 0 root /usr/local/hestia/bin/v-restic-manager --run-daily' "$INST_DIR/cron.d/hestiacp-restic-weekly" && \
   grep -qE '^10 05 \* \* \*.*v-backup-users' "$INST_DIR/crontab.hestiaweb"; then
    pass "install.sh keeps daily .tar schedule when Restic --run-daily cron is weekly instead of daily"
else
    fail "install.sh switched .tar to monthly despite weekly Restic cron (rc=$inst_restic_weekly_rc crontab='$(cat "$INST_DIR/crontab.hestiaweb")')"
fi

seed_hestiaweb_crontab
cat > "$INST_DIR/cron.d/hestiacp-restic-invalid-hour" << 'EOF'
# hestiacp-custom:restic-daily
30 25 * * * root /usr/local/hestia/bin/v-restic-manager --run-daily >> /var/log/hestia/restic-daily.log 2>&1
EOF
inst_restic_invhour_rc=0
SANDBOX_HESTIA="$INST_DIR/hestia_restic" SANDBOX_CRONTAB="$INST_DIR/crontab.hestiaweb" \
    run_sandbox_install 0 "$INST_DIR/cron.d/hestiacp-restic-invalid-hour" "" --setup-crons || inst_restic_invhour_rc=$?
if [ "$inst_restic_invhour_rc" -eq 0 ] && \
   grep -qx 'ran:0' "$INST_DIR/mod_trace.log" 2>/dev/null && \
   grep -qE '^10 05 \* \* \*.*v-backup-users' "$INST_DIR/crontab.hestiaweb"; then
    pass "install.sh keeps daily .tar schedule when Restic --run-daily cron has invalid hour (25)"
else
    fail "install.sh switched .tar to monthly despite invalid cron hour (rc=$inst_restic_invhour_rc crontab='$(cat "$INST_DIR/crontab.hestiaweb")')"
fi

seed_hestiaweb_crontab
cat > "$INST_DIR/cron.d/hestiacp-restic-echo" << 'EOF'
# hestiacp-custom:restic-daily
30 2 * * * root echo v-restic-manager --run-daily
EOF
inst_restic_echo_rc=0
SANDBOX_HESTIA="$INST_DIR/hestia_restic" SANDBOX_CRONTAB="$INST_DIR/crontab.hestiaweb" \
    run_sandbox_install 0 "$INST_DIR/cron.d/hestiacp-restic-echo" "" --setup-crons || inst_restic_echo_rc=$?
if [ "$inst_restic_echo_rc" -eq 0 ] && \
   grep -qx 'ran:0' "$INST_DIR/mod_trace.log" 2>/dev/null && \
   grep -qE '^10 05 \* \* \*.*v-backup-users' "$INST_DIR/crontab.hestiaweb"; then
    pass "install.sh keeps daily .tar schedule when Restic command is only echoed instead of executed"
else
    fail "install.sh switched .tar to monthly despite non-executing echo command (rc=$inst_restic_echo_rc crontab='$(cat "$INST_DIR/crontab.hestiaweb")')"
fi

seed_hestiaweb_crontab
cat > "$INST_DIR/cron.d/hestiacp-restic-nonroot" << 'EOF'
# hestiacp-custom:restic-daily
30 2 * * * nobody /usr/local/hestia/bin/v-restic-manager --run-daily >> /var/log/hestia/restic-daily.log 2>&1
EOF
inst_restic_nonroot_rc=0
SANDBOX_HESTIA="$INST_DIR/hestia_restic" SANDBOX_CRONTAB="$INST_DIR/crontab.hestiaweb" \
    run_sandbox_install 0 "$INST_DIR/cron.d/hestiacp-restic-nonroot" "" --setup-crons || inst_restic_nonroot_rc=$?
if [ "$inst_restic_nonroot_rc" -eq 0 ] && \
   grep -qx 'ran:0' "$INST_DIR/mod_trace.log" 2>/dev/null && \
   grep -qE '^10 05 \* \* \*.*v-backup-users' "$INST_DIR/crontab.hestiaweb"; then
    pass "install.sh keeps daily .tar schedule when Restic cron runs as unprivileged user (nobody)"
else
    fail "install.sh switched .tar to monthly despite unprivileged cron user (rc=$inst_restic_nonroot_rc crontab='$(cat "$INST_DIR/crontab.hestiaweb")')"
fi

seed_hestiaweb_crontab
cat > "$INST_DIR/cron.d/hestiacp-restic-help" << 'EOF'
# hestiacp-custom:restic-daily
30 2 * * * root /usr/local/hestia/bin/v-restic-manager --run-daily --help >> /var/log/hestia/restic-daily.log 2>&1
EOF
inst_restic_help_rc=0
SANDBOX_HESTIA="$INST_DIR/hestia_restic" SANDBOX_CRONTAB="$INST_DIR/crontab.hestiaweb" \
    run_sandbox_install 0 "$INST_DIR/cron.d/hestiacp-restic-help" "" --setup-crons || inst_restic_help_rc=$?
if [ "$inst_restic_help_rc" -eq 0 ] && \
   grep -qx 'ran:0' "$INST_DIR/mod_trace.log" 2>/dev/null && \
   grep -qE '^10 05 \* \* \*.*v-backup-users' "$INST_DIR/crontab.hestiaweb"; then
    pass "install.sh keeps daily .tar schedule when Restic cron passes --run-daily --help"
else
    fail "install.sh switched .tar to monthly despite --run-daily --help (rc=$inst_restic_help_rc crontab='$(cat "$INST_DIR/crontab.hestiaweb")')"
fi

seed_hestiaweb_crontab
rm -f "$INST_DIR/cron.d/hestiacp-restic-ok"
inst_restic_ok_rc=0
SANDBOX_HESTIA="$INST_DIR/hestia_restic" SANDBOX_CRONTAB="$INST_DIR/crontab.hestiaweb" \
    run_sandbox_install 0 "$INST_DIR/cron.d/hestiacp-restic-ok" "" --setup-crons || inst_restic_ok_rc=$?
if [ "$inst_restic_ok_rc" -eq 0 ] && \
   grep -qx 'ran:0' "$INST_DIR/mod_trace.log" 2>/dev/null && \
   grep -qE '^30 2 \* \* \* root /usr/local/hestia/bin/v-restic-manager --run-daily' "$INST_DIR/cron.d/hestiacp-restic-ok" && \
   grep -qE '^30 03 1 \* \*.*v-backup-users' "$INST_DIR/crontab.hestiaweb"; then
    pass "install.sh switches daily .tar schedule to monthly only after active Restic daily cron is written"
else
    fail "install.sh did not switch .tar to monthly on active Restic cron success (rc=$inst_restic_ok_rc crontab='$(cat "$INST_DIR/crontab.hestiaweb")')"
fi

# 6f. Interactive wizard .tar selection (absent Restic, failed cron write, explicit Keep=2, and active Restic)
seed_hestiaweb_crontab
inst_wiz_nocron_rc=0
SANDBOX_HESTIA="$INST_DIR/hestia" SANDBOX_CRONTAB="$INST_DIR/crontab.hestiaweb" SANDBOX_STDIN='1\nn\n\nN\n' \
    run_sandbox_install 0 "$INST_DIR/cron.d/hestiacp-wiz-nocron" "HESTIA_INSTALL_FORCE_WIZARD=1" || inst_wiz_nocron_rc=$?
if [ "$inst_wiz_nocron_rc" -eq 0 ] && \
   grep -qx 'ran:0' "$INST_DIR/mod_trace.log" 2>/dev/null && \
   [ ! -e "$INST_DIR/cron.d/hestiacp-wiz-nocron" ] && \
   grep -qE '^10 05 \* \* \*.*v-backup-users' "$INST_DIR/crontab.hestiaweb"; then
    pass "install.sh interactive wizard keeps daily .tar when Restic is absent and crons are declined (default Enter)"
else
    fail "install.sh interactive wizard mutated .tar without active Restic/crons (rc=$inst_wiz_nocron_rc crontab='$(cat "$INST_DIR/crontab.hestiaweb")')"
fi

seed_hestiaweb_crontab
inst_wiz_fail_rc=0
SANDBOX_HESTIA="$INST_DIR/hestia_restic" SANDBOX_CRONTAB="$INST_DIR/crontab.hestiaweb" SANDBOX_STDIN='1\nY\n\nN\n' \
    run_sandbox_install 0 "$INST_DIR/cron-is-a-dir" "HESTIA_INSTALL_FORCE_WIZARD=1" || inst_wiz_fail_rc=$?
if [ "$inst_wiz_fail_rc" -ne 0 ] && \
   grep -qx 'ran:0' "$INST_DIR/mod_trace.log" 2>/dev/null && \
   grep -qE '^10 05 \* \* \*.*v-backup-users' "$INST_DIR/crontab.hestiaweb"; then
    pass "install.sh interactive wizard keeps daily .tar when cron write fails (default Enter)"
else
    fail "install.sh interactive wizard mutated .tar despite cron write failure (rc=$inst_wiz_fail_rc crontab='$(cat "$INST_DIR/crontab.hestiaweb")')"
fi

seed_hestiaweb_crontab
rm -f "$INST_DIR/cron.d/hestiacp-wiz-keep"
inst_wiz_keep_rc=0
SANDBOX_HESTIA="$INST_DIR/hestia_restic" SANDBOX_CRONTAB="$INST_DIR/crontab.hestiaweb" SANDBOX_STDIN='1\nY\n2\nN\n' \
    run_sandbox_install 0 "$INST_DIR/cron.d/hestiacp-wiz-keep" "HESTIA_INSTALL_FORCE_WIZARD=1" || inst_wiz_keep_rc=$?
if [ "$inst_wiz_keep_rc" -eq 0 ] && \
   grep -qx 'ran:0' "$INST_DIR/mod_trace.log" 2>/dev/null && \
   grep -qE '^30 2 \* \* \* root /usr/local/hestia/bin/v-restic-manager --run-daily' "$INST_DIR/cron.d/hestiacp-wiz-keep" && \
   grep -qE '^10 05 \* \* \*.*v-backup-users' "$INST_DIR/crontab.hestiaweb"; then
    pass "install.sh interactive wizard respects choice 2 (keep daily .tar) even when daily Restic is active"
else
    fail "install.sh interactive wizard ignored keep choice 2 (rc=$inst_wiz_keep_rc crontab='$(cat "$INST_DIR/crontab.hestiaweb")')"
fi

seed_hestiaweb_crontab
rm -f "$INST_DIR/cron.d/hestiacp-wiz-ok"
inst_wiz_ok_rc=0
SANDBOX_HESTIA="$INST_DIR/hestia_restic" SANDBOX_CRONTAB="$INST_DIR/crontab.hestiaweb" SANDBOX_STDIN='1\nY\n\nN\n' \
    run_sandbox_install 0 "$INST_DIR/cron.d/hestiacp-wiz-ok" "HESTIA_INSTALL_FORCE_WIZARD=1" || inst_wiz_ok_rc=$?
if [ "$inst_wiz_ok_rc" -eq 0 ] && \
   grep -qx 'ran:0' "$INST_DIR/mod_trace.log" 2>/dev/null && \
   grep -qE '^30 2 \* \* \* root /usr/local/hestia/bin/v-restic-manager --run-daily' "$INST_DIR/cron.d/hestiacp-wiz-ok" && \
   grep -qE '^30 03 1 \* \*.*v-backup-users' "$INST_DIR/crontab.hestiaweb"; then
    pass "install.sh interactive wizard applies monthly .tar (default Enter) once daily Restic cron is active"
else
    fail "install.sh interactive wizard failed to apply monthly .tar with active Restic (rc=$inst_wiz_ok_rc crontab='$(cat "$INST_DIR/crontab.hestiaweb")')"
fi

# #80-13b: Commented-out v-backup-users cron must NOT be mutated or print false '[OK] Updated v-backup-users to Monthly Hybrid'
printf '# 10 05 * * * sudo /usr/local/hestia/bin/v-backup-users\n' > "$INST_DIR/crontab.commented"
rm -f "$INST_DIR/cron.d/hestiacp-wiz-commented"
inst_wiz_cmt_out=""
inst_wiz_cmt_rc=0
inst_wiz_cmt_out=$(printf '1\nY\n\nN\n' | env -u SSH_CONNECTION -u SUDO_USER -u HESTIA_APT_HOOK -u DPKG_FRONTEND_LOCKED -u APT_HOOK_INFO_FD \
    MOCK_MOD_RC=0 MOCK_MOD_TRACE="$INST_DIR/mod_trace.log" \
    HESTIA="$INST_DIR/hestia_restic" HESTIA_INSTALL_ALLOW_NONROOT=1 \
    HESTIA_TOOLS_CONF="$INST_DIR/nonexistent.conf" HESTIA_TOOLS_STATE_DIR="$INST_DIR/log" \
    HESTIA_TOOLS_LOCK_DIR="$INST_DIR/run" HESTIA_TOOLS_MODULES_DIR="$INST_DIR/modules" \
    HESTIA_TOOLS_CRON_FILE="$INST_DIR/cron.d/hestiacp-wiz-commented" \
    HESTIA_TOOLS_LEGACY_CRON_DIR="$INST_DIR/legacy-cron" \
    HESTIA_TOOLS_SECURITY_AUDIT_LOG_DIR="$INST_DIR/log/sec" \
    HESTIA_TOOLS_SYSTEM_REPORT_LOG_DIR="$INST_DIR/log/rep" \
    HESTIA_TOOLS_BACKUP_DIR="$INST_DIR/backups" \
    HESTIA_CRONTAB_FILE="$INST_DIR/crontab.commented" \
    HESTIA_INSTALL_FORCE_WIZARD=1 \
    bash "$REPO_ROOT/install.sh" 2>&1) || inst_wiz_cmt_rc=$?
if [ "$inst_wiz_cmt_rc" -eq 0 ] && \
   ! printf '%s\n' "$inst_wiz_cmt_out" | grep -q '\[OK\] Updated v-backup-users to Monthly Hybrid' && \
   grep -q 'No active uncommented v-backup-users cron line matched' <<< "$inst_wiz_cmt_out" && \
   grep -Fxq '# 10 05 * * * sudo /usr/local/hestia/bin/v-backup-users' "$INST_DIR/crontab.commented"; then
    pass "install.sh does not match commented v-backup-users cron or emit false Monthly Hybrid [OK]"
else
    fail "install.sh commented cron test failed (rc=$inst_wiz_cmt_rc crontab='$(cat "$INST_DIR/crontab.commented")')"
fi

# 6g. Documented APT hook preservation (--apt-hook and DPkg::Post-Invoke 0-arg non-TTY; plain non-TTY fails)
inst_apt_flag_rc=0
run_sandbox_install 1 "$INST_DIR/cron.d/hestiacp-custom" "" --apt-hook || inst_apt_flag_rc=$?
apt_flag_trace="$(tr '\n' ',' < "$INST_DIR/mod_trace.log" 2>/dev/null)"

inst_apt_legacy_rc=0
run_sandbox_install 1 "$INST_DIR/cron.d/hestiacp-custom" "DPKG_FRONTEND_LOCKED=1" || inst_apt_legacy_rc=$?
apt_legacy_trace="$(tr '\n' ',' < "$INST_DIR/mod_trace.log" 2>/dev/null)"

inst_plain_nontty_rc=0
run_sandbox_install 1 "$INST_DIR/cron.d/hestiacp-custom" "" || inst_plain_nontty_rc=$?
plain_nontty_trace="$(tr '\n' ',' < "$INST_DIR/mod_trace.log" 2>/dev/null)"

if [ "$inst_apt_flag_rc" -eq 0 ] && [ "$inst_apt_legacy_rc" -eq 0 ] && [ "$inst_plain_nontty_rc" -ne 0 ] && \
   [ "$apt_flag_trace" = "ran:1," ] && [ "$apt_legacy_trace" = "ran:1," ] && [ "$plain_nontty_trace" = "ran:1," ]; then
    pass "install.sh reaches module and preserves documented exit 0 in --apt-hook and DPkg::Post-Invoke modes while failing plain non-TTY runs"
else
    fail "install.sh APT hook behavior regressed (flag_rc=$inst_apt_flag_rc trace='$apt_flag_trace', legacy_rc=$inst_apt_legacy_rc trace='$apt_legacy_trace', plain_rc=$inst_plain_nontty_rc trace='$plain_nontty_trace')"
fi

# 6h. Unprivileged isolation: non-root run without HESTIA_INSTALL_ALLOW_NONROOT refuses and skips modules
rm -f "$INST_DIR/mod_trace.log"
inst_nonroot_refused_rc=0
HESTIA="$INST_DIR/hestia" \
HESTIA_TOOLS_MODULES_DIR="$INST_DIR/modules" \
MOCK_MOD_TRACE="$INST_DIR/mod_trace.log" \
    bash "$REPO_ROOT/install.sh" --setup-crons </dev/null >/dev/null 2>&1 || inst_nonroot_refused_rc=$?
if [ "$inst_nonroot_refused_rc" -ne 0 ] && [ ! -e "$INST_DIR/mod_trace.log" ]; then
    pass "install.sh refuses non-root execution without test opt-in and never executes override modules"
else
    fail "install.sh did not block unprivileged run without opt-in (rc=$inst_nonroot_refused_rc)"
fi

# 6i. APT hook template parses verbatim in apt-config (zero backslash-escaped dollars/quotes) & inner script passes bash -n
APT_HOOK_TEST_DIR="$SAND_DIR/apt_hook_test"
mkdir -p "$APT_HOOK_TEST_DIR/repo/scripts/lib" "$APT_HOOK_TEST_DIR/apt.conf.d"
printf '#!/bin/bash\nexit 0\n' > "$APT_HOOK_TEST_DIR/repo/install.sh"
chmod 0755 "$APT_HOOK_TEST_DIR/repo/install.sh"

apt_hook_ok=false
hook_conf_test="$APT_HOOK_TEST_DIR/apt.conf.d/99hestia-custom-patches"
if bash -c "
    set -e
    source '$REPO_ROOT/scripts/lib/apt-hook.sh'
    # Non-root/tmp repo must be safely rejected when install_hestia_apt_hook validates ancestors
    install_hestia_apt_hook '$hook_conf_test' 'backup-core-patches' '$APT_HOOK_TEST_DIR/repo' '--apt-hook' >/dev/null
    [ ! -e '$hook_conf_test' ]
"; then
    # Extract exact DPkg::Post-Invoke template line from scripts/lib/apt-hook.sh and verify apt-config + bash -n + /bin/sh -c
    tpl_line=$(grep '^DPkg::Post-Invoke ' "$REPO_ROOT/scripts/lib/apt-hook.sh" | head -n 1)
    tpl_line="${tpl_line//__LABEL__/backup-core-patches}"
    tpl_line="${tpl_line//__ARGS__/--apt-hook}"
    tpl_line="${tpl_line//__REPO__/$APT_HOOK_TEST_DIR/repo}"
    printf '%s\n' "$tpl_line" > "$hook_conf_test"

    if [ -s "$hook_conf_test" ] && ! grep -q '\\"' "$hook_conf_test"; then
        hook_dump=$(sed -n 's/^DPkg::Post-Invoke { "\(.*\)"; };$/\1/p' "$hook_conf_test")
        apt_dump_clean=true
        if command -v apt-config >/dev/null 2>&1; then
            dumped_val=$(apt-config -c "$hook_conf_test" dump DPkg::Post-Invoke 2>/dev/null | sed -n 's/^DPkg::Post-Invoke:: "\(.*\)";$/\1/p' | tail -n 1)
            if [ -z "$dumped_val" ] || printf '%s' "$dumped_val" | grep -qF '\$'; then
                apt_dump_clean=false
            else
                hook_dump="$dumped_val"
            fi
        fi
        inner_body=$(printf '%s' "$hook_dump" | sed -n "s|^/bin/bash -c '\(.*\)' _ '.*$|\1|p")
        if [ "$apt_dump_clean" = true ] && [ -n "$inner_body" ] && /bin/bash -n -c "$inner_body" 2>/dev/null && /bin/sh -c "$hook_dump" 2>/dev/null; then
            apt_hook_ok=true
        fi
    fi
fi
if [ "$apt_hook_ok" = true ]; then
    pass "scripts/lib/apt-hook.sh generates quote-safe DPkg::Post-Invoke passing apt-config, bash -n, and /bin/sh -c"
else
    fail "scripts/lib/apt-hook.sh APT Post-Invoke generation/parsing check failed"
fi

# 6j. monitor_large_emails.py retries on failed Exim delivery, detects inode log rotation, parses inline comments, skips suspended admins, and strips CR/LF
if command -v python3 >/dev/null 2>&1; then
    EXIM_MON_DIR="$SAND_DIR/exim_mon_test"
    mkdir -p "$EXIM_MON_DIR/hestia/conf" "$EXIM_MON_DIR/hestia/data/users/admin" "$EXIM_MON_DIR/hestia/data/users/activeadmin"
    cat > "$EXIM_MON_DIR/exim.conf" << 'EOF'
MAX_MESSAGE_SIZE_MB=25 # inline comment
SENDER_EMAIL="alerts@example.com" # comment
ADMIN_EMAIL="" # fallback to Hestia admin
EOF
    printf "ROOT_USER='admin'\nCONTACT='fallback@example.com'\n" > "$EXIM_MON_DIR/hestia/conf/hestia.conf"
    printf "ROLE='admin'\nSUSPENDED='yes'\nCONTACT='suspended@example.com'\n" > "$EXIM_MON_DIR/hestia/data/users/admin/user.conf"
    printf "ROLE='admin'\nSUSPENDED='no'\nCONTACT='active\r@example.com'\n" > "$EXIM_MON_DIR/hestia/data/users/activeadmin/user.conf"

    cat > "$EXIM_MON_DIR/mock_exim4" << 'EOF'
#!/bin/bash
raw=$(cat)
printf '%s\n---\n' "$raw" >> "$MOCK_EXIM_OUT"
exit "${MOCK_EXIM_RC:-0}"
EOF
    chmod +x "$EXIM_MON_DIR/mock_exim4"

    printf '2026-12-08 10:00:00 1abc Large message rejected: from a@example.com to b@gmail.com size 30000000\n' > "$EXIM_MON_DIR/mainlog"
    exim_mon_ok=false
    if MOCK_EXIM_OUT="$EXIM_MON_DIR/sent.log" MOCK_EXIM_RC=1 \
       EXIM_LIMIT_CONF="$EXIM_MON_DIR/exim.conf" HESTIA="$EXIM_MON_DIR/hestia" \
       EXIM_MAINLOG="$EXIM_MON_DIR/mainlog" EXIM_MONITOR_STATE="$EXIM_MON_DIR/state" \
       EXIM_BIN="$EXIM_MON_DIR/mock_exim4" \
       python3 "$REPO_ROOT/scripts/exim-limit/monitor_large_emails.py" >/dev/null 2>&1 && \
       [ ! -e "$EXIM_MON_DIR/state" ]; then
        # Retry with exim4 returning 0: alert now succeeds and saves inode:offset
        if MOCK_EXIM_OUT="$EXIM_MON_DIR/sent.log" MOCK_EXIM_RC=0 \
           EXIM_LIMIT_CONF="$EXIM_MON_DIR/exim.conf" HESTIA="$EXIM_MON_DIR/hestia" \
           EXIM_MAINLOG="$EXIM_MON_DIR/mainlog" EXIM_MONITOR_STATE="$EXIM_MON_DIR/state" \
           EXIM_BIN="$EXIM_MON_DIR/mock_exim4" \
           python3 "$REPO_ROOT/scripts/exim-limit/monitor_large_emails.py" >/dev/null 2>&1 && \
           [ -f "$EXIM_MON_DIR/state" ]; then
            # Rotate mainlog to a NEW file (different inode) LARGER than previous offset
            mv -f "$EXIM_MON_DIR/mainlog" "$EXIM_MON_DIR/mainlog.1"
            printf '2026-12-08 11:00:00 2def Large message rejected: from rotated@example.com to b@gmail.com size 35000000 # pad 11111111111111111111111111111111111111111111111111\n' > "$EXIM_MON_DIR/mainlog"
            if MOCK_EXIM_OUT="$EXIM_MON_DIR/sent2.log" MOCK_EXIM_RC=0 \
               EXIM_LIMIT_CONF="$EXIM_MON_DIR/exim.conf" HESTIA="$EXIM_MON_DIR/hestia" \
               EXIM_MAINLOG="$EXIM_MON_DIR/mainlog" EXIM_MONITOR_STATE="$EXIM_MON_DIR/state" \
               EXIM_BIN="$EXIM_MON_DIR/mock_exim4" \
               python3 "$REPO_ROOT/scripts/exim-limit/monitor_large_emails.py" >/dev/null 2>&1 && \
               grep -q '^From: alerts@example.com$' "$EXIM_MON_DIR/sent.log" && \
               grep -q '^To: active@example.com$' "$EXIM_MON_DIR/sent.log" && \
               ! grep -q 'suspended@example.com' "$EXIM_MON_DIR/sent.log" && \
               [ -s "$EXIM_MON_DIR/sent2.log" ] && \
               grep -q '^Subject: \[ALERT\] 1 Large Emails Blocked$' "$EXIM_MON_DIR/sent2.log" && \
               python3 -c "import email, sys; msg = email.message_from_file(open(sys.argv[1])); body = ''.join(p.get_payload(decode=True).decode('utf-8', 'ignore') for p in msg.walk() if p.get_content_type() == 'text/html'); sys.exit(0 if 'rotated@example.com' in body else 1)" "$EXIM_MON_DIR/sent2.log"; then
                exim_mon_ok=true
            fi
        fi
    fi
    if [ "$exim_mon_ok" = true ]; then
        pass "monitor_large_emails.py preserves offset on Exim failure, tracks inode across log rotation, strips inline comments/CR-LF, and skips suspended admins"
    else
        fail "monitor_large_emails.py alert-retention / inode-rotation regression failed"
    fi
fi

# 6j2. v-add-exim-limit upgrades legacy antispoof cleanly to DKIM-aligned mode, stays idempotent, supports toggles, and guards custom acl_smtp_dkim
EXIM_ACL_DIR="$SAND_DIR/exim_antispoof_test"
mkdir -p "$EXIM_ACL_DIR/bin" "$EXIM_ACL_DIR/hestia/func" "$EXIM_ACL_DIR/hestia/conf" "$EXIM_ACL_DIR/hestia/bin" "$EXIM_ACL_DIR/bak"
printf "ROOT_USER='admin'\nCONTACT='alerts@example.com'\n" > "$EXIM_ACL_DIR/hestia/conf/hestia.conf"
printf '# mock main.sh\nlog_event() { :; }\n' > "$EXIM_ACL_DIR/hestia/func/main.sh"
printf '#!/bin/bash\nexit 0\n' > "$EXIM_ACL_DIR/bin/update-exim4.conf"
printf '#!/bin/bash\nexit 0\n' > "$EXIM_ACL_DIR/bin/exim4"
cat > "$EXIM_ACL_DIR/bin/service" << 'EOF'
#!/bin/bash
printf '%s\n' "$*" >> "$MOCK_SERVICE_LOG"
exit 0
EOF
chmod +x "$EXIM_ACL_DIR/bin/update-exim4.conf" "$EXIM_ACL_DIR/bin/exim4" "$EXIM_ACL_DIR/bin/service"

cat > "$EXIM_ACL_DIR/exim4.conf.template" << 'EOF'
acl_smtp_connect = acl_check_spammers
acl_smtp_mail = acl_check_mail
acl_smtp_rcpt = acl_check_rcpt
acl_smtp_data = acl_check_data

begin acl
acl_check_mail:
  accept
acl_check_data:
  # [hestia-exim-antispoof-start]
  deny   message        = smtp auth required (forged From header for local domain)
         !authenticated = *
         hosts          = !+relay_from_hosts : !+whitelist
         condition      = ${if forany{${addresses:$h_from:}}{match_domain{${lc:${domain:$item}}}{+local_domains}}{yes}{no}}
  deny   message        = Access denied - Invalid HELO IP literal (See RFC5321 4.1.1.1)
         !authenticated = *
         hosts          = !+relay_from_hosts : !+whitelist
         condition      = ${if isip{${sg{$sender_helo_name}{\N^\[|\]$\N}{}}}{yes}{no}}
  # [hestia-exim-antispoof-end]

  # Warn admin about large message before rejecting
  deny   message        = Message size exceeds the limit of 25MB. Please share large files via Drive.
         condition      = ${if >{$message_size}{25M}}
         authenticated  = *
EOF

printf 'MAX_MESSAGE_SIZE_MB=25\nLIMIT_OUTGOING_ONLY="TRUE"\nBLOCK_HEADER_FROM_SPOOF="TRUE"\nALLOW_DKIM_ALIGNED_LOCAL_FROM="TRUE"\n' > "$EXIM_ACL_DIR/exim-limit.conf"

exim_acl_ok=false
if PATH="$EXIM_ACL_DIR/bin:$PATH" HESTIA="$EXIM_ACL_DIR/hestia" \
   EXIM_CONFIG_FILE="$EXIM_ACL_DIR/exim4.conf.template" EXIM_LIMIT_CONF="$EXIM_ACL_DIR/exim-limit.conf" \
   EXIM_BAK_DIR="$EXIM_ACL_DIR/bak" EXIM_CRON_FILE="$EXIM_ACL_DIR/cron_file" EXIM4_BIN="$EXIM_ACL_DIR/bin/exim4" \
   MOCK_SERVICE_LOG="$EXIM_ACL_DIR/service.log" \
   bash "$REPO_ROOT/scripts/exim-limit/v-add-exim-limit" >/dev/null 2>&1 && \
   grep -q '^acl_smtp_dkim = acl_check_dkim$' "$EXIM_ACL_DIR/exim4.conf.template" && \
   grep -q '^acl_check_dkim:$' "$EXIM_ACL_DIR/exim4.conf.template" && \
   grep -q 'acl_m_dkim_passed' "$EXIM_ACL_DIR/exim4.conf.template" && \
   grep -q 'multiple From headers for local domain' "$EXIM_ACL_DIR/exim4.conf.template" && \
   [ "$(wc -l < "$EXIM_ACL_DIR/service.log")" -eq 1 ]; then
    # Second run must be completely idempotent (no additional restart)
    if PATH="$EXIM_ACL_DIR/bin:$PATH" HESTIA="$EXIM_ACL_DIR/hestia" \
       EXIM_CONFIG_FILE="$EXIM_ACL_DIR/exim4.conf.template" EXIM_LIMIT_CONF="$EXIM_ACL_DIR/exim-limit.conf" \
       EXIM_BAK_DIR="$EXIM_ACL_DIR/bak" EXIM_CRON_FILE="$EXIM_ACL_DIR/cron_file" EXIM4_BIN="$EXIM_ACL_DIR/bin/exim4" \
       MOCK_SERVICE_LOG="$EXIM_ACL_DIR/service.log" \
       bash "$REPO_ROOT/scripts/exim-limit/v-add-exim-limit" >/dev/null 2>&1 && \
       [ "$(wc -l < "$EXIM_ACL_DIR/service.log")" -eq 1 ]; then
        # Disable DKIM alignment -> must drop DKIM opt/acl blocks and keep strict From deny
        sed -i 's/ALLOW_DKIM_ALIGNED_LOCAL_FROM="TRUE"/ALLOW_DKIM_ALIGNED_LOCAL_FROM="FALSE"/' "$EXIM_ACL_DIR/exim-limit.conf"
        if PATH="$EXIM_ACL_DIR/bin:$PATH" HESTIA="$EXIM_ACL_DIR/hestia" \
           EXIM_CONFIG_FILE="$EXIM_ACL_DIR/exim4.conf.template" EXIM_LIMIT_CONF="$EXIM_ACL_DIR/exim-limit.conf" \
           EXIM_BAK_DIR="$EXIM_ACL_DIR/bak" EXIM_CRON_FILE="$EXIM_ACL_DIR/cron_file" EXIM4_BIN="$EXIM_ACL_DIR/bin/exim4" \
           MOCK_SERVICE_LOG="$EXIM_ACL_DIR/service.log" \
           bash "$REPO_ROOT/scripts/exim-limit/v-add-exim-limit" >/dev/null 2>&1 && \
           ! grep -q 'acl_smtp_dkim' "$EXIM_ACL_DIR/exim4.conf.template" && \
           ! grep -q 'acl_check_dkim:' "$EXIM_ACL_DIR/exim4.conf.template" && \
           grep -q 'forged From header for local domain' "$EXIM_ACL_DIR/exim4.conf.template"; then
            # Disable antispoof completely -> must strip managed antispoof block
            sed -i 's/BLOCK_HEADER_FROM_SPOOF="TRUE"/BLOCK_HEADER_FROM_SPOOF="FALSE"/' "$EXIM_ACL_DIR/exim-limit.conf"
            if PATH="$EXIM_ACL_DIR/bin:$PATH" HESTIA="$EXIM_ACL_DIR/hestia" \
               EXIM_CONFIG_FILE="$EXIM_ACL_DIR/exim4.conf.template" EXIM_LIMIT_CONF="$EXIM_ACL_DIR/exim-limit.conf" \
               EXIM_BAK_DIR="$EXIM_ACL_DIR/bak" EXIM_CRON_FILE="$EXIM_ACL_DIR/cron_file" EXIM4_BIN="$EXIM_ACL_DIR/bin/exim4" \
               MOCK_SERVICE_LOG="$EXIM_ACL_DIR/service.log" \
               bash "$REPO_ROOT/scripts/exim-limit/v-add-exim-limit" >/dev/null 2>&1 && \
               ! grep -q 'hestia-exim-antispoof-start' "$EXIM_ACL_DIR/exim4.conf.template"; then
                # Custom unmanaged acl_smtp_dkim must prevent duplicate acl_smtp_dkim injection
                sed -i 's/BLOCK_HEADER_FROM_SPOOF="FALSE"/BLOCK_HEADER_FROM_SPOOF="TRUE"/' "$EXIM_ACL_DIR/exim-limit.conf"
                sed -i 's/ALLOW_DKIM_ALIGNED_LOCAL_FROM="FALSE"/ALLOW_DKIM_ALIGNED_LOCAL_FROM="TRUE"/' "$EXIM_ACL_DIR/exim-limit.conf"
                sed -i 's/^acl_smtp_data = acl_check_data$/acl_smtp_dkim = custom_dkim_acl\nacl_smtp_data = acl_check_data/' "$EXIM_ACL_DIR/exim4.conf.template"
                if PATH="$EXIM_ACL_DIR/bin:$PATH" HESTIA="$EXIM_ACL_DIR/hestia" \
                   EXIM_CONFIG_FILE="$EXIM_ACL_DIR/exim4.conf.template" EXIM_LIMIT_CONF="$EXIM_ACL_DIR/exim-limit.conf" \
                   EXIM_BAK_DIR="$EXIM_ACL_DIR/bak" EXIM_CRON_FILE="$EXIM_ACL_DIR/cron_file" EXIM4_BIN="$EXIM_ACL_DIR/bin/exim4" \
                   MOCK_SERVICE_LOG="$EXIM_ACL_DIR/service.log" \
                   bash "$REPO_ROOT/scripts/exim-limit/v-add-exim-limit" >/dev/null 2>&1 && \
                   [ "$(grep -c '^[[:space:]]*acl_smtp_dkim[[:space:]]*=' "$EXIM_ACL_DIR/exim4.conf.template")" -eq 1 ] && \
                   grep -q '^acl_smtp_dkim = custom_dkim_acl$' "$EXIM_ACL_DIR/exim4.conf.template" && \
                   ! grep -q 'acl_check_dkim:' "$EXIM_ACL_DIR/exim4.conf.template"; then
                    exim_acl_ok=true
                fi
            fi
        fi
    fi
fi
if [ "$exim_acl_ok" = true ]; then
    pass "v-add-exim-limit upgrades to DKIM-aligned antispoof cleanly, stays idempotent, respects toggles, and avoids duplicate acl_smtp_dkim"
else
    fail "v-add-exim-limit DKIM-aligned antispoof / toggle / custom-acl_smtp_dkim check failed"
fi

# 6k. v-optimize-fail2ban & v-harden-server --unban exact IP token match (no '--', no substring match)
F2B_UNBAN_DIR="$SAND_DIR/f2b_unban_test"
mkdir -p "$F2B_UNBAN_DIR/bin"
cat > "$F2B_UNBAN_DIR/bin/fail2ban-client" << 'EOF'
#!/bin/bash
printf '%s\n' "$*" >> "$F2B_CALLS_LOG"
if [ "$1" = "status" ] && [ "$#" -eq 1 ]; then
    printf 'Status\n|- Number of jail:\t1\n`- Jail list:\tdovecot-iptables\n'
    exit 0
elif [ "$1" = "status" ] && [ -n "${2:-}" ]; then
    printf 'Status for the jail: %s\n`- Actions\n   `- Banned IP list:\t192.0.2.10 198.51.100.2\n' "$2"
    exit 0
elif [ "$1" = "set" ] && [ "${3:-}" = "unbanip" ]; then
    echo "1"
    exit 0
fi
exit 0
EOF
chmod +x "$F2B_UNBAN_DIR/bin/fail2ban-client"
sed -e 's/^if \[ "\$EUID" -ne 0 \]; then$/if false; then/' "$REPO_ROOT/scripts/fail2ban-optimize/v-optimize-fail2ban" > "$F2B_UNBAN_DIR/v-opt-f2b"
sed -e 's/^if \[ "\$EUID" -ne 0 \]; then$/if false; then/' -e 's/^export PATH=.*$/:/' "$REPO_ROOT/scripts/server-hardening/v-harden-server" > "$F2B_UNBAN_DIR/v-harden"
chmod +x "$F2B_UNBAN_DIR/v-opt-f2b" "$F2B_UNBAN_DIR/v-harden"

: > "$F2B_UNBAN_DIR/calls.log"
f2b_sub_out=$(F2B_CALLS_LOG="$F2B_UNBAN_DIR/calls.log" PATH="$F2B_UNBAN_DIR/bin:$PATH" bash "$F2B_UNBAN_DIR/v-opt-f2b" --unban 192.0.2.1 2>&1 || true)
harden_sub_out=$(F2B_CALLS_LOG="$F2B_UNBAN_DIR/calls.log" PATH="$F2B_UNBAN_DIR/bin:$PATH" bash "$F2B_UNBAN_DIR/v-harden" --unban 192.0.2.1 2>&1 || true)
f2b_exact_out=$(F2B_CALLS_LOG="$F2B_UNBAN_DIR/calls.log" PATH="$F2B_UNBAN_DIR/bin:$PATH" bash "$F2B_UNBAN_DIR/v-opt-f2b" --unban 198.51.100.2 2>&1 || true)
harden_exact_out=$(F2B_CALLS_LOG="$F2B_UNBAN_DIR/calls.log" PATH="$F2B_UNBAN_DIR/bin:$PATH" bash "$F2B_UNBAN_DIR/v-harden" --unban 198.51.100.2 2>&1 || true)
if ! grep -q 'unbanip .*192\.0\.2\.1' "$F2B_UNBAN_DIR/calls.log" && \
   ! printf '%s\n%s\n' "$f2b_sub_out" "$harden_sub_out" | grep -qE 'UNBANNED|Unbanned' && \
   ! grep -q 'unbanip -- ' "$F2B_UNBAN_DIR/calls.log" && \
   grep -q 'set dovecot-iptables unbanip 198.51.100.2' "$F2B_UNBAN_DIR/calls.log" && \
   printf '%s\n' "$f2b_exact_out" | grep -q 'UNBANNED' && \
   printf '%s\n' "$harden_exact_out" | grep -q 'Unbanned 198.51.100.2 from dovecot-iptables' && \
   grep -q 'rm -f "\$WP_FILTER_LOCAL"' "$REPO_ROOT/scripts/server-hardening/v-harden-server"; then
    pass "v-optimize-fail2ban & v-harden-server --unban match exact IPs without '--', and WP_FILTER_LOCAL is included in rollback"
else
    fail "Fail2Ban --unban / rollback check failed: $(cat "$F2B_UNBAN_DIR/calls.log")"
fi

# 6l. v-backup-user-hook custom BACKUP= resolution & safe log preservation when cp fails
BKP_HOOK_DIR="$SAND_DIR/bkp_hook_test"
mkdir -p "$BKP_HOOK_DIR/hestia/conf" "$BKP_HOOK_DIR/custom_bkp" "$BKP_HOOK_DIR/ro_dir/2026"
printf "BACKUP='%s/custom_bkp'\n" "$BKP_HOOK_DIR" > "$BKP_HOOK_DIR/hestia/conf/hestia.conf"
printf 'tardata' > "$BKP_HOOK_DIR/custom_bkp/alice.2026-12-08_00-00-00.tar"
printf 'logdata' > "$BKP_HOOK_DIR/custom_bkp/alice.log"
bkp_hook_ok=false
if HESTIA="$BKP_HOOK_DIR/hestia" bash "$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-user-hook" "alice" "alice.2026-12-08_00-00-00.tar" >/dev/null 2>&1; then
    cy=$(date +%Y)
    cm=$(LC_TIME=C date +%m_%B | tr '[:lower:]' '[:upper:]')
    if [ -L "$BKP_HOOK_DIR/custom_bkp/alice.2026-12-08_00-00-00.tar" ] && \
       [ -f "$BKP_HOOK_DIR/custom_bkp/$cy/$cm/alice/alice.2026-12-08_00-00-00.log" ] && \
       [ ! -e "$BKP_HOOK_DIR/custom_bkp/alice.log" ]; then
        bkp_hook_ok=true
    fi
fi
# Preserve alice.log if cp fails (e.g. unwritable org_dir or mock cp failing)
mkdir -p "$BKP_HOOK_DIR/cp_fail_bin" "$BKP_HOOK_DIR/custom_bkp2"
printf '#!/bin/bash\nexit 1\n' > "$BKP_HOOK_DIR/cp_fail_bin/cp"
chmod +x "$BKP_HOOK_DIR/cp_fail_bin/cp"
printf "BACKUP='%s/custom_bkp2'\n" "$BKP_HOOK_DIR" > "$BKP_HOOK_DIR/hestia/conf/hestia.conf"
printf 'tar2' > "$BKP_HOOK_DIR/custom_bkp2/bob.2026-12-08_00-00-00.tar"
printf 'keep-me-on-cp-fail' > "$BKP_HOOK_DIR/custom_bkp2/bob.log"
PATH="$BKP_HOOK_DIR/cp_fail_bin:$PATH" HESTIA="$BKP_HOOK_DIR/hestia" \
    bash "$REPO_ROOT/scripts/backup-core-patches/hooks/v-backup-user-hook" "bob" "bob.2026-12-08_00-00-00.tar" >/dev/null 2>&1 || true
if [ "$bkp_hook_ok" = true ] && grep -qx 'keep-me-on-cp-fail' "$BKP_HOOK_DIR/custom_bkp2/bob.log" 2>/dev/null; then
    pass "v-backup-user-hook respects custom BACKUP= in hestia.conf and preserves user.log when cp fails"
else
    fail "v-backup-user-hook custom BACKUP= / cp failure preservation check failed (hook_ok=$bkp_hook_ok)"
fi

# 6m. backup-instant-search.js syntax, .gm-row-hidden pagination isolation, and hestia:units-filter-change sync
if grep -q "unit.classList.contains('gm-row-hidden')" "$REPO_ROOT/scripts/backup-core-patches/js/backup-instant-search.js" && \
   grep -q "hestia:units-filter-change" "$REPO_ROOT/scripts/backup-core-patches/js/backup-instant-search.js" && \
   grep -q "hestia:units-filter-change" "$REPO_ROOT/scripts/github-mirror/web/templates/list_backup_github.php" && \
   grep -q "gm-table-footer-count" "$REPO_ROOT/scripts/backup-core-patches/js/backup-instant-search.js" && \
   { ! command -v node >/dev/null 2>&1 || node --check "$REPO_ROOT/scripts/backup-core-patches/js/backup-instant-search.js" 2>/dev/null; }; then
    pass "backup-instant-search.js integrates cleanly with GitHub Mirror .gm-row-hidden account filter and footer counter"
else
    fail "backup-instant-search.js .gm-row-hidden / hestia:units-filter-change integration check failed"
fi

# 6n. install.sh --dovecot-imap-limit (default 30, explicit =25, and invalid values rejected)
DOVE_INST_DIR="$SAND_DIR/dovecot_limit_test"
mkdir -p "$DOVE_INST_DIR/conf.d" "$DOVE_INST_DIR/run" "$DOVE_INST_DIR/hestia/bin" "$DOVE_INST_DIR/hestia/conf"
printf "VERSION='1.10.10'\nBACKUP_SYSTEM='local'\n" > "$DOVE_INST_DIR/hestia/conf/hestia.conf"
cat > "$DOVE_INST_DIR/hestia/bin/doveconf" << 'EOF'
#!/bin/bash
exit 0
EOF
cat > "$DOVE_INST_DIR/hestia/bin/systemctl" << 'EOF'
#!/bin/bash
if [ "${1:-}" = "is-active" ]; then
    exit 0
fi
printf '%s\n' "$*" >> "$DOVE_MOCK_SYSTEMCTL_LOG"
exit 0
EOF
chmod +x "$DOVE_INST_DIR/hestia/bin/doveconf" "$DOVE_INST_DIR/hestia/bin/systemctl"

dove_def_rc=0
dove_def_ok=false
DOVE_MOCK_SYSTEMCTL_LOG="$DOVE_INST_DIR/systemctl.log" \
HESTIA="$DOVE_INST_DIR/hestia" \
HESTIA_INSTALL_ALLOW_NONROOT=1 \
HESTIA_TOOLS_LOCK_DIR="$DOVE_INST_DIR/run" \
HESTIA_TOOLS_DOVECOT_CONF_DIR="$DOVE_INST_DIR/conf.d" \
    bash "$REPO_ROOT/install.sh" --dovecot-imap-limit >/dev/null 2>&1 || dove_def_rc=$?
if grep -q 'mail_max_userip_connections = 30' "$DOVE_INST_DIR/conf.d/99-hestiacp-imap-limits.conf" 2>/dev/null; then
    dove_def_ok=true
fi

dove_eq_rc=0
DOVE_MOCK_SYSTEMCTL_LOG="$DOVE_INST_DIR/systemctl.log" \
HESTIA="$DOVE_INST_DIR/hestia" \
HESTIA_INSTALL_ALLOW_NONROOT=1 \
HESTIA_TOOLS_LOCK_DIR="$DOVE_INST_DIR/run" \
HESTIA_TOOLS_DOVECOT_CONF_DIR="$DOVE_INST_DIR/conf.d" \
    bash "$REPO_ROOT/install.sh" --dovecot-imap-limit=25 >/dev/null 2>&1 || dove_eq_rc=$?

dove_bad_low_rc=0
HESTIA="$DOVE_INST_DIR/hestia" HESTIA_INSTALL_ALLOW_NONROOT=1 HESTIA_TOOLS_LOCK_DIR="$DOVE_INST_DIR/run" \
    bash "$REPO_ROOT/install.sh" --dovecot-imap-limit 5 >/dev/null 2>&1 || dove_bad_low_rc=$?

dove_bad_str_rc=0
HESTIA="$DOVE_INST_DIR/hestia" HESTIA_INSTALL_ALLOW_NONROOT=1 HESTIA_TOOLS_LOCK_DIR="$DOVE_INST_DIR/run" \
    bash "$REPO_ROOT/install.sh" --dovecot-imap-limit=abc >/dev/null 2>&1 || dove_bad_str_rc=$?

dove_reloads="$(grep -c '^reload dovecot$' "$DOVE_INST_DIR/systemctl.log" 2>/dev/null || echo 0)"
if [ "$dove_def_rc" -eq 0 ] && [ "$dove_def_ok" = true ] && [ "$dove_eq_rc" -eq 0 ] && \
   [ "$dove_bad_low_rc" -ne 0 ] && [ "$dove_bad_str_rc" -ne 0 ] && \
   grep -q 'mail_max_userip_connections = 25' "$DOVE_INST_DIR/conf.d/99-hestiacp-imap-limits.conf" && \
   [ "$dove_reloads" -eq 2 ]; then
    pass "install.sh --dovecot-imap-limit applies default 30, explicit 25, validates bounds, and reloads dovecot"
else
    fail "install.sh --dovecot-imap-limit check failed (def_rc=$dove_def_rc def_ok=$dove_def_ok eq_rc=$dove_eq_rc low_rc=$dove_bad_low_rc str_rc=$dove_bad_str_rc reloads=$dove_reloads)"
fi

# -----------------------------------------------------------------------------
# 7. Public Repo Privacy Check (RFC 5737 / RFC 1918 IPv4 allowlist + error safety)
# -----------------------------------------------------------------------------
echo ""
echo "[7/7] Running public repository privacy check..."

PRIVACY_ALLOWLIST_ERE='^(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|169\.254\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|0\.0\.0\.0|255\.255\.255\.|1\.1\.1\.1|8\.8\.8\.8|8\.8\.4\.4|9\.9\.9\.9|[0-9]\.[0-9]\.[0-9]\.[0-9]$)'

# Returns:
#   0 = scan clean (zero leaked non-placeholder IPs)
#   1 = leaked non-placeholder public IPv4 address(es) printed to stdout
#   2 = scanner or filter failed (distinct from "no matches")
run_privacy_scan() {
    local scan_repo="$1"
    local allow_re="${2:-$PRIVACY_ALLOWLIST_ERE}"
    local err_file matches leaked git_rc=0 filter_rc=0

    err_file=$(mktemp "${SAND_DIR}/privacy-err.XXXXXX")
    matches=$(git -C "$scan_repo" grep -Eroh '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' -- ':!*.git*' 2>"$err_file") || git_rc=$?
    if [ "$git_rc" -gt 1 ]; then
        printf 'git grep failed (rc=%d): %s\n' "$git_rc" "$(tr '\n' ' ' < "$err_file")" >&2
        rm -f -- "$err_file"
        return 2
    fi

    if [ "$git_rc" -eq 0 ] && [ -n "$matches" ]; then
        leaked=$(printf '%s\n' "$matches" | grep -vE "$allow_re" 2>"$err_file") || filter_rc=$?
        if [ "$filter_rc" -gt 1 ]; then
            printf 'privacy allowlist filter failed (rc=%d): %s\n' "$filter_rc" "$(tr '\n' ' ' < "$err_file")" >&2
            rm -f -- "$err_file"
            return 2
        fi
        if [ "$filter_rc" -eq 0 ] && [ -n "$leaked" ]; then
            printf '%s\n' "$leaked"
            rm -f -- "$err_file"
            return 1
        fi
    fi

    rm -f -- "$err_file"
    return 0
}

# Self-test the privacy scanner against failure, leak, placeholder-only, and zero-match cases
PRIV_TEST_DIR="$SAND_DIR/privacy_test"
mkdir -p "$PRIV_TEST_DIR/fakebin" "$PRIV_TEST_DIR/repo_leak" "$PRIV_TEST_DIR/repo_ok" "$PRIV_TEST_DIR/repo_empty"
printf '#!/bin/sh\necho "fatal: mock grep failure" >&2\nexit 128\n' > "$PRIV_TEST_DIR/fakebin/git"
chmod +x "$PRIV_TEST_DIR/fakebin/git"

priv_git_err_rc=0
PATH="$PRIV_TEST_DIR/fakebin:$PATH" run_privacy_scan "$PRIV_TEST_DIR/repo_empty" >/dev/null 2>&1 || priv_git_err_rc=$?

git -C "$PRIV_TEST_DIR/repo_ok" init -q
printf 'server=192.0.2.10\n' > "$PRIV_TEST_DIR/repo_ok/sample.conf"
git -C "$PRIV_TEST_DIR/repo_ok" add sample.conf

priv_filter_err_rc=0
run_privacy_scan "$PRIV_TEST_DIR/repo_ok" '(' >/dev/null 2>&1 || priv_filter_err_rc=$?

priv_ok_rc=0
run_privacy_scan "$PRIV_TEST_DIR/repo_ok" >/dev/null 2>&1 || priv_ok_rc=$?

git -C "$PRIV_TEST_DIR/repo_leak" init -q
printf 'server=%s.%s.%s.%s\n' 198 18 0 1 > "$PRIV_TEST_DIR/repo_leak/sample.conf"
git -C "$PRIV_TEST_DIR/repo_leak" add sample.conf
priv_leak_rc=0
priv_leak_out=$(run_privacy_scan "$PRIV_TEST_DIR/repo_leak" 2>/dev/null) || priv_leak_rc=$?

git -C "$PRIV_TEST_DIR/repo_empty" init -q
printf 'no ips here\n' > "$PRIV_TEST_DIR/repo_empty/sample.conf"
git -C "$PRIV_TEST_DIR/repo_empty" add sample.conf
priv_empty_rc=0
run_privacy_scan "$PRIV_TEST_DIR/repo_empty" >/dev/null 2>&1 || priv_empty_rc=$?

if [ "$priv_git_err_rc" -eq 2 ] && \
   [ "$priv_filter_err_rc" -eq 2 ] && \
   [ "$priv_leak_rc" -eq 1 ] && [ -n "$priv_leak_out" ] && \
   [ "$priv_ok_rc" -eq 0 ] && \
   [ "$priv_empty_rc" -eq 0 ]; then
    pass "Privacy scanner distinguishes scanner/filter errors (rc=2) and leaks (rc=1) from clean/empty scans (rc=0)"
else
    fail "Privacy scanner self-test failed (git_err=$priv_git_err_rc filter_err=$priv_filter_err_rc leak=$priv_leak_rc ok=$priv_ok_rc empty=$priv_empty_rc)"
fi

privacy_err=""
privacy_rc=0
leaked_ips=$(run_privacy_scan "$REPO_ROOT" 2>"$SAND_DIR/repo_privacy.err") || privacy_rc=$?
if [ "$privacy_rc" -eq 0 ]; then
    pass "Zero non-placeholder public IPv4 addresses found in repository"
elif [ "$privacy_rc" -eq 1 ]; then
    fail "Non-placeholder public IPv4 address(es) found in repository: $(echo "$leaked_ips" | tr '\n' ' ')"
else
    privacy_err="$(cat "$SAND_DIR/repo_privacy.err" 2>/dev/null || true)"
    fail "Public repository privacy check failed (rc=$privacy_rc): $privacy_err"
fi

echo ""
echo "================================================================="
echo " Summary: $PASS_COUNT PASSED, $SKIP_COUNT SKIPPED, $FAIL_COUNT FAILED"
echo "================================================================="
[ "$FAIL_COUNT" -eq 0 ]
