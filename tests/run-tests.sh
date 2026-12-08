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
    sed -n '/^_state_revert_sync_nonce()/,/^}/p' "$REPO_ROOT/scripts/github-mirror/v-github-mirror"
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

# Regressions #7, #8, #9, #18: Web UI index.php & list_backup_github.php structural checks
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

# #18: Bell toolbar dropdown gated on !$gm_read_only && ($gm_is_admin || $gm_allow_user), manual-only label & expected_actor hidden input
assert '!$gm_read_only && ($gm_is_admin || $gm_allow_user)' in tpl_src
assert 'Bell: Off (Manual)' in tpl_src
assert 'name="expected_actor"' in tpl_src
PYEOF
then
    pass "GitHub Mirror Web UI structural checks (#7, #8, #9, #18) passed"
else
    fail "GitHub Mirror Web UI structural checks (#7, #8, #9, #18) failed"
fi
fi

# Runtime PHP CLI checks for index.php (#7, #8, #9) when php is installed
if ! command -v php >/dev/null 2>&1; then
    skip "GitHub Mirror Web UI PHP runtime checks (#7, #8, #9) skipped (php not installed)"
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

    if php -r '
        $dir = $argv[1];
        $log = $dir . "/sudo.log";
        $run = function(array $env, string $setup) use ($dir, $log) {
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
        $r7a = $run(["MOCK_CTL_MODE" => "ok_list"], "\$_SESSION=[\"userContext\"=>\"admin\",\"user\"=>\"customadmin\",\"token\"=>\"tok\"]; \$_SERVER[\"REQUEST_METHOD\"]=\"POST\"; \$_POST=[\"token\"=>\"tok\",\"action\"=>\"settings_set\",\"default_schedule\"=>\"daily\"];");
        assert(strpos($r7a["args"], "--user-allowed-schedules") === false, "unexpected --user-allowed-schedules: " . $r7a["args"]);
        $r7b = $run(["MOCK_CTL_MODE" => "ok_list"], "\$_SESSION=[\"userContext\"=>\"admin\",\"user\"=>\"customadmin\",\"token\"=>\"tok\"]; \$_SERVER[\"REQUEST_METHOD\"]=\"POST\"; \$_POST=[\"token\"=>\"tok\",\"action\"=>\"settings_set\",\"default_schedule\"=>\"daily\",\"user_allowed_schedules\"=>[\"daily\",\"manual\"]];");
        assert(strpos($r7b["args"], "--user-allowed-schedules daily,manual") !== false, "missing --user-allowed-schedules: " . $r7b["args"]);

        // #8: impersonated session prepends --impersonated
        $r8 = $run(["MOCK_CTL_MODE" => "ok_list"], "\$_SESSION=[\"userContext\"=>\"admin\",\"user\"=>\"customadmin\",\"look\"=>\"alice\",\"token\"=>\"tok\"]; \$_SERVER[\"REQUEST_METHOD\"]=\"GET\";");
        assert(strpos($r8["args"], "--impersonated list --json --actor alice --view-user alice") !== false, "missing --impersonated: " . $r8["args"]);

        // #9: fail-closed JSON decode on initial list, audit, and ajax=logs
        $r9a = $run(["MOCK_CTL_MODE" => "bad_json"], "\$_SESSION=[\"userContext\"=>\"user\",\"user\"=>\"alice\",\"token\"=>\"tok\"]; \$_SERVER[\"REQUEST_METHOD\"]=\"GET\";");
        assert(!empty($r9a["state"]["err"]) && $r9a["state"]["payload_err"] === 0, "list bad json did not fail closed");
        $r9b = $run(["MOCK_CTL_MODE" => "bad_json"], "\$_SESSION=[\"userContext\"=>\"user\",\"user\"=>\"alice\",\"token\"=>\"tok\"]; \$_SERVER[\"REQUEST_METHOD\"]=\"POST\"; \$_POST=[\"token\"=>\"tok\",\"action\"=>\"audit\"];");
        assert(!empty($r9b["state"]["err"]), "audit bad json did not set gm_error_msg");
        $r9c = $run(["MOCK_CTL_MODE" => "bad_json"], "\$_SESSION=[\"userContext\"=>\"user\",\"user\"=>\"alice\",\"token\"=>\"tok\"]; \$_SERVER[\"REQUEST_METHOD\"]=\"GET\"; \$_GET=[\"ajax\"=>\"logs\",\"token\"=>\"tok\"];");
        $j9c = json_decode($r9c["out"], true);
        assert($r9c["state"]["code"] === 500 && is_array($j9c) && !empty($j9c["error"]), "ajax=logs bad json did not return 500");
        $r9d = $run(["MOCK_CTL_MODE" => "bad_json"], "\$_SESSION=[\"userContext\"=>\"user\",\"user\"=>\"alice\",\"token\"=>\"tok\"]; \$_SERVER[\"REQUEST_METHOD\"]=\"GET\"; \$_GET=[\"ajax\"=>\"logs\",\"download\"=>\"1\",\"token\"=>\"tok\"];");
        assert($r9d["state"]["code"] === 500 && strpos($r9d["out"], "Failed to parse logs") !== false, "ajax=logs download bad json did not return 500");

        // P2 #5: stale impersonation tab expected_actor mismatch fails closed without calling prefs-set
        $r_stale = $run(["MOCK_CTL_MODE" => "ok_list"], "\$_SESSION=[\"userContext\"=>\"admin\",\"user\"=>\"admin\",\"token\"=>\"tok\"]; \$_SERVER[\"REQUEST_METHOD\"]=\"POST\"; \$_POST=[\"token\"=>\"tok\",\"action\"=>\"prefs_set\",\"expected_actor\"=>\"alice\",\"panel_bell\"=>\"off\"];");
        assert(!empty($r_stale["state"]["err"]) && strpos($r_stale["args"], "prefs-set") === false, "stale expected_actor unexpectedly called prefs-set: " . $r_stale["args"]);

        $r_prefs_ok = $run(["MOCK_CTL_MODE" => "ok_list"], "\$_SESSION=[\"userContext\"=>\"user\",\"user\"=>\"alice\",\"token\"=>\"tok\"]; \$_SERVER[\"REQUEST_METHOD\"]=\"POST\"; \$_POST=[\"token\"=>\"tok\",\"action\"=>\"prefs_set\",\"expected_actor\"=>\"alice\",\"panel_bell\"=>\"off\"];");
        assert(empty($r_prefs_ok["state"]["err"]) && strpos($r_prefs_ok["args"], "prefs-set --actor alice --panel-bell off") !== false, "matching expected_actor failed to invoke prefs-set: " . $r_prefs_ok["args"]);
    ' "$PHP_UI_DIR"; then
        pass "GitHub Mirror Web UI PHP CLI runtime checks (#7, #8, #9, P2 #5 expected_actor) passed"
    else
        fail "GitHub Mirror Web UI PHP CLI runtime checks (#7, #8, #9, P2 #5 expected_actor) failed"
    fi
fi

if bash "$REPO_ROOT/tests/mcp-integration.test.sh"; then
    pass "MCP integration suite passed (manifest check, v-system-report --no-email, install.sh lock-busy)"
else
    fail "MCP integration regression suite failed"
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
