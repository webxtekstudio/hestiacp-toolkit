#!/usr/bin/env bash
# =============================================================================
# MCP Integration Readiness Tests
#
# Validates:
#   1. scripts/generate-manifest.sh + toolkit-manifest.json (--check & tamper)
#   2. v-system-report --no-email config override & fatal-email suppression
#   3. install.sh lock-busy exit 75 (TOOLKIT_LOCK_BUSY) & re-entry guard exit 0
# =============================================================================

set -uo pipefail

if [ "${EUID:-$(id -u)}" -eq 0 ]; then
    echo "ERROR: Refusing to run tests/mcp-integration.test.sh as root (UID 0). Run as an unprivileged user." >&2
    exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PASS_COUNT=0
FAIL_COUNT=0

pass() {
    echo "  [PASS] $1"
    PASS_COUNT=$((PASS_COUNT + 1))
}

fail() {
    echo "  [FAIL] $1"
    FAIL_COUNT=$((FAIL_COUNT + 1))
}

TEST_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/hestia-mcp-int.XXXXXX")"
cleanup() {
    rm -rf -- "$TEST_ROOT"
}
trap cleanup EXIT

echo "================================================================="
echo " Running MCP Integration Tests"
echo "================================================================="

# -----------------------------------------------------------------------------
# 1. Syntax checks
# -----------------------------------------------------------------------------
if bash -n "$REPO_ROOT/scripts/generate-manifest.sh" && \
   bash -n "$REPO_ROOT/scripts/system-report/v-system-report" && \
   bash -n "$REPO_ROOT/install.sh"; then
    pass "generate-manifest.sh, v-system-report, and install.sh pass bash -n"
else
    fail "Bash syntax check failed on one or more target scripts"
fi

# -----------------------------------------------------------------------------
# 2. Manifest generation & --check verification
# -----------------------------------------------------------------------------
if [ -f "$REPO_ROOT/toolkit-manifest.json" ]; then
    pass "toolkit-manifest.json exists at repository root"
else
    fail "toolkit-manifest.json is missing from repository root"
fi

check_clean_out=""
check_clean_rc=0
check_clean_out="$(bash "$REPO_ROOT/scripts/generate-manifest.sh" --check 2>&1)" || check_clean_rc=$?
if [ "$check_clean_rc" -eq 0 ] && printf '%s' "$check_clean_out" | grep -q "Manifest check PASSED"; then
    pass "scripts/generate-manifest.sh --check exits 0 on clean repository ($check_clean_out)"
else
    fail "scripts/generate-manifest.sh --check failed on clean repository (rc=$check_clean_rc): $check_clean_out"
fi

# 2a. Tampered SHA-256 in manifest copy must fail
cp "$REPO_ROOT/toolkit-manifest.json" "$TEST_ROOT/tampered-sha.json"
awk '
    !done && /"sha256":[[:space:]]*"[0-9a-f]+"/ {
        sub(/"sha256":[[:space:]]*"[0-9a-f]+"/, "\"sha256\": \"0000000000000000000000000000000000000000000000000000000000000000\"")
        done = 1
    }
    { print }
' "$TEST_ROOT/tampered-sha.json" > "$TEST_ROOT/tampered-sha.json.new"
mv "$TEST_ROOT/tampered-sha.json.new" "$TEST_ROOT/tampered-sha.json"

tamper_sha_out=""
tamper_sha_rc=0
tamper_sha_out="$(bash "$REPO_ROOT/scripts/generate-manifest.sh" --check --manifest "$TEST_ROOT/tampered-sha.json" 2>&1)" || tamper_sha_rc=$?
if [ "$tamper_sha_rc" -ne 0 ] && printf '%s' "$tamper_sha_out" | grep -q "SHA256_MISMATCH"; then
    pass "scripts/generate-manifest.sh --check exits non-zero on tampered manifest sha256"
else
    fail "Expected non-zero + SHA256_MISMATCH on tampered manifest (rc=$tamper_sha_rc): $tamper_sha_out"
fi

# 2b. Temp repo copy: modified file, missing file, and extra file must fail
mkdir -p "$TEST_ROOT/repo_copy"
cp -R "$REPO_ROOT/scripts" "$TEST_ROOT/repo_copy/scripts"
cp "$REPO_ROOT/toolkit-manifest.json" "$TEST_ROOT/repo_copy/toolkit-manifest.json"

printf '\n# tampered line\n' >> "$TEST_ROOT/repo_copy/scripts/clean-garbage/v-clean-garbage"
tamper_file_rc=0
tamper_file_out=""
tamper_file_out="$(bash "$REPO_ROOT/scripts/generate-manifest.sh" --check --repo-root "$TEST_ROOT/repo_copy" --manifest "$TEST_ROOT/repo_copy/toolkit-manifest.json" 2>&1)" || tamper_file_rc=$?
if [ "$tamper_file_rc" -ne 0 ] && printf '%s' "$tamper_file_out" | grep -q "SHA256_MISMATCH"; then
    pass "scripts/generate-manifest.sh --check detects modified file in temp repo copy"
else
    fail "Expected SHA256_MISMATCH on modified temp repo copy (rc=$tamper_file_rc): $tamper_file_out"
fi

# Restore file, then delete one and add an extra script
cp "$REPO_ROOT/scripts/clean-garbage/v-clean-garbage" "$TEST_ROOT/repo_copy/scripts/clean-garbage/v-clean-garbage"
rm -f "$TEST_ROOT/repo_copy/scripts/fix-web-permissions/v-fix-web-permissions"
printf '#!/usr/bin/env bash\nexit 0\n' > "$TEST_ROOT/repo_copy/scripts/clean-garbage/v-extra-tool"

tamper_tree_rc=0
tamper_tree_out=""
tamper_tree_out="$(bash "$REPO_ROOT/scripts/generate-manifest.sh" --check --repo-root "$TEST_ROOT/repo_copy" --manifest "$TEST_ROOT/repo_copy/toolkit-manifest.json" 2>&1)" || tamper_tree_rc=$?
if [ "$tamper_tree_rc" -ne 0 ] && \
   printf '%s' "$tamper_tree_out" | grep -q "MISSING:" && \
   printf '%s' "$tamper_tree_out" | grep -q "EXTRA:"; then
    pass "scripts/generate-manifest.sh --check detects both missing and extra files in temp repo copy"
else
    fail "Expected MISSING and EXTRA errors on tampered temp repo tree (rc=$tamper_tree_rc): $tamper_tree_out"
fi

# 2c. --repo-root without --manifest resolves default MANIFEST_PATH inside --repo-root (M4)
rm -f "$TEST_ROOT/repo_copy/scripts/clean-garbage/v-extra-tool"
cp "$REPO_ROOT/scripts/fix-web-permissions/v-fix-web-permissions" "$TEST_ROOT/repo_copy/scripts/fix-web-permissions/v-fix-web-permissions"
printf '\n# repo-root-only manifest target\n' >> "$TEST_ROOT/repo_copy/scripts/clean-garbage/v-clean-garbage"
repo_root_gen_rc=0
repo_root_check_rc=0
bash "$REPO_ROOT/scripts/generate-manifest.sh" --repo-root "$TEST_ROOT/repo_copy" >/dev/null 2>&1 || repo_root_gen_rc=$?
bash "$REPO_ROOT/scripts/generate-manifest.sh" --check --repo-root "$TEST_ROOT/repo_copy" >/dev/null 2>&1 || repo_root_check_rc=$?
if [ "$repo_root_gen_rc" -eq 0 ] && [ "$repo_root_check_rc" -eq 0 ] && \
   ! cmp -s "$TEST_ROOT/repo_copy/toolkit-manifest.json" "$REPO_ROOT/toolkit-manifest.json" && \
   bash "$REPO_ROOT/scripts/generate-manifest.sh" --check >/dev/null 2>&1; then
    pass "scripts/generate-manifest.sh --repo-root resolves default manifest path under --repo-root"
else
    fail "scripts/generate-manifest.sh --repo-root did not isolate default MANIFEST_PATH (gen_rc=$repo_root_gen_rc check_rc=$repo_root_check_rc)"
fi

# -----------------------------------------------------------------------------
# 3. v-system-report --no-email tests
# -----------------------------------------------------------------------------
help_rc=0
help_out=""
help_out="$(bash "$REPO_ROOT/scripts/system-report/v-system-report" --help 2>&1)" || help_rc=$?
if [ "$help_rc" -eq 0 ] && printf '%s' "$help_out" | grep -q -- "--no-email"; then
    pass "v-system-report --help exits 0 and documents --no-email"
else
    fail "v-system-report --help check failed (rc=$help_rc): $help_out"
fi

unknown_rc=0
unknown_out=""
unknown_out="$(bash "$REPO_ROOT/scripts/system-report/v-system-report" --unknown-flag 2>&1)" || unknown_rc=$?
if [ "$unknown_rc" -ne 0 ] && printf '%s' "$unknown_out" | grep -q "Unknown option"; then
    pass "v-system-report rejects unknown CLI options cleanly (rc=$unknown_rc)"
else
    fail "v-system-report did not reject --unknown-flag cleanly (rc=$unknown_rc): $unknown_out"
fi

# Build sandboxed harness using the exact preamble + email functions from v-system-report
SYS_TEST_DIR="$TEST_ROOT/sysreport"
mkdir -p "$SYS_TEST_DIR/bin"
cat > "$SYS_TEST_DIR/bin/sendmail" << EOF
#!/usr/bin/env bash
touch "$SYS_TEST_DIR/sendmail_called"
cat >/dev/null
exit 0
EOF
chmod +x "$SYS_TEST_DIR/bin/sendmail"

cat > "$SYS_TEST_DIR/report.conf" << 'EOF'
SEND_EMAIL_REPORT="TRUE"
ADMIN_EMAIL_OVERRIDE="admin@example.com"
EOF

cat > "$SYS_TEST_DIR/report_false.conf" << 'EOF'
SEND_EMAIL_REPORT="FALSE"
ADMIN_EMAIL_OVERRIDE="admin@example.com"
EOF

HARNESS="$SYS_TEST_DIR/harness.sh"
sed -n '1,/^#==========================================$/p' "$REPO_ROOT/scripts/system-report/v-system-report" > "$HARNESS"
# Append config-loading block through the closing banner after SEND_EMAIL_REPORT override
awk '
    /^# Send email report/ { capture=1 }
    capture { print }
    capture && /^#==========================================$/ { exit }
' "$REPO_ROOT/scripts/system-report/v-system-report" >> "$HARNESS"

# Append get_mail_from_address, _send_fatal_email_sysreport, and send_html_email (with mock sendmail path)
{
    sed -n '/^get_mail_from_address()/,/^}/p' "$REPO_ROOT/scripts/system-report/v-system-report"
    sed -n '/^_send_fatal_email_sysreport()/,/^}/p' "$REPO_ROOT/scripts/system-report/v-system-report"
    awk '
        /^send_html_email\(\) \{/ { cap=1 }
        cap {
            print
            if ($0 ~ /EOFPHP/) in_php = !in_php
            if (!in_php && $0 ~ /^\}$/) exit
        }
    ' "$REPO_ROOT/scripts/system-report/v-system-report"
} | sed "s|/usr/sbin/sendmail|$SYS_TEST_DIR/bin/sendmail|g" >> "$HARNESS"

# Also define minimal stubs needed if send_html_email reaches body formatting
cat >> "$HARNESS" << 'EOF'
_sysreport_html_escape() { printf '%s' "$1"; }
EOF

# 3a. --no-email overrides SEND_EMAIL_REPORT="TRUE" in config and suppresses fatal & html email
rm -f "$SYS_TEST_DIR/sendmail_called"
no_email_out=""
no_email_out="$(
    SYSTEM_REPORT_ALLOW_NONROOT=1 \
    HESTIA_SYSTEM_REPORT_CONF="$SYS_TEST_DIR/report.conf" \
    bash -c '
        h="$1"
        shift
        source "$h" --no-email
        ADMIN_EMAIL="$ADMIN_EMAIL_OVERRIDE"
        LOG_FILE="/dev/null"
        high_issues=0; medium_issues=0; low_issues=0
        _send_fatal_email_sysreport 1 42
        fatal_rc=$?
        send_html_email "$ADMIN_EMAIL"
        html_rc=$?
        printf "MODE=%s SEND=%s FATAL_RC=%s HTML_RC=%s\n" "$NO_EMAIL_MODE" "$SEND_EMAIL_REPORT" "$fatal_rc" "$html_rc"
    ' _ "$HARNESS"
)"
if [ "$no_email_out" = "MODE=1 SEND=FALSE FATAL_RC=0 HTML_RC=0" ] && [ ! -e "$SYS_TEST_DIR/sendmail_called" ]; then
    pass "v-system-report --no-email forces SEND_EMAIL_REPORT=FALSE over config and suppresses _send_fatal_email_sysreport & send_html_email"
else
    fail "v-system-report --no-email failed suppression check: '$no_email_out' (sendmail_called=$([ -e "$SYS_TEST_DIR/sendmail_called" ] && echo yes || echo no))"
fi

# 3b. SEND_EMAIL_REPORT="FALSE" in config without --no-email also suppresses fatal email
rm -f "$SYS_TEST_DIR/sendmail_called"
cfg_false_out=""
cfg_false_out="$(
    SYSTEM_REPORT_ALLOW_NONROOT=1 \
    HESTIA_SYSTEM_REPORT_CONF="$SYS_TEST_DIR/report_false.conf" \
    bash -c '
        h="$1"
        shift
        set --
        source "$h"
        ADMIN_EMAIL="$ADMIN_EMAIL_OVERRIDE"
        _send_fatal_email_sysreport 1 42
        fatal_rc=$?
        printf "MODE=%s SEND=%s FATAL_RC=%s\n" "$NO_EMAIL_MODE" "$SEND_EMAIL_REPORT" "$fatal_rc"
    ' _ "$HARNESS"
)"
if [ "$cfg_false_out" = "MODE=0 SEND=FALSE FATAL_RC=0" ] && [ ! -e "$SYS_TEST_DIR/sendmail_called" ]; then
    pass "v-system-report _send_fatal_email_sysreport suppresses email when SEND_EMAIL_REPORT=FALSE in config"
else
    fail "v-system-report config FALSE check failed: '$cfg_false_out'"
fi

# 3c. Control: without --no-email and with SEND_EMAIL_REPORT="TRUE", _send_fatal_email_sysreport invokes sendmail
rm -f "$SYS_TEST_DIR/sendmail_called"
SYSTEM_REPORT_ALLOW_NONROOT=1 \
HESTIA_SYSTEM_REPORT_CONF="$SYS_TEST_DIR/report.conf" \
bash -c '
    h="$1"
    shift
    set --
    source "$h"
    ADMIN_EMAIL="$ADMIN_EMAIL_OVERRIDE"
    _send_fatal_email_sysreport 1 42
' _ "$HARNESS"
if [ -e "$SYS_TEST_DIR/sendmail_called" ]; then
    pass "Control test confirms _send_fatal_email_sysreport invokes sendmail when enabled"
else
    fail "Control test failed: sendmail was not invoked when SEND_EMAIL_REPORT=TRUE without --no-email"
fi

# 3d. readonly NO_EMAIL_MODE & set -- guard against config override and positional arg leakage (L1)
cat > "$SYS_TEST_DIR/report_readonly_test.conf" << 'EOF'
LEAKED_ARGC=$#
NO_EMAIL_MODE=0
SEND_EMAIL_REPORT="TRUE"
ADMIN_EMAIL_OVERRIDE="admin@example.com"
EOF
rm -f "$SYS_TEST_DIR/sendmail_called"
readonly_out=""
readonly_out="$(
    SYSTEM_REPORT_ALLOW_NONROOT=1 \
    HESTIA_SYSTEM_REPORT_CONF="$SYS_TEST_DIR/report_readonly_test.conf" \
    bash -c '
        h="$1"
        shift
        source "$h" --no-email 2>/dev/null
        ADMIN_EMAIL="$ADMIN_EMAIL_OVERRIDE"
        _send_fatal_email_sysreport 1 42
        printf "MODE=%s SEND=%s ARGC=%s\n" "$NO_EMAIL_MODE" "$SEND_EMAIL_REPORT" "${LEAKED_ARGC:-unset}"
    ' _ "$HARNESS"
)"
if [ "$readonly_out" = "MODE=1 SEND=FALSE ARGC=0" ] && [ ! -e "$SYS_TEST_DIR/sendmail_called" ]; then
    pass "v-system-report locks NO_EMAIL_MODE readonly and clears positional parameters before sourcing config"
else
    fail "v-system-report readonly/set-- check failed: '$readonly_out'"
fi

# -----------------------------------------------------------------------------
# 4. install.sh lock-busy exit 75 (TOOLKIT_LOCK_BUSY) & re-entry exit 0
# -----------------------------------------------------------------------------
LOCK_TEST_DIR="$TEST_ROOT/install_lock"
mkdir -p "$LOCK_TEST_DIR/hestia/bin" "$LOCK_TEST_DIR/hestia/conf" \
         "$LOCK_TEST_DIR/modules/dummy" "$LOCK_TEST_DIR/run" "$LOCK_TEST_DIR/bin"
printf "VERSION='1.10.10'\nBACKUP_SYSTEM='local'\n" > "$LOCK_TEST_DIR/hestia/conf/hestia.conf"
cat > "$LOCK_TEST_DIR/modules/dummy/install.sh" << 'EOF'
#!/usr/bin/env bash
touch "${MOCK_MOD_MARKER:?}"
exit 0
EOF
chmod +x "$LOCK_TEST_DIR/modules/dummy/install.sh"

lock_busy_rc=0
lock_busy_out=""

if command -v flock >/dev/null 2>&1; then
    # Hold real kernel flock in background subshell
    exec 8>"$LOCK_TEST_DIR/run/hestiacp-useful-tools.lock"
    flock -x 8
    lock_busy_out="$(
        HESTIA="$LOCK_TEST_DIR/hestia" \
        HESTIA_INSTALL_ALLOW_NONROOT=1 \
        HESTIA_TOOLS_LOCK_DIR="$LOCK_TEST_DIR/run" \
        HESTIA_TOOLS_MODULES_DIR="$LOCK_TEST_DIR/modules" \
        MOCK_MOD_MARKER="$LOCK_TEST_DIR/mod_ran" \
        bash "$REPO_ROOT/install.sh" --setup-crons 2>&1
    )" || lock_busy_rc=$?
    exec 8>&-
else
    # Environments without util-linux flock (e.g. Git Bash on Windows): simulate held lock via mock flock
    cat > "$LOCK_TEST_DIR/bin/flock" << 'EOF'
#!/usr/bin/env bash
exit 1
EOF
    chmod +x "$LOCK_TEST_DIR/bin/flock"
    lock_busy_out="$(
        PATH="$LOCK_TEST_DIR/bin:$PATH" \
        HESTIA="$LOCK_TEST_DIR/hestia" \
        HESTIA_INSTALL_ALLOW_NONROOT=1 \
        HESTIA_TOOLS_LOCK_DIR="$LOCK_TEST_DIR/run" \
        HESTIA_TOOLS_MODULES_DIR="$LOCK_TEST_DIR/modules" \
        MOCK_MOD_MARKER="$LOCK_TEST_DIR/mod_ran" \
        bash "$REPO_ROOT/install.sh" --setup-crons 2>&1
    )" || lock_busy_rc=$?
fi

if [ "$lock_busy_rc" -eq 75 ] && \
   printf '%s' "$lock_busy_out" | grep -q "TOOLKIT_LOCK_BUSY" && \
   [ ! -e "$LOCK_TEST_DIR/mod_ran" ]; then
    pass "install.sh exits 75 with TOOLKIT_LOCK_BUSY when lock is held and skips module execution"
else
    fail "install.sh lock-busy check failed (rc=$lock_busy_rc out='$lock_busy_out' mod_ran=$([ -e "$LOCK_TEST_DIR/mod_ran" ] && echo yes || echo no))"
fi

# Verify HESTIA_TOOLS_INSTALLING=1 re-entry guard still exits 0
reentry_rc=0
HESTIA="$LOCK_TEST_DIR/hestia" \
HESTIA_INSTALL_ALLOW_NONROOT=1 \
HESTIA_TOOLS_INSTALLING=1 \
HESTIA_TOOLS_LOCK_DIR="$LOCK_TEST_DIR/run" \
HESTIA_TOOLS_MODULES_DIR="$LOCK_TEST_DIR/modules" \
MOCK_MOD_MARKER="$LOCK_TEST_DIR/mod_ran" \
bash "$REPO_ROOT/install.sh" --setup-crons >/dev/null 2>&1 || reentry_rc=$?

if [ "$reentry_rc" -eq 0 ] && [ ! -e "$LOCK_TEST_DIR/mod_ran" ]; then
    pass "install.sh preserves exit 0 for HESTIA_TOOLS_INSTALLING=1 re-entry guard"
else
    fail "install.sh HESTIA_TOOLS_INSTALLING=1 re-entry guard regressed (rc=$reentry_rc)"
fi

# Verify APT-hook lock contention exits 0 cleanly (explicit --apt-hook & legacy DPKG_FRONTEND_LOCKED) (L2)
apt_lock_rc=0
legacy_apt_lock_rc=0
if command -v flock >/dev/null 2>&1; then
    exec 8>"$LOCK_TEST_DIR/run/hestiacp-useful-tools.lock"
    flock -x 8
    HESTIA="$LOCK_TEST_DIR/hestia" \
    HESTIA_INSTALL_ALLOW_NONROOT=1 \
    HESTIA_TOOLS_LOCK_DIR="$LOCK_TEST_DIR/run" \
    HESTIA_TOOLS_MODULES_DIR="$LOCK_TEST_DIR/modules" \
    MOCK_MOD_MARKER="$LOCK_TEST_DIR/mod_ran" \
    bash "$REPO_ROOT/install.sh" --apt-hook >/dev/null 2>&1 || apt_lock_rc=$?
    DPKG_FRONTEND_LOCKED=1 \
    HESTIA="$LOCK_TEST_DIR/hestia" \
    HESTIA_INSTALL_ALLOW_NONROOT=1 \
    HESTIA_TOOLS_LOCK_DIR="$LOCK_TEST_DIR/run" \
    HESTIA_TOOLS_MODULES_DIR="$LOCK_TEST_DIR/modules" \
    MOCK_MOD_MARKER="$LOCK_TEST_DIR/mod_ran" \
    env -u SSH_CONNECTION -u SUDO_USER -u HESTIA_APT_HOOK \
    bash "$REPO_ROOT/install.sh" </dev/null >/dev/null 2>&1 || legacy_apt_lock_rc=$?
    exec 8>&-
else
    PATH="$LOCK_TEST_DIR/bin:$PATH" \
    HESTIA="$LOCK_TEST_DIR/hestia" \
    HESTIA_INSTALL_ALLOW_NONROOT=1 \
    HESTIA_TOOLS_LOCK_DIR="$LOCK_TEST_DIR/run" \
    HESTIA_TOOLS_MODULES_DIR="$LOCK_TEST_DIR/modules" \
    MOCK_MOD_MARKER="$LOCK_TEST_DIR/mod_ran" \
    bash "$REPO_ROOT/install.sh" --apt-hook >/dev/null 2>&1 || apt_lock_rc=$?
    PATH="$LOCK_TEST_DIR/bin:$PATH" \
    DPKG_FRONTEND_LOCKED=1 \
    HESTIA="$LOCK_TEST_DIR/hestia" \
    HESTIA_INSTALL_ALLOW_NONROOT=1 \
    HESTIA_TOOLS_LOCK_DIR="$LOCK_TEST_DIR/run" \
    HESTIA_TOOLS_MODULES_DIR="$LOCK_TEST_DIR/modules" \
    MOCK_MOD_MARKER="$LOCK_TEST_DIR/mod_ran" \
    env -u SSH_CONNECTION -u SUDO_USER -u HESTIA_APT_HOOK \
    bash "$REPO_ROOT/install.sh" </dev/null >/dev/null 2>&1 || legacy_apt_lock_rc=$?
fi

if [ "$apt_lock_rc" -eq 0 ] && [ "$legacy_apt_lock_rc" -eq 0 ] && [ ! -e "$LOCK_TEST_DIR/mod_ran" ]; then
    pass "install.sh exits 0 on lock contention in --apt-hook and legacy DPKG_FRONTEND_LOCKED modes"
else
    fail "install.sh APT-hook lock contention failed (apt_rc=$apt_lock_rc legacy_rc=$legacy_apt_lock_rc)"
fi

# Verify HESTIA_TOOLS_LOCK_FD continuous lock handoff (accepts verified inherited FD, rejects fake/unlocked FD)
if command -v flock >/dev/null 2>&1; then
    handoff_dir="$LOCK_TEST_DIR/handoff"
    mkdir -p "$handoff_dir/run" "$handoff_dir/modules/testmod" "$handoff_dir/hestia/bin"
    printf 'install_module_test\n' > "$handoff_dir/modules/testmod/install.sh"
    other_file="$handoff_dir/other.lock"
    : > "$other_file"

    # Fake FD pointing to a different locked file must still fail with 75 when real lock is held
    fake_rc=0
    exec 8>"$handoff_dir/run/hestiacp-useful-tools.lock"
    flock -x 8
    exec 7>"$other_file"
    flock -x 7
    HESTIA="$handoff_dir/hestia" \
    HESTIA_INSTALL_ALLOW_NONROOT=1 \
    HESTIA_TOOLS_LOCK_DIR="$handoff_dir/run" \
    HESTIA_TOOLS_MODULES_DIR="$handoff_dir/modules" \
    HESTIA_TOOLS_LOCK_FD=7 \
    bash "$REPO_ROOT/install.sh" --setup-crons >/dev/null 2>&1 || fake_rc=$?
    exec 7>&-
    exec 8>&-

    # Real inherited FD holding exclusive lock on $LOCK_FILE skips re-lock contention without exit 75
    handoff_out=""
    handoff_rc=0
    : > "$handoff_dir/run/hestiacp-useful-tools.lock"
    exec 9>"$handoff_dir/run/hestiacp-useful-tools.lock"
    flock -x 9
    handoff_out="$(
        HESTIA="$handoff_dir/hestia" \
        HESTIA_INSTALL_ALLOW_NONROOT=1 \
        HESTIA_TOOLS_LOCK_DIR="$handoff_dir/run" \
        HESTIA_TOOLS_MODULES_DIR="$handoff_dir/modules" \
        HESTIA_TOOLS_LOCK_FD=9 \
        bash "$REPO_ROOT/install.sh" --fail2ban 2>&1
    )" || handoff_rc=$?
    exec 9>&-

    if [ "$fake_rc" -eq 75 ] && [ "$handoff_rc" -ne 75 ]; then
        pass "install.sh verifies HESTIA_TOOLS_LOCK_FD continuity (accepts locked target FD, rejects mismatched FD)"
    else
        fail "install.sh HESTIA_TOOLS_LOCK_FD continuity check failed (fake_rc=$fake_rc handoff_rc=$handoff_rc out='$handoff_out')"
    fi
else
    if grep -q 'verify_inherited_lock_fd' "$REPO_ROOT/install.sh" && grep -q 'HESTIA_TOOLS_LOCK_FD' "$REPO_ROOT/install.sh"; then
        pass "install.sh includes verify_inherited_lock_fd continuous lock handoff (runtime flock skipped on Windows Git Bash)"
    else
        fail "install.sh missing verify_inherited_lock_fd helper"
    fi
fi

# -----------------------------------------------------------------------------
# 4. v-prune-backups config validation before source
# -----------------------------------------------------------------------------
PRUNE_TEST_DIR="$TEST_ROOT/prune"
mkdir -p "$PRUNE_TEST_DIR"
cat > "$PRUNE_TEST_DIR/real.conf" << 'EOF'
RETENTION_ENABLED="FALSE"
EOF
ln -s "$PRUNE_TEST_DIR/real.conf" "$PRUNE_TEST_DIR/link.conf" 2>/dev/null || true

if [ -L "$PRUNE_TEST_DIR/link.conf" ]; then
    prune_sym_rc=0
    prune_sym_out="$(bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-prune-backups" --dry-run --config="$PRUNE_TEST_DIR/link.conf" 2>&1)" || prune_sym_rc=$?
    if [ "$prune_sym_rc" -ne 0 ] && printf '%s' "$prune_sym_out" | grep -q "Refusing unsafe config file"; then
        pass "v-prune-backups refuses symlinked config file before sourcing"
    else
        fail "v-prune-backups symlinked config check failed (rc=$prune_sym_rc out='$prune_sym_out')"
    fi
else
    # Environments without POSIX symlink support (e.g., Windows without Developer Mode)
    prune_bad_rc=0
    prune_marker="$PRUNE_TEST_DIR/sourced_marker"
    cat > "$PRUNE_TEST_DIR/poison.conf" << EOF
touch "$prune_marker"
EOF
    bash "$REPO_ROOT/scripts/backup-core-patches/bin/v-prune-backups" --unknown-flag --config="$PRUNE_TEST_DIR/poison.conf" >/dev/null 2>&1 || prune_bad_rc=$?
    if [ "$prune_bad_rc" -ne 0 ] && [ ! -e "$prune_marker" ] && grep -q 'Refusing unsafe config file' "$REPO_ROOT/scripts/backup-core-patches/bin/v-prune-backups"; then
        pass "v-prune-backups validates CLI arguments before sourcing config and contains unsafe-config guards"
    else
        fail "v-prune-backups pre-source CLI validation failed (rc=$prune_bad_rc marker=$([ -e "$prune_marker" ] && echo yes || echo no))"
    fi
fi

echo ""
echo "================================================================="
echo " MCP Integration Summary: $PASS_COUNT PASSED, $FAIL_COUNT FAILED"
echo "================================================================="
[ "$FAIL_COUNT" -eq 0 ]
