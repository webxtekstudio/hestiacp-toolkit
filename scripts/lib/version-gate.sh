#!/bin/bash
# scripts/lib/version-gate.sh
# Pins HestiaCP core file mutations to a verified upstream HestiaCP version.
# Standalone tools continue running even when core patches are placed on hold
# during an unattended HestiaCP upgrade.

SUPPORTED_HESTIA_VERSION="${SUPPORTED_HESTIA_VERSION:-1.10.10}"

hestia_detected_version() {
    local hestia_root="${HESTIA:-/usr/local/hestia}"
    local conf="${hestia_root}/conf/hestia.conf"
    [ -f "$conf" ] || return 0
    sed -n "s/^VERSION=['\"]\?\([^'\"[:space:]#]*\)['\"]\?.*$/\1/p" "$conf" 2>/dev/null | head -n1
}

# Arguments:
#   $1 = mode: "manual" (default) or "apt-hook"
# Return codes:
#   0 = compatible (or explicitly bypassed via ALLOW_UNTESTED_HESTIA=1): apply core patches
#   1 = mismatch in manual mode: abort installation with clear error
#   2 = mismatch in apt-hook mode: hold core patches safely, alert once, keep standalone tools active
check_hestia_core_patch_compatibility() {
    local mode="${1:-manual}"
    local hestia_root="${HESTIA:-/usr/local/hestia}"
    local conf="${hestia_root}/conf/hestia.conf"
    local tools_conf="${HESTIA_TOOLS_CONF:-/etc/hestiacp-useful-tools.conf}"
    local state_dir="${HESTIA_TOOLS_STATE_DIR:-/var/log/hestia}"
    local state_file="${HESTIA_TOOLS_HOLD_FILE:-$state_dir/hestia-tools-version-hold.state}"
    local log_file="${HESTIA_TOOLS_VERSION_LOG:-$state_dir/custom-patches-version.log}"
    local detected=""

    if [ -f "$tools_conf" ] && [ ! -L "$tools_conf" ] && [ -O "$tools_conf" ]; then
        local tc_mode
        tc_mode="$(stat -c '%a' "$tools_conf" 2>/dev/null || echo '777')"
        if [[ ! "$tc_mode" =~ [2367].$ && ! "$tc_mode" =~ [2367]$ ]]; then
            # shellcheck disable=SC1090
            source "$tools_conf" 2>/dev/null || true
        else
            echo "  -> [WARN] Ignored writable tools config: $tools_conf (mode=$tc_mode)" >&2
        fi
    elif [ -e "$tools_conf" ] || [ -L "$tools_conf" ]; then
        echo "  -> [WARN] Ignored unsafe tools config (symlink or non-root owner): $tools_conf" >&2
    fi

    detected="$(hestia_detected_version)"

    if [ "${ALLOW_UNTESTED_HESTIA:-0}" = "1" ]; then
        echo "  -> [WARN] Bypassing HestiaCP version gate (--allow-untested-hestia): detected='${detected:-unknown}', supported='${SUPPORTED_HESTIA_VERSION}'" >&2
        return 0
    fi

    if [ "$detected" = "$SUPPORTED_HESTIA_VERSION" ]; then
        rm -f -- "$state_file" 2>/dev/null || true
        return 0
    fi

    if [ "$mode" = "apt-hook" ]; then
        local warn_msg="[WARN] HestiaCP version '${detected:-unknown}' is not yet verified for core file patches (supported: ${SUPPORTED_HESTIA_VERSION}). Skipping core file mutations; standalone tools remain active."
        echo "  -> $warn_msg" >&2

        if (umask 077 && mkdir -p "$state_dir") 2>/dev/null && [ ! -L "$state_dir" ] && [ -w "$state_dir" ]; then
            if [ ! -L "$log_file" ]; then
                (umask 077 && printf '%s %s\n' "$(date '+%F %T' 2>/dev/null || echo 'now')" "$warn_msg" >> "$log_file") 2>/dev/null || true
                chmod 0600 "$log_file" 2>/dev/null || true
            fi

            local prev_held=""
            [ -f "$state_file" ] && [ ! -L "$state_file" ] && prev_held="$(sed -n 's/^held_version=//p' "$state_file" 2>/dev/null | head -n1)"
            if [ "$prev_held" != "${detected:-unknown}" ] && [ ! -L "$state_file" ]; then
                local tmp_state=""
                tmp_state="$(umask 077 && mktemp "$state_dir/.hestia-tools-hold.XXXXXX" 2>/dev/null || true)"
                if [ -n "$tmp_state" ]; then
                    if printf 'held_version=%s\nsupported_version=%s\nheld_at=%s\n' "${detected:-unknown}" "$SUPPORTED_HESTIA_VERSION" "$(date -u '+%FT%TZ' 2>/dev/null || echo 'unknown')" > "$tmp_state"; then
                        chmod 0600 "$tmp_state" 2>/dev/null || true
                        mv -f -- "$tmp_state" "$state_file" 2>/dev/null || rm -f -- "$tmp_state" 2>/dev/null || true
                    else
                        rm -f -- "$tmp_state" 2>/dev/null || true
                    fi
                fi

                local root_user="admin"
                if [ -f "$conf" ]; then
                    local cfg_root=""
                    cfg_root="$(sed -n "s/^ROOT_USER=['\"]\?\([^'\"]*\)['\"]\?/\1/p" "$conf" 2>/dev/null | head -n1)"
                    [ -n "$cfg_root" ] && root_user="$cfg_root"
                fi

                if [ -x "$hestia_root/bin/v-log-action" ]; then
                    "$hestia_root/bin/v-log-action" "system" "Warning" "Updates" "hestiacp-useful-tools held core patches on HestiaCP ${detected:-unknown} (verified: ${SUPPORTED_HESTIA_VERSION})." 9>&- >/dev/null 2>&1 || true
                fi
                if [ -x "$hestia_root/bin/v-add-user-notification" ]; then
                    "$hestia_root/bin/v-add-user-notification" "$root_user" "hestiacp-useful-tools awaiting update" "HestiaCP updated to ${detected:-unknown}. Core file patches are held until hestiacp-useful-tools is verified for this release (current pin: ${SUPPORTED_HESTIA_VERSION}). Standalone security/backup helpers remain active." 9>&- >/dev/null 2>&1 || true
                fi

                local admin_email=""
                local root_uconf="$hestia_root/data/users/$root_user/user.conf"
                if [ -f "$root_uconf" ] && ! grep -q "^SUSPENDED='yes'" "$root_uconf" 2>/dev/null; then
                    admin_email="$(sed -n "s/^CONTACT=['\"]\?\([^'\"]*\)['\"]\?/\1/p" "$root_uconf" 2>/dev/null | head -n1)"
                fi
                if [ -z "$admin_email" ] && [ -d "$hestia_root/data/users" ]; then
                    local cand_uc=""
                    for cand_uc in "$hestia_root/data/users"/*/user.conf; do
                        [ -f "$cand_uc" ] || continue
                        if grep -q "^ROLE='admin'" "$cand_uc" 2>/dev/null && ! grep -q "^SUSPENDED='yes'" "$cand_uc" 2>/dev/null; then
                            admin_email="$(sed -n "s/^CONTACT=['\"]\?\([^'\"]*\)['\"]\?/\1/p" "$cand_uc" 2>/dev/null | head -n1)"
                            [ -n "$admin_email" ] && break
                        fi
                    done
                    if [ -z "$admin_email" ]; then
                        for cand_uc in "$hestia_root/data/users"/*/user.conf; do
                            [ -f "$cand_uc" ] || continue
                            if grep -q "^ROLE='admin'" "$cand_uc" 2>/dev/null; then
                                admin_email="$(sed -n "s/^CONTACT=['\"]\?\([^'\"]*\)['\"]\?/\1/p" "$cand_uc" 2>/dev/null | head -n1)"
                                [ -n "$admin_email" ] && break
                            fi
                        done
                    fi
                fi
                if [ -z "$admin_email" ] && [ -f "$conf" ]; then
                    admin_email="$(sed -n "s/^CONTACT=['\"]\?\([^'\"]*\)['\"]\?/\1/p" "$conf" 2>/dev/null | head -n1)"
                fi
                local sendmail_bin="$hestia_root/web/inc/mail-wrapper.php"
                if [ -n "$admin_email" ] && [ -x "$sendmail_bin" ]; then
                    {
                        echo "HestiaCP updated to version '${detected:-unknown}' on $(hostname -f 2>/dev/null || hostname 2>/dev/null || echo 'server')."
                        echo ""
                        echo "hestiacp-useful-tools core file patches are pinned to HestiaCP ${SUPPORTED_HESTIA_VERSION} and have been safely held so upstream files are not overwritten blindly."
                        echo "Standalone scripts (v-harden-server, v-restic-manager, v-verify-backups, v-security-audit, v-clean-garbage, v-mail-forward-policy --audit/--check, custom JS) remain active."
                        echo ""
                        echo "Next step: review and update hestiacp-useful-tools for HestiaCP ${detected:-unknown}, then re-run install.sh."
                    } | "$sendmail_bin" -s "[HOLD] HestiaCP ${detected:-unknown}: hestiacp-useful-tools awaiting update" "$admin_email" "yes" 9>&- >/dev/null 2>&1 || true
                fi

                if [ -n "${HESTIA_TOOLS_ALERT_HOOK:-}" ] && [ -x "${HESTIA_TOOLS_ALERT_HOOK}" ]; then
                    "${HESTIA_TOOLS_ALERT_HOOK}" "${detected:-unknown}" "$SUPPORTED_HESTIA_VERSION" 9>&- >/dev/null 2>&1 || true
                fi
            fi
        fi
        return 2
    fi

    echo "ERROR: hestiacp-useful-tools core patches are pinned to HestiaCP ${SUPPORTED_HESTIA_VERSION}, but detected '${detected:-unknown}'." >&2
    echo "Update hestiacp-useful-tools to a release verified for '${detected:-unknown}', or pass --allow-untested-hestia to force." >&2
    return 1
}
