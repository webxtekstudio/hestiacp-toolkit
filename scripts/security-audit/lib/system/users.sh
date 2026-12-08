#!/bin/bash


check_user_accounts() {
    section "SYSTEM" "User Accounts & Authentication"

    local uid0_count
    uid0_count=$(awk -F: '$3 == 0 {print $1}' /etc/passwd 2>/dev/null | wc -l)
    if [ "$uid0_count" -gt 1 ]; then
        local uid0_users
        uid0_users=$(awk -F: '$3 == 0 {print $1}' /etc/passwd | tr '\n' ', ' | sed 's/,$//')
        result_critical "S53" "Multiple UID 0 accounts found: ${uid0_users}"
    else
        result_pass "S53" "Only root has UID 0"
    fi

    local empty_pass
    empty_pass=$(awk -F: '($2 == "") {print $1}' /etc/shadow 2>/dev/null | head -5)
    if [ -n "$empty_pass" ]; then
        result_critical "S54" "Accounts with empty passwords: $(echo $empty_pass | tr '\n' ', ')"
    else
        result_pass "S54" "No accounts with empty passwords"
    fi

    local login_shells
    login_shells=$(grep -cvE '(/nologin|/false|/sync|/shutdown|/halt)$' /etc/passwd 2>/dev/null)
    result_info "S55" "${login_shells} accounts have valid login shells"

    if [ -f /etc/login.defs ]; then
        local pass_max_days
        pass_max_days=$(grep "^PASS_MAX_DAYS" /etc/login.defs 2>/dev/null | awk '{print $2}')
        if [ -n "$pass_max_days" ] && [ "$pass_max_days" -le 90 ] 2>/dev/null; then
            result_pass "S56" "Password max age is ${pass_max_days} days"
        elif [ -n "$pass_max_days" ] && [ "$pass_max_days" -gt 365 ] 2>/dev/null; then
            result_warn "S56" "Password max age is ${pass_max_days} days (recommend <=90)"
        else
            result_info "S56" "Password max age: ${pass_max_days:-unset} days"
        fi
    fi

    local ntp_active=false
    if is_service_active systemd-timesyncd; then ntp_active=true
    elif is_service_active ntp; then ntp_active=true
    elif is_service_active chrony; then ntp_active=true
    fi
    if $ntp_active; then
        result_pass "S57" "Time synchronization service is running"
    else
        result_warn "S57" "No NTP/time sync service detected (clock drift risk)"
    fi

    if command_exists aa-status; then
        local aa_profiles
        aa_profiles=$(aa-status --profiled 2>/dev/null || echo 0)
        if [ "${aa_profiles:-0}" -gt 0 ] 2>/dev/null; then
            result_pass "S58" "AppArmor active with ${aa_profiles} profile(s)"
        else
            result_info "S58" "AppArmor installed but no profiles loaded"
        fi
    else
        result_info "S58" "AppArmor not installed (optional hardening)"
    fi

    # Cron Job Permission Hijacks
    local cron_vulnerable=false
    local cron_files="/etc/crontab /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/* /var/spool/cron/crontabs/root"
    for cfile in $cron_files; do
        [ -f "$cfile" ] || continue
        local risky_jobs=""
        case "$cfile" in
            /etc/cron.hourly/*|/etc/cron.daily/*|/etc/cron.weekly/*|/etc/cron.monthly/*)
                # Periodic cron directories hold executable scripts directly, not crontab tables
                local c_owner c_perms c_perm3
                c_owner=$(stat -c '%U' "$cfile" 2>/dev/null || true)
                c_perms=$(stat -c '%a' "$cfile" 2>/dev/null || true)
                c_perm3="${c_perms: -3}"
                if { [ -n "$c_owner" ] && [ "$c_owner" != "root" ]; } || [[ "$c_perm3" =~ ^[0-7]([2367][0-7]|[0-7][2367])$ ]]; then
                    result_critical "S64" "Root cron job executes user-writable script: ${cfile} [LPE risk in ${cfile}]"
                    cron_vulnerable=true
                fi
                risky_jobs=$(awk '
                    /^[[:space:]]*(#|$)/ { next }
                    {
                        for (i = 1; i <= NF; i++) {
                            tok = $i; gsub(/[;"'\'']/, "", tok)
                            if (tok ~ /^(\/home\/|\/tmp\/|\/var\/www\/|\/var\/tmp\/)/) {
                                prev = (i > 1) ? $(i-1) : ""
                                if (i == 1 || prev ~ /(^|\/)(sh|bash|dash|zsh|php|python|python3|perl|ruby|env|source|\.|exec)$/ || prev ~ /^[;&|]+$/) {
                                    print tok
                                } else {
                                    print "EXEC:" tok
                                }
                            }
                        }
                    }' "$cfile" 2>/dev/null || true)
                ;;
            /var/spool/cron/crontabs/root)
                risky_jobs=$(awk '
                    /^[[:space:]]*(#|$|[A-Za-z_][A-Za-z0-9_]*=)/ { next }
                    {
                        start = ($1 ~ /^@/) ? 2 : 6
                        for (i = start; i <= NF; i++) {
                            tok = $i; gsub(/[;"'\'']/, "", tok)
                            if (tok ~ /^(\/home\/|\/tmp\/|\/var\/www\/|\/var\/tmp\/)/) {
                                prev = (i > start) ? $(i-1) : ""
                                if (i == start || prev ~ /(^|\/)(sh|bash|dash|zsh|php|python|python3|perl|ruby|env|source|\.|exec)$/ || prev ~ /^[;&|]+$/) {
                                    print tok
                                } else {
                                    print "EXEC:" tok
                                }
                            }
                        }
                    }' "$cfile" 2>/dev/null || true)
                ;;
            *)
                # System crontabs (/etc/crontab, /etc/cron.d/*): column 6 is the run-as user
                risky_jobs=$(awk '
                    /^[[:space:]]*(#|$|[A-Za-z_][A-Za-z0-9_]*=)/ { next }
                    {
                        if ($1 ~ /^@/) { user=$2; start=3 } else { user=$6; start=7 }
                        if (user != "root") next
                        for (i = start; i <= NF; i++) {
                            tok = $i; gsub(/[;"'\'']/, "", tok)
                            if (tok ~ /^(\/home\/|\/tmp\/|\/var\/www\/|\/var\/tmp\/)/) {
                                prev = (i > start) ? $(i-1) : ""
                                if (i == start || prev ~ /(^|\/)(sh|bash|dash|zsh|php|python|python3|perl|ruby|env|source|\.|exec)$/ || prev ~ /^[;&|]+$/) {
                                    print tok
                                } else {
                                    print "EXEC:" tok
                                }
                            }
                        }
                    }' "$cfile" 2>/dev/null || true)
                ;;
        esac
        if [ -n "$risky_jobs" ]; then
            for task in $risky_jobs; do
                local require_exec=false
                if [[ "$task" == EXEC:* ]]; then
                    task="${task#EXEC:}"
                    require_exec=true
                fi
                [ -f "$task" ] || continue
                if $require_exec && [ ! -x "$task" ]; then
                    continue
                fi
                local file_owner file_perms perm3
                file_owner=$(stat -c '%U' "$task" 2>/dev/null || true)
                file_perms=$(stat -c '%a' "$task" 2>/dev/null || true)
                perm3="${file_perms: -3}"
                if { [ -n "$file_owner" ] && [ "$file_owner" != "root" ]; } || [[ "$perm3" =~ ^[0-7]([2367][0-7]|[0-7][2367])$ ]]; then
                    result_critical "S64" "Root cron job executes user-writable script: ${task} [LPE risk in ${cfile}]"
                    cron_vulnerable=true
                fi
            done
        fi
    done
    if ! $cron_vulnerable; then
        result_pass "S64" "No root cron jobs execute user-writable scripts"
    fi
}



