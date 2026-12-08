#!/bin/bash


check_mail() {
    section "SYSTEM" "Mail Security"

    if ! is_service_active exim4; then
        result_skip "S35" "Exim is not running, skipping mail checks"
        return
    fi

    if [ -f /etc/exim4/exim4.conf.template ]; then
        local relay_hosts
        relay_hosts=$(grep -i "hostlist relay_from_hosts" /etc/exim4/exim4.conf.template 2>/dev/null | sed 's/#.*//')
        if grep -qE "(^|[[:space:]:;])(0\.0\.0\.0(/0)?|::(/0)?|\*)([[:space:]:;]|$)" <<< "$relay_hosts"; then
            result_critical "S35" "Exim may be configured as open relay"
        else
            result_pass "S35" "Exim relay is restricted"
        fi

        if grep -qE "(match_domain.*\\\$h_from:|addresses:\\\$h_from:.*match_domain).*local_domains" /etc/exim4/exim4.conf.template 2>/dev/null; then
            result_pass "S66" "Exim blocks unauthenticated From: header spoofing for +local_domains"
        else
            result_warn "S66" "Exim only checks envelope sender_domains (vulnerable to Return-Path: <> From: header spoofing)"
        fi
    else
        result_info "S35" "Exim config template not found (non-standard setup)"
    fi

    if is_service_active clamav-daemon; then
        local clamav_age
        clamav_age=$(file_age_days "/var/lib/clamav/daily.cld")
        local clamav_age2
        clamav_age2=$(file_age_days "/var/lib/clamav/daily.cvd")
        local min_age=$clamav_age
        if [ "$clamav_age2" -lt "$min_age" ]; then min_age=$clamav_age2; fi

        if [ "$min_age" -le 7 ]; then
            result_pass "S36" "ClamAV definitions are current (${min_age} days old)"
        elif [ "$min_age" -le 14 ]; then
            result_warn "S36" "ClamAV definitions are ${min_age} days old"
        else
            result_fail "S36" "ClamAV definitions are STALE (${min_age} days old)"
        fi
    else
        result_info "S36" "ClamAV is not running"
    fi

    local hestia_root="${HESTIA:-/usr/local/hestia}"
    local total_mail_domains=0
    local dkim_configured=0
    local spf_configured=0
    for user in $(hestia_user_list); do
        local mail_conf="${hestia_root}/data/users/${user}/mail.conf"
        if [ -f "$mail_conf" ]; then
            while IFS= read -r line; do
                local domain
                domain=$(echo "$line" | grep "^DOMAIN=" | cut -d"'" -f2)
                if [ -z "$domain" ]; then continue; fi
                if echo "$line" | grep -q "SUSPENDED='yes'"; then continue; fi
                if echo "$line" | grep -q "ACCOUNTS='0'" && echo "$line" | grep -q "CATCHALL=''"; then continue; fi
                total_mail_domains=$((total_mail_domains + 1))

                local dkim_key="/home/${user}/conf/mail/${domain}/dkim.pem"
                if [ -f "$dkim_key" ]; then
                    dkim_configured=$((dkim_configured + 1))
                fi

                if command_exists dig; then
                    local spf
                    spf=$(dig +short TXT "$domain" 2>/dev/null | grep "v=spf1" || true)
                    if [ -n "$spf" ]; then
                        spf_configured=$((spf_configured + 1))
                    fi
                fi
            done < "$mail_conf"
        fi
    done

    if [ $total_mail_domains -gt 0 ]; then
        if [ $dkim_configured -eq $total_mail_domains ]; then
            result_pass "S37" "DKIM configured for all ${total_mail_domains} mail domain(s)"
        else
            result_warn "S37" "DKIM configured for ${dkim_configured}/${total_mail_domains} mail domain(s)"
        fi

        if command_exists dig; then
            if [ $spf_configured -eq $total_mail_domains ]; then
                result_pass "S38" "SPF records found for all ${total_mail_domains} mail domain(s)"
            else
                result_warn "S38" "SPF records found for ${spf_configured}/${total_mail_domains} mail domain(s)"
            fi
        else
            result_skip "S38" "dig not available, skipping SPF check (install dnsutils)"
        fi
    else
        result_info "S37" "No mail domains configured"
    fi

    # S67: Check for external mail account forwards or external catch-all redirects (IP reputation / SPF risk)
    local ext_count=0
    local ext_samples=()
    local server_dom_list=" "
    local u_item m_conf m_line m_dom m_fwd m_acc m_ca fwd_item fwd_dom
    for u_item in $(hestia_user_list); do
        local u_conf_dom="${hestia_root}/data/users/${u_item}/user.conf"
        if [ -f "$u_conf_dom" ] && grep -q "^SUSPENDED='yes'" "$u_conf_dom" 2>/dev/null; then
            continue
        fi
        m_conf="${hestia_root}/data/users/${u_item}/mail.conf"
        [ -f "$m_conf" ] || continue
        while IFS= read -r m_line; do
            echo "$m_line" | grep -q "SUSPENDED='yes'" && continue
            m_dom=$(echo "$m_line" | grep -oE "DOMAIN='[^']*'" | cut -d"'" -f2 | tr '[:upper:]' '[:lower:]' | sed 's/\.*$//')
            [ -n "$m_dom" ] && server_dom_list="${server_dom_list}${m_dom} "
        done < "$m_conf"
    done
    if [ -z "${server_dom_list// /}" ] && [ -d "${EXIM_DOMAINS_DIR:-/etc/exim4/domains}" ]; then
        for d_path in "${EXIM_DOMAINS_DIR:-/etc/exim4/domains}"/*; do
            [ -d "$d_path" ] || continue
            server_dom_list="${server_dom_list}$(basename "$d_path" | tr '[:upper:]' '[:lower:]' | sed 's/\.*$//') "
        done
    fi

    local home_root="${HESTIA_HOME_ROOT:-/home}"
    for u_item in $(hestia_user_list); do
        local u_conf="${hestia_root}/data/users/${u_item}/user.conf"
        if [ -f "$u_conf" ] && grep -q "^SUSPENDED='yes'" "$u_conf" 2>/dev/null; then
            continue
        fi
        local suspended_doms=" "
        m_conf="${hestia_root}/data/users/${u_item}/mail.conf"
        if [ -f "$m_conf" ]; then
            while IFS= read -r m_line; do
                m_dom=$(echo "$m_line" | grep -oE "DOMAIN='[^']*'" | cut -d"'" -f2)
                if echo "$m_line" | grep -q "SUSPENDED='yes'"; then
                    [ -n "$m_dom" ] && suspended_doms="${suspended_doms}${m_dom} "
                    continue
                fi
                m_ca=$(echo "$m_line" | grep -oE "CATCHALL='[^']*'" | cut -d"'" -f2 | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
                [ -z "$m_ca" ] && continue
                [ "${m_ca,,}" = ":blackhole:" ] && continue
                fwd_dom=$(printf '%s' "$m_ca" | awk -F'@' 'NF==2{print tolower($2)}' | sed 's/\.*$//')
                if [ -z "$fwd_dom" ] || [[ "$server_dom_list" != *" ${fwd_dom} "* ]]; then
                    ext_count=$((ext_count + 1))
                    if [ ${#ext_samples[@]} -lt 5 ]; then
                        ext_samples+=("*@${m_dom}->${m_ca}")
                    fi
                fi
            done < "$m_conf"
        fi
        local m_dir="${hestia_root}/data/users/${u_item}/mail"
        if [ -d "$m_dir" ]; then
            for dom_conf in "$m_dir"/*.conf; do
                [ -f "$dom_conf" ] || continue
                m_dom=$(basename "$dom_conf" .conf)
                [[ "$suspended_doms" == *" ${m_dom} "* ]] && continue
                while IFS= read -r m_line; do
                    if echo "$m_line" | grep -q "SUSPENDED='yes'"; then
                        continue
                    fi
                    m_acc=$(echo "$m_line" | grep -oE "ACCOUNT='[^']*'" | cut -d"'" -f2)
                    m_fwd=$(echo "$m_line" | grep -oE "FWD='[^']*'" | cut -d"'" -f2)
                    [ -z "$m_fwd" ] && continue
                    local fwd_items=()
                    IFS=', ' read -r -a fwd_items <<< "$m_fwd"
                    for fwd_item in "${fwd_items[@]}"; do
                        fwd_item="${fwd_item// /}"
                        [ -z "$fwd_item" ] && continue
                        [ "${fwd_item,,}" = ":blackhole:" ] && continue
                        fwd_dom=$(printf '%s' "$fwd_item" | awk -F'@' 'NF==2{print tolower($2)}' | sed 's/\.*$//')
                        if [ -z "$fwd_dom" ] || [[ "$server_dom_list" != *" ${fwd_dom} "* ]]; then
                            ext_count=$((ext_count + 1))
                            if [ ${#ext_samples[@]} -lt 5 ]; then
                                ext_samples+=("${m_acc}@${m_dom}->${fwd_item}")
                            fi
                        fi
                    done
                done < "$dom_conf"
            done
        fi
        local dot_fwd="${home_root}/${u_item}/.forward"
        if [ -f "$dot_fwd" ] && [ ! -L "$dot_fwd" ]; then
            while IFS= read -r m_line; do
                m_line="${m_line//$'\r'/}"
                m_line="${m_line#"${m_line%%[![:space:]]*}"}"
                m_line="${m_line%"${m_line##*[![:space:]]}"}"
                [ -z "$m_line" ] && continue
                [[ "$m_line" == \#* ]] && continue
                [[ "$m_line" == *"@"* ]] || continue
                local dot_items=() dot_item
                IFS=', ' read -r -a dot_items <<< "$m_line"
                for dot_item in "${dot_items[@]}"; do
                    dot_item="${dot_item// /}"
                    [ -z "$dot_item" ] && continue
                    [[ "$dot_item" == \#* ]] && break
                    [[ "$dot_item" == *"@"* ]] || continue
                    fwd_dom=$(printf '%s' "$dot_item" | awk -F'@' 'NF==2{print tolower($2)}' | sed 's/\.*$//')
                    if [ -z "$fwd_dom" ] || [[ "$server_dom_list" != *" ${fwd_dom} "* ]]; then
                        ext_count=$((ext_count + 1))
                        if [ ${#ext_samples[@]} -lt 5 ]; then
                            ext_samples+=("${u_item}/.forward->${dot_item}")
                        fi
                    fi
                done
            done < <(head -c 65536 "$dot_fwd" 2>/dev/null)
        fi
        local s_file s_target
        for s_file in "${home_root}/${u_item}"/mail/*/*/.dovecot.sieve "${home_root}/${u_item}"/mail/*/*/sieve/*.sieve; do
            [ -f "$s_file" ] && [ ! -L "$s_file" ] || continue
            while IFS= read -r s_target; do
                s_target="${s_target//$'\r'/}"
                [ -n "$s_target" ] || continue
                fwd_dom=$(printf '%s' "$s_target" | awk -F'@' 'NF==2{print tolower($2)}' | sed 's/\.*$//')
                if [ -z "$fwd_dom" ] || [[ "$server_dom_list" != *" ${fwd_dom} "* ]]; then
                    ext_count=$((ext_count + 1))
                    if [ ${#ext_samples[@]} -lt 5 ]; then
                        ext_samples+=("${u_item}:sieve->${s_target}")
                    fi
                fi
            done < <(head -c 65536 "$s_file" 2>/dev/null | tr -d '\r' | grep -vE '^[[:space:]]*#' | grep -oiE 'redirect([^;"]*:[a-z0-9_]+)*[[:space:]]+"[^"]+"' | sed -n 's/.*"\([^"]\+\)"$/\1/p' || true)
        done
    done

    if [ "$ext_count" -eq 0 ]; then
        result_pass "S67" "No external mail forwards or external catch-all redirects found"
    else
        local ext_sample_str="" s_item
        for s_item in "${ext_samples[@]}"; do
            if [ -z "$ext_sample_str" ]; then
                ext_sample_str="$s_item"
            else
                ext_sample_str="${ext_sample_str}, ${s_item}"
            fi
        done
        if [ "$ext_count" -gt "${#ext_samples[@]}" ]; then
            ext_sample_str="${ext_sample_str}, ..."
        fi
        result_warn "S67" "Found ${ext_count} external mail forward/catch-all target(s) (IP reputation / SPF risk): ${ext_sample_str}"
    fi
}



check_dns_mail_advanced() {
    section "SYSTEM" "DNS & Mail Advanced"

    if ! command_exists dig; then
        result_skip "S59" "dig not available, skipping advanced DNS checks"
        return
    fi

    local hestia_root="${HESTIA:-/usr/local/hestia}"
    local checked_domains=0
    local dmarc_configured=0
    for user in $(hestia_user_list); do
        local mail_conf="${hestia_root}/data/users/${user}/mail.conf"
        if [ -f "$mail_conf" ]; then
            while IFS= read -r line; do
                local domain
                domain=$(echo "$line" | grep "^DOMAIN=" | cut -d"'" -f2)
                if [ -z "$domain" ]; then continue; fi
                if echo "$line" | grep -q "SUSPENDED='yes'"; then continue; fi
                if echo "$line" | grep -q "ACCOUNTS='0'" && echo "$line" | grep -q "CATCHALL=''"; then continue; fi
                checked_domains=$((checked_domains + 1))

                local dmarc
                dmarc=$(dig +short TXT "_dmarc.${domain}" 2>/dev/null | grep "v=DMARC1" || true)
                if [ -n "$dmarc" ]; then
                    dmarc_configured=$((dmarc_configured + 1))
                fi
            done < "$mail_conf"
        fi
    done

    if [ $checked_domains -gt 0 ]; then
        if [ $dmarc_configured -eq $checked_domains ]; then
            result_pass "S59" "DMARC configured for all ${checked_domains} mail domain(s)"
        elif [ $dmarc_configured -gt 0 ]; then
            result_warn "S59" "DMARC configured for ${dmarc_configured}/${checked_domains} mail domain(s)"
        else
            result_fail "S59" "DMARC not configured for any mail domain"
        fi
    fi

    local hostname_resolves
    hostname_resolves=$(dig +short "$(hostname -f)" A 2>/dev/null | head -1)
    if [ -n "$hostname_resolves" ]; then
        result_pass "S65" "Server hostname resolves to ${hostname_resolves}"
    else
        result_warn "S65" "Server hostname does not resolve (mail delivery issues)"
    fi
}



