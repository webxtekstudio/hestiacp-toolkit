#!/bin/bash


check_cookies() {
    local url="$1" domain="$2"

    local cookie_headers
    cookie_headers=$(curl -sI -m 10 -L "${url}/" 2>/dev/null | grep -i "^set-cookie:" | tr -d '\r')

    if [ -z "$cookie_headers" ]; then
        result_info "F28" "No cookies set on initial page load [${domain}]"
        return
    fi

    local session_cookies
    session_cookies=$(grep -iE "PHPSESSID|wordpress_logged_in|session|SESS" <<< "$cookie_headers" || true)
    if [ -n "$session_cookies" ]; then
        local missing_httponly=false missing_secure=false missing_samesite=false
        local cookie_line
        while IFS= read -r cookie_line; do
            [ -n "$cookie_line" ] || continue
            grep -qiE "(;|[[:space:]])httponly(;|$|[[:space:]])" <<< "$cookie_line" || missing_httponly=true
            grep -qiE "(;|[[:space:]])secure(;|$|[[:space:]])" <<< "$cookie_line" || missing_secure=true
            grep -qiE "(;|[[:space:]])samesite=(lax|strict|none)" <<< "$cookie_line" || missing_samesite=true
        done <<< "$session_cookies"

        if ! $missing_httponly; then
            result_pass "F28" "Session cookies have HttpOnly flag [${domain}]"
        else
            result_fail "F28" "Session cookies missing HttpOnly flag [${domain}]"
        fi

        if ! $missing_secure; then
            result_pass "F29" "Session cookies have Secure flag [${domain}]"
        else
            result_fail "F29" "Session cookies missing Secure flag [${domain}]"
        fi

        if ! $missing_samesite; then
            result_pass "F30" "Session cookies have SameSite attribute [${domain}]"
        else
            result_warn "F30" "Session cookies missing SameSite attribute [${domain}]"
        fi
    else
        result_info "F28" "No session cookies detected [${domain}]"
    fi
}



