#!/bin/bash


check_info_disclosure() {
    local url="$1" domain="$2"

    local env_status
    env_status=$(curl -sL -m 5 -o /dev/null -w "%{http_code}" "${url}/.env" 2>/dev/null)
    if [ "$env_status" = "200" ]; then
        result_critical "F50" "/.env is accessible (HTTP 200) [${domain}]"
    else
        result_pass "F50" "/.env properly blocked (HTTP ${env_status:-timeout}) [${domain}]"
    fi

    local git_status
    git_status=$(curl -sL -m 5 -o /dev/null -w "%{http_code}" "${url}/.git/config" 2>/dev/null)
    if [ "$git_status" = "200" ]; then
        result_critical "F51" "/.git/config is accessible (HTTP 200) [${domain}]"
    else
        result_pass "F51" "/.git/config properly blocked (HTTP ${git_status:-timeout}) [${domain}]"
    fi

    local wpconfig_status
    wpconfig_status=$(curl -sL -m 5 "${url}/wp-config.php" 2>/dev/null)
    if grep -q '<?php' <<< "$wpconfig_status"; then
        result_critical "F20" "wp-config.php source code is accessible [${domain}]"
    else
        result_pass "F20" "wp-config.php not leaking source [${domain}]"
    fi

    local server_status
    server_status=$(curl -sL -m 5 -o /dev/null -w "%{http_code}" "${url}/server-status" 2>/dev/null)
    if [ "$server_status" = "200" ]; then
        result_fail "F21" "/server-status is exposed [${domain}]"
    else
        result_pass "F21" "/server-status is blocked [${domain}]"
    fi

    local server_info_sc
    server_info_sc=$(curl -sL -m 5 -o /dev/null -w "%{http_code}" "${url}/server-info" 2>/dev/null)
    if [ "$server_info_sc" = "200" ]; then
        result_fail "F22" "/server-info is exposed [${domain}]"
    else
        result_pass "F22" "/server-info is blocked [${domain}]"
    fi

    local traversal
    traversal=$(curl -sL -m 5 "${url}/../../../../etc/passwd" 2>/dev/null)
    if grep -q "root:x:0:0" <<< "$traversal"; then
        result_critical "F23" "Path traversal vulnerability detected [${domain}]"
    else
        result_pass "F23" "Path traversal blocked [${domain}]"
    fi

    local body
    body=$(curl -sL -m 10 "${url}/" 2>/dev/null)
    if grep -qE "Warning:.*on line|Fatal error:|Parse error:|Notice:.*on line|Stack trace:" <<< "$body"; then
        result_fail "F24" "PHP errors visible in page output [${domain}]"
    else
        result_pass "F24" "No PHP errors visible [${domain}]"
    fi

    local dirlist
    dirlist=$(curl -sL -m 5 "${url}/wp-content/" 2>/dev/null)
    if grep -qi "Index of /" <<< "$dirlist"; then
        result_fail "F25" "Directory listing is enabled [${domain}]"
    else
        result_pass "F25" "Directory listing is disabled [${domain}]"
    fi

    local xmlrpc_status
    xmlrpc_status=$(curl -sL -m 5 -o /dev/null -w "%{http_code}" "${url}/xmlrpc.php" 2>/dev/null)
    if [ "$xmlrpc_status" = "200" ] || [ "$xmlrpc_status" = "405" ]; then
        local xmlrpc_body
        xmlrpc_body=$(curl -sL -m 5 --post301 --post302 -d '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName></methodCall>' "${url}/xmlrpc.php" 2>/dev/null)
        if grep -q "methodResponse" <<< "$xmlrpc_body"; then
            result_warn "F26" "xmlrpc.php is active and responding [${domain}]"
        else
            result_pass "F26" "xmlrpc.php exists but methods are restricted [${domain}]"
        fi
    else
        result_pass "F26" "xmlrpc.php is blocked [${domain}]"
    fi

    local users_api
    users_api=$(curl -sL -m 5 "${url}/wp-json/wp/v2/users" 2>/dev/null)
    if grep -q '"slug"' <<< "$users_api"; then
        result_warn "F27" "WordPress user enumeration is possible via REST API [${domain}]"
    else
        result_pass "F27" "WordPress user enumeration is blocked [${domain}]"
    fi

    local batch_api
    batch_api=$(curl -sL -m 5 "${url}/wp-json/batch/v1" 2>/dev/null)
    if grep -qi "rest_no_route" <<< "$batch_api"; then
        result_pass "F52" "WordPress REST API /batch/v1 endpoint disabled or not routed [${domain}]"
    elif grep -qiE '"code"|"endpoints"' <<< "$batch_api"; then
        result_info "F52" "WordPress REST API /batch/v1 active (ensure WP core & plugins are kept updated) [${domain}]"
    else
        result_pass "F52" "WordPress REST API /batch/v1 endpoint is restricted [${domain}]"
    fi
}



