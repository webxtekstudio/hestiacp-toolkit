#!/usr/bin/env bash
# Deterministically inventory all toolkit-installed scripts and helper modules
# relative to $HESTIA and write or verify toolkit-manifest.json.

set -euo pipefail
export LC_ALL=C

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
MANIFEST_PATH=""
CHECK_MODE=false

usage() {
    cat <<EOF
Usage: $0 [--check] [--manifest PATH] [--repo-root PATH] [--help]

Options:
  --check            Verify live repo files and SHA-256 digests against manifest
  --manifest PATH    Manifest file path (default: <repo-root>/toolkit-manifest.json)
  --repo-root PATH   Repository root path (default: auto-detected)
  -h, --help         Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --check)
            CHECK_MODE=true
            shift
            ;;
        --manifest)
            [ "$#" -ge 2 ] || { echo "ERROR: --manifest requires a path argument" >&2; exit 2; }
            MANIFEST_PATH="$2"
            shift 2
            ;;
        --repo-root)
            [ "$#" -ge 2 ] || { echo "ERROR: --repo-root requires a path argument" >&2; exit 2; }
            REPO_ROOT="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "ERROR: Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

REPO_ROOT="$(cd "$REPO_ROOT" && pwd)"
[ -n "$MANIFEST_PATH" ] || MANIFEST_PATH="$REPO_ROOT/toolkit-manifest.json"
TMP_CLEANUP_FILES=()

compute_sha256() {
    local file_path="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file_path" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file_path" | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$file_path" | awk '{print $NF}'
    else
        echo "ERROR: No SHA-256 utility found (sha256sum, shasum, or openssl)." >&2
        return 1
    fi
}

json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    printf '%s' "$s"
}

collect_live_inventory() {
    local scripts_dir="$REPO_ROOT/scripts"
    [ -d "$scripts_dir" ] || {
        echo "ERROR: scripts directory not found at $scripts_dir" >&2
        return 1
    }

    local tmp_raw
    tmp_raw="$(mktemp)"
    TMP_CLEANUP_FILES+=("$tmp_raw")
    trap 'rm -f "${tmp_raw:-}"; trap - RETURN' RETURN
    local abs_file rel_source module_name base_name dest_rel sha

    # 1. Top-level scripts/<module>/v-*
    while IFS= read -r -d '' abs_file; do
        rel_source="${abs_file#"$REPO_ROOT/"}"
        module_name="$(basename "$(dirname "$abs_file")")"
        base_name="$(basename "$abs_file")"
        dest_rel="bin/$base_name"
        sha="$(compute_sha256 "$abs_file")"
        printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$dest_rel" "$rel_source" "$module_name" "$sha" "true" "false" >> "$tmp_raw"
    done < <(find "$scripts_dir" -mindepth 2 -maxdepth 2 -type f -name 'v-*' -print0)

    # 2. scripts/backup-core-patches/bin/v-*
    if [ -d "$scripts_dir/backup-core-patches/bin" ]; then
        while IFS= read -r -d '' abs_file; do
            rel_source="${abs_file#"$REPO_ROOT/"}"
            base_name="$(basename "$abs_file")"
            dest_rel="bin/$base_name"
            sha="$(compute_sha256 "$abs_file")"
            printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$dest_rel" "$rel_source" "backup-core-patches" "$sha" "true" "false" >> "$tmp_raw"
        done < <(find "$scripts_dir/backup-core-patches/bin" -mindepth 1 -maxdepth 1 -type f -name 'v-*' -print0)
    fi

    # 3. scripts/backup-core-patches/hooks/v-*
    if [ -d "$scripts_dir/backup-core-patches/hooks" ]; then
        while IFS= read -r -d '' abs_file; do
            rel_source="${abs_file#"$REPO_ROOT/"}"
            base_name="$(basename "$abs_file")"
            dest_rel="bin/$base_name"
            sha="$(compute_sha256 "$abs_file")"
            printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$dest_rel" "$rel_source" "backup-core-patches" "$sha" "true" "false" >> "$tmp_raw"
        done < <(find "$scripts_dir/backup-core-patches/hooks" -mindepth 1 -maxdepth 1 -type f -name 'v-*' -print0)
    fi

    # 4. Exim large email monitor helper installed to $HESTIA/bin/
    if [ -f "$scripts_dir/exim-limit/monitor_large_emails.py" ]; then
        abs_file="$scripts_dir/exim-limit/monitor_large_emails.py"
        sha="$(compute_sha256 "$abs_file")"
        printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
            "bin/monitor_large_emails.py" \
            "scripts/exim-limit/monitor_large_emails.py" \
            "exim-limit" \
            "$sha" \
            "true" \
            "false" >> "$tmp_raw"
    fi

    # 5. Security audit helper library modules installed to $HESTIA/bin/v-security-audit.d/
    if [ -d "$scripts_dir/security-audit/lib" ]; then
        while IFS= read -r -d '' abs_file; do
            rel_source="${abs_file#"$REPO_ROOT/"}"
            local rel_lib="${abs_file#"$scripts_dir/security-audit/lib/"}"
            dest_rel="bin/v-security-audit.d/$rel_lib"
            sha="$(compute_sha256 "$abs_file")"
            printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$dest_rel" "$rel_source" "security-audit" "$sha" "false" "false" >> "$tmp_raw"
        done < <(find "$scripts_dir/security-audit/lib" -type f ! -name '.*' -print0)
    fi

    # 5b. GitHub Mirror encrypted vault library installed to $HESTIA/bin/v-github-mirror.d/
    if [ -f "$scripts_dir/github-mirror/lib/vault.py" ]; then
        abs_file="$scripts_dir/github-mirror/lib/vault.py"
        sha="$(compute_sha256 "$abs_file")"
        printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
            "bin/v-github-mirror.d/vault.py" \
            "scripts/github-mirror/lib/vault.py" \
            "github-mirror" \
            "$sha" \
            "false" \
            "false" >> "$tmp_raw"
    fi

    # 6. Web helper assets installed relative to $HESTIA/web/ (conditional core patches)
    local web_pairs=(
        "scripts/backup-core-patches/js/backup-instant-search.js|web/js/custom_scripts/backup-instant-search.js|backup-core-patches"
        "scripts/backup-core-patches/templates/list_backup_incremental.php|web/templates/pages/list_backup_incremental.php|backup-core-patches"
        "scripts/github-mirror/web/custom_scripts/github-mirror-ui.php|web/js/custom_scripts/github-mirror-ui.php|github-mirror"
        "scripts/github-mirror/web/list_backup_github/index.php|web/list/backup/github/index.php|github-mirror"
        "scripts/github-mirror/web/templates/list_backup_github.php|web/templates/pages/list_backup_github.php|github-mirror"
        "scripts/mail-forward-policy/inc/mail_forward_policy.php|web/inc/mail_forward_policy.php|mail-forward-policy"
        "scripts/mail-forward-policy/custom_scripts/mail-forward-policy-ui.php|web/js/custom_scripts/mail-forward-policy-ui.php|mail-forward-policy"
    )
    local entry src_rel
    for entry in "${web_pairs[@]}"; do
        IFS='|' read -r src_rel dest_rel module_name <<< "$entry"
        abs_file="$REPO_ROOT/$src_rel"
        if [ -f "$abs_file" ]; then
            sha="$(compute_sha256 "$abs_file")"
            printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$dest_rel" "$src_rel" "$module_name" "$sha" "false" "true" >> "$tmp_raw"
        fi
    done

    # Check for duplicate destination paths
    local dup_dest
    dup_dest="$(awk -F'\t' 'seen[$1]++ {print $1; exit}' "$tmp_raw")"
    if [ -n "$dup_dest" ]; then
        echo "ERROR: Duplicate destRelativeToHestia detected: $dup_dest" >&2
        return 1
    fi

    LC_ALL=C sort -t $'\t' -k1,1 "$tmp_raw"
}

write_manifest() {
    local inventory_file="$1"
    local out_dir tmp_out total idx dest src mod sha exec_flag optional_flag comma

    out_dir="$(dirname "$MANIFEST_PATH")"
    mkdir -p "$out_dir"
    tmp_out="$(mktemp "$out_dir/.toolkit-manifest.XXXXXX")"
    TMP_CLEANUP_FILES+=("$tmp_out")
    trap 'rm -f "${tmp_out:-}"; trap - RETURN' RETURN

    total="$(wc -l < "$inventory_file" | tr -d '[:space:]')"
    idx=0

    {
        printf '{\n'
        printf '  "schemaVersion": 1,\n'
        printf '  "files": [\n'
        while IFS=$'\t' read -r dest src mod sha exec_flag optional_flag; do
            idx=$((idx + 1))
            comma=","
            if [ "$idx" -eq "$total" ]; then
                comma=""
            fi
            printf '    {\n'
            printf '      "source": "%s",\n' "$(json_escape "$src")"
            printf '      "destRelativeToHestia": "%s",\n' "$(json_escape "$dest")"
            printf '      "module": "%s",\n' "$(json_escape "$mod")"
            printf '      "sha256": "%s",\n' "$(json_escape "$sha")"
            printf '      "executable": %s,\n' "$exec_flag"
            printf '      "optional": %s\n' "$optional_flag"
            printf '    }%s\n' "$comma"
        done < "$inventory_file"
        printf '  ]\n'
        printf '}\n'
    } > "$tmp_out"

    mv -f "$tmp_out" "$MANIFEST_PATH"
    echo "Generated $MANIFEST_PATH ($total entries)"
}

parse_manifest_entries() {
    local manifest="$1"

    # Strict JSON parse check if node or python3 is available (read from stdin to avoid MSYS path issues)
    if command -v node >/dev/null 2>&1; then
        if ! node -e "const fs = require('fs'); JSON.parse(fs.readFileSync(0, 'utf8'));" < "$manifest" 2>/dev/null; then
            echo "ERROR: Invalid JSON syntax in $manifest" >&2
            return 1
        fi
    elif command -v python3 >/dev/null 2>&1; then
        if ! python3 -c "import json,sys; json.load(sys.stdin)" < "$manifest" 2>/dev/null; then
            echo "ERROR: Invalid JSON syntax in $manifest" >&2
            return 1
        fi
    fi

    awk '
        BEGIN {
            schema_ok = 0
            in_files = 0
            in_obj = 0
            err = 0
            src = ""; dst = ""; mod = ""; sha = ""; exe = ""; opt = ""
        }
        function reset_obj() {
            src = ""; dst = ""; mod = ""; sha = ""; exe = ""; opt = ""
        }
        {
            line = $0
            sub(/\r$/, "", line)
            if (line ~ /"schemaVersion"[[:space:]]*:[[:space:]]*1([[:space:]]*,|[[:space:]]*$)/) {
                schema_ok = 1
            } else if (line ~ /"schemaVersion"[[:space:]]*:/) {
                print "ERROR: Unsupported or invalid schemaVersion in manifest" > "/dev/stderr"
                err = 1
            }
            if (line ~ /"files"[[:space:]]*:[[:space:]]*\[/) {
                in_files = 1
                next
            }
            if (in_files && line ~ /^[[:space:]]*\][[:space:]]*,?[[:space:]]*$/) {
                if (in_obj) {
                    print "ERROR: Unclosed file object before end of files array" > "/dev/stderr"
                    err = 1
                }
                in_files = 0
                next
            }
            if (!in_files) next

            if (!in_obj && line ~ /^[[:space:]]*\{[[:space:]]*$/) {
                in_obj = 1
                reset_obj()
                next
            }
            if (in_obj && line ~ /^[[:space:]]*\}[[:space:]]*,?[[:space:]]*$/) {
                if (src == "" || dst == "" || mod == "" || sha == "" || (exe != "true" && exe != "false") || (opt != "true" && opt != "false")) {
                    print "ERROR: Incomplete or invalid manifest entry (dest=" dst ", source=" src ")" > "/dev/stderr"
                    err = 1
                } else if (length(sha) != 64 || sha !~ /^[0-9a-f]+$/) {
                    print "ERROR: Invalid sha256 format for " dst ": " sha > "/dev/stderr"
                    err = 1
                } else {
                    printf "%s\t%s\t%s\t%s\t%s\t%s\n", dst, src, mod, sha, exe, opt
                }
                in_obj = 0
                next
            }
            if (in_obj) {
                if (match(line, /"source"[[:space:]]*:[[:space:]]*"([^"]*)"/)) {
                    val = substr(line, RSTART, RLENGTH)
                    sub(/^"source"[[:space:]]*:[[:space:]]*"/, "", val)
                    sub(/"$/, "", val)
                    src = val
                } else if (match(line, /"destRelativeToHestia"[[:space:]]*:[[:space:]]*"([^"]*)"/)) {
                    val = substr(line, RSTART, RLENGTH)
                    sub(/^"destRelativeToHestia"[[:space:]]*:[[:space:]]*"/, "", val)
                    sub(/"$/, "", val)
                    dst = val
                } else if (match(line, /"module"[[:space:]]*:[[:space:]]*"([^"]*)"/)) {
                    val = substr(line, RSTART, RLENGTH)
                    sub(/^"module"[[:space:]]*:[[:space:]]*"/, "", val)
                    sub(/"$/, "", val)
                    mod = val
                } else if (match(line, /"sha256"[[:space:]]*:[[:space:]]*"([^"]*)"/)) {
                    val = substr(line, RSTART, RLENGTH)
                    sub(/^"sha256"[[:space:]]*:[[:space:]]*"/, "", val)
                    sub(/"$/, "", val)
                    sha = val
                } else if (match(line, /"executable"[[:space:]]*:[[:space:]]*(true|false)/)) {
                    val = substr(line, RSTART, RLENGTH)
                    sub(/^"executable"[[:space:]]*:[[:space:]]*/, "", val)
                    exe = val
                } else if (match(line, /"optional"[[:space:]]*:[[:space:]]*(true|false)/)) {
                    val = substr(line, RSTART, RLENGTH)
                    sub(/^"optional"[[:space:]]*:[[:space:]]*/, "", val)
                    opt = val
                }
            }
        }
        END {
            if (!schema_ok) {
                print "ERROR: Missing schemaVersion: 1 in manifest" > "/dev/stderr"
                err = 1
            }
            if (in_files || in_obj) {
                print "ERROR: Unterminated files array or entry in manifest" > "/dev/stderr"
                err = 1
            }
            if (err) exit 1
        }
    ' "$manifest"
}

check_manifest() {
    local live_file="$1"

    if [ ! -f "$MANIFEST_PATH" ]; then
        echo "ERROR: Manifest file not found: $MANIFEST_PATH" >&2
        return 1
    fi

    local parsed_file
    parsed_file="$(mktemp)"
    TMP_CLEANUP_FILES+=("$parsed_file")
    trap 'rm -f "${parsed_file:-}"; trap - RETURN' RETURN
    if ! parse_manifest_entries "$MANIFEST_PATH" > "$parsed_file"; then
        return 1
    fi

    declare -A live_src live_mod live_sha live_exe live_opt
    declare -A man_seen
    local dest src mod sha exe opt
    local errors=0
    local checked=0

    while IFS=$'\t' read -r dest src mod sha exe opt; do
        live_src["$dest"]="$src"
        live_mod["$dest"]="$mod"
        live_sha["$dest"]="$sha"
        live_exe["$dest"]="$exe"
        live_opt["$dest"]="$opt"
    done < "$live_file"

    local prev_dest=""
    while IFS=$'\t' read -r dest src mod sha exe opt; do
        checked=$((checked + 1))
        if [ -n "${man_seen[$dest]:-}" ]; then
            echo "MISMATCH: Duplicate destRelativeToHestia in manifest: $dest" >&2
            errors=$((errors + 1))
            continue
        fi
        man_seen["$dest"]=1

        if [ -n "$prev_dest" ] && [[ "$prev_dest" > "$dest" ]]; then
            echo "MISMATCH: Manifest entries are not sorted by destRelativeToHestia ($prev_dest before $dest)" >&2
            errors=$((errors + 1))
        fi
        prev_dest="$dest"

        if [ -z "${live_sha[$dest]:-}" ]; then
            if [ ! -f "$REPO_ROOT/$src" ]; then
                echo "MISSING: $src (dest=$dest) does not exist on disk" >&2
            else
                echo "EXTRA_IN_MANIFEST: $dest ($src) is not in toolkit install inventory" >&2
            fi
            errors=$((errors + 1))
            continue
        fi

        if [ "${live_src[$dest]}" != "$src" ]; then
            echo "SOURCE_MISMATCH: $dest expected source=${live_src[$dest]} got=$src" >&2
            errors=$((errors + 1))
        fi
        if [ "${live_mod[$dest]}" != "$mod" ]; then
            echo "MODULE_MISMATCH: $dest expected module=${live_mod[$dest]} got=$mod" >&2
            errors=$((errors + 1))
        fi
        if [ "${live_exe[$dest]}" != "$exe" ]; then
            echo "EXECUTABLE_MISMATCH: $dest expected executable=${live_exe[$dest]} got=$exe" >&2
            errors=$((errors + 1))
        fi
        if [ "${live_opt[$dest]}" != "$opt" ]; then
            echo "OPTIONAL_MISMATCH: $dest expected optional=${live_opt[$dest]} got=$opt" >&2
            errors=$((errors + 1))
        fi
        if [ "${live_sha[$dest]}" != "$sha" ]; then
            echo "SHA256_MISMATCH: $src ($dest) manifest=$sha live=${live_sha[$dest]}" >&2
            errors=$((errors + 1))
        fi
    done < "$parsed_file"

    while IFS=$'\t' read -r dest src mod sha exe opt; do
        if [ -z "${man_seen[$dest]:-}" ]; then
            echo "EXTRA: $src ($dest) exists in repo but is missing from manifest" >&2
            errors=$((errors + 1))
        fi
    done < "$live_file"

    if [ "$errors" -gt 0 ]; then
        echo "Manifest check FAILED ($errors error(s))" >&2
        return 1
    fi

    echo "Manifest check PASSED ($checked files verified)"
    return 0
}

cleanup_tmp_files() {
    local f
    for f in "${TMP_CLEANUP_FILES[@]:-}"; do
        [ -n "$f" ] && rm -f -- "$f"
    done
}

main() {
    local live_file
    live_file="$(mktemp)"
    TMP_CLEANUP_FILES+=("$live_file")
    trap cleanup_tmp_files EXIT

    collect_live_inventory > "$live_file"

    if [ "$CHECK_MODE" = true ]; then
        check_manifest "$live_file"
    else
        write_manifest "$live_file"
    fi
}

main
