#!/bin/bash
# Installer for Security Audit module

set -euo pipefail

if [ "$EUID" -ne 0 ]; then
    echo "ERROR: Please run as root (or use sudo)" >&2
    exit 1
fi

export HESTIA="${HESTIA:-/usr/local/hestia}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HESTIA_BIN="$HESTIA/bin"
BAK_DIR="/var/backups/hestiacp-useful-tools"

echo "--- Installing v-security-audit ---"

target_bin="$HESTIA_BIN/v-security-audit"
target_lib="$HESTIA_BIN/v-security-audit.d"
if [ -f "$target_bin" ] && ! cmp -s "$SCRIPT_DIR/v-security-audit" "$target_bin"; then
    install -d -m 0700 "$BAK_DIR"
    cp "$target_bin" "$BAK_DIR/v-security-audit.bak.$(date +%Y%m%d-%H%M%S)"
    ls -1t "$BAK_DIR"/v-security-audit.bak.* 2>/dev/null | tail -n +4 | xargs -r rm -f -- 2>/dev/null || true
fi
rm -f "$target_bin"
install -o root -g root -m 0755 "$SCRIPT_DIR/v-security-audit" "$target_bin"
echo "  -> [OK] Installed script: $target_bin"

# Library modules — stage new tree, swap old aside cleanly, restore on mv failure
tmp_lib="${target_lib}.tmp.$$"
old_lib="${target_lib}.old.$$"
rm -rf "$tmp_lib" "$old_lib"
mkdir -p "$tmp_lib"
cp -r --no-preserve=ownership "$SCRIPT_DIR/lib/." "$tmp_lib/"
chown -R root:root "$tmp_lib"
chmod -R u=rwX,go=rX "$tmp_lib"
if [ -e "$target_lib" ] || [ -L "$target_lib" ]; then
    mv "$target_lib" "$old_lib"
fi
if mv "$tmp_lib" "$target_lib"; then
    rm -rf "$old_lib"
else
    if [ -e "$old_lib" ] && [ ! -e "$target_lib" ]; then
        mv "$old_lib" "$target_lib" || true
    fi
    rm -rf "$tmp_lib"
    echo "ERROR: Failed to swap security audit library into $target_lib" >&2
    exit 1
fi
echo "  -> [OK] Installed library: $target_lib"
