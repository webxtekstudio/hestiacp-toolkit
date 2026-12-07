#!/bin/bash
# Installer for Github Mirror module

set -euo pipefail

if [ "$EUID" -ne 0 ]; then
    echo "ERROR: Please run as root (or use sudo)" >&2
    exit 1
fi

export HESTIA="${HESTIA:-/usr/local/hestia}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HESTIA_BIN="$HESTIA/bin"
BAK_DIR="/var/backups/hestiacp-useful-tools"
INSTALL_UI=true

for arg in "$@"; do
    case "$arg" in
        --disable-ui) INSTALL_UI=false ;;
        *) echo "ERROR: Unknown option: $arg" >&2; exit 2 ;;
    esac
done

echo "--- Installing v-github-mirror & control plane ---"

_install_bin_with_bak() {
    local src="$1"
    local dst="$2"
    local base
    base=$(basename "$dst")
    if [ -f "$dst" ] && ! cmp -s "$src" "$dst"; then
        install -d -m 0700 "$BAK_DIR"
        cp "$dst" "$BAK_DIR/${base}.bak.$(date +%Y%m%d-%H%M%S)"
        ls -1t "$BAK_DIR/${base}.bak."* 2>/dev/null | tail -n +4 | xargs -r rm -f -- 2>/dev/null || true
    fi
    rm -f "$dst"
    install -o root -g root -m 0755 "$src" "$dst"
    echo "  -> [OK] Installed script: $dst"
}

_install_bin_with_bak "$SCRIPT_DIR/v-github-mirror" "$HESTIA_BIN/v-github-mirror"
_install_bin_with_bak "$SCRIPT_DIR/v-github-mirror-ctl" "$HESTIA_BIN/v-github-mirror-ctl"

if [ -f "$SCRIPT_DIR/lib/vault.py" ]; then
    install -d -o root -g root -m 0700 "$HESTIA_BIN/v-github-mirror.d"
    install -o root -g root -m 0600 "$SCRIPT_DIR/lib/vault.py" "$HESTIA_BIN/v-github-mirror.d/vault.py"
    echo "  -> [OK] Installed encrypted vault library: $HESTIA_BIN/v-github-mirror.d/vault.py"
fi

install -d -o root -g root -m 0700 /etc/hestiacp-github-mirror.d
install -d -o root -g root -m 0700 /etc/hestiacp-github-mirror.d/users
install -d -o root -g root -m 0700 /etc/hestiacp-github-mirror.d/vault
install -d -o root -g root -m 0711 /var/lib/hestiacp-github-mirror
install -d -o root -g root -m 0700 /var/lib/hestiacp-github-mirror/cache

if [ "$INSTALL_UI" = true ]; then
    if [ -d "$HESTIA/web" ]; then
        install -d -o root -g root -m 0755 "$HESTIA/web/js/custom_scripts"
        install -d -o root -g root -m 0755 "$HESTIA/web/list/backup/github"
        install -d -o root -g root -m 0755 "$HESTIA/web/templates/pages"
        install -o root -g root -m 0644 "$SCRIPT_DIR/web/custom_scripts/github-mirror-ui.php" "$HESTIA/web/js/custom_scripts/github-mirror-ui.php"
        install -o root -g root -m 0644 "$SCRIPT_DIR/web/list_backup_github/index.php" "$HESTIA/web/list/backup/github/index.php"
        install -o root -g root -m 0644 "$SCRIPT_DIR/web/templates/list_backup_github.php" "$HESTIA/web/templates/pages/list_backup_github.php"
        echo "  -> [OK] Installed Backups -> GitHub Mirrors Web UI (/list/backup/github/)"
    fi
else
    rm -f "$HESTIA/web/js/custom_scripts/github-mirror-ui.php" \
          "$HESTIA/web/list/backup/github/index.php" \
          "$HESTIA/web/templates/pages/list_backup_github.php" 2>/dev/null || true
    echo "  -> [INFO] Web UI disabled (--disable-ui)"
fi

if [ ! -f "/etc/hestiacp-github-mirror.conf" ]; then
    install -o root -g root -m 0600 "$SCRIPT_DIR/github-mirror.conf.sample" "/etc/hestiacp-github-mirror.conf"
    echo "  -> [OK] Installed config: /etc/hestiacp-github-mirror.conf"
else
    chown root:root "/etc/hestiacp-github-mirror.conf"
    chmod 600 "/etc/hestiacp-github-mirror.conf"
    echo "  -> [INFO] Config exists (permissions verified 0600): /etc/hestiacp-github-mirror.conf"
fi

if [ ! -f "/etc/hestiacp-github-mirror.settings" ]; then
    install -o root -g root -m 0600 "$SCRIPT_DIR/github-mirror.settings.sample" "/etc/hestiacp-github-mirror.settings"
    echo "  -> [OK] Installed settings: /etc/hestiacp-github-mirror.settings"
else
    chown root:root "/etc/hestiacp-github-mirror.settings"
    chmod 600 "/etc/hestiacp-github-mirror.settings"
    echo "  -> [INFO] Settings exist (permissions verified 0600): /etc/hestiacp-github-mirror.settings"
fi

# Ensure GitHub's official Ed25519 host key is pinned in /root/.ssh/known_hosts
# so non-interactive root cron staging never fails with "Host key verification failed".
GITHUB_ED25519_HOSTKEY="github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
install -d -m 0700 -o root -g root /root/.ssh
touch /root/.ssh/known_hosts
chown root:root /root/.ssh/known_hosts
chmod 0600 /root/.ssh/known_hosts
if ! grep -qxF "$GITHUB_ED25519_HOSTKEY" /root/.ssh/known_hosts 2>/dev/null; then
    printf '%s\n' "$GITHUB_ED25519_HOSTKEY" >> /root/.ssh/known_hosts
    echo "  -> [OK] Pinned GitHub official Ed25519 host key in /root/.ssh/known_hosts"
else
    echo "  -> [INFO] GitHub official Ed25519 host key already pinned in /root/.ssh/known_hosts"
fi

