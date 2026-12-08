#!/usr/bin/env python3
"""Root-owned encrypted credential vault for HestiaCP GitHub Mirror.

Stores Admin and per-user GitHub Personal Access Tokens (and optional Admin
SSH deploy keys) encrypted at rest using AES-256-CBC (PBKDF2) + HMAC-SHA256
(Encrypt-then-MAC) via OpenSSL with keys passed strictly over pipe file
descriptors (never argv, environment variables, or temporary plaintext files).
"""

from __future__ import annotations

import base64
import datetime
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import subprocess

DEFAULT_VAULT_DIR = "/etc/hestiacp-github-mirror.d/vault"
DEFAULT_MASTER_KEY_FILE = "/etc/hestiacp-github-mirror.d/.vault.key"
DEFAULT_LEGACY_ADMIN_TOKEN_FILE = "/etc/hestiacp-github-mirror.token"

_USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_PROFILE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_RESERVED_PROFILES = frozenset({"all"})
_ENVELOPE_VERSION = 1
_ENVELOPE_ALG = "aes-256-cbc-pbkdf2-hmac-sha256"
_PROTECTED_SYSTEM_DIRS = frozenset({
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/home",
    "/lib",
    "/lib64",
    "/opt",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/srv",
    "/sys",
    "/tmp",
    "/usr",
    "/usr/local",
    "/var",
    "/var/lib",
    "/var/log",
})


class VaultError(Exception):
    """Raised when vault integrity, permission, or crypto checks fail."""


def _is_test_mode() -> bool:
    return os.environ.get("HESTIA_MIRROR_CTL_TEST_MODE", "") == "1"


def _check_safe_path_no_symlink(path: str) -> None:
    if os.path.islink(path):
        raise VaultError(f"Refusing symlink path: {path}")


def normalize_profile(profile: str | None) -> str:
    """Validate and normalize a named GitHub connection profile ID."""
    if profile is None:
        return "default"
    if not isinstance(profile, str):
        raise VaultError("Invalid GitHub connection profile type")
    raw = profile.strip().lower()
    if not raw or raw == "default":
        return "default"
    if raw in _RESERVED_PROFILES or not _PROFILE_RE.match(raw):
        raise VaultError(f"Invalid GitHub connection profile '{profile}'")
    return raw


def _validate_slot(scope: str, user: str | None = None, profile: str = "default") -> str:
    prof = normalize_profile(profile)
    if scope == "admin":
        return "admin" if prof == "default" else f"admin@{prof}"
    if scope == "user":
        if not user or not _USER_RE.match(user) or ".." in user:
            raise VaultError("Invalid username for user vault slot")
        base = f"user-{user}"
        return base if prof == "default" else f"{base}@{prof}"
    raise VaultError(f"Invalid vault scope: {scope}")


def _ensure_secure_dir(dir_path: str) -> None:
    norm = os.path.normpath(dir_path)
    if norm in _PROTECTED_SYSTEM_DIRS:
        raise VaultError(f"Refusing to modify permissions on system directory: {norm}")
    _check_safe_path_no_symlink(norm)
    parent = os.path.dirname(norm)
    if parent and parent != norm:
        _check_safe_path_no_symlink(parent)
        if not os.path.exists(parent):
            os.makedirs(parent, exist_ok=True)
    os.makedirs(norm, mode=0o700, exist_ok=True)
    _check_safe_path_no_symlink(norm)
    st = os.lstat(norm)
    if not stat.S_ISDIR(st.st_mode):
        raise VaultError(f"Vault path is not a directory: {norm}")
    if os.geteuid() == 0 and st.st_uid != 0:
        os.chown(norm, 0, 0)
    os.chmod(norm, 0o700)


def _check_file_ownership_and_mode(path: str, allowed_modes: tuple[int, ...] = (0o400, 0o600)) -> None:
    _check_safe_path_no_symlink(path)
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise VaultError(f"Vault file is not a regular file: {path}")
    if os.geteuid() == 0 and st.st_uid != 0:
        raise VaultError(f"Vault file must be owned by root: {path}")
    mode = stat.S_IMODE(st.st_mode)
    if mode not in allowed_modes:
        raise VaultError(f"Unsafe permissions ({oct(mode)}) on vault file: {path}")


def _read_master_key_checked(master_key_file: str) -> bytes:
    _check_file_ownership_and_mode(master_key_file, (0o400, 0o600))
    with open(master_key_file, "rb") as fh:
        raw = fh.read().strip()
    try:
        key = base64.b64decode(raw, validate=True)
    except Exception as exc:
        raise VaultError(f"Corrupt vault master key format: {exc}") from exc
    if len(key) < 32:
        raise VaultError("Vault master key length is insufficient (< 32 bytes)")
    return key


def ensure_master_key(
    master_key_file: str = DEFAULT_MASTER_KEY_FILE,
    vault_dir: str = DEFAULT_VAULT_DIR,
) -> bytes:
    """Return the 32-byte vault master key, creating it atomically under a lock if absent."""
    _check_safe_path_no_symlink(master_key_file)
    key_parent = os.path.dirname(master_key_file)
    if key_parent:
        _ensure_secure_dir(key_parent)
    _ensure_secure_dir(vault_dir)

    if os.path.exists(master_key_file):
        return _read_master_key_checked(master_key_file)

    lock_dir = key_parent or vault_dir or "."
    lock_path = os.path.join(lock_dir, ".master_key.lock")
    _check_safe_path_no_symlink(lock_path)
    with open(lock_path, "a+", encoding="utf-8") as lfh:
        fcntl.flock(lfh.fileno(), fcntl.LOCK_EX)
        if os.path.exists(master_key_file):
            return _read_master_key_checked(master_key_file)

        key = secrets.token_bytes(32)
        encoded = base64.b64encode(key) + b"\n"
        tmp_name = f".{os.path.basename(master_key_file)}.tmp.{os.getpid()}.{secrets.token_hex(4)}"
        tmp_path = os.path.join(lock_dir, tmp_name)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(tmp_path, flags, 0o600)
        try:
            os.write(fd, encoded)
            os.fsync(fd)
            if os.geteuid() == 0:
                os.fchown(fd, 0, 0)
            os.fchmod(fd, 0o400)
        except BaseException:
            os.close(fd)
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
        os.close(fd)

        try:
            os.link(tmp_path, master_key_file)
        except FileExistsError:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            return _read_master_key_checked(master_key_file)
        except OSError:
            if os.path.exists(master_key_file):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                return _read_master_key_checked(master_key_file)
            os.replace(tmp_path, master_key_file)
        else:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        return key


def _read_existing_master_key(master_key_file: str = DEFAULT_MASTER_KEY_FILE) -> bytes | None:
    if not os.path.exists(master_key_file):
        return None
    return _read_master_key_checked(master_key_file)


def _derive_slot_keys(master_key: bytes, slot_name: str) -> tuple[str, bytes]:
    enc_secret = hmac.new(master_key, f"enc|{slot_name}".encode("utf-8"), hashlib.sha256).hexdigest()
    mac_key = hmac.new(master_key, f"mac|{slot_name}".encode("utf-8"), hashlib.sha256).digest()
    return enc_secret, mac_key


def _run_openssl(args: list[str], stdin_bytes: bytes, pass_secret: str) -> bytes:
    r_fd, w_fd = os.pipe()
    try:
        os.write(w_fd, (pass_secret + "\n").encode("utf-8"))
        os.close(w_fd)
        w_fd = -1
        proc = subprocess.run(
            ["openssl", *args, "-pass", f"fd:{r_fd}"],
            input=stdin_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            pass_fds=(r_fd,),
            check=False,
        )
    finally:
        if w_fd != -1:
            os.close(w_fd)
        os.close(r_fd)
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise VaultError(f"OpenSSL operation failed: {err or proc.returncode}")
    return proc.stdout


def _encrypt_payload(master_key: bytes, slot_name: str, payload: dict) -> dict:
    enc_secret, mac_key = _derive_slot_keys(master_key, slot_name)
    plaintext = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ct_raw = _run_openssl(
        ["enc", "-aes-256-cbc", "-pbkdf2", "-iter", "100000", "-salt", "-A", "-base64"],
        plaintext,
        enc_secret,
    )
    ct_b64 = ct_raw.decode("ascii").strip()
    mac_hex = hmac.new(
        mac_key,
        f"v{_ENVELOPE_VERSION}|{slot_name}|{ct_b64}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return {
        "v": _ENVELOPE_VERSION,
        "alg": _ENVELOPE_ALG,
        "slot": slot_name,
        "ct": ct_b64,
        "mac": mac_hex,
    }


def _decrypt_envelope(master_key: bytes, slot_name: str, envelope: dict) -> dict:
    if not isinstance(envelope, dict) or envelope.get("v") != _ENVELOPE_VERSION:
        raise VaultError("Unsupported vault envelope version")
    if envelope.get("slot") != slot_name:
        raise VaultError("Vault slot mismatch")
    ct_b64 = envelope.get("ct")
    got_mac = envelope.get("mac")
    if not isinstance(ct_b64, str) or not isinstance(got_mac, str) or not ct_b64:
        raise VaultError("Malformed vault envelope")

    enc_secret, mac_key = _derive_slot_keys(master_key, slot_name)
    expected_mac = hmac.new(
        mac_key,
        f"v{_ENVELOPE_VERSION}|{slot_name}|{ct_b64}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected_mac, got_mac):
        raise VaultError("Vault integrity check failed (HMAC mismatch)")

    plaintext = _run_openssl(
        ["enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", "100000", "-A", "-base64"],
        (ct_b64 + "\n").encode("ascii"),
        enc_secret,
    )
    try:
        data = json.loads(plaintext.decode("utf-8"))
    except Exception as exc:
        raise VaultError(f"Decrypted vault payload is invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise VaultError("Decrypted vault payload must be an object")
    return data


def _slot_path(slot_name: str, vault_dir: str = DEFAULT_VAULT_DIR) -> str:
    return os.path.join(vault_dir, f"{slot_name}.enc")


def _atomic_write_json_0400(path: str, data: dict) -> None:
    parent = os.path.dirname(path)
    tmp_path = os.path.join(parent, f".{os.path.basename(path)}.tmp.{os.getpid()}.{secrets.token_hex(4)}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    encoded = (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8")
    fd = os.open(tmp_path, flags, 0o400)
    try:
        os.write(fd, encoded)
        if os.geteuid() == 0:
            os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o400)
    finally:
        os.close(fd)
    try:
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _read_legacy_admin_token(legacy_token_file: str = DEFAULT_LEGACY_ADMIN_TOKEN_FILE) -> str:
    if not legacy_token_file or not os.path.exists(legacy_token_file):
        return ""
    _check_file_ownership_and_mode(legacy_token_file, (0o400, 0o600))
    with open(legacy_token_file, "r", encoding="utf-8", errors="replace") as fh:
        first_line = fh.readline()
    return first_line.strip()


def read_slot(
    scope: str,
    user: str | None = None,
    *,
    profile: str = "default",
    vault_dir: str = DEFAULT_VAULT_DIR,
    master_key_file: str = DEFAULT_MASTER_KEY_FILE,
    legacy_token_file: str = DEFAULT_LEGACY_ADMIN_TOKEN_FILE,
) -> dict:
    """Decrypt and return the slot dictionary for admin or user scope.

    Admin default profile transparently falls back to legacy_token_file when
    admin.enc does not exist yet. Named profiles and user scopes never fall back
    to admin or legacy credentials.
    """
    prof = normalize_profile(profile)
    slot_name = _validate_slot(scope, user, prof)
    enc_path = _slot_path(slot_name, vault_dir)

    if os.path.exists(enc_path):
        _check_file_ownership_and_mode(enc_path, (0o400, 0o600))
        master_key = _read_existing_master_key(master_key_file)
        if master_key is None:
            raise VaultError("Encrypted vault slot exists but master key is missing")
        with open(enc_path, "r", encoding="utf-8") as fh:
            envelope = json.load(fh)
        payload = _decrypt_envelope(master_key, slot_name, envelope)
        payload["_encrypted"] = True
        payload["_legacy_plaintext"] = False
        return payload

    if scope == "admin" and prof == "default":
        legacy_pat = _read_legacy_admin_token(legacy_token_file)
        if legacy_pat:
            return {
                "pat": legacy_pat,
                "ssh_key": "",
                "label": "Legacy plaintext token",
                "updated_at": "",
                "expires_at": "",
                "github_login": "",
                "_encrypted": False,
                "_legacy_plaintext": True,
            }

    return {
        "pat": "",
        "ssh_key": "",
        "label": "",
        "updated_at": "",
        "expires_at": "",
        "github_login": "",
        "_encrypted": False,
        "_legacy_plaintext": False,
    }


def write_slot(
    scope: str,
    user: str | None = None,
    *,
    profile: str = "default",
    pat: str | None = None,
    ssh_key: str | None = None,
    label: str | None = None,
    expires_at: str | None = None,
    github_login: str | None = None,
    vault_dir: str = DEFAULT_VAULT_DIR,
    master_key_file: str = DEFAULT_MASTER_KEY_FILE,
    legacy_token_file: str = DEFAULT_LEGACY_ADMIN_TOKEN_FILE,
) -> dict:
    """Create or update an encrypted vault slot and return safe status metadata."""
    prof = normalize_profile(profile)
    slot_name = _validate_slot(scope, user, prof)
    if scope == "user" and ssh_key is not None and ssh_key != "":
        raise VaultError("SSH deploy keys are supported for admin scope only")

    existing = read_slot(
        scope,
        user,
        profile=prof,
        vault_dir=vault_dir,
        master_key_file=master_key_file,
        legacy_token_file=legacy_token_file if prof == "default" else "",
    )

    payload = {
        "pat": existing.get("pat", "") if pat is None else pat.strip(),
        "ssh_key": existing.get("ssh_key", "") if ssh_key is None else (ssh_key.rstrip() + "\n" if ssh_key.strip() else ""),
        "label": existing.get("label", "") if label is None else label.strip()[:120],
        "updated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": existing.get("expires_at", "") if expires_at is None else expires_at.strip()[:64],
        "github_login": existing.get("github_login", "") if github_login is None else github_login.strip()[:64],
    }

    if not payload["pat"] and not payload["ssh_key"]:
        clear_slot(scope, user, profile=prof, field="all", vault_dir=vault_dir, legacy_token_file=legacy_token_file)
        return slot_status(
            scope,
            user,
            profile=prof,
            vault_dir=vault_dir,
            master_key_file=master_key_file,
            legacy_token_file=legacy_token_file if prof == "default" else "",
        )

    master_key = ensure_master_key(master_key_file=master_key_file, vault_dir=vault_dir)
    envelope = _encrypt_payload(master_key, slot_name, payload)
    _atomic_write_json_0400(_slot_path(slot_name, vault_dir), envelope)

    if scope == "admin" and prof == "default" and legacy_token_file and os.path.exists(legacy_token_file):
        verified = read_slot(
            "admin",
            profile="default",
            vault_dir=vault_dir,
            master_key_file=master_key_file,
            legacy_token_file="",
        )
        if verified.get("pat") != payload["pat"] or verified.get("ssh_key") != payload["ssh_key"]:
            raise VaultError("Post-write vault decryption verification failed")
        _check_safe_path_no_symlink(legacy_token_file)
        os.unlink(legacy_token_file)

    return slot_status(
        scope,
        user,
        profile=prof,
        vault_dir=vault_dir,
        master_key_file=master_key_file,
        legacy_token_file=legacy_token_file if prof == "default" else "",
    )


def update_slot_metadata(
    scope: str,
    user: str | None = None,
    *,
    profile: str = "default",
    expires_at: str | None = None,
    github_login: str | None = None,
    vault_dir: str = DEFAULT_VAULT_DIR,
    master_key_file: str = DEFAULT_MASTER_KEY_FILE,
    legacy_token_file: str = DEFAULT_LEGACY_ADMIN_TOKEN_FILE,
) -> None:
    """Update non-secret metadata on an already-encrypted slot."""
    prof = normalize_profile(profile)
    slot_name = _validate_slot(scope, user, prof)
    enc_path = _slot_path(slot_name, vault_dir)
    if not os.path.exists(enc_path):
        return
    write_slot(
        scope,
        user,
        profile=prof,
        expires_at=expires_at,
        github_login=github_login,
        vault_dir=vault_dir,
        master_key_file=master_key_file,
        legacy_token_file=legacy_token_file if prof == "default" else "",
    )


def clear_slot(
    scope: str,
    user: str | None = None,
    *,
    profile: str = "default",
    field: str = "all",
    vault_dir: str = DEFAULT_VAULT_DIR,
    master_key_file: str = DEFAULT_MASTER_KEY_FILE,
    legacy_token_file: str = DEFAULT_LEGACY_ADMIN_TOKEN_FILE,
) -> dict:
    """Clear PAT, SSH key, or the entire encrypted vault slot."""
    prof = normalize_profile(profile)
    slot_name = _validate_slot(scope, user, prof)
    enc_path = _slot_path(slot_name, vault_dir)

    if field not in ("all", "pat", "ssh_key"):
        raise VaultError(f"Unsupported clear field: {field}")

    is_admin_default = (scope == "admin" and prof == "default")
    if field == "all":
        if os.path.exists(enc_path):
            _check_safe_path_no_symlink(enc_path)
            os.unlink(enc_path)
        if is_admin_default and legacy_token_file and os.path.exists(legacy_token_file):
            _check_safe_path_no_symlink(legacy_token_file)
            os.unlink(legacy_token_file)
    elif field == "pat":
        if os.path.exists(enc_path):
            write_slot(
                scope,
                user,
                profile=prof,
                pat="",
                expires_at="",
                github_login="",
                vault_dir=vault_dir,
                master_key_file=master_key_file,
                legacy_token_file=legacy_token_file if is_admin_default else "",
            )
        if is_admin_default and legacy_token_file and os.path.exists(legacy_token_file):
            _check_safe_path_no_symlink(legacy_token_file)
            os.unlink(legacy_token_file)
    elif field == "ssh_key":
        if os.path.exists(enc_path):
            write_slot(
                scope,
                user,
                profile=prof,
                ssh_key="",
                vault_dir=vault_dir,
                master_key_file=master_key_file,
                legacy_token_file=legacy_token_file if is_admin_default else "",
            )

    return slot_status(
        scope,
        user,
        profile=prof,
        vault_dir=vault_dir,
        master_key_file=master_key_file,
        legacy_token_file=legacy_token_file if is_admin_default else "",
    )


def slot_status(
    scope: str,
    user: str | None = None,
    *,
    profile: str = "default",
    vault_dir: str = DEFAULT_VAULT_DIR,
    master_key_file: str = DEFAULT_MASTER_KEY_FILE,
    legacy_token_file: str = DEFAULT_LEGACY_ADMIN_TOKEN_FILE,
) -> dict:
    """Return safe, non-secret status metadata for a vault slot."""
    prof = normalize_profile(profile)
    try:
        data = read_slot(
            scope,
            user,
            profile=prof,
            vault_dir=vault_dir,
            master_key_file=master_key_file,
            legacy_token_file=legacy_token_file if prof == "default" else "",
        )
    except VaultError as exc:
        return {
            "profile": prof,
            "configured": False,
            "encrypted": False,
            "legacy_plaintext": False,
            "has_pat": False,
            "has_ssh_key": False,
            "label": "",
            "updated_at": "",
            "expires_at": "",
            "github_login": "",
            "error": str(exc),
        }

    has_pat = bool(data.get("pat"))
    has_ssh = bool(data.get("ssh_key"))
    return {
        "profile": prof,
        "configured": has_pat or has_ssh,
        "encrypted": bool(data.get("_encrypted")),
        "legacy_plaintext": bool(data.get("_legacy_plaintext")),
        "has_pat": has_pat,
        "has_ssh_key": has_ssh,
        "label": data.get("label", ""),
        "updated_at": data.get("updated_at", ""),
        "expires_at": data.get("expires_at", ""),
        "github_login": data.get("github_login", ""),
        "error": "",
    }


def list_profiles(
    scope: str,
    user: str | None = None,
    *,
    vault_dir: str = DEFAULT_VAULT_DIR,
    master_key_file: str = DEFAULT_MASTER_KEY_FILE,
    legacy_token_file: str = DEFAULT_LEGACY_ADMIN_TOKEN_FILE,
) -> list[dict]:
    """List all configured encrypted/legacy connection profiles for admin or a user."""
    base_slot = _validate_slot(scope, user, "default")
    has_default = os.path.exists(_slot_path(base_slot, vault_dir)) or (
        scope == "admin" and bool(legacy_token_file) and os.path.exists(legacy_token_file)
    )
    named: set[str] = set()
    if os.path.isdir(vault_dir) and not os.path.islink(vault_dir):
        prefix = f"{base_slot}@"
        for fname in os.listdir(vault_dir):
            if not fname.startswith(prefix) or not fname.endswith(".enc"):
                continue
            raw_p = fname[len(prefix) : -4]
            try:
                norm_p = normalize_profile(raw_p)
            except VaultError:
                continue
            if norm_p != "default":
                named.add(norm_p)

    ordered = (["default"] if has_default else []) + sorted(named)
    out: list[dict] = []
    for p in ordered:
        st = slot_status(
            scope,
            user,
            profile=p,
            vault_dir=vault_dir,
            master_key_file=master_key_file,
            legacy_token_file=legacy_token_file if (scope == "admin" and p == "default") else "",
        )
        if st["configured"] or st["legacy_plaintext"] or st["error"]:
            out.append(st)
    return out


def migrate_legacy_admin_token(
    *,
    vault_dir: str = DEFAULT_VAULT_DIR,
    master_key_file: str = DEFAULT_MASTER_KEY_FILE,
    legacy_token_file: str = DEFAULT_LEGACY_ADMIN_TOKEN_FILE,
) -> dict:
    """Encrypt legacy plaintext admin token into admin.enc and remove plaintext file."""
    if not legacy_token_file or not os.path.exists(legacy_token_file):
        return {
            "migrated": False,
            "message": "No legacy plaintext admin token file found",
            "status": slot_status(
                "admin",
                vault_dir=vault_dir,
                master_key_file=master_key_file,
                legacy_token_file=legacy_token_file,
            ),
        }

    legacy_pat = _read_legacy_admin_token(legacy_token_file)
    if not legacy_pat:
        raise VaultError(f"Legacy token file is empty: {legacy_token_file}")

    write_slot(
        "admin",
        pat=legacy_pat,
        label="Migrated Admin PAT",
        vault_dir=vault_dir,
        master_key_file=master_key_file,
        legacy_token_file=legacy_token_file,
    )

    verified = read_slot(
        "admin",
        vault_dir=vault_dir,
        master_key_file=master_key_file,
        legacy_token_file="",
    )
    if verified.get("pat") != legacy_pat:
        raise VaultError("Post-migration vault decryption verification failed")

    if os.path.exists(legacy_token_file):
        _check_safe_path_no_symlink(legacy_token_file)
        os.unlink(legacy_token_file)

    return {
        "migrated": True,
        "message": "Legacy plaintext admin token encrypted into vault and removed",
        "status": slot_status(
            "admin",
            vault_dir=vault_dir,
            master_key_file=master_key_file,
            legacy_token_file=legacy_token_file,
        ),
    }
