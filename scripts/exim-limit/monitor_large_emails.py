#!/usr/bin/env python3
import fcntl
import html
import os
import re
import stat
import subprocess
import sys
import tempfile
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime

# --- Configuration ---
if os.geteuid() != 0:
    CONFIG_FILE = os.environ.get("EXIM_LIMIT_CONF", "/etc/hestiacp-exim-limit.conf")
    HESTIA_DIR = os.environ.get("HESTIA", "/usr/local/hestia").rstrip("/")
    LOG_FILE = os.environ.get("EXIM_MAINLOG", "/var/log/exim4/mainlog")
    STATE_FILE = os.environ.get("EXIM_MONITOR_STATE", "/root/.monitor_large_emails.state")
    EXIM_BIN = os.environ.get("EXIM_BIN", "/usr/sbin/exim4")
else:
    CONFIG_FILE = "/etc/hestiacp-exim-limit.conf"
    HESTIA_DIR = "/usr/local/hestia"
    LOG_FILE = "/var/log/exim4/mainlog"
    STATE_FILE = "/root/.monitor_large_emails.state"
    EXIM_BIN = "/usr/sbin/exim4"

THRESHOLD_SIZE_MB = 25
VERBOSE = False  # Set to True for debug output, False for silence (cron friendly)

# Regex to match the custom log line we added
LOG_PATTERN = re.compile(r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}).*Large message rejected: from (.*?) to (.*?) size (\d+)')


def sanitize_header_value(value):
    return re.sub(r'[\r\n]+', '', str(value or '')).strip()


def read_config_value(key):
    if not os.path.exists(CONFIG_FILE):
        return ""

    pattern = re.compile(rf'^\s*{re.escape(key)}=(.*)$')
    with open(CONFIG_FILE, "r", encoding="utf-8", errors="ignore", newline="\n") as f:
        for line in f:
            match = pattern.match(line.rstrip("\r\n"))
            if not match:
                continue
            raw = match.group(1).strip()
            m_dq = re.match(r'^"([^"]*)"(?:\s*#.*)?$', raw)
            m_sq = re.match(r"^'([^']*)'(?:\s*#.*)?$", raw)
            if m_dq:
                return m_dq.group(1).strip()
            if m_sq:
                return m_sq.group(1).strip()
            return re.sub(r'\s+#.*$', '', raw).strip().strip('"').strip("'")
    return ""


def read_hestia_conf_value(path, key):
    if not os.path.exists(path):
        return ""

    pattern = re.compile(rf'^{re.escape(key)}=(?:\'(.*)\'|"(.*)")$')
    with open(path, "r", encoding="utf-8", errors="ignore", newline="\n") as f:
        for line in f:
            match = pattern.match(line.strip())
            if match:
                return match.group(1) if match.group(1) is not None else (match.group(2) or "")
    return ""


def get_hostname():
    try:
        hostname = subprocess.check_output(["hostname", "-f"], text=True, stderr=subprocess.DEVNULL).strip()
        if hostname:
            return hostname
    except Exception:
        pass
    return os.uname().nodename


def get_admin_email():
    config_email = sanitize_header_value(read_config_value("ADMIN_EMAIL"))
    if config_email:
        return config_email

    hestia_conf = os.path.join(HESTIA_DIR, "conf", "hestia.conf")
    root_user = read_hestia_conf_value(hestia_conf, "ROOT_USER")
    users_dir = os.path.join(HESTIA_DIR, "data", "users")

    if root_user and re.match(r'^[A-Za-z0-9._-]+$', root_user):
        root_conf = os.path.join(users_dir, root_user, "user.conf")
        if read_hestia_conf_value(root_conf, "SUSPENDED") != "yes":
            contact = sanitize_header_value(read_hestia_conf_value(root_conf, "CONTACT"))
            if contact:
                return contact

    if os.path.isdir(users_dir):
        admin_confs = []
        for username in sorted(os.listdir(users_dir)):
            user_conf = os.path.join(users_dir, username, "user.conf")
            if read_hestia_conf_value(user_conf, "ROLE") == "admin":
                admin_confs.append(user_conf)
        for user_conf in admin_confs:
            if read_hestia_conf_value(user_conf, "SUSPENDED") != "yes":
                contact = sanitize_header_value(read_hestia_conf_value(user_conf, "CONTACT"))
                if contact:
                    return contact
        for user_conf in admin_confs:
            contact = sanitize_header_value(read_hestia_conf_value(user_conf, "CONTACT"))
            if contact:
                return contact

    return sanitize_header_value(read_hestia_conf_value(hestia_conf, "CONTACT"))


def get_threshold_mb():
    val = read_config_value("MAX_MESSAGE_SIZE_MB")
    try:
        n = int(val)
        return n if n >= 1 else 25
    except Exception:
        return 25


HOSTNAME = sanitize_header_value(get_hostname()) or "localhost"
ADMIN_EMAIL = get_admin_email()
SENDER_EMAIL = sanitize_header_value(read_config_value("SENDER_EMAIL")) or f"exim-monitor@{HOSTNAME}"
THRESHOLD_SIZE_MB = get_threshold_mb()


def send_email(subject, html_body):
    recipient = sanitize_header_value(ADMIN_EMAIL)
    if not recipient or recipient.startswith("-"):
        if VERBOSE:
            print("No admin email configured; skipping alert email", file=sys.stderr)
        return False

    sender = sanitize_header_value(SENDER_EMAIL) or f"exim-monitor@{HOSTNAME}"
    clean_subject = sanitize_header_value(subject)

    msg = MIMEMultipart("alternative")
    msg["From"] = sender
    msg["To"] = recipient
    msg["Subject"] = clean_subject

    part_html = MIMEText(html_body, "html")
    msg.attach(part_html)

    try:
        # Use exim directly to bypass local SMTP restrictions/auth issues
        process = subprocess.Popen([EXIM_BIN, "-t"], stdin=subprocess.PIPE)
        process.communicate(input=msg.as_string().encode())
        if process.returncode == 0:
            if VERBOSE:
                print(f"Email sent to {recipient}")
            return True
        print(f"Error sending email (exit code {process.returncode})", file=sys.stderr)
        return False
    except Exception as e:
        print(f"Error sending email: {e}", file=sys.stderr)
        return False

def get_html_template(title, intro, rows):
    hostname = html.escape(str(HOSTNAME))
    return f"""
    <html>
    <body style="font-family: Arial, sans-serif; color: #333; line-height: 1.6;">
        <div style="max-width: 600px; margin: 0 auto; padding: 20px; border: 1px solid #eee; border-radius: 5px;">
            <h2 style="color: #d9534f; margin-top: 0;">{title}</h2>
            <p><strong>Server:</strong> {hostname}</p>
            <p>{intro}</p>
            
            <table style="border-collapse: collapse; width: 100%; margin-top: 20px;">
                <thead>
                    <tr style="background-color: #f8f9fa;">
                        <th style="padding: 10px; border-bottom: 2px solid #ddd; text-align: left;">Date/Time</th>
                        <th style="padding: 10px; border-bottom: 2px solid #ddd; text-align: left;">Sender</th>
                        <th style="padding: 10px; border-bottom: 2px solid #ddd; text-align: left;">Recipient</th>
                        <th style="padding: 10px; border-bottom: 2px solid #ddd; text-align: left;">Size</th>
                    </tr>
                </thead>
                <tbody>
                    {rows}
                </tbody>
            </table>
            
            <div style="margin-top: 20px; padding: 15px; background-color: #fff3cd; border: 1px solid #ffeeba; border-radius: 4px; color: #856404;">
                <strong>Recommended Action:</strong><br>
                Please contact the client and suggest using services like WeTransfer, Google Drive, or OneDrive for sharing large files.
            </div>
            
            <p style="margin-top: 20px; font-size: 0.8em; color: #999; text-align: center;">
                This email was automatically generated by the Exim monitoring system on {hostname}.
            </p>
        </div>
    </body>
    </html>
    """

def send_alert(alerts, is_test=False):
    if is_test:
        title = "⚠️ Test: Large Email Alert"
        intro = "This is a test email to validate the notification system. No action is required."
        subject = "[TEST] Large Email Block Alert"
    else:
        title = f"🚫 Blocked Emails (>{THRESHOLD_SIZE_MB}MB)"
        intro = "The system detected and blocked the following attempts to send oversized emails:"
        subject = f"[ALERT] {len(alerts)} Large Emails Blocked"

    html_rows = ""
    for alert in alerts:
        try:
            size_mb = f"{int(alert['size']) / 1024 / 1024:.2f} MB"
        except:
            size_mb = f"{html.escape(str(alert.get('size', '')))} bytes"

        date_val = html.escape(str(alert.get('date', '')))
        sender_val = html.escape(str(alert.get('sender', alert.get('user', ''))))
        recipient_val = html.escape(str(alert.get('recipient', alert.get('email', alert.get('path', '')))))

        html_rows += f"""
        <tr>
            <td style="padding: 8px; border-bottom: 1px solid #eee; font-size: 0.9em;">{date_val}</td>
            <td style="padding: 8px; border-bottom: 1px solid #eee; font-size: 0.9em;">{sender_val}</td>
            <td style="padding: 8px; border-bottom: 1px solid #eee; font-size: 0.9em;">{recipient_val}</td>
            <td style="padding: 8px; border-bottom: 1px solid #eee; font-size: 0.9em; color: #d9534f; font-weight: bold;">{size_mb}</td>
        </tr>
        """
    
    html_body = get_html_template(title, intro, html_rows)
    return send_email(subject, html_body)


def read_last_state():
    if not os.path.exists(STATE_FILE) or os.path.islink(STATE_FILE):
        return None, 0
    try:
        with open(STATE_FILE, "r", encoding="utf-8", errors="ignore") as f:
            raw = f.read().strip()
        if not raw:
            return None, 0
        if ":" in raw:
            ino_s, off_s = raw.split(":", 1)
            return int(ino_s), max(0, int(off_s))
        return None, max(0, int(raw))
    except Exception:
        return None, 0


def save_last_state(inode, pos):
    if os.path.islink(STATE_FILE):
        raise RuntimeError(f"Refusing symlink state file: {STATE_FILE}")
    state_dir = os.path.dirname(os.path.abspath(STATE_FILE)) or "."
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=state_dir, prefix=f".{os.path.basename(STATE_FILE)}.tmp.")
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, f"{int(inode)}:{int(pos)}\n".encode("ascii"))
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    os.close(fd)
    os.replace(tmp_path, STATE_FILE)


def parse_logs():
    state_dir = os.path.dirname(os.path.abspath(STATE_FILE)) or "."
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    lock_path = f"{STATE_FILE}.lock"
    if os.path.islink(lock_path):
        print(f"Refusing symlink state lock file: {lock_path}", file=sys.stderr)
        return

    with open(lock_path, "a+", encoding="utf-8") as lock_fh:
        os.chmod(lock_path, 0o600)
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)

        if not os.path.exists(LOG_FILE) or os.path.islink(LOG_FILE):
            return

        st = os.stat(LOG_FILE)
        if not stat.S_ISREG(st.st_mode):
            return

        saved_inode, saved_offset = read_last_state()
        last_pos = saved_offset
        # Log rotated or truncated? Reset offset to 0
        if (saved_inode is not None and saved_inode != st.st_ino) or st.st_size < last_pos:
            last_pos = 0

        alerts = []
        with open(LOG_FILE, "r", encoding="utf-8", errors="ignore") as f:
            actual_inode = os.fstat(f.fileno()).st_ino
            if (saved_inode is not None and saved_inode != actual_inode) or os.fstat(f.fileno()).st_size < last_pos:
                last_pos = 0
            f.seek(last_pos)
            content = f.read()

            for match in LOG_PATTERN.finditer(content):
                alerts.append({
                    "date": match.group(1),
                    "sender": match.group(2),
                    "recipient": match.group(3),
                    "size": match.group(4),
                })

            new_pos = f.tell()

        if alerts:
            if not send_alert(alerts):
                return

        save_last_state(actual_inode, new_pos)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--test":
        # Generate dummy data for testing
        dummy_alerts = [{
            "date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "sender": "test@client.com",
            "recipient": "destination@gmail.com",
            "size": "16777216"  # 16MB
        }]
        sys.exit(0 if send_alert(dummy_alerts, is_test=True) else 1)
    else:
        parse_logs()
