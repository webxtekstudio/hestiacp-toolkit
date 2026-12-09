# 🛠️ Exim Limit Monitor (`exim-limit`)

*Automatically blocks users from sending giant email attachments (like huge PDFs) which protects your server from being blacklisted by Google or Microsoft.*

---

## 🚀 1. How to Install (The Easy Way)
Instead of copying files manually, use the module installer to place the script, monitor helper, and default config (`0600 root:root`), and automatically activate the Exim ACL rules and monitor cron:
```bash
cd /root/hestiacp-useful-tools/scripts/exim-limit
bash install.sh
```

Whenever you edit `/etc/hestiacp-exim-limit.conf`, re-run `v-add-exim-limit` to apply the updated settings:

```bash
v-add-exim-limit
```

## 📂 2. File Paths (Where is everything?)
If you want to look at the files, here is exactly where the installer places them:
* **The Executable Script:** `/usr/local/hestia/bin/v-add-exim-limit`
* **The Monitor Helper:** `/usr/local/hestia/bin/monitor_large_emails.py`
* **The Configuration File:** `/etc/hestiacp-exim-limit.conf`

## ⚙️ 3. How to Configure
By default, the script will:
- Block outgoing emails larger than `MAX_MESSAGE_SIZE_MB=25` (25MB) while allowing users to receive large incoming emails.
- Block unauthenticated external senders that forge any local HestiaCP domain (`+local_domains`) in the visual `From:` header (`BLOCK_HEADER_FROM_SPOOF="TRUE"`), closing the loophole where attackers use an empty `Return-Path: <>` bounce envelope or multi-address `From:` headers to bypass HestiaCP's default `acl_check_rcpt` `sender_domains` check.
- Allow legitimate external transactional relays (Resend, Amazon SES, Postmark, SendGrid, Mailgun, Brevo) automatically when `ALLOW_DKIM_ALIGNED_LOCAL_FROM="TRUE"` (default), requiring a passing cryptographic DKIM signature for each exact local `From:` domain (`d=<From-domain>`) and a single `From:` header.
- Block unauthenticated external bots using bracketed IP literals as HELO (e.g. `EHLO [10.88.0.4]`) and automatically repair upstream HestiaCP bug `#5798` (malformed `\\}` brace in `acl_check_mail` PTR lookup).

> **Using External ESPs (Resend, Amazon SES, Postmark, SendGrid, Mailgun, Brevo):**
> With `ALLOW_DKIM_ALIGNED_LOCAL_FROM="TRUE"` (default), external relays that sign messages with a verified DKIM record matching the exact `From:` domain (`d=<yourdomain.com>`) are accepted into local mailboxes without maintaining fragile IP lists in `/etc/exim4/white-blocks.conf`. Unsigned, unaligned (`d=amazonses.com`), or duplicate-`From:` messages remain blocked. If `ALLOW_DKIM_ALIGNED_LOCAL_FROM="FALSE"` is set, or if an unauthenticated external sender cannot sign DKIM for the `From:` domain, add its outbound IP/CIDR to `/etc/exim4/white-blocks.conf` (one IP or CIDR per line, no Exim restart needed).

1. Open `/etc/hestiacp-exim-limit.conf` in your editor (`nano /etc/hestiacp-exim-limit.conf`).
2. Change the variables you want. For example, if you want to block BOTH incoming and outgoing large emails to save disk space, change `LIMIT_OUTGOING_ONLY="TRUE"` to `LIMIT_OUTGOING_ONLY="FALSE"`, or set `BLOCK_HEADER_FROM_SPOOF="FALSE"` to disable header `From:` anti-spoofing.
3. Save the file.
4. **IMPORTANT:** Unlike other tools, Exim requires you to reload the rules manually. After editing the config file, you must run: `v-add-exim-limit` to apply the changes!

## ⛔ 4. Crucial Rules (What NOT to do)
* **DO NOT** edit the `.sh` executable file directly. Your changes will be wiped on the next update! Always edit the `.conf` file in `/etc/`.
* **DO NOT** change the permissions of the executable. It must remain `755` (rwxr-xr-x) and owned by `root:root` to function correctly inside Hestia.
* **DO NOT** run this script manually as a normal user. It must be executed as `root`.

---

## 🔬 Advanced Architecture Notes (Geeks Only)

### How it works
This tool injects custom ACL rules into `/etc/exim4/exim4.conf.template` inside the `acl_check_data` block:
1. **Large Attachment Guard:** Sends a custom 550 User-Friendly Message directly to the email client (Outlook/Apple Mail) when an authenticated user exceeds 25MB.
2. **Dynamic `From:` Header Anti-Spoofing (`+local_domains`) with Strict DKIM Alignment:** HestiaCP's default `acl_check_rcpt` only checks `sender_domains = +local_domains` on the SMTP envelope (`MAIL FROM`). Attackers bypass this using `MAIL FROM:<>` (null bounce sender) or external envelope senders while forging `From: user@yourdomain.com` in the `DATA` headers. When `ALLOW_DKIM_ALIGNED_LOCAL_FROM="TRUE"`, `v-add-exim-limit` enables `acl_smtp_dkim = acl_check_dkim` to record passing DKIM signer domains (`$acl_m_dkim_passed`), blocks duplicate `From:` headers mentioning local domains (preventing header smuggling), and rejects unauthenticated external mail whose local `From:` domain does not appear in `$acl_m_dkim_passed`, while preserving `/etc/exim4/white-blocks.conf` (`+whitelist`) support.

### Python Monitoring Daemon (Included)
When `v-add-exim-limit` is applied, it also sets up a python listener (`monitor_large_emails.py`) hooked into root's cron. It aggressively tails `/var/log/exim4/mainlog` looking for the exact custom 552 rejection string. When it detects an active block, it triggers an instant administrative email alert telling you which user tried to send the giant file.

**Testing the Monitor:**
You can test the exact email delivery by running:
`/usr/local/hestia/bin/monitor_large_emails.py --test`
This will send a test alert directly to your `ADMIN_EMAIL` bypassing the log validation.
