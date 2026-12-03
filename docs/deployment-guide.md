# wssh - production deployment guide

Step-by-step for deploying wssh behind Apache with TLS, includes a systemd
unit, the security configuration, and rate limiting at the edge.

This is targeted at Ubuntu 22.04 / Debian 12 but can be adjusted for other distros.

---

## 1. Architecture

```mermaid
flowchart LR
    Browser["Browser"] -->|HTTPS on port 443| Apache["Apache reverse proxy"]
    Apache -->|HTTP and WebSocket| WSSH["WSSH on Tornado at 127.0.0.1:9001"]
    Certificate["Let's Encrypt"] -. TLS certificate .-> Apache
```

Apache proxies everything to the Tornado app on
`127.0.0.1:9001`. `/ws` goes through `mod_proxy_wstunnel` and everything else
through `mod_proxy_http`. Tornado serves the built static bundle from
`/opt/wssh` (or wherever you decide to put it).

---

## 2. Prerequisites

- A domain (e.g. `wssh.app`) with an A/AAAA record pointing at the server.
- root or sudo.
- Python 3.10 or newer.
- Node.js 22.12+ on the 22.x line or 24 or newer (for the Vite build).

Install a supported Node.js release and ensure `node` and `npm` are on
the administrative PATH used by the commands below. Install the remaining
system packages:

```sh
sudo apt update
sudo apt install -y \
    python3 python3-venv python3-pip \
    apache2 libapache2-mod-evasive \
    certbot python3-certbot-apache \
    git
```

Enable the required Apache modules:

```sh
sudo a2enmod proxy proxy_http proxy_wstunnel headers ssl rewrite evasive
sudo systemctl restart apache2
```

---

## 3. Create the unprivileged service user

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin wssh
```

This user owns the install directory and runs the Tornado process. It cannot
log in interactively.

---

## 4. Deploy the application

```sh
sudo git clone https://github.com/versyxdigital/wssh.git /opt/wssh
cd /opt/wssh

sudo python3 -m venv .venv
sudo .venv/bin/pip install .

sudo npm ci
sudo npm run build

sudo chown -R wssh:wssh /opt/wssh
```

The build produces `/opt/wssh/public/{index.html,js,css,img}` - Tornado's
`static_path` and `template_path` both point here.

---

## 5. Audit log directory

```sh
sudo mkdir -p /var/log/wssh
sudo chown wssh:wssh /var/log/wssh
sudo chmod 750 /var/log/wssh
```

The audit log records every connection attempt with IP / target / user /
auth method / status. **Passwords and key contents are never logged.**

---

## 6. Generate a stable cookie secret

```sh
python3 -c "import secrets; print(secrets.token_hex(32))"
```

Save the output. It goes into the systemd unit as `WSSH_COOKIE_SECRET`.
The secret provides Tornado's signing key for signed cookies. Active SSH
sessions are held in memory and end on restart.

---

## 7. systemd unit

A ready-to-edit template lives in the repo at
[`systemd/wssh.service`](../systemd/wssh.service). Copy it into place and
fill in the placeholders (`<user>`, `<group>`, the cookie secret, your
install path):

```sh
sudo cp /opt/wssh/systemd/wssh.service /etc/systemd/system/wssh.service
sudo $EDITOR /etc/systemd/system/wssh.service
```

For reference, the unit:

```ini
[Unit]
Description=wssh - web-based SSH client
Documentation=https://github.com/versyxdigital/wssh
After=network.target

[Service]
Type=simple
User=<user>
Group=<group>
Environment=WSSH_DEBUG=0
Environment=WSSH_COOKIE_SECRET=<32-byte hex secret from step 6>
Environment=WSSH_AUDIT_LOG=/var/log/wssh/audit.log
Environment=WSSH_ALLOWED_ORIGINS=https://wssh.app
WorkingDirectory=/opt/wssh
ExecStart=/opt/wssh/.venv/bin/python /opt/wssh/ssh.py --address=127.0.0.1 --port=9001
Restart=on-failure
RestartSec=5

# --- resource limits ---
# Each active session = one Python subprocess (~30 MB resident). Tune for
# your host; values below are reasonable for a 2 GB / 2 vCPU VPS.
MemoryHigh=768M
MemoryMax=1G
CPUQuota=200%
TasksMax=512
LimitNOFILE=4096

# --- kernel hardening (safe, no impact on outbound SSH) ---
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
LockPersonality=true

[Install]
WantedBy=multi-user.target
```

> **About the resource limits.** `MemoryMax` triggers an OOM kill on the
> *whole* service if it's exceeded - protecting the host but ending all
> active sessions. `MemoryHigh` is a softer throttle. `TasksMax` caps the
> total threads/processes (each session = one subprocess + Tornado's
> couple of helpers). `CPUQuota=200%` allows up to two full cores. Tune
> for your hardware: at the defaults above and ~30 MB per subprocess, the
> service handles roughly 25–30 concurrent sessions before OOM, well
> matched to a 2 GB VPS with everything else running on it.

> **About the omitted sandbox flags.** `NoNewPrivileges`, `PrivateTmp`,
> `ProtectSystem=strict`, `ReadWritePaths`, and `ProtectHome=true` are
> deliberately *not* in this unit - `ProtectHome=true` in particular
> hides `~/.ssh/known_hosts` from paramiko, which causes confusing
> outbound SSH behaviour even though paramiko's loader silently swallows
> the IOError. If you don't need outbound SSH from `~/.ssh/*` at all and
> want to add the rest back, copy from the previous version of this
> guide; just leave `ProtectHome` off.

Enable and start:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now wssh
sudo systemctl status wssh
journalctl -u wssh -f
```

---

## 8. Apache vhost

Create `/etc/apache2/sites-available/wssh.conf`. Replace `<domain>` with your
hostname and start with this HTTP vhost for certificate issuance:

```apache
<VirtualHost *:80>
    ServerName <domain>
</VirtualHost>
```

Enable and reload:

```sh
sudo a2ensite wssh.conf
sudo apache2ctl configtest
sudo systemctl reload apache2
```

---

## 9. TLS certificate

Use Certbot to install the certificate and enable the HTTP-to-HTTPS redirect:

```sh
sudo certbot --apache --redirect -d <domain>
```

Add the proxy directives inside the generated `<VirtualHost *:443>` block,
alongside Certbot's certificate directives:

```apache
    ProxyRequests Off
    ProxyPreserveHost On
    RequestHeader set X-Forwarded-Proto "https"

    # WebSocket - must come BEFORE the catch-all
    ProxyPass        /ws ws://127.0.0.1:9001/ws
    ProxyPassReverse /ws ws://127.0.0.1:9001/ws

    # Everything else (HTML, CSS, JS, SVG, POST /)
    ProxyPass        / http://127.0.0.1:9001/
    ProxyPassReverse / http://127.0.0.1:9001/
```

Check the configuration and reload Apache:

```sh
sudo apache2ctl configtest
sudo systemctl reload apache2
```

Auto-renewal is installed by the certbot package; verify with:

```sh
sudo systemctl list-timers | grep certbot
```

---

## 10. Rate limiting (mod_evasive)

File: `/etc/apache2/mods-available/evasive.conf`

```apache
<IfModule mod_evasive20.c>
    DOSHashTableSize    3097
    # Per-URI and whole-site request thresholds, with intervals in seconds.
    DOSPageCount        8
    DOSSiteCount        50
    DOSPageInterval     1
    DOSSiteInterval     1
    DOSBlockingPeriod   300
    DOSLogDir           "/var/log/apache2/evasive"
</IfModule>
```

Pre-create the log dir:

```sh
sudo mkdir -p /var/log/apache2/evasive
sudo chown www-data:www-data /var/log/apache2/evasive
sudo systemctl reload apache2
```

These settings throttle repeated requests from a single IP address.

---

## 11. Smoke tests

```sh
# Security headers present
curl -fsS -D - -o /dev/null https://wssh.app/ | grep -iE \
    '(strict-transport|content-security|x-content|x-frame|referrer|permissions)'

# XSRF cookie issued on the page load
curl -fsS -D - -o /dev/null https://wssh.app/ | grep -qi '^set-cookie: _xsrf=' && echo 'XSRF cookie issued'

# Audit log shows attempts (after a failed login from the UI)
sudo tail -f /var/log/wssh/audit.log

# Live application logs
journalctl -u wssh -f
```

Then load `https://wssh.app/` in a browser, try connecting. The audit log
should show one line per attempt:

```
2026-05-16 12:34:56 [audit] connect ip=1.2.3.4 target='example.com:22' user='root' auth=password status=ok worker=12345
```

---

## 12. Updating

```sh
cd /opt/wssh
sudo -u wssh git pull
sudo .venv/bin/pip install .
sudo npm ci
sudo npm run build
sudo chown -R wssh:wssh /opt/wssh
sudo systemctl restart wssh
```

---

## 13. Environment variables reference

| Variable | Default | Purpose |
|---|---|---|
| `WSSH_DEBUG` | `0` | If `1`, enables Tornado autoreload and emits Python tracebacks in HTTP responses. **Never enable in prod.** |
| `WSSH_COOKIE_SECRET` | random per-restart | HMAC key for signed cookies. Set to a stable hex string in prod (32 bytes recommended). |
| `WSSH_AUDIT_LOG` | stderr | Path to the rotating audit log. Leave unset to log to stderr (→ journald under systemd). |
| `WSSH_ALLOWED_ORIGINS` | same-origin only | Comma-separated extra origins permitted to open the WebSocket. Same-origin is always allowed. |
| `WSSH_ALLOW_PRIVATE_TARGETS` | `0` | If `1`, disables the SSRF check and allows SSH to RFC1918 / loopback / link-local. Use only for local dev with `mock_sshd.py`. |
| `WSSH_IDLE_TIMEOUT_S` | `600` (10 min) | A session is closed if no traffic flows in either direction for this long. Counts both keystrokes and remote output, so live-tail sessions (htop, `tail -f`) keep their session alive. Set to `0` to disable. |
| `WSSH_MAX_SESSION_S` | `14400` (4 h) | Hard ceiling on session length regardless of activity. A periodic 30-second sweep tears down sessions older than this. Set to `0` to disable. |
| `WSSH_MAX_SESSIONS_PER_IP` | `5` | Reject `POST /` if the client IP already has this many active sessions. The audit log records the rejection. Set to `0` to disable. |

---

## 14. What's protected

| Threat | Mitigation |
|---|---|
| WebSocket session access | Check the full origin and require the same browser cookie that created the session. |
| SSH host impersonation | Check the user's expected SHA256 fingerprint or the gateway's `known_hosts` before authenticating. |
| CSRF on `POST /` | Tornado XSRF tokens; client sends `X-XSRFToken` header |
| Connections to internal services | Only public unicast addresses are allowed by default. The worker connects directly to an address it validated. |
| Information disclosure via tracebacks | `debug=False` |
| Clickjacking | `X-Frame-Options: DENY` + CSP `frame-ancestors 'none'` |
| MIME-sniff XSS | `X-Content-Type-Options: nosniff` |
| TLS downgrade | `Strict-Transport-Security` (HSTS) |
| Referrer leakage | `Referrer-Policy: no-referrer` |
| Power-API abuse | `Permissions-Policy: camera=(), microphone=(), geolocation=()` |
| Inline XSS / script injection | CSP locked to `'self'` (Alpine needs `'unsafe-eval'` for `x-*` expressions) |
| Brute force / password spraying | `mod_evasive` blocks aggressive IPs for 5 min |
| Crash dumps leaking key bytes on Unix | `RLIMIT_CORE = 0` |
| One session's bug exposing another's credentials | Per-session subprocess isolation (each `app.session_worker` runs in its own address space) |
| Runaway resource usage taking down the host | systemd `MemoryMax`/`MemoryHigh`/`CPUQuota`/`TasksMax`/`LimitNOFILE` |
| Abandoned sessions | WebSocket heartbeat, idle and max-age limits, and a per-IP concurrency cap |
| Kernel-level escalation primitives | `ProtectKernelTunables` / `ProtectKernelModules` / `ProtectControlGroups` / `LockPersonality` / `RestrictAddressFamilies` |
| Untraceable activity | Audit log of every connect attempt (without credentials) |

---

## 15. Troubleshooting

### `systemctl status wssh` shows `status=226/NAMESPACE`

systemd refused to set up the sandbox before the process started - namespace
setup fails before Python starts. Look for service-manager errors in the journal. Run
`journalctl -xeu wssh` to see the specific systemd-side error. Common causes
when you've added sandbox flags to the unit:

- A path in `ReadWritePaths=` that doesn't exist on disk.
- `ProtectHome=true` while the service user is something like `chris` whose
  `~/.ssh/known_hosts` paramiko then can't read (silent breakage rather
  than 226, but still confusing - leave `ProtectHome` out).
- `PrivateTmp=true` combined with anything that expects a shared `/tmp`.

Fix the offending line then:

```sh
sudo systemctl daemon-reload
sudo systemctl restart wssh
```

### Browser says the SSH host key is unknown or changed

Get the fingerprint from the SSH target or its administrator. For a server
that presents an Ed25519 key, run the corresponding command on the target:

```sh
ssh-keygen -E sha256 -lf /etc/ssh/ssh_host_ed25519_key.pub
```

```powershell
ssh-keygen.exe -E sha256 -lf "$env:ProgramData\ssh\ssh_host_ed25519_key.pub"
```

Paste the full `SHA256:…` value into WSSH. When the field is blank, WSSH uses
`~/.ssh/known_hosts` for the account running the gateway. The file needs an
entry for the same hostname or IP and port entered in WSSH.

### Browser shows "Authentication failed"

Try `ssh user@target` from a trusted SSH client to confirm which credentials
the target accepts. If that login uses a key, select the corresponding private
key in WSSH. The target's SSH settings determine which authentication methods
are available.

### Browser console shows `403` on `POST /`

The `_xsrf` cookie wasn't issued (or wasn't sent back). Hard-refresh the
page (Ctrl-Shift-R) - the GET handler issues the cookie, then the JS reads
it and includes `X-XSRFToken` on the POST.

### Browser shows "Target host not allowed"

SSRF protection rejected the destination. The hostname resolved to a
non-public or multicast IP, such as a loopback or Tailscale address. For local dev with
`mock_sshd.py`, set `WSSH_ALLOW_PRIVATE_TARGETS=1`. **Don't set this in
prod.**

### WebSocket fails with "Could not decode a text frame as UTF-8"

Check that you're on the latest build - the worker should be using
`write_message(data, binary=True)` ([app/worker.py](../app/worker.py)). The
old text-frame mode breaks on multi-byte UTF-8 sequences split across
recv() boundaries (htop, vim, anything full-screen triggers it).

### `journalctl -u wssh` is silent

Likely a unit-level failure (sandbox setup) before Python starts. Try
`journalctl -xeu wssh` for the systemd-side error.

### Apache returns 502 Bad Gateway

The Tornado app isn't running, or isn't listening on `127.0.0.1:9001`.
Check `systemctl status wssh` and confirm the `ExecStart` line uses
`--address=127.0.0.1 --port=9001` (must match the `ProxyPass` target in
the vhost).
