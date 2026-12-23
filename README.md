# Daily Host OS CVE Scanner (`trivy-os-scanner`)

Lightweight daily CVE scanner for Ubuntu/Debian servers powered by **Trivy**, targeting **only the host OS packages and system libraries** (skipping Docker storage). Uses only the Python 3 standard library — no virtualenvs or third-party packages required.

## What It Does
- Runs `trivy rootfs --scanners vuln --pkg-types os /` against the official distro CVE tracker (accurately reflecting Ubuntu security backports such as `linux-image-7.0.0-XX-generic`).
- Tracks day-over-day changes (`NEW` / resolved CVEs since the previous run).
- Reports `/var/run/reboot-required` status in both the email and attached report.
- Emails a concise plain-text + HTML summary (splitting **Fixable** vs **Unfixed** counts) and attaches a standalone, filterable HTML report (`<hostname>_os_cve_report_<YYYY-MM-DD>.html`).

## Files
- `trivy_os_scan.py` — main daily scanner, delta tracker, HTML report builder, and SMTP mailer
- `trivy_os_scan_once.sh` — **standalone single-file "run once" script** for desktops/laptops (checks/installs Trivy, runs OS scan, saves and/or opens the HTML report; works interactively or via CLI flags/env vars)
- `config.env.example` — template configuration (copy to `/etc/trivy-os-scanner/config.env`, never commit real credentials)
- `trivy-os-scanner.service` — systemd oneshot service unit
- `trivy-os-scanner.timer` — daily systemd timer (`06:00` + up to 10 min random jitter)

---

## Setup Instructions (Ubuntu / Debian)

### 1. Install Trivy
Using Aqua Security's official APT repository (from the Trivy docs):

```bash
sudo apt-get install wget gnupg
wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | gpg --dearmor | sudo tee /usr/share/keyrings/trivy.gpg > /dev/null
echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" | sudo tee -a /etc/apt/sources.list.d/trivy.list
sudo apt-get update
sudo apt-get install trivy
```

Verify installation:
```bash
trivy --version
which trivy
```
*(If `which trivy` is `/usr/local/bin/trivy` instead of `/usr/bin/trivy`, update `TRIVY_BIN` in `config.env` accordingly.)*

### 2. Deploy the Scanner & Systemd Units
Clone or copy this repository onto the target server, then run from inside the repo directory:

```bash
sudo install -m 0755 trivy_os_scan.py /usr/local/sbin/trivy_os_scan.py
sudo mkdir -p /etc/trivy-os-scanner /var/lib/trivy-os-scanner/reports
sudo cp config.env.example /etc/trivy-os-scanner/config.env
sudo chmod 600 /etc/trivy-os-scanner/config.env

sudo cp trivy-os-scanner.service trivy-os-scanner.timer /etc/systemd/system/
sudo systemctl daemon-reload
```

### 3. Configure SMTP & Scan Options
Edit `/etc/trivy-os-scanner/config.env`:

```bash
sudo nano /etc/trivy-os-scanner/config.env
```

Key settings:
- `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURITY`:
  - STARTTLS (e.g. port `587`, Django `EMAIL_USE_TLS=True` / `EMAIL_USE_SSL=False`): `SMTP_SECURITY=starttls`
  - Implicit TLS/SSL (e.g. port `465`, Django `EMAIL_USE_SSL=True`): `SMTP_SECURITY=ssl`
  - Unencrypted local relay (port `25`): `SMTP_SECURITY=none`
- `SMTP_USER`, `SMTP_PASSWORD`, `MAIL_FROM`
- `MAIL_TO`: comma-separated list of recipient email addresses
- `PKG_TYPES`:
  - `os` *(default, fast ~5–15s)* — scans all `dpkg`/`apt`-installed OS packages and system shared libraries
  - `os,library` — also scans host language libraries (`pip`, `npm`, etc.) outside `SKIP_DIRS`
- `IGNORE_UNFIXED`: `false` *(recommended so unfixed high/critical kernel CVEs still appear, separated from fixable ones)*
- `IGNORE_INACTIVE_KERNELS`: `true` *(filters out CVEs belonging only to older, non-booted fallback kernel packages while keeping the running kernel `uname -r` and generic packages)*
- `ONLY_SEND_ON_FINDINGS` / `ONLY_SEND_ON_CHANGE`: set to `true` to reduce daily email noise if desired

### 4. Test Before Enabling
```bash
# Dry run (writes HTML report to /var/lib/trivy-os-scanner/reports/, sends no email):
sudo /usr/local/sbin/trivy_os_scan.py --no-email

# Full test via systemd (scans + sends email):
sudo systemctl start trivy-os-scanner.service
sudo journalctl -u trivy-os-scanner.service -n 30 --no-pager
```

### 5. Enable the Daily Timer
```bash
sudo systemctl enable --now trivy-os-scanner.timer
systemctl list-timers trivy-os-scanner.timer
```

---

## Optional: Updating Later
After pulling updates from Git on a server:
```bash
sudo install -m 0755 trivy_os_scan.py /usr/local/sbin/trivy_os_scan.py
```

## Note for THOR Lite Scans
Add `--exclude-path '^/var/lib/trivy-os-scanner'` and `--exclude-path '^/root/\.cache/trivy'` to your THOR scan command so THOR does not scan saved HTML CVE reports or Trivy's vulnerability DB.

---

## Standalone "Run Once" Desktop Script (`trivy_os_scan_once.sh`)

You can hand `trivy_os_scan_once.sh` by itself to anyone to scan a Linux/macOS desktop or laptop without setting up systemd or email:

```bash
chmod +x trivy_os_scan_once.sh

# Interactive (guides Trivy install if missing, asks whether to save/open report):
./trivy_os_scan_once.sh

# Fully non-interactive / automated (installs Trivy to ~/.local/bin if missing, no sudo):
./trivy_os_scan_once.sh -y --auto-install user -o ~/Desktop/

# Save to current directory and open directly in browser:
./trivy_os_scan_once.sh -y -o . --open

# See all flags & env-var options:
./trivy_os_scan_once.sh --help
```

