#!/usr/bin/env bash
# trivy_os_scan_once.sh — Standalone, single-file "run once" OS CVE scanner
#
# Checks for Trivy (guiding or automating installation if missing), scans the
# local OS & installed system packages, prints a concise summary, and builds a
# standalone interactive HTML report (sortable columns, CVSS exposure badges,
# combinable filters). Works interactively or fully non-interactively via flags
# or environment variables.
#
# Requirements: bash, python3 (standard library only), curl or wget (for Trivy install)

set -euo pipefail

# --- Configurable defaults (can be overridden via env vars or CLI flags) ---
PKG_TYPES="${PKG_TYPES:-os}"
SEVERITIES="${SEVERITIES:-CRITICAL,HIGH,MEDIUM,LOW}"
IGNORE_UNFIXED="${IGNORE_UNFIXED:-false}"
IGNORE_INACTIVE_KERNELS="${IGNORE_INACTIVE_KERNELS:-true}"
TRIVY_TIMEOUT="${TRIVY_TIMEOUT:-15m}"
SCAN_TARGET="${SCAN_TARGET:-/}"
OUTPUT_PATH="${OUTPUT_PATH:-}"
OPEN_BROWSER="${OPEN_BROWSER:-}"        # true | false | "" (ask if interactive)
NON_INTERACTIVE="${NON_INTERACTIVE:-false}"
AUTO_INSTALL="${AUTO_INSTALL:-}"        # "" | user | system | apt | brew
INPUT_JSON="${INPUT_JSON:-}"
TRIVY_BIN="${TRIVY_BIN:-}"

usage() {
  cat <<'EOF'
Usage: trivy_os_scan_once.sh [OPTIONS]

Single-file, run-once Host OS CVE scanner powered by Trivy.
Generates a standalone interactive HTML report (sortable columns, CVSS exposure
badges, and combinable filters).

Options:
  -o, --output PATH             Save HTML report to file or directory
      --open                    Open the generated HTML report in the default browser
      --no-open                 Do not open the report in a browser
  -y, --non-interactive         Run without prompts (for automation/scripts)
      --auto-install [MODE]     Auto-install Trivy if missing:
                                  user   = ~/.local/bin/trivy (no sudo, default)
                                  system = /usr/local/bin/trivy (uses sudo)
                                  apt    = official Aqua APT repo (Ubuntu/Debian)
                                  brew   = Homebrew (macOS/Linux)
      --pkg-types TYPES         Trivy --pkg-types (default: os; or os,library)
      --severity LIST           Severities (default: CRITICAL,HIGH,MEDIUM,LOW)
      --ignore-unfixed          Hide CVEs without a fixed version yet
      --include-inactive-kernels
                                Include CVEs from older non-running Linux kernels
      --target PATH             Rootfs path to scan (default: /)
      --timeout DURATION        Trivy timeout (default: 15m)
      --input-json FILE         Skip Trivy and render an existing Trivy JSON file
  -h, --help                    Show this help message

Examples:
  # Interactive run (guides Trivy install if needed, asks save/open at the end):
  ./trivy_os_scan_once.sh

  # Fully automated (no prompts, auto-install Trivy to ~/.local/bin if missing):
  ./trivy_os_scan_once.sh -y --auto-install user -o ~/Desktop/cve-report.html

  # Save to current directory and open directly in browser:
  ./trivy_os_scan_once.sh -y -o . --open
EOF
}

# --- Parse CLI arguments ---
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o|--output)
      OUTPUT_PATH="${2:?Missing value for $1}"
      shift 2
      ;;
    --open)
      OPEN_BROWSER="true"
      shift
      ;;
    --no-open)
      OPEN_BROWSER="false"
      shift
      ;;
    -y|--non-interactive)
      NON_INTERACTIVE="true"
      shift
      ;;
    --auto-install)
      if [[ $# -ge 2 && "${2}" != -* ]]; then
        AUTO_INSTALL="$2"
        shift 2
      else
        AUTO_INSTALL="user"
        shift
      fi
      ;;
    --pkg-types)
      PKG_TYPES="${2:?Missing value for $1}"
      shift 2
      ;;
    --severity)
      SEVERITIES="${2:?Missing value for $1}"
      shift 2
      ;;
    --ignore-unfixed)
      IGNORE_UNFIXED="true"
      shift
      ;;
    --include-inactive-kernels)
      IGNORE_INACTIVE_KERNELS="false"
      shift
      ;;
    --target)
      SCAN_TARGET="${2:?Missing value for $1}"
      shift 2
      ;;
    --timeout)
      TRIVY_TIMEOUT="${2:?Missing value for $1}"
      shift 2
      ;;
    --input-json)
      INPUT_JSON="${2:?Missing value for $1}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

# Auto-enable non-interactive if stdin is not a terminal
if [[ ! -t 0 ]]; then
  NON_INTERACTIVE="true"
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: python3 is required to generate the HTML report." >&2
  exit 1
fi

# --- Helper functions ---
find_trivy() {
  if [[ -n "$TRIVY_BIN" && -x "$TRIVY_BIN" ]]; then
    echo "$TRIVY_BIN"
    return 0
  fi
  local candidate
  for candidate in "$(command -v trivy 2>/dev/null || true)" \
                   "$HOME/.local/bin/trivy" \
                   "/usr/local/bin/trivy" \
                   "/usr/bin/trivy" \
                   "/opt/homebrew/bin/trivy"; do
    if [[ -n "$candidate" && -x "$candidate" ]]; then
      echo "$candidate"
      return 0
    fi
  done
  return 1
}

download_file() {
  local url="$1" dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -sfL "$url" -o "$dest"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" "$url"
  else
    echo "Error: neither curl nor wget is installed." >&2
    return 1
  fi
}

install_trivy_method() {
  local method="$1"
  local tmp_inst
  case "$method" in
    user)
      echo "Installing Trivy to $HOME/.local/bin/trivy (no sudo required)..."
      mkdir -p "$HOME/.local/bin"
      tmp_inst="$(mktemp)"
      download_file "https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh" "$tmp_inst"
      sh "$tmp_inst" -b "$HOME/.local/bin"
      rm -f "$tmp_inst"
      TRIVY_BIN="$HOME/.local/bin/trivy"
      ;;
    system)
      echo "Installing Trivy to /usr/local/bin/trivy (using sudo)..."
      tmp_inst="$(mktemp)"
      download_file "https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh" "$tmp_inst"
      sudo sh "$tmp_inst" -b /usr/local/bin
      rm -f "$tmp_inst"
      TRIVY_BIN="/usr/local/bin/trivy"
      ;;
    apt)
      echo "Installing Trivy via Aqua Security's official APT repository..."
      sudo apt-get update
      sudo apt-get install -y wget gnupg apt-transport-https
      sudo mkdir -p /usr/share/keyrings /etc/apt/sources.list.d
      wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key \
        | gpg --dearmor \
        | sudo tee /usr/share/keyrings/trivy.gpg >/dev/null
      echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" \
        | sudo tee /etc/apt/sources.list.d/trivy.list >/dev/null
      sudo apt-get update
      sudo apt-get install -y trivy
      TRIVY_BIN="/usr/bin/trivy"
      ;;
    brew)
      echo "Installing Trivy via Homebrew..."
      brew install trivy
      TRIVY_BIN="$(command -v trivy)"
      ;;
    *)
      echo "Unknown --auto-install mode: $method (expected: user, system, apt, or brew)" >&2
      exit 2
      ;;
  esac
}

ensure_trivy() {
  if TRIVY_BIN="$(find_trivy)"; then
    return 0
  fi

  echo "Trivy was not found on this machine."
  if [[ -n "$AUTO_INSTALL" ]]; then
    install_trivy_method "$AUTO_INSTALL"
    return 0
  fi

  if [[ "$NON_INTERACTIVE" == "true" ]]; then
    echo "Running non-interactively without --auto-install. Please install Trivy first or pass --auto-install user." >&2
    exit 1
  fi

  local os_name
  os_name="$(uname -s)"
  echo ""
  echo "Choose how to install Trivy:"
  echo "  1) User-local binary (~/.local/bin/trivy) — fast, no sudo needed [Recommended]"
  echo "  2) System-wide binary (/usr/local/bin/trivy) — uses sudo"
  if [[ "$os_name" == "Darwin" ]] && command -v brew >/dev/null 2>&1; then
    echo "  3) Homebrew (brew install trivy)"
  elif command -v apt-get >/dev/null 2>&1; then
    echo "  3) Official Aqua APT repository (Ubuntu/Debian, uses sudo)"
  fi
  echo "  q) Show manual instructions and exit"
  echo ""
  local choice
  read -r -p "Selection [1]: " choice
  choice="${choice:-1}"

  case "$choice" in
    1) install_trivy_method "user" ;;
    2) install_trivy_method "system" ;;
    3)
      if [[ "$os_name" == "Darwin" ]] && command -v brew >/dev/null 2>&1; then
        install_trivy_method "brew"
      elif command -v apt-get >/dev/null 2>&1; then
        install_trivy_method "apt"
      else
        echo "Option 3 is not available on this OS. Installing user-local binary instead..."
        install_trivy_method "user"
      fi
      ;;
    q|Q)
      echo ""
      echo "Manual installation docs: https://trivy.dev/latest/getting-started/installation/"
      echo "Quick user-local install:"
      echo "  curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b ~/.local/bin"
      exit 0
      ;;
    *)
      echo "Invalid selection." >&2
      exit 1
      ;;
  esac

  if ! TRIVY_BIN="$(find_trivy)"; then
    echo "Error: Trivy installation finished, but binary was not found." >&2
    exit 1
  fi
}

open_in_browser() {
  local target_file="$1"
  if [[ "$(uname -s)" == "Darwin" ]] && command -v open >/dev/null 2>&1; then
    open "$target_file" >/dev/null 2>&1 &
  elif command -v xdg-open >/dev/null 2>&1; then
    xdg-open "$target_file" >/dev/null 2>&1 &
  elif command -v gio >/dev/null 2>&1; then
    gio open "$target_file" >/dev/null 2>&1 &
  elif command -v wslview >/dev/null 2>&1; then
    wslview "$target_file" >/dev/null 2>&1 &
  else
    echo "Could not detect a browser opener (xdg-open / open). Open this file manually:"
    echo "  file://$target_file"
    return 1
  fi
  echo "Opened report in browser: $target_file"
}

# --- Temp workspace ---
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
JSON_FILE="$TMP_DIR/trivy_raw.json"
TMP_HTML="$TMP_DIR/report.html"
UPSTREAM_NOTE=""

detect_ubuntu_derivative_version() {
  # Returns upstream Ubuntu VERSION_ID (e.g. "26.04") if scanning "/" on an
  # Ubuntu-based derivative (Linux Mint, Pop!_OS, elementary, Zorin, etc.)
  # that Trivy would otherwise misidentify as "debian .../sid".
  [[ "$SCAN_TARGET" == "/" ]] || return 1
  [[ -r /etc/os-release && -r /var/lib/dpkg/status ]] || return 1

  local os_id="" id_like="" u_codename="" u_ver=""
  os_id="$(grep -E '^ID=' /etc/os-release 2>/dev/null | head -n1 | cut -d= -f2- | tr -d '"'\'' ' || true)"
  id_like="$(grep -E '^ID_LIKE=' /etc/os-release 2>/dev/null | head -n1 | cut -d= -f2- | tr -d '"'\''' || true)"
  u_codename="$(grep -E '^UBUNTU_CODENAME=' /etc/os-release 2>/dev/null | head -n1 | cut -d= -f2- | tr -d '"'\'' ' || true)"

  # Only trigger for non-Ubuntu distros that are Ubuntu-based
  [[ "$os_id" != "ubuntu" ]] || return 1
  if [[ "$id_like" != *ubuntu* && -z "$u_codename" && ! -r /etc/upstream-release/lsb-release ]]; then
    return 1
  fi

  if [[ -r /etc/upstream-release/lsb-release ]]; then
    u_ver="$(grep -E '^DISTRIB_RELEASE=' /etc/upstream-release/lsb-release 2>/dev/null | head -n1 | cut -d= -f2- | tr -d '"'\'' ' || true)"
    if [[ -z "$u_codename" ]]; then
      u_codename="$(grep -E '^DISTRIB_CODENAME=' /etc/upstream-release/lsb-release 2>/dev/null | head -n1 | cut -d= -f2- | tr -d '"'\'' ' || true)"
    fi
  fi

  if [[ -z "$u_ver" && -n "$u_codename" ]]; then
    case "$u_codename" in
      focal)    u_ver="20.04" ;;
      jammy)    u_ver="22.04" ;;
      noble)    u_ver="24.04" ;;
      oracular) u_ver="24.10" ;;
      plucky)   u_ver="25.04" ;;
      questing) u_ver="25.10" ;;
      resolute) u_ver="26.04" ;;
    esac
  fi

  [[ -n "$u_ver" ]] || return 1
  echo "$u_ver"
}

run_trivy_scan() {
  local ptypes="$1" target="$2" out_json="$3"
  local args=(
    rootfs
    --scanners vuln
    --pkg-types "$ptypes"
    --severity "$SEVERITIES"
    --format json
    --timeout "$TRIVY_TIMEOUT"
    --quiet
  )
  if [[ "$IGNORE_UNFIXED" == "true" ]]; then
    args+=(--ignore-unfixed)
  fi
  for skip_d in /proc /sys /dev /run /tmp /var/tmp /mnt /media \
                /srv/docker /data/docker /var/lib/docker /var/lib/containerd \
                /data/backups /var/lib/trivy-os-scanner; do
    args+=(--skip-dirs "$skip_d")
  done
  args+=("$target")
  "$TRIVY_BIN" "${args[@]}" > "$out_json"
}

# --- Step 1: Run Trivy (or use provided --input-json) ---
if [[ -n "$INPUT_JSON" ]]; then
  if [[ ! -f "$INPUT_JSON" ]]; then
    echo "Error: input JSON not found: $INPUT_JSON" >&2
    exit 1
  fi
  cp "$INPUT_JSON" "$JSON_FILE"
else
  ensure_trivy
  echo "Using Trivy: $TRIVY_BIN ($("$TRIVY_BIN" --version 2>/dev/null | head -n 1 || true))"

  UBUNTU_BASE_VER=""
  if [[ "$PKG_TYPES" == *os* ]] && UBUNTU_BASE_VER="$(detect_ubuntu_derivative_version)"; then
    UPSTREAM_NOTE="Ubuntu ${UBUNTU_BASE_VER}"
    echo "Detected Ubuntu-based derivative; mapping dpkg packages to upstream Ubuntu ${UBUNTU_BASE_VER} CVE tracker..."
    FAKE_ROOT="$TMP_DIR/ubuntu_rootfs"
    mkdir -p "$FAKE_ROOT/etc" "$FAKE_ROOT/var/lib/dpkg"
    cat > "$FAKE_ROOT/etc/os-release" <<EOOS
ID=ubuntu
VERSION_ID="${UBUNTU_BASE_VER}"
EOOS
    cp /var/lib/dpkg/status "$FAKE_ROOT/var/lib/dpkg/status"
    if [[ -d /var/lib/dpkg/status.d ]]; then
      cp -r /var/lib/dpkg/status.d "$FAKE_ROOT/var/lib/dpkg/status.d" 2>/dev/null || true
    fi

    echo "Scanning host OS packages (Ubuntu ${UBUNTU_BASE_VER}, severities=$SEVERITIES)..."
    echo "(First run may take ~20-30s to download Trivy's vulnerability DB.)"
    run_trivy_scan "os" "$FAKE_ROOT" "$JSON_FILE"

    if [[ "$PKG_TYPES" == *library* ]]; then
      LIB_JSON="$TMP_DIR/trivy_lib.json"
      echo "Scanning host language libraries on $SCAN_TARGET..."
      run_trivy_scan "library" "$SCAN_TARGET" "$LIB_JSON"
      python3 - "$JSON_FILE" "$LIB_JSON" <<'PYMERGE'
import json, sys
from pathlib import Path
p1, p2 = Path(sys.argv[1]), Path(sys.argv[2])
d1 = json.loads(p1.read_text(encoding="utf-8") or '{"Results":[]}')
d2 = json.loads(p2.read_text(encoding="utf-8") or '{"Results":[]}')
d1["Results"] = (d1.get("Results") or []) + (d2.get("Results") or [])
p1.write_text(json.dumps(d1), encoding="utf-8")
PYMERGE
    fi
  else
    echo "Scanning host OS ($SCAN_TARGET, pkg-types=$PKG_TYPES, severities=$SEVERITIES)..."
    echo "(First run may take ~20-30s to download Trivy's vulnerability DB.)"
    run_trivy_scan "$PKG_TYPES" "$SCAN_TARGET" "$JSON_FILE"
  fi
fi

# --- Step 2: Parse JSON, print summary, and render standalone HTML report ---
HOST_SAFE="$(uname -n 2>/dev/null || hostname -s 2>/dev/null || echo host)"
HOST_SAFE="${HOST_SAFE%%.*}"
DATE_TAG="$(date +%Y-%m-%d)"
DEFAULT_FILENAME="${HOST_SAFE}_os_cve_report_${DATE_TAG}.html"

python3 - "$JSON_FILE" "$TMP_HTML" "$PKG_TYPES" "$IGNORE_INACTIVE_KERNELS" "$UPSTREAM_NOTE" <<'PYEOF'
import datetime as dt
import html
import json
import platform
import re
import socket
import sys
from collections import Counter
from pathlib import Path

json_path = Path(sys.argv[1])
html_path = Path(sys.argv[2])
pkg_types = sys.argv[3]
ignore_inactive = sys.argv[4].lower() in ("1", "true", "yes", "on")
upstream_note = sys.argv[5] if len(sys.argv) > 5 else ""

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
SEVERITY_RANK = {sev: i for i, sev in enumerate(SEVERITY_ORDER)}
SEVERITY_COLORS = {
    "CRITICAL": ("#b91c1c", "#fee2e2"),
    "HIGH": ("#c2410c", "#ffedd5"),
    "MEDIUM": ("#a16207", "#fef9c3"),
    "LOW": ("#1d4ed8", "#dbeafe"),
    "UNKNOWN": ("#4b5563", "#f3f4f6"),
}
VECTOR_COLORS = {
    "Remote": ("#b91c1c", "#fee2e2"),
    "Adjacent": ("#b45309", "#fef3c7"),
    "Local": ("#334155", "#e2e8f0"),
    "Physical": ("#4b5563", "#f3f4f6"),
}
VERSIONED_KERNEL_PKG_RE = re.compile(
    r"^linux-(?:image(?:-unsigned)?|modules(?:-extra)?|headers|tools|cloud-tools|buildinfo|objects-[a-z0-9-]+|signatures-[a-z0-9-]+)-(\d+\.\d+\.\d+-\d+(?:-[a-z0-9-]+)?)$"
)


def get_os_info():
    os_pretty = platform.platform()
    os_rel = Path("/etc/os-release")
    if os_rel.exists():
        for line in os_rel.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("PRETTY_NAME="):
                os_pretty = line.split("=", 1)[1].strip().strip('"')
                break
    reboot_req = Path("/var/run/reboot-required").exists()
    reboot_pkgs = ""
    rp = Path("/var/run/reboot-required.pkgs")
    if rp.exists():
        reboot_pkgs = ", ".join(sorted(set(p.strip() for p in rp.read_text(encoding="utf-8", errors="replace").splitlines() if p.strip())))
    return {
        "hostname": socket.gethostname(),
        "os": os_pretty,
        "kernel": platform.release(),
        "arch": platform.machine(),
        "reboot_required": "Yes" if reboot_req else "No",
        "reboot_pkgs": reboot_pkgs,
    }


def parse_cvss_vector(vector):
    empty = {
        "vector_raw": vector or "", "av": "", "auth": "", "impact": "",
        "is_remote": False, "is_unauth": False, "is_dos_only": False,
        "exposure_rank": 99, "exposure_short": "",
    }
    if not vector:
        return empty
    parts = {}
    for tok in vector.strip("()").split("/"):
        if ":" in tok:
            k, val = tok.split(":", 1)
            parts[k.upper()] = val.upper()
    av = {"N": "Remote", "A": "Adjacent", "L": "Local", "P": "Physical"}.get(parts.get("AV", ""), "")
    if not av:
        return empty
    is_v3 = vector.upper().startswith("CVSS:3") or "PR" in parts
    if is_v3:
        pr, ui = parts.get("PR", ""), parts.get("UI", "")
        if pr == "N":
            auth, is_unauth = ("Unauth (UI)" if ui == "R" else "Unauth"), True
        elif pr == "L":
            auth, is_unauth = "Low Priv", False
        elif pr == "H":
            auth, is_unauth = "High Priv", False
        else:
            auth, is_unauth = "", False
        c_v, i_v, a_v = parts.get("C", "N"), parts.get("I", "N"), parts.get("A", "N")
        scope_changed = parts.get("S", "U") == "C"
        c_hit, i_hit, a_hit = c_v in ("H", "L"), i_v in ("H", "L"), a_v in ("H", "L")
        high_ci = (c_v == "H" and i_v == "H")
    else:
        au = parts.get("AU", "")
        is_unauth = au == "N"
        auth = "Unauth" if is_unauth else ("Auth" if au else "")
        c_v, i_v, a_v = parts.get("C", "N"), parts.get("I", "N"), parts.get("A", "N")
        scope_changed = False
        c_hit, i_hit, a_hit = c_v in ("C", "P"), i_v in ("C", "P"), a_v in ("C", "P")
        high_ci = (c_v == "C" and i_v == "C")

    is_dos_only = a_hit and not c_hit and not i_hit
    if c_hit and i_hit and a_hit:
        impact = ("RCE / Full" if av == "Remote" else "LPE / Full") if high_ci else "C/I/A"
    elif i_hit and not c_hit and not a_hit:
        impact = "Integrity"
    elif i_hit and a_hit and not c_hit:
        impact = "Write / DoS"
    elif c_hit and i_hit and not a_hit:
        impact = "Read / Write"
    elif c_hit and a_hit and not i_hit:
        impact = "Info Leak / DoS"
    elif c_hit and not i_hit and not a_hit:
        impact = "Info Leak"
    elif is_dos_only:
        impact = "DoS"
    else:
        impact = ""
    if scope_changed:
        impact = f"{impact} · Scope↑" if impact else "Scope↑"

    av_rank = {"Remote": 0, "Adjacent": 2, "Local": 4, "Physical": 6}.get(av, 8)
    bits = [x for x in (auth, impact) if x]
    return {
        "vector_raw": vector, "av": av, "auth": auth, "impact": impact,
        "is_remote": av == "Remote", "is_unauth": is_unauth, "is_dos_only": is_dos_only,
        "exposure_rank": av_rank + (0 if is_unauth else 1),
        "exposure_short": f"{av} · {' · '.join(bits)}" if bits else av,
    }


raw_text = json_path.read_text(encoding="utf-8", errors="replace").strip()
data = json.loads(raw_text) if raw_text else {"Results": []}
os_info = get_os_info()
scan_time = dt.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")

vulns = []
seen = set()
for res in data.get("Results") or []:
    target = res.get("Target", "")
    for v in res.get("Vulnerabilities") or []:
        cve = v.get("VulnerabilityID", "UNKNOWN")
        pkg = v.get("PkgName", "")
        inst = v.get("InstalledVersion", "")
        fixed = v.get("FixedVersion", "") or ""
        key = (cve, pkg, inst, target)
        if key in seen:
            continue
        seen.add(key)
        sev = (v.get("Severity") or "UNKNOWN").upper()
        if sev not in SEVERITY_RANK:
            sev = "UNKNOWN"
        cvss_score, cvss_vec = None, ""
        cmap = v.get("CVSS") or {}
        for src in ("nvd", "ubuntu", "redhat", "ghsa"):
            if src in cmap and isinstance(cmap[src], dict):
                if cvss_score is None and cmap[src].get("V3Score") is not None:
                    cvss_score = cmap[src]["V3Score"]
                if not cvss_vec and cmap[src].get("V3Vector"):
                    cvss_vec = cmap[src]["V3Vector"]
        for sd in cmap.values():
            if isinstance(sd, dict):
                if cvss_score is None and sd.get("V3Score") is not None:
                    cvss_score = sd["V3Score"]
                if not cvss_vec and sd.get("V3Vector"):
                    cvss_vec = sd["V3Vector"]
        if not cvss_vec:
            for sd in cmap.values():
                if isinstance(sd, dict) and sd.get("V2Vector"):
                    cvss_vec = sd["V2Vector"]
                    break
        exp = parse_cvss_vector(cvss_vec)
        url = v.get("PrimaryURL") or (f"https://nvd.nist.gov/vuln/detail/{cve}" if cve.startswith("CVE-") else "")
        vulns.append({
            "id": cve, "pkg": pkg, "installed": inst, "fixed": fixed, "fixable": bool(fixed),
            "severity": sev, "cvss": cvss_score, "cvss_vector": exp["vector_raw"],
            "av": exp["av"], "auth": exp["auth"], "impact": exp["impact"],
            "is_remote": exp["is_remote"], "is_unauth": exp["is_unauth"],
            "is_dos_only": exp["is_dos_only"], "exposure_rank": exp["exposure_rank"],
            "exposure_short": exp["exposure_short"],
            "title": v.get("Title") or "", "description": v.get("Description") or "",
            "url": url, "published": (v.get("PublishedDate") or "")[:10],
        })

skipped_cnt = 0
skipped_vers = []
if ignore_inactive and platform.system() == "Linux":
    rk = os_info["kernel"]
    mb = re.match(r"^(\d+\.\d+\.\d+-\d+)", rk)
    rbase = mb.group(1) if mb else rk
    kept, sv = [], set()
    for v in vulns:
        m = VERSIONED_KERNEL_PKG_RE.match(v["pkg"])
        if m and m.group(1) not in (rk, rbase):
            skipped_cnt += 1
            sv.add(m.group(1))
            continue
        kept.append(v)
    vulns = kept
    skipped_vers = sorted(sv)

vulns.sort(key=lambda x: (SEVERITY_RANK.get(x["severity"], 99), 0 if x["fixable"] else 1, -(x["cvss"] or 0.0), x["pkg"], x["id"]))

total = Counter(v["severity"] for v in vulns)
fixable = Counter(v["severity"] for v in vulns if v["fixable"])
remote = Counter(v["severity"] for v in vulns if v["is_remote"])


def sev_badge(sev):
    fg, bg = SEVERITY_COLORS.get(sev, SEVERITY_COLORS["UNKNOWN"])
    return f'<span style="display:inline-block;padding:2px 8px;border-radius:4px;font-weight:700;font-size:12px;color:{fg};background:{bg};">{html.escape(sev)}</span>'


def exp_cell(v):
    av = v["av"]
    if not av:
        return '<span class="muted">-</span>'
    fg, bg = VECTOR_COLORS.get(av, ("#4b5563", "#f3f4f6"))
    bits = [x for x in (v["auth"], v["impact"]) if x]
    sub = f'<div class="exp-sub">{html.escape(" · ".join(bits))}</div>' if bits else ""
    tip = f' title="{html.escape(v["cvss_vector"])}"' if v["cvss_vector"] else ""
    return f'<div{tip}><span style="display:inline-block;padding:1px 6px;border-radius:4px;font-weight:700;font-size:11px;color:{fg};background:{bg};">{html.escape(av)}</span>{sub}</div>'


cards = "".join(
    f'<div class="card" style="border-top:4px solid {SEVERITY_COLORS[s][0]};">'
    f'<div class="card-label" style="color:{SEVERITY_COLORS[s][0]};">{s}</div>'
    f'<div class="card-num">{total[s]}</div>'
    f'<div class="card-sub">{fixable[s]} fixable &middot; {remote[s]} remote</div></div>'
    for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
)

rows = []
for v in vulns:
    link = f'<a href="{html.escape(v["url"])}" target="_blank" rel="noopener">{html.escape(v["id"])}</a>' if v["url"] else html.escape(v["id"])
    fcell = f'<code>{html.escape(v["fixed"])}</code>' if v["fixable"] else '<span class="muted">No fix yet</span>'
    cval = f'{v["cvss"]:.1f}' if isinstance(v["cvss"], (int, float)) else ""
    erank = "" if v["exposure_rank"] == 99 else str(v["exposure_rank"])
    desc = html.escape((v["title"] or v["description"])[:220])
    rows.append(
        f'<tr data-sev="{html.escape(v["severity"])}" data-sev-rank="{SEVERITY_RANK.get(v["severity"],99)}" '
        f'data-cve="{html.escape(v["id"])}" data-pkg="{html.escape(v["pkg"].lower())}" '
        f'data-installed="{html.escape(v["installed"].lower())}" data-fixed="{html.escape(v["fixed"].lower())}" '
        f'data-fixable="{"1" if v["fixable"] else "0"}" data-exp-rank="{erank}" '
        f'data-av="{html.escape(v["av"].lower())}" data-unauth="{"1" if v["is_unauth"] else "0"}" '
        f'data-dos-only="{"1" if v["is_dos_only"] else "0"}" data-cvss="{cval}" '
        f'data-published="{html.escape(v["published"])}" data-summary="{html.escape((v["title"] or v["description"])[:80].lower())}">'
        f'<td>{sev_badge(v["severity"])}</td><td style="white-space:nowrap;">{link}</td>'
        f'<td><code>{html.escape(v["pkg"])}</code></td><td><code>{html.escape(v["installed"])}</code></td>'
        f'<td>{fcell}</td><td>{exp_cell(v)}</td>'
        f'<td style="text-align:right;font-variant-numeric:tabular-nums;">{cval or "-"}</td>'
        f'<td style="white-space:nowrap;">{html.escape(v["published"] or "-")}</td>'
        f'<td class="desc">{desc}</td></tr>'
    )

tbody = "\n".join(rows) if rows else '<tr><td colspan="9" style="text-align:center;padding:24px;color:#15803d;font-weight:600;">No vulnerabilities found for the configured severity levels.</td></tr>'
reboot_html = (
    f'<span style="color:#b91c1c;font-weight:700;">Yes</span>' + (f' ({html.escape(os_info["reboot_pkgs"])})' if os_info["reboot_pkgs"] else "")
    if os_info["reboot_required"] == "Yes" else '<span style="color:#15803d;">No</span>'
)
inactive_html = (
    f'<div><strong>Inactive Kernels Skipped:</strong> {skipped_cnt} CVEs (<code>{html.escape(", ".join(skipped_vers))}</code>)</div>'
    if skipped_cnt > 0 else ""
)
upstream_html = (
    f'<div><strong>CVE Tracker:</strong> Upstream <code>{html.escape(upstream_note)}</code></div>'
    if upstream_note else ""
)
rem_tot = sum(remote.values())
rem_unauth = sum(1 for v in vulns if v["is_remote"] and v["is_unauth"])
loc_tot = sum(1 for v in vulns if v["av"] == "Local")
non_dos = sum(1 for v in vulns if not v["is_dos_only"])

report_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>OS CVE Report — {html.escape(os_info["hostname"])} ({scan_time[:10]})</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; padding: 24px; background: #f8fafc; color: #0f172a; }}
  .container {{ max-width: 1320px; margin: 0 auto; }}
  h1 {{ margin: 0 0 8px 0; font-size: 24px; }}
  .meta {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px 18px; margin-bottom: 18px; display: flex; flex-wrap: wrap; gap: 18px; font-size: 13px; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin-bottom: 18px; }}
  .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px 16px; }}
  .card-label {{ font-size: 12px; font-weight: 700; letter-spacing: 0.04em; }}
  .card-num {{ font-size: 28px; font-weight: 700; margin: 4px 0; }}
  .card-sub {{ font-size: 12px; color: #64748b; }}
  .controls {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 10px; }}
  .filter-group {{ display: inline-flex; flex-wrap: wrap; gap: 6px; align-items: center; }}
  .filter-sep {{ width: 1px; height: 22px; background: #cbd5e1; margin: 0 4px; }}
  .btn {{ padding: 6px 12px; border: 1px solid #cbd5e1; background: #fff; border-radius: 6px; cursor: pointer; font-size: 13px; }}
  .btn.active {{ background: #0f172a; color: #fff; border-color: #0f172a; }}
  .btn-exp.active {{ background: #991b1b; color: #fff; border-color: #991b1b; }}
  .exp-sub {{ font-size: 11px; color: #475569; margin-top: 2px; white-space: nowrap; }}
  .count-label {{ font-size: 12px; color: #64748b; margin-left: auto; }}
  input[type="search"] {{ padding: 6px 10px; border: 1px solid #cbd5e1; border-radius: 6px; font-size: 13px; min-width: 240px; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; overflow: hidden; font-size: 13px; }}
  th, td {{ padding: 9px 10px; border-bottom: 1px solid #e2e8f0; text-align: left; vertical-align: top; }}
  th {{ background: #f1f5f9; font-weight: 600; color: #334155; position: sticky; top: 0; user-select: none; white-space: nowrap; }}
  th.sortable {{ cursor: pointer; }}
  th.sortable:hover {{ background: #e2e8f0; }}
  th .sort-ind {{ display: inline-block; margin-left: 5px; font-size: 11px; color: #94a3b8; }}
  th.sorted-asc .sort-ind, th.sorted-desc .sort-ind {{ color: #0f172a; }}
  tr:hover {{ background: #f8fafc; }}
  code {{ background: #f1f5f9; padding: 1px 4px; border-radius: 3px; font-size: 12px; }}
  a {{ color: #1d4ed8; text-decoration: none; }}
  a:hover {{ text-decoration: underline; }}
  .muted {{ color: #94a3b8; font-style: italic; }}
  .desc {{ max-width: 380px; color: #334155; }}
  .footer {{ margin-top: 14px; font-size: 12px; color: #64748b; }}
</style>
</head>
<body>
<div class="container">
  <h1>Host OS CVE Report — {html.escape(os_info["hostname"])}</h1>
  <div class="meta">
    <div><strong>OS:</strong> {html.escape(os_info["os"])}</div>
    {upstream_html}
    <div><strong>Kernel:</strong> <code>{html.escape(os_info["kernel"])}</code> ({html.escape(os_info["arch"])})</div>
    <div><strong>Scan Time:</strong> {html.escape(scan_time)}</div>
    <div><strong>Scope:</strong> <code>trivy rootfs --pkg-types {html.escape(pkg_types)}</code></div>
    <div><strong>Reboot Required:</strong> {reboot_html}</div>
    {inactive_html}
  </div>
  <div class="cards">{cards}</div>
  <div class="controls">
    <div class="filter-group" id="scope-filters">
      <button class="btn active" onclick="setFilter('all', this)">All ({len(vulns)})</button>
      <button class="btn" onclick="setFilter('fixable', this)">Fixable Only ({sum(fixable.values())})</button>
      <button class="btn" onclick="setFilter('crit_high', this)">Critical &amp; High ({total['CRITICAL'] + total['HIGH']})</button>
    </div>
    <span class="filter-sep"></span>
    <div class="filter-group" id="exp-filters">
      <button class="btn btn-exp active" onclick="setExpFilter('any', this)">Any Exposure</button>
      <button class="btn btn-exp" onclick="setExpFilter('remote', this)">Remote ({rem_tot})</button>
      <button class="btn btn-exp" onclick="setExpFilter('remote_unauth', this)">Remote Unauth ({rem_unauth})</button>
      <button class="btn btn-exp" onclick="setExpFilter('local', this)">Local ({loc_tot})</button>
      <button class="btn btn-exp" onclick="setExpFilter('non_dos', this)">Non-DoS ({non_dos})</button>
    </div>
    <span class="count-label" id="visible-count">Showing {len(vulns)} of {len(vulns)}</span>
    <input type="search" id="q" placeholder="Filter by CVE, package, exposure, description..." oninput="applyFilters()">
  </div>
  <table id="cve-table">
    <thead>
      <tr>
        <th class="sortable sorted-asc" data-sort="sevRank" data-type="num" data-default-dir="asc" onclick="sortBy(this)">Severity<span class="sort-ind">&#9650;</span></th>
        <th class="sortable" data-sort="cve" data-type="str" data-default-dir="desc" onclick="sortBy(this)">CVE<span class="sort-ind">&#8645;</span></th>
        <th class="sortable" data-sort="pkg" data-type="str" data-default-dir="asc" onclick="sortBy(this)">Package<span class="sort-ind">&#8645;</span></th>
        <th class="sortable" data-sort="installed" data-type="str" data-default-dir="asc" onclick="sortBy(this)">Installed<span class="sort-ind">&#8645;</span></th>
        <th class="sortable" data-sort="fixed" data-type="str" data-default-dir="asc" onclick="sortBy(this)">Fixed Version<span class="sort-ind">&#8645;</span></th>
        <th class="sortable" data-sort="expRank" data-type="num" data-default-dir="asc" onclick="sortBy(this)">Exposure<span class="sort-ind">&#8645;</span></th>
        <th class="sortable" data-sort="cvss" data-type="num" data-default-dir="desc" onclick="sortBy(this)" style="text-align:right;">CVSS<span class="sort-ind">&#8645;</span></th>
        <th class="sortable" data-sort="published" data-type="str" data-default-dir="desc" onclick="sortBy(this)">Published<span class="sort-ind">&#8645;</span></th>
        <th class="sortable" data-sort="summary" data-type="str" data-default-dir="asc" onclick="sortBy(this)">Summary<span class="sort-ind">&#8645;</span></th>
      </tr>
    </thead>
    <tbody>{tbody}</tbody>
  </table>
  <div class="footer">Generated by trivy_os_scan_once.sh on {html.escape(os_info["hostname"])}. Click any column header to sort; hover an Exposure badge for the raw CVSS vector.</div>
</div>
<script>
  let mode = 'all', expMode = 'any', currentSort = {{ key: 'sevRank', dir: 'asc' }};
  function setFilter(m, btn) {{
    mode = m;
    document.querySelectorAll('#scope-filters .btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active'); applyFilters();
  }}
  function setExpFilter(m, btn) {{
    expMode = m;
    document.querySelectorAll('#exp-filters .btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active'); applyFilters();
  }}
  function applyFilters() {{
    const q = document.getElementById('q').value.toLowerCase();
    const rows = document.querySelectorAll('#cve-table tbody tr[data-sev]');
    let vis = 0;
    rows.forEach(tr => {{
      const sev = tr.dataset.sev, fix = tr.dataset.fixable === '1', av = tr.dataset.av || '', unauth = tr.dataset.unauth === '1', dos = tr.dataset.dosOnly === '1';
      let ok = true;
      if (mode === 'fixable') ok = fix;
      else if (mode === 'crit_high') ok = (sev === 'CRITICAL' || sev === 'HIGH');
      if (ok && expMode === 'remote') ok = (av === 'remote');
      else if (ok && expMode === 'remote_unauth') ok = (av === 'remote' && unauth);
      else if (ok && expMode === 'local') ok = (av === 'local');
      else if (ok && expMode === 'non_dos') ok = !dos;
      if (ok && q) ok = tr.textContent.toLowerCase().includes(q);
      tr.style.display = ok ? '' : 'none';
      if (ok) vis++;
    }});
    const el = document.getElementById('visible-count');
    if (el) el.textContent = 'Showing ' + vis + ' of ' + rows.length;
  }}
  function sortBy(th) {{
    const key = th.dataset.sort, type = th.dataset.type, def = th.dataset.defaultDir || 'asc';
    const dir = (currentSort.key === key) ? (currentSort.dir === 'asc' ? 'desc' : 'asc') : def;
    currentSort = {{ key, dir }};
    document.querySelectorAll('#cve-table thead th.sortable').forEach(h => {{
      h.classList.remove('sorted-asc', 'sorted-desc');
      const ind = h.querySelector('.sort-ind'); if (ind) ind.innerHTML = '&#8645;';
    }});
    th.classList.add(dir === 'asc' ? 'sorted-asc' : 'sorted-desc');
    const ind = th.querySelector('.sort-ind'); if (ind) ind.innerHTML = (dir === 'asc') ? '&#9650;' : '&#9660;';
    const tbody = document.querySelector('#cve-table tbody');
    const rows = Array.from(tbody.querySelectorAll('tr[data-sev]'));
    const mult = dir === 'asc' ? 1 : -1;
    rows.sort((a, b) => {{
      const av = a.dataset[key] ?? '', bv = b.dataset[key] ?? '';
      if (av === '' && bv === '') return 0;
      if (av === '') return 1;
      if (bv === '') return -1;
      const cmp = (type === 'num')
        ? (parseFloat(av) - parseFloat(bv)) * mult
        : av.localeCompare(bv, undefined, {{ numeric: true, sensitivity: 'base' }}) * mult;
      if (cmp !== 0) return cmp;
      const sc = parseFloat(a.dataset.sevRank) - parseFloat(b.dataset.sevRank);
      return sc !== 0 ? sc : (parseFloat(b.dataset.cvss || '-1') - parseFloat(a.dataset.cvss || '-1'));
    }});
    rows.forEach(r => tbody.appendChild(r));
  }}
</script>
</body>
</html>
"""

html_path.write_text(report_html, encoding="utf-8")

print("")
print(f"=== OS CVE Summary: {os_info['hostname']} ({os_info['os']} / {os_info['kernel']}) ===")
if upstream_note:
    print(f"  CVE Tracker: Upstream {upstream_note}")
# Warn if Trivy matched an unsupported OS (e.g., Debian sid) with 0 results
os_meta = (data.get("Metadata") or {}).get("OS") or {}
if not vulns and os_meta and ("sid" in str(os_meta.get("Name", "")).lower() or os_meta.get("EOSL")):
    print(f"  WARNING: Trivy detected OS '{os_meta.get('Family')} {os_meta.get('Name')}', which may not have CVE mappings!")
print(f"  CRITICAL : {total['CRITICAL']:>4}  ({fixable['CRITICAL']} fixable, {remote['CRITICAL']} remote)")
print(f"  HIGH     : {total['HIGH']:>4}  ({fixable['HIGH']} fixable, {remote['HIGH']} remote)")
print(f"  MEDIUM   : {total['MEDIUM']:>4}  ({fixable['MEDIUM']} fixable, {remote['MEDIUM']} remote)")
print(f"  LOW      : {total['LOW']:>4}  ({fixable['LOW']} fixable, {remote['LOW']} remote)")
print(f"  TOTAL    : {len(vulns):>4}  ({sum(fixable.values())} fixable, {rem_tot} remote)")
if skipped_cnt > 0:
    print(f"  (Skipped {skipped_cnt} CVEs from inactive kernels: {', '.join(skipped_vers)})")
if os_info["reboot_required"] == "Yes":
    print(f"  Reboot required: YES ({os_info['reboot_pkgs']})")
print("")
PYEOF

# --- Step 3: Save and/or open HTML report ---
resolve_dest() {
  local raw="$1"
  if [[ -d "$raw" ]]; then
    echo "${raw%/}/${DEFAULT_FILENAME}"
  else
    mkdir -p "$(dirname "$raw")"
    echo "$raw"
  fi
}

FINAL_PATH=""

if [[ "$NON_INTERACTIVE" == "true" || -n "$OUTPUT_PATH" || -n "$OPEN_BROWSER" ]]; then
  if [[ -n "$OUTPUT_PATH" ]]; then
    FINAL_PATH="$(resolve_dest "$OUTPUT_PATH")"
  else
    FINAL_PATH="$(pwd)/${DEFAULT_FILENAME}"
  fi
  cp "$TMP_HTML" "$FINAL_PATH"
  echo "HTML report saved to: $FINAL_PATH"
  if [[ "$OPEN_BROWSER" == "true" ]]; then
    open_in_browser "$FINAL_PATH" || true
  fi
else
  echo "What would you like to do with the HTML report?"
  echo "  1) Save to ./${DEFAULT_FILENAME} and open in browser [Recommended]"
  echo "  2) Open directly in browser (saved in /tmp/${DEFAULT_FILENAME})"
  echo "  3) Save to a custom path (do not open)"
  echo "  4) Discard HTML report (summary only)"
  echo ""
  read -r -p "Selection [1]: " action
  action="${action:-1}"
  case "$action" in
    1)
      FINAL_PATH="$(pwd)/${DEFAULT_FILENAME}"
      cp "$TMP_HTML" "$FINAL_PATH"
      echo "HTML report saved to: $FINAL_PATH"
      open_in_browser "$FINAL_PATH" || true
      ;;
    2)
      FINAL_PATH="/tmp/${DEFAULT_FILENAME}"
      cp "$TMP_HTML" "$FINAL_PATH"
      echo "HTML report saved to: $FINAL_PATH"
      open_in_browser "$FINAL_PATH" || true
      ;;
    3)
      read -r -p "Save path [./${DEFAULT_FILENAME}]: " custom_path
      custom_path="${custom_path:-./${DEFAULT_FILENAME}}"
      # Expand leading ~ if entered
      custom_path="${custom_path/#\~/$HOME}"
      FINAL_PATH="$(resolve_dest "$custom_path")"
      cp "$TMP_HTML" "$FINAL_PATH"
      echo "HTML report saved to: $FINAL_PATH"
      ;;
    4)
      echo "HTML report discarded."
      ;;
    *)
      FINAL_PATH="$(pwd)/${DEFAULT_FILENAME}"
      cp "$TMP_HTML" "$FINAL_PATH"
      echo "Unrecognized selection; saved report to: $FINAL_PATH"
      ;;
  esac
fi
