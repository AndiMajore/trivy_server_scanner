#!/usr/bin/env python3
"""Daily Host OS & Installed Libraries CVE Scanner powered by Trivy.

Runs `trivy rootfs` against the local host OS (excluding Docker storage and
virtual filesystems), tracks day-over-day CVE changes, builds a standalone
interactive HTML report, and emails a concise summary with the HTML report
attached.

Uses only the Python 3 standard library.
"""

from __future__ import annotations

import argparse
import datetime as dt
import email.message
import html
import json
import os
import platform
import re
import smtplib
import socket
import ssl
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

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


def parse_cvss_vector(vector: str) -> dict[str, Any]:
    """Parse a CVSS v3.x (or v2) vector string into human-readable exposure fields."""
    empty = {
        "vector_raw": vector or "",
        "av": "",
        "auth": "",
        "impact": "",
        "scope_changed": False,
        "is_remote": False,
        "is_unauth": False,
        "is_dos_only": False,
        "exposure_rank": 99,
        "exposure_short": "",
    }
    if not vector:
        return empty

    parts: dict[str, str] = {}
    for token in vector.strip("()").split("/"):
        if ":" in token:
            k, val = token.split(":", 1)
            parts[k.upper()] = val.upper()

    av_code = parts.get("AV", "")
    av_map = {"N": "Remote", "A": "Adjacent", "L": "Local", "P": "Physical"}
    av = av_map.get(av_code, "")
    if not av:
        return empty

    is_v3 = vector.upper().startswith("CVSS:3") or "PR" in parts
    if is_v3:
        pr = parts.get("PR", "")
        ui = parts.get("UI", "")
        if pr == "N":
            auth = "Unauth (UI)" if ui == "R" else "Unauth"
            is_unauth = True
        elif pr == "L":
            auth = "Low Priv"
            is_unauth = False
        elif pr == "H":
            auth = "High Priv"
            is_unauth = False
        else:
            auth = ""
            is_unauth = False

        c_val = parts.get("C", "N")
        i_val = parts.get("I", "N")
        a_val = parts.get("A", "N")
        scope_changed = parts.get("S", "U") == "C"
        c_hit = c_val in ("H", "L")
        i_hit = i_val in ("H", "L")
        a_hit = a_val in ("H", "L")
        high_ci = c_val == "H" and i_val == "H"
    else:
        au = parts.get("AU", "")
        is_unauth = au == "N"
        auth = "Unauth" if is_unauth else ("Auth" if au else "")
        c_val = parts.get("C", "N")
        i_val = parts.get("I", "N")
        a_val = parts.get("A", "N")
        scope_changed = False
        c_hit = c_val in ("C", "P")
        i_hit = i_val in ("C", "P")
        a_hit = a_val in ("C", "P")
        high_ci = c_val == "C" and i_val == "C"

    is_dos_only = a_hit and not c_hit and not i_hit
    if c_hit and i_hit and a_hit:
        if high_ci:
            impact = "RCE / Full" if av == "Remote" else "LPE / Full"
        else:
            impact = "C/I/A"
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

    if scope_changed and impact:
        impact = f"{impact} · Scope↑"
    elif scope_changed:
        impact = "Scope↑"

    av_rank = {"Remote": 0, "Adjacent": 2, "Local": 4, "Physical": 6}.get(av, 8)
    exposure_rank = av_rank + (0 if is_unauth else 1)

    detail_bits = [x for x in (auth, impact) if x]
    exposure_short = f"{av} · {' · '.join(detail_bits)}" if detail_bits else av

    return {
        "vector_raw": vector,
        "av": av,
        "auth": auth,
        "impact": impact,
        "scope_changed": scope_changed,
        "is_remote": av == "Remote",
        "is_unauth": is_unauth,
        "is_dos_only": is_dos_only,
        "exposure_rank": exposure_rank,
        "exposure_short": exposure_short,
    }

DEFAULT_SKIP_DIRS = [
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/tmp",
    "/var/tmp",
    "/mnt",
    "/media",
    "/srv/docker",
    "/data/docker",
    "/var/lib/docker",
    "/var/lib/containerd",
    "/data/backups",
    "/var/lib/trivy-os-scanner",
]

VERSIONED_KERNEL_PKG_RE = re.compile(
    r"^linux-(?:image(?:-unsigned)?|modules(?:-extra)?|headers|tools|cloud-tools|buildinfo|objects-[a-z0-9-]+|signatures-[a-z0-9-]+)-(\d+\.\d+\.\d+-\d+(?:-[a-z0-9-]+)?)$"
)


def filter_inactive_kernels(
    vulns: list[dict[str, Any]], running_kernel: str
) -> tuple[list[dict[str, Any]], int, list[str]]:
    """Filter out CVEs belonging only to non-running versioned kernel packages.

    Returns (kept_vulns, skipped_count, sorted_skipped_kernel_versions).
    """
    m_base = re.match(r"^(\d+\.\d+\.\d+-\d+)", running_kernel)
    running_base = m_base.group(1) if m_base else running_kernel

    kept: list[dict[str, Any]] = []
    skipped_count = 0
    skipped_versions: set[str] = set()

    for v in vulns:
        m = VERSIONED_KERNEL_PKG_RE.match(v["pkg"])
        if m:
            pkg_kver = m.group(1)
            if pkg_kver != running_kernel and pkg_kver != running_base:
                skipped_count += 1
                skipped_versions.add(pkg_kver)
                continue
        kept.append(v)

    return kept, skipped_count, sorted(skipped_versions)


def load_env_file(path: Path) -> dict[str, str]:
    """Parse a simple KEY=VALUE env file without requiring python-dotenv."""
    cfg: dict[str, str] = {}
    if not path.exists():
        return cfg
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        cfg[key] = val
    return cfg


def get_cfg(cfg: dict[str, str], key: str, default: str = "") -> str:
    return os.environ.get(key, cfg.get(key, default)).strip()


def get_bool(cfg: dict[str, str], key: str, default: bool = False) -> bool:
    val = get_cfg(cfg, key, "true" if default else "false").lower()
    return val in ("1", "true", "yes", "on")


def get_os_info() -> dict[str, str]:
    os_pretty = platform.platform()
    os_release = Path("/etc/os-release")
    if os_release.exists():
        for line in os_release.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("PRETTY_NAME="):
                os_pretty = line.split("=", 1)[1].strip().strip('"')
                break
    reboot_required = Path("/var/run/reboot-required").exists()
    reboot_pkgs = ""
    reboot_pkgs_path = Path("/var/run/reboot-required.pkgs")
    if reboot_pkgs_path.exists():
        reboot_pkgs = ", ".join(
            sorted(set(p.strip() for p in reboot_pkgs_path.read_text(encoding="utf-8", errors="replace").splitlines() if p.strip()))
        )
    return {
        "hostname": socket.gethostname(),
        "os": os_pretty,
        "kernel": platform.release(),
        "arch": platform.machine(),
        "reboot_required": "Yes" if reboot_required else "No",
        "reboot_pkgs": reboot_pkgs,
    }


def run_trivy(cfg: dict[str, str], scan_target: str) -> dict[str, Any]:
    trivy_bin = get_cfg(cfg, "TRIVY_BIN", "trivy")
    pkg_types = get_cfg(cfg, "PKG_TYPES", "os")
    severities = get_cfg(cfg, "SEVERITIES", "CRITICAL,HIGH,MEDIUM,LOW")
    ignore_unfixed = get_bool(cfg, "IGNORE_UNFIXED", False)
    timeout = get_cfg(cfg, "TRIVY_TIMEOUT", "15m")

    extra_skip = [s.strip() for s in get_cfg(cfg, "SKIP_DIRS", "").split(",") if s.strip()]
    skip_dirs = extra_skip if extra_skip else DEFAULT_SKIP_DIRS

    cmd = [
        trivy_bin,
        "rootfs",
        "--scanners", "vuln",
        "--pkg-types", pkg_types,
        "--severity", severities,
        "--format", "json",
        "--timeout", timeout,
        "--quiet",
    ]
    if ignore_unfixed:
        cmd.append("--ignore-unfixed")

    # Skip dirs only matter when traversing filesystem (e.g., os,library),
    # and are safe to include in all modes.
    for d in skip_dirs:
        cmd.extend(["--skip-dirs", d])

    cmd.append(scan_target)

    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Trivy failed (exit {proc.returncode}):\n"
            f"CMD: {' '.join(cmd)}\n"
            f"STDERR: {proc.stderr.strip()}"
        )
    if not proc.stdout.strip():
        return {"Results": []}
    return json.loads(proc.stdout)


def extract_vulns(trivy_data: dict[str, Any]) -> list[dict[str, Any]]:
    vulns: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()

    for res in trivy_data.get("Results") or []:
        target = res.get("Target", "")
        res_class = res.get("Class", "")
        res_type = res.get("Type", "")
        for v in res.get("Vulnerabilities") or []:
            cve = v.get("VulnerabilityID", "UNKNOWN")
            pkg = v.get("PkgName", "")
            installed = v.get("InstalledVersion", "")
            fixed = v.get("FixedVersion", "") or ""
            dedup_key = (cve, pkg, installed, target)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)

            sev = (v.get("Severity") or "UNKNOWN").upper()
            if sev not in SEVERITY_RANK:
                sev = "UNKNOWN"

            # Pick best available CVSS v3 score and vector
            cvss_score = None
            cvss_vector = ""
            cvss_map = v.get("CVSS") or {}
            for src in ("nvd", "ubuntu", "redhat", "ghsa"):
                if src in cvss_map and isinstance(cvss_map[src], dict):
                    if cvss_score is None and cvss_map[src].get("V3Score") is not None:
                        cvss_score = cvss_map[src]["V3Score"]
                    if not cvss_vector and cvss_map[src].get("V3Vector"):
                        cvss_vector = cvss_map[src]["V3Vector"]
            for src_data in cvss_map.values():
                if isinstance(src_data, dict):
                    if cvss_score is None and src_data.get("V3Score") is not None:
                        cvss_score = src_data["V3Score"]
                    if not cvss_vector and src_data.get("V3Vector"):
                        cvss_vector = src_data["V3Vector"]
            if not cvss_vector:
                for src_data in cvss_map.values():
                    if isinstance(src_data, dict) and src_data.get("V2Vector"):
                        cvss_vector = src_data["V2Vector"]
                        break

            exp = parse_cvss_vector(cvss_vector)

            primary_url = v.get("PrimaryURL") or (
                f"https://ubuntu.com/security/{cve}" if cve.startswith("CVE-") else ""
            )
            vulns.append({
                "id": cve,
                "pkg": pkg,
                "installed": installed,
                "fixed": fixed,
                "fixable": bool(fixed),
                "severity": sev,
                "status": v.get("Status", ""),
                "cvss": cvss_score,
                "cvss_vector": exp["vector_raw"],
                "av": exp["av"],
                "auth": exp["auth"],
                "impact": exp["impact"],
                "is_remote": exp["is_remote"],
                "is_unauth": exp["is_unauth"],
                "is_dos_only": exp["is_dos_only"],
                "exposure_rank": exp["exposure_rank"],
                "exposure_short": exp["exposure_short"],
                "title": v.get("Title") or "",
                "description": v.get("Description") or "",
                "url": primary_url,
                "ubuntu_url": f"https://ubuntu.com/security/{cve}" if cve.startswith("CVE-") else "",
                "target": target,
                "class": res_class,
                "type": res_type,
                "published": (v.get("PublishedDate") or "")[:10],
            })

    vulns.sort(
        key=lambda x: (
            SEVERITY_RANK.get(x["severity"], 99),
            0 if x["fixable"] else 1,
            -(x["cvss"] or 0.0),
            x["pkg"],
            x["id"],
        )
    )
    return vulns


def compute_diff(
    vulns: list[dict[str, Any]], state_file: Path
) -> tuple[set[tuple[str, str]], set[tuple[str, str]], bool]:
    """Compare current (cve, pkg) set with previous run. Returns (added, resolved, had_prev)."""
    current = {(v["id"], v["pkg"]) for v in vulns}
    if not state_file.exists():
        return set(), set(), False
    try:
        prev_raw = json.loads(state_file.read_text(encoding="utf-8"))
        prev = {(item[0], item[1]) for item in prev_raw.get("cve_pkgs", [])}
        return current - prev, prev - current, True
    except Exception:
        return set(), set(), False


def save_state(vulns: list[dict[str, Any]], state_file: Path, scan_time: str) -> None:
    state_file.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "scan_time": scan_time,
        "cve_pkgs": sorted({(v["id"], v["pkg"]) for v in vulns}),
    }
    state_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def severity_badge(sev: str) -> str:
    fg, bg = SEVERITY_COLORS.get(sev, SEVERITY_COLORS["UNKNOWN"])
    return (
        f'<span style="display:inline-block;padding:2px 8px;border-radius:4px;'
        f'font-weight:700;font-size:12px;color:{fg};background:{bg};">{html.escape(sev)}</span>'
    )


def exposure_cell_html(v: dict[str, Any]) -> str:
    av = v.get("av") or ""
    if not av:
        return '<span class="muted">-</span>'
    fg, bg = VECTOR_COLORS.get(av, ("#4b5563", "#f3f4f6"))
    detail_bits = [x for x in (v.get("auth"), v.get("impact")) if x]
    detail_html = (
        f'<div class="exp-sub">{html.escape(" · ".join(detail_bits))}</div>'
        if detail_bits
        else ""
    )
    tip = f' title="{html.escape(v.get("cvss_vector") or "")}"' if v.get("cvss_vector") else ""
    return (
        f'<div{tip}>'
        f'<span style="display:inline-block;padding:1px 6px;border-radius:4px;'
        f'font-weight:700;font-size:11px;color:{fg};background:{bg};">{html.escape(av)}</span>'
        f'{detail_html}</div>'
    )


def summarize_counts(vulns: list[dict[str, Any]]) -> tuple[Counter, Counter, Counter]:
    total = Counter(v["severity"] for v in vulns)
    fixable = Counter(v["severity"] for v in vulns if v["fixable"])
    remote = Counter(v["severity"] for v in vulns if v.get("is_remote"))
    return total, fixable, remote


def build_html_report(
    vulns: list[dict[str, Any]],
    os_info: dict[str, str],
    scan_time: str,
    added: set[tuple[str, str]],
    resolved: set[tuple[str, str]],
    had_prev: bool,
    pkg_types: str,
    skipped_inactive_count: int = 0,
    skipped_inactive_kernels: list[str] | None = None,
) -> str:
    total, fixable, remote = summarize_counts(vulns)
    remote_total = sum(remote.values())
    remote_unauth_total = sum(1 for v in vulns if v.get("is_remote") and v.get("is_unauth"))
    local_total = sum(1 for v in vulns if v.get("av") == "Local")
    non_dos_total = sum(1 for v in vulns if not v.get("is_dos_only"))

    cards_html = []
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        fg, bg = SEVERITY_COLORS[sev]
        cards_html.append(
            f'<div class="card" style="border-top:4px solid {fg};">'
            f'<div class="card-label" style="color:{fg};">{sev}</div>'
            f'<div class="card-num">{total[sev]}</div>'
            f'<div class="card-sub">{fixable[sev]} fixable &middot; {remote[sev]} remote</div>'
            f'</div>'
        )

    rows_html = []
    for v in vulns:
        is_new = had_prev and (v["id"], v["pkg"]) in added
        new_tag = ' <span class="tag-new">NEW</span>' if is_new else ""
        cve_link = (
            f'<a href="{html.escape(v["ubuntu_url"] or v["url"])}" target="_blank" rel="noopener">'
            f'{html.escape(v["id"])}</a>'
            if (v["ubuntu_url"] or v["url"])
            else html.escape(v["id"])
        )
        fix_cell = (
            f'<code>{html.escape(v["fixed"])}</code>'
            if v["fixable"]
            else '<span class="muted">No fix yet</span>'
        )
        cvss_val = f'{v["cvss"]:.1f}' if isinstance(v["cvss"], (int, float)) else ""
        cvss_str = cvss_val or "-"
        exp_rank = "" if v.get("exposure_rank", 99) == 99 else str(v["exposure_rank"])
        desc_short = html.escape((v["title"] or v["description"])[:220])
        rows_html.append(
            f'<tr data-sev="{html.escape(v["severity"])}" '
            f'data-sev-rank="{SEVERITY_RANK.get(v["severity"], 99)}" '
            f'data-cve="{html.escape(v["id"])}" '
            f'data-pkg="{html.escape(v["pkg"].lower())}" '
            f'data-installed="{html.escape(v["installed"].lower())}" '
            f'data-fixed="{html.escape(v["fixed"].lower())}" '
            f'data-fixable="{"1" if v["fixable"] else "0"}" '
            f'data-exp-rank="{exp_rank}" '
            f'data-av="{html.escape((v.get("av") or "").lower())}" '
            f'data-unauth="{"1" if v.get("is_unauth") else "0"}" '
            f'data-dos-only="{"1" if v.get("is_dos_only") else "0"}" '
            f'data-cvss="{cvss_val}" '
            f'data-published="{html.escape(v["published"] or "")}" '
            f'data-summary="{html.escape((v["title"] or v["description"])[:80].lower())}" '
            f'data-new="{"1" if is_new else "0"}">'
            f'<td>{severity_badge(v["severity"])}</td>'
            f'<td style="white-space:nowrap;">{cve_link}{new_tag}</td>'
            f'<td><code>{html.escape(v["pkg"])}</code></td>'
            f'<td><code>{html.escape(v["installed"])}</code></td>'
            f'<td>{fix_cell}</td>'
            f'<td>{exposure_cell_html(v)}</td>'
            f'<td style="text-align:right;font-variant-numeric:tabular-nums;">{cvss_str}</td>'
            f'<td style="white-space:nowrap;">{html.escape(v["published"] or "-")}</td>'
            f'<td class="desc">{desc_short}</td>'
            f'</tr>'
        )

    table_body = (
        "\n".join(rows_html)
        if rows_html
        else '<tr><td colspan="9" style="text-align:center;padding:24px;color:#15803d;font-weight:600;">No vulnerabilities found for the configured severity levels.</td></tr>'
    )

    diff_note = (
        f"<strong>{len(added)}</strong> new, <strong>{len(resolved)}</strong> resolved since previous scan"
        if had_prev
        else "First recorded scan (baseline created)"
    )

    reboot_html = (
        f'<span style="color:#b91c1c;font-weight:700;">Yes</span>'
        + (f' ({html.escape(os_info["reboot_pkgs"])})' if os_info["reboot_pkgs"] else "")
        if os_info["reboot_required"] == "Yes"
        else '<span style="color:#15803d;">No</span>'
    )

    inactive_html = ""
    if skipped_inactive_count > 0:
        klist = ", ".join(skipped_inactive_kernels or [])
        inactive_html = (
            f'<div><strong>Inactive Kernels Skipped:</strong> '
            f'{skipped_inactive_count} CVEs (<code>{html.escape(klist)}</code>)</div>'
        )

    return f"""<!DOCTYPE html>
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
  .meta div strong {{ color: #334155; }}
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
  .tag-new {{ display: inline-block; padding: 1px 5px; font-size: 10px; font-weight: 700; background: #7c3aed; color: #fff; border-radius: 3px; margin-left: 4px; vertical-align: middle; }}
  .footer {{ margin-top: 14px; font-size: 12px; color: #64748b; }}
</style>
</head>
<body>
<div class="container">
  <h1>Host OS CVE Report — {html.escape(os_info["hostname"])}</h1>
  <div class="meta">
    <div><strong>OS:</strong> {html.escape(os_info["os"])}</div>
    <div><strong>Kernel:</strong> <code>{html.escape(os_info["kernel"])}</code> ({html.escape(os_info["arch"])})</div>
    <div><strong>Scan Time:</strong> {html.escape(scan_time)}</div>
    <div><strong>Scope:</strong> <code>trivy rootfs --pkg-types {html.escape(pkg_types)}</code></div>
    <div><strong>Reboot Required:</strong> {reboot_html}</div>
    <div><strong>Delta:</strong> {diff_note}</div>
    {inactive_html}
  </div>
  <div class="cards">{"".join(cards_html)}</div>
  <div class="controls">
    <div class="filter-group" id="scope-filters">
      <button class="btn active" onclick="setFilter('all', this)">All ({len(vulns)})</button>
      <button class="btn" onclick="setFilter('fixable', this)">Fixable Only ({sum(fixable.values())})</button>
      <button class="btn" onclick="setFilter('crit_high', this)">Critical &amp; High ({total['CRITICAL'] + total['HIGH']})</button>
      <button class="btn" onclick="setFilter('new', this)">New Only ({len(added) if had_prev else 0})</button>
    </div>
    <span class="filter-sep"></span>
    <div class="filter-group" id="exp-filters">
      <button class="btn btn-exp active" onclick="setExpFilter('any', this)">Any Exposure</button>
      <button class="btn btn-exp" onclick="setExpFilter('remote', this)">Remote ({remote_total})</button>
      <button class="btn btn-exp" onclick="setExpFilter('remote_unauth', this)">Remote Unauth ({remote_unauth_total})</button>
      <button class="btn btn-exp" onclick="setExpFilter('local', this)">Local ({local_total})</button>
      <button class="btn btn-exp" onclick="setExpFilter('non_dos', this)">Non-DoS ({non_dos_total})</button>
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
    <tbody>
      {table_body}
    </tbody>
  </table>
  <div class="footer">Generated by trivy-os-scanner on {html.escape(os_info["hostname"])}. Click any column header to sort; hover an Exposure badge for the raw CVSS vector.</div>
</div>
<script>
  let mode = 'all';
  let expMode = 'any';
  let currentSort = {{ key: 'sevRank', dir: 'asc' }};

  function setFilter(m, btn) {{
    mode = m;
    document.querySelectorAll('#scope-filters .btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    applyFilters();
  }}

  function setExpFilter(m, btn) {{
    expMode = m;
    document.querySelectorAll('#exp-filters .btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    applyFilters();
  }}

  function applyFilters() {{
    const q = document.getElementById('q').value.toLowerCase();
    const rows = document.querySelectorAll('#cve-table tbody tr[data-sev]');
    let visible = 0;
    rows.forEach(tr => {{
      const sev = tr.dataset.sev;
      const fixable = tr.dataset.fixable === '1';
      const isNew = tr.dataset.new === '1';
      const av = tr.dataset.av || '';
      const unauth = tr.dataset.unauth === '1';
      const dosOnly = tr.dataset.dosOnly === '1';
      let ok = true;
      if (mode === 'fixable') ok = fixable;
      else if (mode === 'crit_high') ok = (sev === 'CRITICAL' || sev === 'HIGH');
      else if (mode === 'new') ok = isNew;

      if (ok && expMode === 'remote') ok = (av === 'remote');
      else if (ok && expMode === 'remote_unauth') ok = (av === 'remote' && unauth);
      else if (ok && expMode === 'local') ok = (av === 'local');
      else if (ok && expMode === 'non_dos') ok = !dosOnly;

      if (ok && q) ok = tr.textContent.toLowerCase().includes(q);
      tr.style.display = ok ? '' : 'none';
      if (ok) visible++;
    }});
    const el = document.getElementById('visible-count');
    if (el) el.textContent = 'Showing ' + visible + ' of ' + rows.length;
  }}

  function sortBy(th) {{
    const key = th.dataset.sort;
    const type = th.dataset.type;
    const defaultDir = th.dataset.defaultDir || 'asc';
    const dir = (currentSort.key === key)
      ? (currentSort.dir === 'asc' ? 'desc' : 'asc')
      : defaultDir;
    currentSort = {{ key, dir }};

    document.querySelectorAll('#cve-table thead th.sortable').forEach(h => {{
      h.classList.remove('sorted-asc', 'sorted-desc');
      const ind = h.querySelector('.sort-ind');
      if (ind) ind.innerHTML = '&#8645;';
    }});
    th.classList.add(dir === 'asc' ? 'sorted-asc' : 'sorted-desc');
    const ind = th.querySelector('.sort-ind');
    if (ind) ind.innerHTML = (dir === 'asc') ? '&#9650;' : '&#9660;';

    const tbody = document.querySelector('#cve-table tbody');
    const rows = Array.from(tbody.querySelectorAll('tr[data-sev]'));
    const mult = dir === 'asc' ? 1 : -1;

    rows.sort((a, b) => {{
      const av = a.dataset[key] ?? '';
      const bv = b.dataset[key] ?? '';
      const aEmpty = av === '';
      const bEmpty = bv === '';
      // Always keep missing values (e.g., '-' CVSS, 'No fix yet', empty dates) at the bottom
      if (aEmpty && bEmpty) return 0;
      if (aEmpty) return 1;
      if (bEmpty) return -1;

      let cmp = 0;
      if (type === 'num') {{
        cmp = (parseFloat(av) - parseFloat(bv)) * mult;
      }} else {{
        cmp = av.localeCompare(bv, undefined, {{ numeric: true, sensitivity: 'base' }}) * mult;
      }}
      if (cmp !== 0) return cmp;
      // Tie-breaker: Severity rank asc, then CVSS desc
      const sevCmp = parseFloat(a.dataset.sevRank) - parseFloat(b.dataset.sevRank);
      if (sevCmp !== 0) return sevCmp;
      return (parseFloat(b.dataset.cvss || '-1') - parseFloat(a.dataset.cvss || '-1'));
    }});

    rows.forEach(r => tbody.appendChild(r));
  }}
</script>
</body>
</html>
"""


def build_email_bodies(
    vulns: list[dict[str, Any]],
    os_info: dict[str, str],
    scan_time: str,
    added: set[tuple[str, str]],
    resolved: set[tuple[str, str]],
    had_prev: bool,
    report_filename: str,
    skipped_inactive_count: int = 0,
    skipped_inactive_kernels: list[str] | None = None,
) -> tuple[str, str]:
    total, fixable, remote = summarize_counts(vulns)
    actionable = [v for v in vulns if v["fixable"] and v["severity"] in ("CRITICAL", "HIGH")]
    unfixed_ch = [v for v in vulns if not v["fixable"] and v["severity"] in ("CRITICAL", "HIGH")]

    # Plain-text email body
    lines = [
        f"Daily OS CVE Summary for {os_info['hostname']}",
        f"OS: {os_info['os']} | Kernel: {os_info['kernel']} ({os_info['arch']})",
        f"Scan Time: {scan_time}",
        f"Reboot Required: {os_info['reboot_required']}"
        + (f" ({os_info['reboot_pkgs']})" if os_info["reboot_pkgs"] else ""),
        "",
        "Severity Breakdown (Total / Fixable / Remote):",
        f"  CRITICAL : {total['CRITICAL']:>4}  ({fixable['CRITICAL']} fixable, {remote['CRITICAL']} remote)",
        f"  HIGH     : {total['HIGH']:>4}  ({fixable['HIGH']} fixable, {remote['HIGH']} remote)",
        f"  MEDIUM   : {total['MEDIUM']:>4}  ({fixable['MEDIUM']} fixable, {remote['MEDIUM']} remote)",
        f"  LOW      : {total['LOW']:>4}  ({fixable['LOW']} fixable, {remote['LOW']} remote)",
        f"  TOTAL    : {len(vulns):>4}  ({sum(fixable.values())} fixable, {sum(remote.values())} remote)",
    ]
    if had_prev:
        lines.append(f"\nDelta vs previous scan: +{len(added)} new, -{len(resolved)} resolved")
    if skipped_inactive_count > 0:
        klist = ", ".join(skipped_inactive_kernels or [])
        lines.append(f"Inactive kernel CVEs skipped: {skipped_inactive_count} ({klist})")
    if actionable:
        lines.append("\nTop Fixable CRITICAL / HIGH CVEs (up to 15):")
        for v in actionable[:15]:
            tag = " [NEW]" if had_prev and (v["id"], v["pkg"]) in added else ""
            exp_txt = f" [{v['exposure_short']}]" if v.get("exposure_short") else ""
            lines.append(f"  - [{v['severity']}] {v['id']}{tag}{exp_txt} | {v['pkg']} ({v['installed']} -> {v['fixed']})")
    if unfixed_ch:
        lines.append(f"\nUnfixed CRITICAL / HIGH CVEs ({len(unfixed_ch)} total, up to 10 shown):")
        for v in unfixed_ch[:10]:
            tag = " [NEW]" if had_prev and (v["id"], v["pkg"]) in added else ""
            exp_txt = f" [{v['exposure_short']}]" if v.get("exposure_short") else ""
            lines.append(f"  - [{v['severity']}] {v['id']}{tag}{exp_txt} | {v['pkg']} ({v['installed']}, no fix yet)")
    lines.append(f"\nFull interactive HTML report is attached as: {report_filename}")
    plain_body = "\n".join(lines)

    # HTML email summary body
    summary_rows = "".join(
        f"<tr><td style='padding:6px 10px;border:1px solid #e2e8f0;'>{severity_badge(sev)}</td>"
        f"<td style='padding:6px 10px;border:1px solid #e2e8f0;text-align:right;'>{total[sev]}</td>"
        f"<td style='padding:6px 10px;border:1px solid #e2e8f0;text-align:right;font-weight:600;'>{fixable[sev]}</td>"
        f"<td style='padding:6px 10px;border:1px solid #e2e8f0;text-align:right;'>{remote[sev]}</td></tr>"
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    )

    top_section = ""
    if actionable:
        top_rows = "".join(
            f"<tr>"
            f"<td style='padding:5px 8px;border:1px solid #e2e8f0;'>{severity_badge(v['severity'])}</td>"
            f"<td style='padding:5px 8px;border:1px solid #e2e8f0;'>"
            f"<a href='{html.escape(v['ubuntu_url'] or v['url'])}'>{html.escape(v['id'])}</a>"
            + (" <strong style='color:#7c3aed;'>[NEW]</strong>" if had_prev and (v["id"], v["pkg"]) in added else "")
            + f"</td>"
            f"<td style='padding:5px 8px;border:1px solid #e2e8f0;font-size:12px;'>{html.escape(v.get('exposure_short') or '-')}</td>"
            f"<td style='padding:5px 8px;border:1px solid #e2e8f0;'><code>{html.escape(v['pkg'])}</code></td>"
            f"<td style='padding:5px 8px;border:1px solid #e2e8f0;'><code>{html.escape(v['installed'])}</code> &rarr; <code>{html.escape(v['fixed'])}</code></td>"
            f"</tr>"
            for v in actionable[:15]
        )
        top_section = (
            "<h3>Actionable (Fixable) CRITICAL &amp; HIGH CVEs</h3>"
            "<table style='border-collapse:collapse;font-size:13px;width:100%;'>"
            "<tr style='background:#f1f5f9;'><th style='padding:6px 8px;border:1px solid #e2e8f0;text-align:left;'>Severity</th>"
            "<th style='padding:6px 8px;border:1px solid #e2e8f0;text-align:left;'>CVE</th>"
            "<th style='padding:6px 8px;border:1px solid #e2e8f0;text-align:left;'>Exposure</th>"
            "<th style='padding:6px 8px;border:1px solid #e2e8f0;text-align:left;'>Package</th>"
            "<th style='padding:6px 8px;border:1px solid #e2e8f0;text-align:left;'>Upgrade</th></tr>"
            f"{top_rows}</table>"
        )

    unfixed_section = ""
    if unfixed_ch:
        unfixed_items = "".join(
            f"<li>{severity_badge(v['severity'])} "
            f"<a href='{html.escape(v['ubuntu_url'] or v['url'])}'>{html.escape(v['id'])}</a>"
            + (f" <span style='color:#475569;font-size:12px;'>({html.escape(v['exposure_short'])})</span>" if v.get("exposure_short") else "")
            + f" — <code>{html.escape(v['pkg'])}</code> (<code>{html.escape(v['installed'])}</code>)"
            + (" <strong style='color:#7c3aed;'>[NEW]</strong>" if had_prev and (v["id"], v["pkg"]) in added else "")
            + "</li>"
            for v in unfixed_ch[:10]
        )
        unfixed_section = (
            f"<h3>Unfixed CRITICAL &amp; HIGH CVEs ({len(unfixed_ch)} total)</h3>"
            f"<ul style='font-size:13px;line-height:1.6;'>{unfixed_items}</ul>"
        )

    delta_line = (
        f"<p style='font-size:13px;'><strong>Change since last scan:</strong> +{len(added)} new, &minus;{len(resolved)} resolved</p>"
        if had_prev
        else "<p style='font-size:13px;'><strong>Baseline:</strong> First recorded scan for this host.</p>"
    )
    if skipped_inactive_count > 0:
        klist = ", ".join(skipped_inactive_kernels or [])
        delta_line += (
            f"<p style='font-size:12px;color:#64748b;'>"
            f"Filtered out <strong>{skipped_inactive_count}</strong> CVEs belonging only to inactive kernels: "
            f"<code>{html.escape(klist)}</code></p>"
        )

    html_body = f"""<!DOCTYPE html>
<html>
<body style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#0f172a;line-height:1.5;max-width:760px;">
  <h2 style="margin-bottom:6px;">OS CVE Scan Summary — {html.escape(os_info['hostname'])}</h2>
  <p style="font-size:13px;color:#475569;margin-top:0;">
    <strong>OS:</strong> {html.escape(os_info['os'])} &nbsp;|&nbsp;
    <strong>Kernel:</strong> <code>{html.escape(os_info['kernel'])}</code> &nbsp;|&nbsp;
    <strong>Reboot Required:</strong> <strong>{html.escape(os_info['reboot_required'])}</strong><br>
    <strong>Scan Time:</strong> {html.escape(scan_time)}
  </p>
  {delta_line}
  <table style="border-collapse:collapse;font-size:13px;min-width:340px;">
    <tr style="background:#f1f5f9;">
      <th style="padding:6px 10px;border:1px solid #e2e8f0;text-align:left;">Severity</th>
      <th style="padding:6px 10px;border:1px solid #e2e8f0;text-align:right;">Total</th>
      <th style="padding:6px 10px;border:1px solid #e2e8f0;text-align:right;">Fixable</th>
      <th style="padding:6px 10px;border:1px solid #e2e8f0;text-align:right;">Remote</th>
    </tr>
    {summary_rows}
  </table>
  {top_section}
  {unfixed_section}
  <p style="font-size:12px;color:#64748b;margin-top:18px;">
    Full filterable HTML report attached: <code>{html.escape(report_filename)}</code>
  </p>
</body>
</html>"""

    return plain_body, html_body


def send_email(
    cfg: dict[str, str],
    subject: str,
    plain_body: str,
    html_body: str,
    attachment_name: str,
    attachment_html: str,
) -> None:
    smtp_host = get_cfg(cfg, "SMTP_HOST")
    smtp_port = int(get_cfg(cfg, "SMTP_PORT", "587"))
    smtp_mode = get_cfg(cfg, "SMTP_SECURITY", "starttls").lower()  # starttls | ssl | none
    smtp_user = get_cfg(cfg, "SMTP_USER")
    smtp_pass = get_cfg(cfg, "SMTP_PASSWORD")
    mail_from = get_cfg(cfg, "MAIL_FROM", smtp_user)
    mail_to = [addr.strip() for addr in get_cfg(cfg, "MAIL_TO").split(",") if addr.strip()]

    if not smtp_host or not mail_from or not mail_to:
        raise ValueError("SMTP_HOST, MAIL_FROM, and MAIL_TO must be configured.")

    msg = email.message.EmailMessage()
    msg["Subject"] = subject
    msg["From"] = mail_from
    msg["To"] = ", ".join(mail_to)
    msg.set_content(plain_body)
    msg.add_alternative(html_body, subtype="html")
    msg.add_attachment(
        attachment_html.encode("utf-8"),
        maintype="text",
        subtype="html",
        filename=attachment_name,
    )

    context = ssl.create_default_context()
    if smtp_mode == "ssl":
        with smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=30, context=context) as srv:
            if smtp_user:
                srv.login(smtp_user, smtp_pass)
            srv.send_message(msg)
    else:
        with smtplib.SMTP(smtp_host, smtp_port, timeout=30) as srv:
            srv.ehlo()
            if smtp_mode == "starttls":
                srv.starttls(context=context)
                srv.ehlo()
            if smtp_user:
                srv.login(smtp_user, smtp_pass)
            srv.send_message(msg)


def main() -> int:
    parser = argparse.ArgumentParser(description="Daily Trivy OS CVE scanner & email reporter.")
    parser.add_argument(
        "--config",
        type=Path,
        default=Path("/etc/trivy-os-scanner/config.env"),
        help="Path to KEY=VALUE config file (default: /etc/trivy-os-scanner/config.env)",
    )
    parser.add_argument(
        "--target",
        default="/",
        help="Rootfs path to scan (default: /)",
    )
    parser.add_argument(
        "--input-json",
        type=Path,
        default=None,
        help="Skip running Trivy and parse an existing Trivy JSON file (for testing)",
    )
    parser.add_argument(
        "--no-email",
        action="store_true",
        help="Generate HTML report on disk without sending email",
    )
    args = parser.parse_args()

    cfg = load_env_file(args.config)
    os_info = get_os_info()
    now = dt.datetime.now().astimezone()
    scan_time = now.strftime("%Y-%m-%d %H:%M:%S %Z")
    date_tag = now.strftime("%Y-%m-%d")

    report_dir = Path(get_cfg(cfg, "REPORT_DIR", "/var/lib/trivy-os-scanner/reports"))
    state_file = Path(get_cfg(cfg, "STATE_FILE", "/var/lib/trivy-os-scanner/last_scan.json"))
    pkg_types = get_cfg(cfg, "PKG_TYPES", "os")

    if args.input_json:
        trivy_data = json.loads(args.input_json.read_text(encoding="utf-8"))
    else:
        trivy_data = run_trivy(cfg, args.target)

    vulns = extract_vulns(trivy_data)
    skipped_inactive_count = 0
    skipped_inactive_kernels: list[str] = []
    if get_bool(cfg, "IGNORE_INACTIVE_KERNELS", True):
        vulns, skipped_inactive_count, skipped_inactive_kernels = filter_inactive_kernels(
            vulns, os_info["kernel"]
        )

    added, resolved, had_prev = compute_diff(vulns, state_file)
    total, fixable, _remote = summarize_counts(vulns)

    report_dir.mkdir(parents=True, exist_ok=True)
    report_filename = f"{os_info['hostname']}_os_cve_report_{date_tag}.html"
    report_path = report_dir / report_filename
    html_report = build_html_report(
        vulns,
        os_info,
        scan_time,
        added,
        resolved,
        had_prev,
        pkg_types,
        skipped_inactive_count=skipped_inactive_count,
        skipped_inactive_kernels=skipped_inactive_kernels,
    )
    report_path.write_text(html_report, encoding="utf-8")

    # Optional retention cleanup for old HTML reports
    keep_days = int(get_cfg(cfg, "REPORT_RETENTION_DAYS", "30"))
    if keep_days > 0:
        cutoff = now.timestamp() - keep_days * 86400
        for old in report_dir.glob("*_os_cve_report_*.html"):
            if old.stat().st_mtime < cutoff:
                old.unlink(missing_ok=True)

    save_state(vulns, state_file, scan_time)

    only_on_findings = get_bool(cfg, "ONLY_SEND_ON_FINDINGS", False)
    only_on_change = get_bool(cfg, "ONLY_SEND_ON_CHANGE", False)

    should_send = not args.no_email
    if should_send and only_on_findings and not vulns:
        should_send = False
    if should_send and only_on_change and had_prev and not added and not resolved:
        should_send = False

    status_tag = (
        f"CRIT:{total['CRITICAL']} HIGH:{total['HIGH']} ({fixable['CRITICAL']+fixable['HIGH']} fixable)"
        if (total["CRITICAL"] or total["HIGH"])
        else f"OK (MED:{total['MEDIUM']} LOW:{total['LOW']})"
    )
    subject_prefix = get_cfg(cfg, "MAIL_SUBJECT_PREFIX", "[OS CVE]")
    subject = f"{subject_prefix} {os_info['hostname']} — {status_tag}"

    plain_body, html_body = build_email_bodies(
        vulns,
        os_info,
        scan_time,
        added,
        resolved,
        had_prev,
        report_filename,
        skipped_inactive_count=skipped_inactive_count,
        skipped_inactive_kernels=skipped_inactive_kernels,
    )

    if should_send:
        send_email(cfg, subject, plain_body, html_body, report_filename, html_report)
        print(f"Report saved to {report_path} and emailed ({subject}).")
    else:
        print(f"Report saved to {report_path}. Email skipped (no-email or filter rule).")
        print(plain_body)

    return 0


if __name__ == "__main__":
    sys.exit(main())
