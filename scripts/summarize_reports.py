#!/usr/bin/env python3
"""Summarize OmniSwitch upgrade/ISSU reports across a site or an explicit host batch.

Reads ./reports/<host>.txt (or <host>_issu.txt) plus
<host>_upgrade_progress.log (or <host>_aos6_upgrade_progress.log) for hosts without
a completed report.

Usage:
  summarize_reports.py --inventory inventory.yml \
      --reports-dir ./reports \
      --out ./reports/site_summary.txt

  summarize_reports.py --hosts sw-access-01,sw-access-02 --no-details
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path


def collect_inventory_hosts(path: Path):
    try:
        import yaml  # type: ignore
    except ImportError:
        print("ERROR: PyYAML is required for --inventory", file=sys.stderr)
        return []
    data = yaml.safe_load(path.read_text())
    found = []

    def walk(node):
        if isinstance(node, dict):
            hosts = node.get("hosts")
            if isinstance(hosts, dict):
                found.extend(str(h) for h in hosts.keys())
            for key, value in node.items():
                if key not in ("hosts", "vars"):
                    walk(value)

    walk(data)
    deduped = []
    for host in found:
        if host not in deduped:
            deduped.append(host)
    return deduped


def parse_report(path: Path):
    text = path.read_text(errors="replace")
    data = {
        "path": path,
        "is_issu": "BEFORE VS. AFTER ISSU REPORT" in text,
        "raw": text,
    }

    def m(pattern, group=1):
        hit = re.search(pattern, text, re.M)
        return hit.group(group).strip() if hit else None

    data["vc_before"] = m(r"(?:VC|Stack) Members\s*:\s*Before = (\d+)")
    data["vc_after"] = m(r"(?:VC|Stack) Members\s*:\s*Before = \d+(?:\s*\([^)]*\))?\s*(?:\||->)\s*After = (\d+)")
    data["mac_missing"] = m(r"MAC Addresses\s*:\s*Before = \d+\s*(?:\||->)\s*After = \d+\s*\(Missing: (\d+)")
    data["mac_added"] = m(r"MAC Addresses\s*:\s*Before = \d+\s*(?:\||->)\s*After = \d+\s*\(Missing: \d+, New/Changed: (\d+)")
    data["if_before_up"] = (
        m(r"UP / DOWN\s*:\s*Before (\d+) UP")
        or m(r"Interfaces UP\s*:\s*Before = (\d+)")
        or m(r"Interfaces\s*:\s*Before UP = (\d+)")
    )
    data["if_after_up"] = (
        m(r"UP / DOWN\s*:\s*Before \d+ UP / \d+ DOWN\s*(?:\||->)\s*After (\d+) UP")
        or m(r"Interfaces UP\s*:\s*Before = \d+\s*(?:\||->)\s*After = (\d+)")
        or m(r"Interfaces\s*:\s*Before UP = \d+(?:, DOWN = \d+)?\s*(?:\||->)\s*After UP = (\d+)")
    )
    data["if_before_down"] = (
        m(r"UP / DOWN\s*:\s*Before \d+ UP / (\d+) DOWN")
        or m(r"Interfaces\s*:\s*Before UP = \d+, DOWN = (\d+)")
    )
    data["if_after_down"] = (
        m(r"UP / DOWN\s*:.*After \d+ UP / (\d+) DOWN")
        or m(r"After UP = \d+, DOWN = (\d+)")
    )
    data["poe_before"] = m(r"(?:PoE )?Powered\s*:\s*Before = (\d+)")
    data["poe_after"] = m(r"(?:PoE )?Powered\s*:\s*Before = \d+\s*(?:\||->)\s*After = (\d+)")
    data["unp_before"] = m(r"UNP/NAC Users\s*:\s*Before = (\d+)")
    data["unp_after"] = m(r"UNP/NAC Users\s*:\s*Before = \d+\s*(?:\||->)\s*After = (\d+)")
    data["unp_missing"] = m(r"UNP/NAC Users\s*:\s*Before = \d+\s*(?:\||->)\s*After = \d+\s*\(Missing: (\d+)")
    data["unp_added"] = m(r"UNP/NAC Users\s*:\s*Before = \d+\s*(?:\||->)\s*After = \d+\s*\(Missing: \d+, New/Changed: (\d+)")
    data["snmp"] = m(r"SNMPv3 Check\s*:\s*(.+)")

    access_missing = m(r"DIFF - ACCESS-PORT MAC MISSING AFTER UPGRADE \((\d+)\):")
    if access_missing is None:
        access_missing = m(r"DIFF - MAC MISSING AFTER UPGRADE \((\d+)\):")
    data["mac_access_missing"] = access_missing

    def section_ports(heading_pattern):
        hit = re.search(heading_pattern + r"[^\n]*\n", text)
        if not hit:
            return []
        tail = text[hit.end():]
        ports = []
        for line in tail.splitlines():
            if line.startswith(("DIFF -", "----", "====", "# BEGIN", "# END")):
                break
            pm = re.match(r"\s*[-+]\s*(\d+/\d+(?:/\d+)?)", line)
            if pm:
                ports.append(pm.group(1))
        return ports

    data["ports_down"] = section_ports(r"DIFF - PORTS DOWN AFTER (?:UPGRADE|ISSU)")
    data["ports_up"] = section_ports(r"DIFF - PORTS UP AFTER (?:UPGRADE|ISSU)")

    pl = re.search(r"PoE Lost\s*:\s*(\d+)\s*\(([^)]*)\)", text)
    data["poe_lost_count"] = int(pl.group(1)) if pl else None
    data["poe_lost_ports"] = (
        [] if not pl or pl.group(2).strip().lower() in ("", "none")
        else [p.strip() for p in pl.group(2).split(",") if p.strip()]
    )
    pn = re.search(r"PoE New\s*:\s*(\d+)\s*\(([^)]*)\)", text)
    data["poe_new_count"] = int(pn.group(1)) if pn else None
    data["poe_new_ports"] = (
        [] if not pn or pn.group(2).strip().lower() in ("", "none")
        else [p.strip() for p in pn.group(2).split(",") if p.strip()]
    )
    data["has_poe_lost_line"] = pl is not None
    data["routes_missing"] = m(r"DIFF - ROUTES MISSING AFTER ISSU \((\d+)\):")
    data["lag_before"] = m(r"LinkAggs UP\s*:\s*Before = (\d+)")
    data["lag_after"] = m(r"LinkAggs UP\s*:\s*Before = \d+\s*(?:\||->)\s*After = (\d+)")
    data["silent_policy"] = m(r"Silent-Ports\s*:\s*(.+)")

    # Last silent-device remediation block (if remediation actually ran)
    blocks = list(re.finditer(
        r"# BEGIN SILENT-DEVICE REMEDIATION\n(.*?)# END SILENT-DEVICE REMEDIATION",
        text, re.S,
    ))
    data["silent_blocks"] = len(blocks)
    data["silent_configured"] = []
    data["silent_recovered"] = []
    data["silent_still_missing"] = []
    if blocks:
        block = blocks[-1].group(1)
        sc = re.search(r"Ports Configured\s*\(\d+\)\s*:\s*(.*)", block)
        sr = re.search(r"Recovered / Awake\s*\(\d+\)\s*:\s*(.*)", block)
        sm = re.search(r"Still Missing\s*\(\d+\)\s*:\s*(.*)", block)
        for target, rx in (
            (data["silent_configured"], sc),
            (data["silent_recovered"], sr),
            (data["silent_still_missing"], sm),
        ):
            if rx:
                value = rx.group(1).strip()
                if value and value.lower() not in ("(none)", "none"):
                    target.extend(p.strip() for p in value.split(",") if p.strip())
    return data


def parse_progress(log_path: Path):
    if not log_path.exists():
        return None
    lines = [ln.strip() for ln in log_path.read_text(errors="replace").splitlines() if ln.strip()]
    if not lines:
        return None
    last = lines[-1]
    hit = re.search(r"(?:\[[#-]{10,20}\]\s*|\[\s*)(\d+)%\]?\s*\|?\s*(.*)$", last)
    if hit:
        tail = hit.group(2).strip()
        msg = tail.split("|")[-1].strip() if "|" in tail else tail
        return {"pct": int(hit.group(1)), "msg": msg, "line": last}
    return {"pct": None, "msg": last, "line": last}


def find_report(reports_dir: Path, host: str):
    for name in (f"{host}.txt", f"{host}_issu.txt"):
        candidate = reports_dir / name
        if candidate.exists():
            return candidate
    return None


def fmt_list(items, limit=8):
    if not items:
        return "(none)"
    shown = items[:limit]
    suffix = f" ... (+{len(items) - limit} more)" if len(items) > limit else ""
    return ", ".join(shown) + suffix


def build_summary(hosts, reports_dir: Path, title: str, details: bool):
    rows = []
    for host in hosts:
        report_path = find_report(reports_dir, host)
        progress = parse_progress(reports_dir / f"{host}_upgrade_progress.log")
        if report_path:
            info = parse_report(report_path)
            info["host"] = host
            info["progress"] = progress
            rows.append(info)
        else:
            rows.append({
                "host": host,
                "missing": True,
                "path": None,
                "progress": progress,
            })

    total = len(rows)
    reports = [r for r in rows if not r.get("missing")]
    missing = [r for r in rows if r.get("missing")]
    port_down_hosts = [r for r in reports if r.get("ports_down")]
    poe_lost_hosts = [r for r in reports if r.get("poe_lost_ports") or (r.get("poe_lost_count") or 0) > 0]
    mac_missing_hosts = [
        r for r in reports
        if (r.get("mac_access_missing") or "0").isdigit() and int(r.get("mac_access_missing") or 0) > 0
    ]
    unp_missing_hosts = [
        r for r in reports
        if (r.get("unp_missing") or "0").isdigit() and int(r.get("unp_missing") or 0) > 0
    ]
    silent_hosts = [r for r in reports if r.get("silent_blocks")]
    silent_cfg = sum(len(r.get("silent_configured", [])) for r in reports)
    silent_rec = sum(len(r.get("silent_recovered", [])) for r in reports)
    silent_still = sum(len(r.get("silent_still_missing", [])) for r in reports)
    issu_reports = [r for r in reports if r.get("is_issu")]
    all_issu = bool(reports) and len(issu_reports) == len(reports)
    poe_na = [r["host"] for r in reports if not r.get("is_issu") and not r.get("has_poe_lost_line")]

    if all_issu:
        routes_miss_hosts = [
            r for r in issu_reports
            if (r.get("routes_missing") or "0").isdigit() and int(r.get("routes_missing") or 0) > 0
        ]
        lines = [
            "=" * 78,
            title,
            "=" * 78,
            f"Hosts expected       : {total}",
            f"ISSU reports found   : {len(issu_reports)}",
            f"Missing / no report  : {len(missing)}",
            f"Hosts ports DOWN     : {len(port_down_hosts)} (total ports: {sum(len(r.get('ports_down', [])) for r in port_down_hosts)})",
            f"Hosts routes missing : {len(routes_miss_hosts)} (total routes: {sum(int(r.get('routes_missing') or 0) for r in routes_miss_hosts)})",
            "",
            f"{'HOST':<32} {'STATUS':<6} {'VC':>5} {'LAG_UP':>7} {'PORTS_DN':>8} {'ROUTES_MISS':>11} {'SNMP':>6}",
            "-" * 82,
        ]
        for r in sorted(rows, key=lambda x: x["host"]):
            host = r["host"]
            if r.get("missing"):
                lines.append(f"{host:<32} {'MISS':<6} {'-':>5} {'-':>7} {'-':>8} {'-':>11} {'-':>6}")
                continue
            vc_txt = f"{r.get('vc_after') or '?'}/{r.get('vc_before') or '?'}" if r.get("vc_after") else "-"
            lag_txt = f"{r.get('lag_after') or '?'}/{r.get('lag_before') or '?'}" if r.get("lag_after") else "-"
            snmp_txt = (r.get("snmp") or "-").strip()
            lines.append(
                f"{host:<32} {'ISSU':<6} {vc_txt:>5} {lag_txt:>7} {len(r.get('ports_down', [])):>8} "
                f"{r.get('routes_missing') or '-':>11} {snmp_txt[:6]:>6}"
            )
    else:
        lines = [
            "=" * 78,
            title,
            "=" * 78,
            f"Hosts expected       : {total}",
            f"Reports found        : {len(reports)} (ISSU reports: {len(issu_reports)})",
            f"Missing / no report  : {len(missing)}",
            f"Hosts ports DOWN     : {len(port_down_hosts)} (total ports: {sum(len(r.get('ports_down', [])) for r in port_down_hosts)})",
            f"Hosts PoE lost       : {len(poe_lost_hosts)} (total ports: {sum(len(r.get('poe_lost_ports', [])) for r in poe_lost_hosts)})",
            f"Hosts access-MAC miss: {len(mac_missing_hosts)} (total rows: {sum(int(r.get('mac_access_missing') or 0) for r in mac_missing_hosts)})",
            f"Hosts UNP/NAC missing: {len(unp_missing_hosts)} (total users: {sum(int(r.get('unp_missing') or 0) for r in unp_missing_hosts)})",
            f"Silent remediation   : {len(silent_hosts)} host(s), {silent_cfg} port(s) configured, {silent_rec} recovered, {silent_still} still missing",
        ]
        if poe_na:
            lines.append(f"PoE lost detail n/a  : {len(poe_na)} legacy report(s) without 'PoE Lost' line")
        lines.append("")
        lines.append(f"{'HOST':<26} {'STATUS':<18} {'PORTS_DN':>8} {'POE_LOST':>9} {'ACC_MAC':>8} {'UNP_MISS':>9} {'SILENT_FIX':>10}")
        lines.append("-" * 98)
        for r in sorted(rows, key=lambda x: x["host"]):
            host = r["host"]
            if r.get("missing"):
                prog = r.get("progress")
                status = f"NO REPORT {prog['pct']}%" if prog and prog.get("pct") is not None else "NO REPORT"
                lines.append(f"{host:<26} {status:<18} {'-':>8} {'-':>9} {'-':>8} {'-':>9} {'-':>10}")
                continue
            silent_txt = str(len(r.get("silent_configured", []))) if r.get("silent_blocks") else "-"
            poe_txt = str(len(r.get("poe_lost_ports", []))) if r.get("has_poe_lost_line") else "n/a"
            status = "ISSU" if r.get("is_issu") else "UPGRADE"
            lines.append(
                f"{host:<26} {status:<18} {len(r.get('ports_down', [])):>8} {poe_txt:>9} "
                f"{r.get('mac_access_missing') or '-':>8} {r.get('unp_missing') or '-':>9} {silent_txt:>10}"
            )

    if details:
        lines.extend(["", "MISSING / NO REPORT HOSTS"])
        if missing:
            for r in sorted(missing, key=lambda x: x["host"]):
                prog = r.get("progress")
                if prog:
                    lines.append(f"  - {r['host']}: last progress {prog.get('pct')}% | {prog.get('msg')}")
                else:
                    lines.append(f"  - {r['host']}: no report, no progress log")
        else:
            lines.append("  (none)")

        lines.extend(["", "PORTS DOWN EXCEPTIONS"])
        if port_down_hosts:
            for r in sorted(port_down_hosts, key=lambda x: x["host"]):
                lines.append(f"  - {r['host']}: {fmt_list(r.get('ports_down', []))}")
        else:
            lines.append("  (none)")

        lines.extend(["", "PoE LOST PORTS"])
        if poe_lost_hosts:
            for r in sorted(poe_lost_hosts, key=lambda x: x["host"]):
                lines.append(f"  - {r['host']}: {fmt_list(r.get('poe_lost_ports', []))}")
        else:
            lines.append("  (none or legacy report without PoE Lost line)")

        lines.extend(["", "SILENT-DEVICE REMEDIATION"])
        if silent_hosts:
            for r in sorted(silent_hosts, key=lambda x: x["host"]):
                lines.append(
                    f"  - {r['host']}: configured={fmt_list(r.get('silent_configured', []))} | "
                    f"recovered={fmt_list(r.get('silent_recovered', []))} | "
                    f"still_missing={fmt_list(r.get('silent_still_missing', []))}"
                )
        else:
            lines.append("  (no silent-device remediation blocks)")

        lines.extend(["", "ACCESS-PORT MAC MISSING / UNP-NAC MISSING HOSTS"])
        flagged = sorted(set(r["host"] for r in mac_missing_hosts + unp_missing_hosts))
        if flagged:
            for r in sorted(reports, key=lambda x: x["host"]):
                if r["host"] not in flagged:
                    continue
                lines.append(
                    f"  - {r['host']}: access-MAC-missing={r.get('mac_access_missing') or 'n/a'} "
                    f"(legacy total={r.get('mac_missing') or 'n/a'}), "
                    f"unp-missing={r.get('unp_missing') or '0'}"
                )
        else:
            lines.append("  (none)")

    lines.append("=" * 78)
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--inventory", help="Ansible inventory YAML to derive expected hosts")
    ap.add_argument("--hosts", help="Comma-separated host list (overrides --inventory host set)")
    ap.add_argument("--reports-dir", default="./reports")
    ap.add_argument("--out", help="Optional output file path")
    ap.add_argument("--title", default="SITE UPGRADE SUMMARY")
    ap.add_argument("--no-details", action="store_true")
    args = ap.parse_args()

    hosts = []
    if args.hosts:
        hosts = [h.strip() for h in args.hosts.split(",") if h.strip()]
    elif args.inventory:
        hosts = collect_inventory_hosts(Path(args.inventory))
    else:
        ap.error("provide --inventory or --hosts")
    if not hosts:
        print("ERROR: no hosts found", file=sys.stderr)
        return 2

    reports_dir = Path(args.reports_dir)
    text = build_summary(hosts, reports_dir, args.title, not args.no_details)
    print(text, end="")
    if args.out:
        out_path = Path(args.out)
        out_path.write_text(text)
        print(f"\n[summary written to {out_path}]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
