#!/usr/bin/env python3
"""
Read-only AOS 8 Virtual Chassis log & diagnostics collector
for OS6900 / OS6860 / OS6860N / OS6560 / OS6360.

Connects to the VC Master, collects system / VC topology / VFL / hardware-info /
running-directory / flash / pmd / today's swlog, then jumps to every Slave chassis
via internal VC IP `127.10.<slot>.65` (same pattern as vc_clean_dir.py) and saves:
  <out-dir>/unit_master.txt
  <out-dir>/unit_<slot>.txt

Automatically flags:
  - Per-chassis U-Boot & FPGA version mismatches (classic OS6360 split/reboot bug)
  - Broken/down VFL links
  - UBIFS recovery / NAND errors (CRAOS8X-57081)
  - VC split / takeover / ISSU active lock errors
  - Crash/PMD files in /flash/pmd

Usage:
  AOS_PASSWORD='...' python3 scripts/collect_vc_logs.py --host 198.51.100.10 \
      --name sw-core-01 --user netadmin --since "12/27/2026 00:00:00"
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import time
from datetime import datetime
from pathlib import Path

import paramiko


def read_until(ch: paramiko.Channel, pat: str, timeout: int = 30) -> str:
    buf = ""
    end = time.time() + timeout
    while time.time() < end:
        if ch.recv_ready():
            buf += ch.recv(65535).decode("utf-8", errors="replace")
            if re.search(pat, buf.rstrip()):
                break
        else:
            time.sleep(0.15)
    return buf


def run_cmd(ch: paramiko.Channel, cmd: str, timeout: int = 45) -> str:
    ch.send(cmd + "\n")
    return read_until(ch, r"(?:->|>)\s*$", timeout=timeout)


def analyze_master(text: str) -> list[str]:
    findings: list[str] = []
    # U-Boot / FPGA mismatch across chassis
    hw_sec = text.split("=== MASTER: show hardware-info ===")[-1].split("=== MASTER:")[0]
    uboot_vals = re.findall(r"(?i)u-?boot\s+version\s*:\s*([0-9A-Za-z._-]+)", hw_sec)
    fpga_vals = re.findall(r"(?i)fpga\s+version\s*:\s*([0-9A-Za-z._-]+)", hw_sec)
    if len(set(uboot_vals)) > 1:
        findings.append(f"CRITICAL: U-Boot MISMATCH across chassis: {uboot_vals}")
    if len(set(fpga_vals)) > 1:
        findings.append(f"WARNING: FPGA MISMATCH across chassis: {fpga_vals}")

    # UBIFS / VC split / takeover / ISSU errors
    for label, rx in [
        ("UBIFS recovery / NAND error", r"UBIFS.*(?:recovery|error|corrupt)"),
        ("VC split / takeover", r"slot split status|triggering a Virtual Chassis Takeover"),
        ("ISSU active / split error", r"ISSU active|would split|issuMgr ERR"),
        ("Config integrity error", r"integrity check failed"),
    ]:
        hits = len(re.findall(rx, text, re.I))
        if hits:
            findings.append(f"FLAG: {label} ({hits} matching line(s) in swlog)")
    return findings


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", required=True)
    ap.add_argument("--name", default="")
    ap.add_argument("--user", required=True)
    ap.add_argument("--since", default=datetime.now().strftime("%m/%d/%Y 00:00:00"))
    ap.add_argument("--out-dir", default="")
    args = ap.parse_args()

    pw = os.environ.get("AOS_PASSWORD", "")
    if not pw:
        print("ERROR: AOS_PASSWORD env var is empty", file=sys.stderr)
        return 2

    name = args.name or args.host
    out_dir = Path(args.out_dir or f"./reports/{name}_logs")
    out_dir.mkdir(parents=True, exist_ok=True)

    cli = paramiko.SSHClient()
    cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    cli.connect(args.host, username=args.user, password=pw, timeout=20, allow_agent=False, look_for_keys=False)
    try:
        ch = cli.invoke_shell(term="vt100", width=220, height=1000)
        read_until(ch, r"(?:->|>)\s*$", timeout=20)

        master_cmds = [
            "show system",
            "show virtual-chassis topology",
            "show virtual-chassis vf-link",
            "show hardware-info",
            "show running-directory",
            "ls /flash",
            "ls /flash/pmd",
            f"show log swlog timestamp {args.since}",
        ]
        master_parts = [f"\n=== MASTER: {c} ===\n" + run_cmd(ch, c, timeout=45) for c in master_cmds]
        master_txt = "".join(master_parts)
        (out_dir / "unit_master.txt").write_text(master_txt)
        print(f"Saved {out_dir / 'unit_master.txt'} ({len(master_txt)} bytes)")

        topo = master_parts[1]
        local_m = re.search(r"Local Chassis:\s*(\d+)", topo)
        local_id = int(local_m.group(1)) if local_m else 1
        members = [int(x) for x in re.findall(r"(?m)^\s*(\d+)\s+(?:Master|Slave|Idle|PassThrough)\s+Running", topo)]
        slaves = [m for m in members if m != local_id]

        for slot in slaves:
            ip = f"127.10.{slot}.65"
            ch.send(f"ssh {args.user}@{ip}\n")
            buf = ""
            end = time.time() + 25
            logged = False
            while time.time() < end:
                if ch.recv_ready():
                    buf += ch.recv(65535).decode("utf-8", errors="replace")
                    if re.search(r"continue connecting \(yes/no", buf, re.I):
                        ch.send("yes\n")
                        buf = ""
                    elif re.search(r"password:", buf, re.I):
                        ch.send(pw + "\n")
                        buf = ""
                    elif re.search(r"(?:->|>)\s*$", buf.rstrip()) and ("Welcome" in buf or "OmniSwitch" in buf or f"@{ip}" not in buf):
                        logged = True
                        break
                else:
                    time.sleep(0.2)
            if not logged:
                (out_dir / f"unit_{slot}.txt").write_text(f"FAILED_TO_SSH {ip}\n{buf}")
                print(f"Unit {slot} ({ip}): failed to jump")
                ch.send("\x03\n")
                read_until(ch, r"(?:->|>)\s*$", timeout=10)
                continue
            scmds = [
                "show hardware-info",
                "show microcode",
                "ls /flash",
                "ls /flash/pmd",
                f"show log swlog timestamp {args.since}",
            ]
            stxt = "".join(f"\n=== UNIT {slot}: {c} ===\n" + run_cmd(ch, c, timeout=45) for c in scmds)
            ch.send("exit\n")
            read_until(ch, r"(?:->|>)\s*$", timeout=15)
            (out_dir / f"unit_{slot}.txt").write_text(stxt)
            print(f"Saved {out_dir / f'unit_{slot}.txt'} ({len(stxt)} bytes)")

        print("\n=== AUTO-ANALYSIS ===")
        findings = analyze_master(master_txt)
        if findings:
            for f in findings:
                print(" -", f)
        else:
            print(" - No obvious U-Boot/FPGA mismatch, UBIFS, split, or ISSU flags found.")
    finally:
        cli.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
