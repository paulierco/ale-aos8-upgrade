#!/usr/bin/env python3
"""
Clean ISSU directories (e.g. /flash/issu, /flash/issu_dir, /flash/issu_811r1)
on Master and all Slave chassis via internal VFL IPs (`debug show virtual-chassis connection`),
per ALE AOS 8 Appendix F Steps 4-7 and post-ISSU cleanup.

Safety rules:
- Never removes the active Running configuration directory (or working/certified/system dirs).
- In --scan-all-issu mode, inspects each `issu*` candidate directory and only deletes it
  if it contains ISSU/software files (`issu_version`, `software.issu`, or `*.img`) or matches --dir.
"""

import argparse
import os
import re
import time
import paramiko

PROTECTED_DIRS = {
    "working", "certified", "loaded", "switch", "system", "network",
    "bootflash", "foss", "hwinfo", "pmd", "python", "extensions",
    "lost+found", "config-backup-recovery", "config-recovery",
}


def drain(sh):
    time.sleep(0.2)
    while sh.recv_ready():
        sh.recv(8192)
        time.sleep(0.1)


def read_until(sh, patterns, timeout=30):
    buf = ""
    end = time.time() + timeout
    while time.time() < end:
        if sh.recv_ready():
            buf += sh.recv(8192).decode(errors="ignore")
            if any(re.search(p, buf, re.I) for p in patterns):
                time.sleep(0.3)
                while sh.recv_ready():
                    buf += sh.recv(8192).decode(errors="ignore")
                return buf
        else:
            time.sleep(0.2)
    return buf


def send_cmd(sh, cmd, timeout=25):
    drain(sh)
    sh.send(cmd + "\n")
    return read_until(sh, [r">\s*$", r"#\s*$"], timeout=timeout)


def rm_rf_interactive(sh, path, timeout=45):
    """Run rm -rf on AOS 8, auto-confirming any read-only file prompts (`? `)."""
    for _ in range(2):
        drain(sh)
        sh.send(f"rm -rf {path}\n")
        buf = ""
        end = time.time() + timeout
        while time.time() < end:
            if sh.recv_ready():
                chunk = sh.recv(8192).decode(errors="ignore")
                buf += chunk
                if re.search(r"\?\s*$", buf):
                    sh.send("y\n")
                    buf = ""
                elif re.search(r"[>#]\s*$", buf):
                    break
            else:
                time.sleep(0.2)
        if not re.search(r"Directory not empty", buf, re.I):
            return buf
    return buf


def find_and_clean_on_shell(sh, explicit_dir, running_dir, scan_all):
    ls_out = send_cmd(sh, "ls /flash")
    tokens = set(ls_out.split())
    candidates = []
    if explicit_dir and explicit_dir in tokens:
        candidates.append(explicit_dir)
    if scan_all:
        for t in sorted(tokens):
            tl = t.lower()
            if tl.startswith("issu") and t not in candidates:
                candidates.append(t)

    # Always check the current chassis' own running directory so we never delete an active
    # ISSU directory on a slave that hasn't switched back to working yet.
    local_rd_out = send_cmd(sh, "show running-directory")
    local_rd_m = re.search(r"Running configuration\s*:\s*([A-Za-z0-9._-]+)", local_rd_out, re.I)
    local_running_dir = (local_rd_m.group(1).strip() if local_rd_m else (running_dir or "")).lower()
    active_dirs = {d for d in [(running_dir or "").lower(), local_running_dir] if d}

    cleaned = []
    for cand in candidates:
        if cand.lower() in PROTECTED_DIRS or cand.lower() in active_dirs:
            cleaned.append(f"skipped protected/running /flash/{cand}")
            continue
        # Verify candidate contains ISSU/software files (unless it is the exact explicit_dir)
        sub_ls = send_cmd(sh, f"ls /flash/{cand}")
        has_sw = bool(re.search(r"\b(issu_version|software\.issu|\S+\.img)\b", sub_ls, re.I))
        if not has_sw and cand != explicit_dir:
            cleaned.append(f"skipped /flash/{cand} (no ISSU/image files)")
            continue
        rm_rf_interactive(sh, f"/flash/{cand}", timeout=45)
        after_tokens = set(send_cmd(sh, "ls /flash").split())
        if cand not in after_tokens:
            cleaned.append(f"removed /flash/{cand} (verified)")
        else:
            cleaned.append(f"WARNING: /flash/{cand} still present")

    return ", ".join(cleaned) if cleaned else "no ISSU folders found"


def clean_slave(sh, slave_ip, explicit_dir, running_dir, scan_all, creds):
    for juser, jpass in creds:
        if not juser or not jpass:
            continue
        drain(sh)
        sh.send(f"ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 -l {juser} {slave_ip}\n")
        out = read_until(sh, [r"Password:", r"Permission denied", r"Connection refused", r"timed out"], timeout=15)
        if "Password:" not in out:
            sh.send("\x03")
            read_until(sh, [r">\s*$"], timeout=5)
            continue

        sh.send(jpass + "\r")
        out2 = read_until(sh, [r">\s*$", r"#\s*$", r"Permission denied", r"Password:", r"mismatch", r"Enter current password", r"closed"], timeout=35)
        if re.search(r"mismatch|Enter current password|Permission denied|Password:", out2, re.I):
            sh.send("\x03")
            time.sleep(0.3)
            sh.send("\x03")
            read_until(sh, [r">\s*$"], timeout=10)
            continue

        if re.search(r"[>#]\s*$", out2):
            status = find_and_clean_on_shell(sh, explicit_dir, running_dir, scan_all)
            sh.send("exit\r")
            read_until(sh, [r"Connection to .* closed[\s\S]*>\s*$"], timeout=15)
            return True, f"{juser}@{slave_ip}: {status}"

    return False, f"{slave_ip}: could not authenticate to clean"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", default=os.environ.get("AOS_PASSWORD", ""))
    ap.add_argument("--dir", default="")
    ap.add_argument("--scan-all-issu", action="store_true", help="Also scan & clean any other issu* folder containing ISSU/image files")
    ap.add_argument("--jump-user", default="", help="Optional alternate SSH user for internal VC slave jump")
    ap.add_argument("--jump-password", default=os.environ.get("AOS_JUMP_PASSWORD", ""))
    args = ap.parse_args()

    explicit_dir = args.dir.strip("/")
    if explicit_dir and not re.fullmatch(r"issu[A-Za-z0-9._-]*", explicit_dir, re.I):
        raise SystemExit(f"Refusing unsafe directory name: {explicit_dir!r}")

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(args.host, username=args.user, password=args.password, timeout=15)
    sh = client.invoke_shell(width=200, height=50)
    read_until(sh, [r">\s*$", r"#\s*$"], timeout=10)

    rdir_out = send_cmd(sh, "show running-directory")
    m_rdir = re.search(r"Running configuration\s*:\s*(\S+)", rdir_out)
    running_dir = m_rdir.group(1).rstrip(",") if m_rdir else ""

    if explicit_dir and explicit_dir.lower() == running_dir.lower():
        client.close()
        raise SystemExit(f"Refusing to remove /flash/{explicit_dir}: it is currently the Running configuration!")

    vc_conn = send_cmd(sh, "debug show virtual-chassis connection")
    slaves = re.findall(r"(?m)^\s*(\d+)\s+[0-9a-fA-F:]+\s+\S+\s+(\d+\.\d+\.\d+\.\d+)\s+Connected", vc_conn)

    creds = [
        (args.jump_user, args.jump_password),
        (args.user, args.password),
        ("admin", "switch"),
    ]

    results = []
    for chas_id, slave_ip in slaves:
        _, msg = clean_slave(sh, slave_ip, explicit_dir, running_dir, args.scan_all_issu, creds)
        results.append(f"Chassis {chas_id} ({msg})")

    master_status = find_and_clean_on_shell(sh, explicit_dir, running_dir, args.scan_all_issu)
    results.append(f"Master: {master_status}")

    client.close()
    for r in results:
        print(r)


if __name__ == "__main__":
    main()
