#!/usr/bin/env python3
"""
Cleanly trigger `reload from working rollback-timeout <N>` on an AOS 8 switch,
confirming `Confirm Activate (Y/N)`, without triggering an Ansible command timeout.
Password can be passed via AOS_PASSWORD env var (recommended) or --password.
"""

import argparse
import os
import re
import time
import paramiko


def read_until(sh, patterns, timeout=45):
    buf = ""
    end = time.time() + timeout
    while time.time() < end:
        if sh.recv_ready():
            buf += sh.recv(8192).decode(errors="ignore")
            if any(re.search(p, buf, re.I) for p in patterns):
                return buf
        elif sh.closed or sh.exit_status_ready():
            return buf
        else:
            time.sleep(0.2)
    return buf


def build_reload_command(rollback_timeout: int) -> str:
    if rollback_timeout > 0:
        return f"reload from working rollback-timeout {rollback_timeout}"
    return "reload from working no rollback-timeout"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", default=os.environ.get("AOS_PASSWORD", ""))
    ap.add_argument("--rollback-timeout", type=int, default=15)
    args = ap.parse_args()

    if not args.password:
        raise SystemExit("Password required via AOS_PASSWORD env var or --password")

    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(args.host, username=args.user, password=args.password, timeout=20, look_for_keys=False, allow_agent=False)
    sh = c.invoke_shell(width=200, height=50)
    read_until(sh, [r">\s*$", r"#\s*$"], timeout=15)

    cmd = build_reload_command(args.rollback_timeout)
    sh.send(cmd + "\n")
    out1 = read_until(sh, [r"Confirm Activate", r"confirm new schedule", r"ERROR", r"Invalid"], timeout=45)
    if re.search(r"ERROR|Invalid|already scheduled", out1, re.I):
        c.close()
        raise SystemExit(f"Reload rejected on {args.host}: {out1.strip()}")
    if not re.search(r"Confirm Activate|confirm new schedule", out1, re.I):
        c.close()
        raise SystemExit(f"Did not receive Confirm Activate prompt on {args.host}: {out1.strip()}")

    sh.send("y\n")
    read_until(sh, [r"verify and copy", r"reloading", r"Rebooting", r"closed"], timeout=30)
    c.close()
    mode_desc = f"rollback-timeout={args.rollback_timeout}m" if args.rollback_timeout > 0 else "no rollback-timeout"
    print(f"Reload initiated cleanly on {args.host} ({mode_desc}).")


if __name__ == "__main__":
    main()
