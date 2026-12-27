#!/usr/bin/env python3
"""
Clean, non-failing ISSU status poller for AOS 8 Virtual Chassis.
Connects via Paramiko with a short timeout and runs `show issu status` and
`debug show virtual-chassis topology`. During Master failover / transient SSH
drops, exits 0 with {"reachable": false, ...} instead of triggering a red
Ansible fatal/rescue block.
"""
import argparse
import json
import os
import re
import time
import paramiko


PROMPT_RE = re.compile(r"[>#]\s*$")


def read_until_prompt(sh, timeout=18):
    buf = ""
    end = time.time() + timeout
    while time.time() < end:
        if sh.recv_ready():
            buf += sh.recv(16384).decode(errors="ignore")
            lines = [l for l in buf.splitlines() if l.strip()]
            if lines and PROMPT_RE.search(lines[-1]):
                return buf
        elif sh.closed or sh.exit_status_ready():
            return buf
        else:
            time.sleep(0.15)
    return buf


def run_cmd(sh, cmd, timeout=18):
    sh.send(cmd + "\n")
    raw = read_until_prompt(sh, timeout=timeout)
    lines = raw.replace("\r", "").splitlines()
    # Drop echoed command line and trailing prompt line
    if lines and cmd in lines[0]:
        lines = lines[1:]
    if lines and PROMPT_RE.search(lines[-1]):
        lines = lines[:-1]
    return "\n".join(lines).strip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", default=os.environ.get("AOS_PASSWORD", ""))
    ap.add_argument("--timeout", type=int, default=15)
    args = ap.parse_args()

    res = {"reachable": False, "issu_status": "", "vc_topo": "", "reason": ""}
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        c.connect(
            args.host,
            username=args.user,
            password=args.password,
            timeout=args.timeout,
            banner_timeout=args.timeout,
            auth_timeout=args.timeout,
        )
        sh = c.invoke_shell(width=200, height=60)
        read_until_prompt(sh, timeout=args.timeout)
        issu_out = run_cmd(sh, "show issu status", timeout=args.timeout)
        topo_out = run_cmd(sh, "debug show virtual-chassis topology", timeout=args.timeout)
        c.close()
        if not issu_out and not topo_out:
            res["reason"] = "Empty response during Master failover"
        else:
            res["reachable"] = True
            res["issu_status"] = issu_out
            res["vc_topo"] = topo_out
    except Exception as exc:
        try:
            c.close()
        except Exception:
            pass
        res["reason"] = f"Master failover / transient reconnect ({type(exc).__name__})"

    print(json.dumps(res))


if __name__ == "__main__":
    main()
