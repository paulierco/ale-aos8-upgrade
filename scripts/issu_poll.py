#!/usr/bin/env python3
"""
Clean, non-failing Paramiko poller & diagnostic helper for AOS 8 Virtual Chassis.

Modes:
  - issu (default): runs `show issu status` and `debug show virtual-chassis topology`.
    During Master failover / transient SSH drops, exits 0 with {"reachable": false, ...}
    instead of triggering a red Ansible fatal/rescue block.
  - diag: collects ISSU failure diagnostics over a fresh Paramiko SSH session
    (avoids hanging on a dead persistent Ansible network_cli socket after failover).
  - vc-check: polls `show virtual-chassis topology` with automatic fresh SSH
    reconnection until all expected VC members reach Running (prevents dead-socket
    "Failed to write to ssh channel" retry loops).
"""
import argparse
import json
import os
import re
import time
import paramiko


PROMPT_RE = re.compile(r"(?:->|[A-Za-z0-9._:/@-]+[>#])\s*$")
VC_RUNNING_RE = re.compile(r"(?m)^\s*(\d+)\s+(?:Master|Slave|Idle|PassThrough)\s+Running")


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


def connect_shell(host, user, password, timeout):
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(
        host,
        username=user,
        password=password,
        timeout=timeout,
        banner_timeout=timeout,
        auth_timeout=timeout,
        look_for_keys=False,
        allow_agent=False,
    )
    sh = c.invoke_shell(width=200, height=60)
    read_until_prompt(sh, timeout=timeout)
    return c, sh


def run_issu_poll(args):
    res = {"reachable": False, "issu_status": "", "vc_topo": "", "reason": ""}
    c = None
    try:
        c, sh = connect_shell(args.host, args.user, args.password, args.timeout)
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
        if c:
            try:
                c.close()
            except Exception:
                pass
        res["reason"] = f"Master failover / transient reconnect ({type(exc).__name__})"
    return res


def run_diag(args):
    cmds = [
        "show issu status",
        "show virtual-chassis topology",
        "show virtual-chassis vf-link",
        "show log swlog | grep -i issu",
    ]
    res = {"reachable": False, "outputs": [], "reason": ""}
    c = None
    try:
        c, sh = connect_shell(args.host, args.user, args.password, args.timeout)
        outputs = [run_cmd(sh, cmd, timeout=args.timeout) for cmd in cmds]
        c.close()
        res["reachable"] = True
        res["outputs"] = outputs
    except Exception as exc:
        if c:
            try:
                c.close()
            except Exception:
                pass
        res["reason"] = f"Diagnostic SSH failed ({type(exc).__name__}: {exc})"
    return res


def run_vc_check(args):
    last_topo = ""
    last_members = []
    last_err = ""
    for attempt in range(1, max(1, args.retries) + 1):
        c = None
        try:
            c, sh = connect_shell(args.host, args.user, args.password, args.timeout)
            topo = run_cmd(sh, "show virtual-chassis topology", timeout=args.timeout)
            c.close()
            last_topo = topo
            last_members = VC_RUNNING_RE.findall(topo)
            if args.expected <= 0 or len(last_members) >= args.expected:
                return {
                    "ok": True,
                    "attempts": attempt,
                    "members": last_members,
                    "count": len(last_members),
                    "expected": args.expected,
                    "topology": last_topo,
                }
        except Exception as exc:
            last_err = f"{type(exc).__name__}: {exc}"
            if c:
                try:
                    c.close()
                except Exception:
                    pass
        if attempt < args.retries:
            time.sleep(args.delay)
    return {
        "ok": False,
        "attempts": args.retries,
        "members": last_members,
        "count": len(last_members),
        "expected": args.expected,
        "topology": last_topo,
        "error": last_err,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", default=os.environ.get("AOS_PASSWORD", ""))
    ap.add_argument("--timeout", type=int, default=15)
    ap.add_argument("--mode", choices=("issu", "diag", "vc-check"), default="issu")
    ap.add_argument("--expected", type=int, default=0, help="Expected VC Running member count (vc-check mode)")
    ap.add_argument("--retries", type=int, default=18, help="Max poll attempts (vc-check mode)")
    ap.add_argument("--delay", type=int, default=10, help="Seconds between polls (vc-check mode)")
    args = ap.parse_args()

    if args.mode == "diag":
        print(json.dumps(run_diag(args)))
    elif args.mode == "vc-check":
        print(json.dumps(run_vc_check(args)))
    else:
        print(json.dumps(run_issu_poll(args)))


if __name__ == "__main__":
    main()
