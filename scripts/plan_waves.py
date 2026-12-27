#!/usr/bin/env python3
"""Leaf-first LLDP + ARP upgrade wave planner for ALE OmniSwitch fleets (AOS 6 / AOS 8).

Connects read-only via SSH to each switch in an Ansible inventory, collects:
  - Local chassis MAC (`show lldp local-system` / `show chassis`)
  - Default-gateway uplink port (`show arp <gateway>`)
  - LLDP neighbors per local port (`show lldp remote-system`)

If switch B learns the default gateway MAC on the same port where it sees
LLDP neighbor switch A (another switch in the inventory), then A is the parent
of B, so B is placed in an earlier wave than A (leaves first, parents last).

Usage:
  AOS_PASSWORD='...' python3 scripts/plan_waves.py \
      --inventory inventory.yml --gateway 192.0.2.1
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

import paramiko

try:
    import yaml  # type: ignore
except ImportError:
    yaml = None

PROMPT_RE = re.compile(r"(?:->|[A-Za-z0-9._-]+>)\s*$")
MAC_RE = re.compile(r"\b([0-9a-f]{2}(?::[0-9a-f]{2}){5})\b", re.I)


def norm_mac(mac: str) -> str:
    return (mac or "").strip().lower()


def parse_lldp_neighbors(text: str) -> dict[str, set[str]]:
    """Return {local_port: {neighbor_chassis_mac, ...}} from `show lldp remote-system`."""
    by_port: dict[str, set[str]] = defaultdict(set)
    cur_port = ""
    for line in (text or "").splitlines():
        pm = re.search(r"Local\s+Port\s+([0-9]+/[0-9]+(?:/[0-9]+)?)", line, re.I)
        if pm:
            cur_port = pm.group(1)
            continue
        if cur_port:
            cm = re.search(r"Chassis\s+([0-9a-f]{2}(?::[0-9a-f]{2}){5})", line, re.I)
            if cm:
                by_port[cur_port].add(norm_mac(cm.group(1)))
    return dict(by_port)


def parse_arp_port(text: str, gateway: str) -> str:
    """Return the switch port where `gateway` ARP entry is learned (AOS 6 or AOS 8)."""
    for line in (text or "").splitlines():
        if gateway not in line:
            continue
        pm = re.search(r"\b(\d+/\d+(?:/\d+)?)\b", line)
        if pm:
            return pm.group(1)
    return ""


def parse_local_macs(text: str) -> set[str]:
    return {norm_mac(m) for m in MAC_RE.findall(text or "")}


def compute_waves(nodes: list[str], parent_of: dict[str, str]) -> list[list[str]]:
    """Sort nodes into upgrade waves: leaves first (wave 1), parents after all children.

    Cycles (if any) are broken cleanly and placed into a final wave so every node is included.
    """
    remaining = set(nodes)
    children: dict[str, set[str]] = defaultdict(set)
    for child, parent in parent_of.items():
        if child in remaining and parent in remaining and child != parent:
            children[parent].add(child)

    waves: list[list[str]] = []
    while remaining:
        leaves = sorted(n for n in remaining if not (children.get(n, set()) & remaining))
        if not leaves:
            # Break cycle defensively
            waves.append(sorted(remaining))
            break
        waves.append(leaves)
        remaining -= set(leaves)
    return waves


def load_inventory_hosts(inv_path: Path) -> list[dict[str, str]]:
    if yaml is None:
        raise RuntimeError("PyYAML is required to read --inventory")
    data = yaml.safe_load(inv_path.read_text(encoding="utf-8")) or {}
    default_user = str((data.get("all", {}).get("vars") or {}).get("ansible_user", "admin"))
    entries: list[dict[str, str]] = []
    seen: set[str] = set()

    def walk(node: Any, cur_user: str) -> None:
        if not isinstance(node, dict):
            return
        local_user = str((node.get("vars") or {}).get("ansible_user", cur_user))
        hosts = node.get("hosts")
        if isinstance(hosts, dict):
            for name, cfg in hosts.items():
                if name in seen:
                    continue
                seen.add(name)
                cfg = cfg if isinstance(cfg, dict) else {}
                entries.append(
                    {
                        "name": str(name),
                        "host": str(cfg.get("ansible_host", name)),
                        "user": str(cfg.get("ansible_user", local_user)),
                    }
                )
        for key, val in node.items():
            if key not in ("hosts", "vars"):
                walk(val, local_user)

    walk(data, default_user)
    return entries


def query_switch(host: str, user: str, password: str, gateway: str, timeout: int = 15) -> dict[str, Any]:
    cli = paramiko.SSHClient()
    cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    cli.connect(host, username=user, password=password, timeout=timeout, look_for_keys=False, allow_agent=False)
    try:
        ch = cli.invoke_shell(width=220, height=50)
        time.sleep(1.2)
        while ch.recv_ready():
            ch.recv(65535)

        def run(cmd: str) -> str:
            ch.send(cmd + "\n")
            buf = ""
            end = time.time() + 12
            while time.time() < end:
                if ch.recv_ready():
                    buf += ch.recv(65535).decode(errors="ignore")
                    lines = [ln for ln in buf.splitlines() if ln.strip()]
                    if len(lines) >= 2 and PROMPT_RE.search(lines[-1]):
                        break
                else:
                    time.sleep(0.15)
            return buf

        local_out = run("show lldp local-system") + "\n" + run("show chassis")
        arp_out = run(f"show arp {gateway}")
        lldp_out = run("show lldp remote-system")
        return {
            "macs": parse_local_macs(local_out),
            "gw_port": parse_arp_port(arp_out, gateway),
            "lldp": parse_lldp_neighbors(lldp_out),
        }
    finally:
        cli.close()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--inventory", required=True, help="Path to Ansible inventory YAML")
    ap.add_argument("--gateway", required=True, help="Default gateway IP used to identify uplink ports")
    ap.add_argument("--user", default="", help="Override SSH username for all hosts")
    ap.add_argument("--json", action="store_true", help="Output JSON instead of text table")
    args = ap.parse_args()

    password = os.environ.get("AOS_PASSWORD", "")
    if not password:
        print("ERROR: AOS_PASSWORD environment variable is empty", file=sys.stderr)
        return 2

    hosts = load_inventory_hosts(Path(args.inventory))
    info: dict[str, dict[str, Any]] = {}
    mac_to_name: dict[str, str] = {}
    errors: dict[str, str] = {}

    for h in hosts:
        try:
            data = query_switch(h["host"], args.user or h["user"], password, args.gateway)
            info[h["name"]] = data
            for mac in data["macs"]:
                mac_to_name[mac] = h["name"]
        except Exception as exc:
            errors[h["name"]] = str(exc)

    parent_of: dict[str, str] = {}
    for name, data in info.items():
        gw_port = data.get("gw_port", "")
        if not gw_port:
            continue
        for nbr_mac in data.get("lldp", {}).get(gw_port, set()):
            parent = mac_to_name.get(nbr_mac)
            if parent and parent != name:
                parent_of[name] = parent
                break

    waves = compute_waves([h["name"] for h in hosts if h["name"] in info], parent_of)
    payload = {"waves": waves, "parent_of": parent_of, "errors": errors}
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        for idx, wave in enumerate(waves, start=1):
            print(f"Wave {idx} (safe in parallel): {', '.join(wave)}")
        if parent_of:
            print("\nDetected parent links (child -> parent):")
            for child, parent in sorted(parent_of.items()):
                print(f"  {child} -> {parent}")
        if errors:
            print("\nUnreachable hosts:")
            for name, err in sorted(errors.items()):
                print(f"  {name}: {err}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
