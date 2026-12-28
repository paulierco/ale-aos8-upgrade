#!/usr/bin/env python3
"""Standalone AOS 8 OmniSwitch upgrade helper (Paramiko SSH + SFTP, zero Ansible required).

Supports OS6360 / OS6560 / OS6860 / OS6860N / OS6900 using vars/model_matrix.yml.

Safety gates built in:
  - Read-only preflight mode (--mode preflight, default)
  - Blocks factory admin/switch credentials before AOS 8.10R04+/8.11 upgrades
    (prevents password-expiry SSH lockout after reboot)
  - Detects (and optionally cleans with --clean-stale-usertable) stale
    /flash/system/userTable11 left behind by an earlier 8.11 rollback
  - Handles CERTIFIED-mode running directory safely (skips write memory)
  - Verifies SHA-256 on switch before reload
  - Automatic 2nd reload if U-Boot activation returns 1st boot to certified
  - Verifies ALL pre-upgrade Virtual Chassis members rejoin before canceling
    the rollback timer or certifying
  - Handles `reload cancel` (Y/N) confirmation + retry loop on `show reload`
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import socket
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import paramiko

try:
    import yaml  # type: ignore
except ImportError:
    yaml = None

PROMPT_RE = re.compile(r"(?:->|[A-Za-z0-9._:/@-]+[>#])\s*$")
MODEL_RULES = (
    ("OS6360", r"OS6360"),
    ("OS6560", r"OS6560"),
    ("OS6860N", r"OS6860N"),
    ("OS6860", r"OS6860"),
    ("OS6900_NONSB", r"OS6900-(?:V72|C32|V48C8|C32E)"),
    ("OS6900_SB", r"OS6900-(?:X48C6|T48C6|X48C4E|T24C2|X24C2)"),
)


def classify_model(text: str) -> str:
    for key, pat in MODEL_RULES:
        if re.search(pat, text or ""):
            return key
    return "UNKNOWN"


_RUN_START_TS: float = 0.0
_RUN_EST_SEC: int = 0
_RUN_LAST_PCT: int = 0


def estimate_duration_sec(model_key: str, vc_count: int = 1, needs_uboot: bool = False, needs_fpga: bool = False) -> int:
    mk = (model_key or "UNKNOWN").upper()
    vc = max(1, int(vc_count or 1))
    if mk == "OS6360":
        return 1180 + max(vc - 1, 0) * 90 + (360 if needs_uboot else 0) + (120 if needs_fpga else 0)
    if mk == "OS6560":
        return 960 + min(max(vc - 1, 0), 1) * 110 + max(vc - 2, 0) * 30 + (140 if needs_uboot else 0) + (120 if needs_fpga else 0)
    if mk in ("OS6860", "OS6860N"):
        return 960 + max(vc - 1, 0) * 120 + (180 if needs_uboot else 0) + (120 if needs_fpga else 0)
    if mk.startswith("OS6900"):
        return 1380 + max(vc - 1, 0) * 180
    return 1200 + max(vc - 1, 0) * 120


def log(path: Path, host: str, pct: int, msg: str, force_pct: bool = False) -> None:
    global _RUN_LAST_PCT
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if pct > 0 and not force_pct:
        pct = max(_RUN_LAST_PCT, min(100, pct))
        _RUN_LAST_PCT = pct
    filled = max(0, min(20, pct // 5))
    bar = ("#" * filled) + ("-" * (20 - filled))
    el_str = ""
    eta_str = ""
    el = max(0, int(time.time() - _RUN_START_TS)) if _RUN_START_TS > 0 else 0
    if _RUN_START_TS > 0:
        el_str = f" | Elapsed {el // 60:02d}m{el % 60:02d}s"
    if pct >= 100:
        eta_str = " | ETA 00m00s"
    elif _RUN_EST_SEC > 0 and pct > 0:
        rem_pct = int(_RUN_EST_SEC * (100 - pct) / 100)
        rem_el = max(0, _RUN_EST_SEC - el)
        rem = (rem_pct + rem_el) // 2 if el > 0 else rem_pct
        eta_str = f" | ETA ~{rem // 60:02d}m{rem % 60:02d}s"
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(f"{ts} [{bar}] {pct:3d}%{el_str}{eta_str} | {host} | {msg}\n")


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_version_tuple(ver: str) -> tuple[int, ...]:
    """Parse ALE AOS/U-Boot/FPGA version into a semantically comparable tuple.

    Release train (R04 > R01) outranks build number so 8.10.105.R04 > 8.10.115.R01
    and 8.11.114.R01 > 8.10.105.R04.
    """
    s = (ver or "").strip()
    if not s:
        return (0, 0, 0, 0, 0)
    m4 = re.search(r"(\d+)\.(\d+)\.(\d+)\.(\d+)\.R(\d+)", s, re.I)
    if m4:
        return (int(m4.group(1)), int(m4.group(2)), int(m4.group(3)), int(m4.group(5)), int(m4.group(4)))
    m3 = re.search(r"(\d+)\.(\d+)\.(\d+)\.R(\d+)", s, re.I)
    if m3:
        return (int(m3.group(1)), int(m3.group(2)), 0, int(m3.group(4)), int(m3.group(3)))
    mr = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?\.R(\d+)(?:\.(\d+))?", s, re.I)
    if mr:
        return (
            int(mr.group(1)),
            int(mr.group(2)),
            int(mr.group(3) or 0),
            int(mr.group(4)),
            int(mr.group(5) or 0),
        )
    nums = [int(n) for n in re.findall(r"\d+", s)]
    return tuple(nums) if nums else (0, 0, 0, 0, 0)


def fw_needs_update(current_vers: list[str], target_ver: str, force: bool = False) -> bool:
    """Return True only when U-Boot/FPGA is missing, outdated (< target), or mismatched across VC."""
    if force or not target_ver or not current_vers:
        return True
    t_tup = parse_version_tuple(target_ver)
    parsed = [parse_version_tuple(v) for v in current_vers]
    if any(p < t_tup for p in parsed):
        return True
    if len(set(parsed)) > 1 and any(p <= t_tup for p in parsed):
        return True
    return False


def is_default_password_risk(user: str, password: str, banner: str, target_version: str) -> tuple[bool, str]:
    """Check whether upgrading to target_version risks the AOS 8.10R04+/8.11 default-password lockout."""
    m = re.match(r"^8\.(\d+)\.(\d+)\.R(\d+)", target_version or "")
    enforces_expiry = False
    if m:
        minor, _, rel = int(m.group(1)), int(m.group(2)), int(m.group(3))
        enforces_expiry = (minor >= 11) or (minor == 10 and rel >= 4)
    if not enforces_expiry:
        return False, ""
    if user.lower() == "admin" and password == "switch":
        return (
            True,
            "Refusing upgrade to AOS 8.10R04+/8.11 while authenticating with factory admin/switch "
            "(AOS 8.11 expires default admin/switch on boot and blocks SSH). "
            "Create a non-default read-write user first and upgrade with that user.",
        )
    if re.search(r"change the default password|password has expired", banner or "", re.I):
        return (
            True,
            "Switch login banner reports an expired or default password. "
            "Switch to a non-default read-write user before upgrading to AOS 8.10R04+/8.11.",
        )
    return False, ""


def detect_stale_usertable11(ls_system_out: str, current_version: str, target_version: str) -> bool:
    """Return True if running <8.11, targeting >=8.11, and /flash/system/userTable11 exists."""
    if not (current_version.startswith("8.") and target_version.startswith("8.11")):
        return False
    if current_version.startswith("8.11"):
        return False
    return bool(re.search(r"\buserTable11\b", ls_system_out or ""))


def parse_vc_members(txt: str) -> list[str]:
    return re.findall(r"(?m)^\s*(\d+)\s+(?:Master|Slave|Idle|PassThrough)\s+Running", txt or "")


def parse_uboot_vers(txt: str) -> list[str]:
    return sorted(set(re.findall(r"(?i)u-?boot[^\n:]*:\s*([0-9A-Za-z._-]+)", txt or "")))


def parse_fpga_vers(txt: str) -> list[str]:
    return sorted(set(re.findall(r"(?i)fpga\s+version[^\n:]*:\s*([0-9A-Za-z._-]+)", txt or "")))


def parse_fpga_target(fname: str) -> str:
    m = re.search(r"v([0-9]+(?:\.[0-9]+)*)", fname or "", re.I)
    return m.group(1) if m else ""


def parse_if_up(txt: str) -> list[tuple[str, str]]:
    up: list[tuple[str, str]] = []
    for line in (txt or "").splitlines():
        m = re.match(r"^\s*(\d+/\d+/\d+)\s+en\s+\S+\s+(\d+)\s+", line)
        if m:
            up.append((m.group(1), m.group(2)))
    return up


def parse_poe_on(txt: str) -> list[str]:
    return re.findall(r"(?m)^\s*(\d+/\d+/\d+)\s+\d+\s+\d+\s+Powered On", txt or "")


def parse_uboot_target(fname: str) -> str:
    m = re.search(r"u-boot\.([0-9]+\.[0-9]+)\.(R[0-9]+)\.([0-9]+)\.tar\.gz", fname or "")
    return f"{m.group(1)}.{m.group(3)}.{m.group(2)}" if m else ""


def connect_ssh(host: str, user: str, password: str, timeout: int = 20) -> paramiko.SSHClient:
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(host, username=user, password=password, timeout=timeout, look_for_keys=False, allow_agent=False)
    return c


def read_until(ch: paramiko.Channel, patterns: list[str], timeout: int = 60) -> str:
    buf = ""
    end = time.time() + timeout
    while time.time() < end:
        if ch.recv_ready():
            buf += ch.recv(65535).decode(errors="ignore")
            tail = buf[-400:]
            if any(re.search(p, tail, re.I) for p in patterns):
                return buf
        elif ch.closed or ch.exit_status_ready():
            return buf
        else:
            time.sleep(0.15)
    return buf


def open_shell(c: paramiko.SSHClient) -> tuple[paramiko.Channel, str]:
    ch = c.invoke_shell(width=200, height=50)
    banner = read_until(ch, [r">\s*$", r"#\s*$", r"password has expired"], timeout=15)
    lines = [ln.strip() for ln in banner.replace("\r", "").splitlines() if ln.strip()]
    if lines and (lines[-1].endswith(">") or lines[-1].endswith("#") or lines[-1].endswith("->")):
        setattr(ch, "_learned_prompt_re", re.compile(re.escape(lines[-1]) + r"\s*$"))
    return ch, banner


def _matches_prompt(ch: paramiko.Channel, line: str) -> bool:
    s = line.rstrip()
    if PROMPT_RE.search(s):
        return True
    learned = getattr(ch, "_learned_prompt_re", None)
    return bool(learned and learned.search(s))


def run_cmd(
    ch: paramiko.Channel,
    cmd: str,
    timeout: int = 60,
    confirm_y: bool = False,
    log_path: Path | None = None,
    host: str = "",
    pct: int = 0,
) -> str:
    if log_path:
        log(log_path, host, pct, f"CMD: {cmd}")
    while ch.recv_ready():
        ch.recv(65535)
    ch.send(cmd + "\n")
    buf = ""
    end = time.time() + timeout
    confirmed = False
    while time.time() < end:
        if ch.recv_ready():
            buf += ch.recv(65535).decode(errors="ignore")
            if confirm_y and not confirmed and re.search(r"Confirm.*\(Y/N\)|\(Y/N\)|\(y/n\)", buf, re.I):
                ch.send("y\n")
                confirmed = True
                continue
            lines = [ln for ln in buf.splitlines() if ln.strip()]
            if len(lines) >= 2 and _matches_prompt(ch, lines[-1]):
                if not confirm_y or confirmed or not re.search(r"Confirm", buf, re.I):
                    return buf
        elif ch.closed or ch.exit_status_ready():
            return buf
        else:
            time.sleep(0.15)
    return buf


def sftp_upload(
    host: str,
    user: str,
    password: str,
    local_path: Path,
    remote_path: str,
    log_path: Path,
    name: str,
    pct: int,
) -> None:
    size = local_path.stat().st_size
    log(log_path, name, pct, f"SFTP start {local_path.name} ({size/(1024*1024):.1f} MB) -> {remote_path}")
    last_pct = [-10]

    def cb(tx: int, total: int) -> None:
        p = int(tx * 100 / max(total, 1))
        if p >= last_pct[0] + 20 or p == 100:
            last_pct[0] = p
            log(log_path, name, pct, f"SFTP {local_path.name}: {tx/(1024*1024):.1f}/{total/(1024*1024):.1f} MB ({p}%)")

    c = connect_ssh(host, user, password, timeout=30)
    try:
        sftp = c.open_sftp()
        sftp.get_channel().settimeout(300)
        sftp.put(str(local_path), remote_path, callback=cb)
        rstat = sftp.stat(remote_path)
        sftp.close()
        if rstat.st_size != size:
            raise RuntimeError(f"Size mismatch for {remote_path}: local={size} remote={rstat.st_size}")
    finally:
        c.close()
    log(log_path, name, pct, f"SFTP done {local_path.name} (size verified)")


def wait_port_down(host: str, port: int, timeout: int, log_path: Path, name: str, pct: int) -> bool:
    start = time.time()
    end = start + timeout
    while time.time() < end:
        try:
            with socket.create_connection((host, port), timeout=3):
                time.sleep(3)
        except OSError:
            log(log_path, name, pct, f"Switch offline (port {port} down after {int(time.time()-start)}s)")
            return True
    log(log_path, name, pct, f"Port {port} did not drop within {timeout}s")
    return False


def wait_port_up(host: str, port: int, delay: int, timeout: int, log_path: Path, name: str, pct: int) -> bool:
    if delay > 0:
        time.sleep(delay)
    start = time.time()
    end = start + timeout
    last_beat = 0.0
    while time.time() < end:
        try:
            with socket.create_connection((host, port), timeout=5):
                log(log_path, name, pct, f"SSH port {port} UP after {int(time.time()-start)}s")
                return True
        except OSError:
            el = time.time() - start
            if el - last_beat >= 20:
                last_beat = el
                log(log_path, name, pct, f"Waiting for port {port}... {int(el)}s/{timeout}s")
            time.sleep(5)
    return False


def load_model_matrix(matrix_path: Path) -> dict[str, Any]:
    if yaml is None or not matrix_path.is_file():
        return {}
    return (yaml.safe_load(matrix_path.read_text(encoding="utf-8")) or {}).get("model_matrix", {})


def main() -> int:
    repo_root = Path(__file__).resolve().parents[1]
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", required=True)
    ap.add_argument("--name", default="")
    ap.add_argument("--user", required=True)
    ap.add_argument("--mode", choices=("preflight", "upgrade"), default="preflight")
    ap.add_argument("--fw-base", default=str(repo_root / "firmware"))
    ap.add_argument("--fw-dir", default="", help="Explicit firmware folder override")
    ap.add_argument("--matrix", default=str(repo_root / "vars" / "model_matrix.yml"))
    ap.add_argument("--image", default="", help="Override image filename (auto from model_matrix if empty)")
    ap.add_argument("--uboot-file", default="", help="Override U-Boot tarball filename (auto from model_matrix if empty)")
    ap.add_argument("--target-version", default="8.11.208.R01")
    ap.add_argument("--reports-dir", default=str(repo_root / "reports"))
    ap.add_argument("--rollback-timeout", type=int, default=15)
    ap.add_argument("--settle-seconds", type=int, default=60)
    ap.add_argument("--no-auto-cleanup-flash", action="store_true", help="Disable automatic cleanup of /flash/*.log, *.tar, /flash/pmd when free space < 250 MB")
    ap.add_argument("--force-stage-fw", action="store_true", help="Force U-Boot and FPGA staging even if versions meet target")
    ap.add_argument("--clean-stale-usertable", action="store_true", help="Remove stale /flash/system/userTable11 when upgrading from <8.11")
    ap.add_argument("--allow-default-password", action="store_true", help="Bypass default admin/switch lockout pre-flight gate")
    args = ap.parse_args()

    pw = os.environ.get("AOS_PASSWORD", "")
    if not pw:
        print(json.dumps({"ok": False, "error": "AOS_PASSWORD environment variable is empty"}))
        return 2

    display_name = args.name or args.host
    rep_dir = Path(args.reports_dir)
    rep_dir.mkdir(parents=True, exist_ok=True)
    plog = rep_dir / f"{display_name}_upgrade_progress.log"

    matrix = load_model_matrix(Path(args.matrix))

    global _RUN_START_TS, _RUN_EST_SEC, _RUN_LAST_PCT
    _RUN_START_TS = time.time()
    _RUN_EST_SEC = 0
    _RUN_LAST_PCT = 0
    log(plog, display_name, 0, f"Connecting SSH {args.host} ({args.mode})", force_pct=True)
    c = connect_ssh(args.host, args.user, pw)
    try:
        ch, banner = open_shell(c)
        if not args.allow_default_password:
            risk, msg = is_default_password_risk(args.user, pw, banner, args.target_version)
            if risk:
                raise RuntimeError(msg)

        sys_out = run_cmd(ch, "show system", log_path=plog, host=display_name, pct=5)
        hw_out = run_cmd(ch, "show hardware-info", log_path=plog, host=display_name, pct=5)
        free_out = run_cmd(ch, "freespace", log_path=plog, host=display_name, pct=5)
        dir_out = run_cmd(ch, "show running-directory", log_path=plog, host=display_name, pct=5)
        rel_out = run_cmd(ch, "show reload", log_path=plog, host=display_name, pct=5)
        vc_out = run_cmd(ch, "show virtual-chassis topology", log_path=plog, host=display_name, pct=5)
        aaa_out = run_cmd(ch, "show aaa switch-access mode", log_path=plog, host=display_name, pct=5)
        if_out = run_cmd(ch, "show interfaces status", log_path=plog, host=display_name, pct=5)
        ls_sys_out = run_cmd(ch, "ls /flash/system", log_path=plog, host=display_name, pct=6)

        model_key = classify_model(sys_out)
        profile = matrix.get(model_key, {})
        image_name = args.image or (profile.get("images", ["Nosa.img"])[0] if profile else "Nosa.img")
        uboot_name = args.uboot_file if args.uboot_file else (profile.get("uboot_file", "") if profile.get("uboot_check") else "")
        fw_dir = Path(args.fw_dir) if args.fw_dir else (
            Path(args.fw_base) / profile.get("folder", model_key.lower()) / args.target_version.replace(".R", "_R")
        )

        pre_vc = parse_vc_members(vc_out)
        pre_uboot = parse_uboot_vers(hw_out)
        pre_fpga = parse_fpga_vers(hw_out)
        pre_if_up = parse_if_up(if_out)
        pre_poe: list[str] = []
        if re.search(r"OS6[0-9]{3}E?-(P|PH)", sys_out):
            for slot in (pre_vc or ["1"]):
                po = run_cmd(ch, f"show lanpower slot {slot}/1", log_path=plog, host=display_name, pct=6)
                pre_poe.extend(parse_poe_on(po))

        m_free = re.search(r"/flash\s+(\d+)\s+bytes free", free_out)
        free_bytes = int(m_free.group(1)) if m_free else 0
        m_ver = re.search(r"(8\.\d+\.\d+(?:\.\d+)?\.R\d+)", sys_out)
        cur_ver = m_ver.group(1) if m_ver else "UNKNOWN"
        m_mod = re.search(r"(OS6[3589]\d{2}[A-Za-z0-9-]*)", sys_out)
        model = m_mod.group(1) if m_mod else model_key

        if args.target_version in sys_out:
            log(plog, display_name, 100, f"Already running {args.target_version}")
            print(json.dumps({"ok": True, "skipped": True, "version": cur_ver}))
            return 0

        if free_bytes < 262144000 and args.mode == "upgrade" and not args.no_auto_cleanup_flash:
            log(plog, display_name, 8, f"Low flash ({free_bytes//1048576} MB < 250 MB) — cleaning old *.log, *.tar, /flash/pmd")
            for cleanup_cmd in ("rm /flash/*.log", "rm /flash/*.tar", "rm /flash/pmd/*.*", "rm /flash/pmd/work/*.*"):
                run_cmd(ch, cleanup_cmd, timeout=30, log_path=plog, host=display_name, pct=8)
            free_out = run_cmd(ch, "freespace", log_path=plog, host=display_name, pct=8)
            m_free = re.search(r"/flash\s+(\d+)\s+bytes free", free_out)
            free_bytes = int(m_free.group(1)) if m_free else 0

        if free_bytes < 262144000:
            raise RuntimeError(f"Low flash: {free_bytes} bytes < 250 MB")
        if re.search(r"8\.([1-5]\.|6\.\d+\.R01)", sys_out) and re.search(r"enhanced", aaa_out, re.I):
            raise RuntimeError("Pre-8.6R2 switch in ASA Enhanced mode")

        stale_ut11 = detect_stale_usertable11(ls_sys_out, cur_ver, args.target_version)
        if stale_ut11 and args.mode == "upgrade" and not args.clean_stale_usertable:
            raise RuntimeError(
                "Stale /flash/system/userTable11 detected on pre-8.11 switch (likely from an earlier rollback). "
                "Re-run with --clean-stale-usertable or delete /flash/system/userTable11 so 8.11 migrates the current user table."
            )

        img_path = fw_dir / image_name
        sha_path = fw_dir / "imgsha256sum"
        ub_path = (fw_dir / uboot_name) if uboot_name else None
        fpga_candidates = sorted(fw_dir.glob("fpga_kit*")) if fw_dir.is_dir() else []
        fpga_path = fpga_candidates[0] if fpga_candidates else None
        if not img_path.is_file() or not sha_path.is_file():
            raise RuntimeError(f"Missing firmware file(s): {img_path} or {sha_path}")

        uboot_target = parse_uboot_target(uboot_name) if uboot_name else ""
        needs_uboot = bool(ub_path and ub_path.is_file() and uboot_target and fw_needs_update(pre_uboot, uboot_target, args.force_stage_fw))
        fpga_target = parse_fpga_target(fpga_path.name) if fpga_path else ""
        needs_fpga = bool(fpga_path and fpga_path.is_file() and fw_needs_update(pre_fpga, fpga_target, args.force_stage_fw))
        _RUN_EST_SEC = estimate_duration_sec(model_key, max(len(pre_vc), 1), needs_uboot, needs_fpga)

        log(
            plog,
            display_name,
            10,
            f"Pre-flight PASSED ({model}, {cur_ver}, VC={len(pre_vc)}, free={free_bytes//1048576}MB, "
            f"uboot={pre_uboot}->{uboot_target if needs_uboot else 'OK'}, stale_ut11={stale_ut11}, "
            f"UP={len(pre_if_up)}, PoE={len(pre_poe)})",
        )

        if args.mode == "preflight":
            print(
                json.dumps(
                    {
                        "ok": True,
                        "model": model,
                        "model_key": model_key,
                        "version": cur_ver,
                        "vc": pre_vc,
                        "free_mb": free_bytes // 1048576,
                        "uboot": pre_uboot,
                        "needs_uboot": needs_uboot,
                        "stale_usertable11": stale_ut11,
                        "up": len(pre_if_up),
                        "poe": len(pre_poe),
                        "fw_dir": str(fw_dir),
                    }
                )
            )
            return 0

        if stale_ut11 and args.clean_stale_usertable:
            run_cmd(ch, "rm /flash/system/userTable11", timeout=30, log_path=plog, host=display_name, pct=11)

        if "WORKING" in dir_out and ("CERTIFY NEEDED" in dir_out or "NOT SYNCHRONIZED" in dir_out):
            run_cmd(ch, "write memory flash-synchro", timeout=90, log_path=plog, host=display_name, pct=12)
            run_cmd(ch, "copy running certified flash-synchro", timeout=180, log_path=plog, host=display_name, pct=14)

        if "Rollback Scheduled" in rel_out:
            run_cmd(ch, "reload cancel", timeout=30, confirm_y=True, log_path=plog, host=display_name, pct=15)

        run_cmd(ch, "configuration backup", timeout=60, log_path=plog, host=display_name, pct=16)

        flash_keys = run_cmd(ch, "image integrity get-key /flash", timeout=90, log_path=plog, host=display_name, pct=18)
        work_keys = run_cmd(ch, "image integrity get-key /flash/working", timeout=90, log_path=plog, host=display_name, pct=19)
    finally:
        c.close()

    local_img_sha = sha256_file(img_path)
    local_shafile_sha = sha256_file(sha_path)

    fpga_staged = False
    if needs_fpga and fpga_path:
        fpga_sha = sha256_file(fpga_path)
        if fpga_sha not in flash_keys:
            sftp_upload(args.host, args.user, pw, fpga_path, f"/flash/{fpga_path.name}", plog, display_name, 20)
        c = connect_ssh(args.host, args.user, pw)
        try:
            ch, _ = open_shell(c)
            fpga_out = run_cmd(ch, f"update fpga-cpld cmm all file {fpga_path.name}", timeout=240, log_path=plog, host=display_name, pct=21)
            if re.search(r"ERROR:|Failed|Invalid", fpga_out, re.I):
                raise RuntimeError(f"FPGA staging error: {fpga_out}")
            fpga_staged = True
        finally:
            c.close()

    uboot_staged = False
    if needs_uboot and ub_path:
        ub_sha = sha256_file(ub_path)
        if ub_sha not in flash_keys:
            sftp_upload(args.host, args.user, pw, ub_path, f"/flash/{ub_path.name}", plog, display_name, 22)
        c = connect_ssh(args.host, args.user, pw)
        try:
            ch, _ = open_shell(c)
            ub_out = run_cmd(ch, f"update uboot cmm all file /flash/{ub_path.name}", timeout=240, log_path=plog, host=display_name, pct=25)
            if re.search(r"ERROR:|Failed|Invalid", ub_out, re.I):
                raise RuntimeError(f"U-Boot staging error: {ub_out}")
            uboot_staged = True
        finally:
            c.close()

    if local_img_sha not in work_keys:
        sftp_upload(args.host, args.user, pw, img_path, f"/flash/working/{image_name}", plog, display_name, 30)
    else:
        log(plog, display_name, 30, f"{image_name} already matches SHA-256 in /flash/working")

    if local_shafile_sha not in work_keys:
        sftp_upload(args.host, args.user, pw, sha_path, "/flash/working/imgsha256sum", plog, display_name, 35)

    c = connect_ssh(args.host, args.user, pw)
    try:
        ch, _ = open_shell(c)
        chk = run_cmd(ch, "image integrity get-key /flash/working", timeout=120, log_path=plog, host=display_name, pct=38)
        if local_img_sha not in chk:
            raise RuntimeError(f"SHA-256 mismatch on switch! Expected {local_img_sha}")
        log(plog, display_name, 40, "SHA-256 verified on switch (/flash/working)")
    finally:
        c.close()

    max_attempts = 2 if uboot_staged else 1
    for attempt in range(1, max_attempts + 1):
        c = connect_ssh(args.host, args.user, pw)
        try:
            ch, _ = open_shell(c)
            cmd = (
                f"reload from working rollback-timeout {args.rollback_timeout}"
                if args.rollback_timeout > 0
                else "reload from working no rollback-timeout"
            )
            log(plog, display_name, 45, f"Reload attempt {attempt}/{max_attempts}: {cmd}")
            ch.send(cmd + "\n")
            o1 = read_until(ch, [r"Confirm Activate", r"confirm new schedule", r"ERROR", r"Invalid"], timeout=45)
            if re.search(r"ERROR|Invalid|already scheduled", o1, re.I):
                raise RuntimeError(f"Reload rejected: {o1}")
            ch.send("y\n")
            read_until(ch, [r"verify and copy", r"reloading", r"Rebooting", r"closed"], timeout=30)
        finally:
            c.close()

        wait_port_down(args.host, 22, 300, plog, display_name, 52)
        if not wait_port_up(args.host, 22, 30, 600, plog, display_name, 62):
            raise RuntimeError("Switch did not come back on port 22 after reload")
        time.sleep(30)

        c = connect_ssh(args.host, args.user, pw)
        try:
            ch, _ = open_shell(c)
            if len(pre_vc) >= 2:
                vco = ""
                for _ in range(18):
                    try:
                        if ch.closed:
                            raise OSError("SSH channel closed")
                        vco = run_cmd(ch, "show virtual-chassis topology", timeout=30)
                        if not vco.strip():
                            raise OSError("Empty topology response")
                    except Exception as exc:
                        log(plog, display_name, 66, f"VC check SSH hiccup ({exc}) — reconnecting")
                        try:
                            c.close()
                        except Exception:
                            pass
                        time.sleep(10)
                        c = connect_ssh(args.host, args.user, pw)
                        ch, _ = open_shell(c)
                        continue
                    if len(parse_vc_members(vco)) >= len(pre_vc):
                        break
                    time.sleep(10)
                post_vc_chk = parse_vc_members(vco)
                if len(post_vc_chk) < len(pre_vc):
                    raise RuntimeError(
                        f"CRITICAL VC STOP: only {len(post_vc_chk)}/{len(pre_vc)} Running — leaving rollback timer active!"
                    )

            mic_post = run_cmd(ch, "show microcode", timeout=30, log_path=plog, host=display_name, pct=70)
            rel_post = run_cmd(ch, "show reload", timeout=30, log_path=plog, host=display_name, pct=71)

            if args.target_version in mic_post:
                if "Rollback Scheduled" in rel_post:
                    run_cmd(ch, "reload cancel", timeout=30, confirm_y=True, log_path=plog, host=display_name, pct=73)
                    rel_chk = ""
                    for _ in range(6):
                        time.sleep(5)
                        rel_chk = run_cmd(ch, "show reload", timeout=30, log_path=plog, host=display_name, pct=74)
                        if "Rollback Scheduled" not in rel_chk:
                            break
                    if "Rollback Scheduled" in rel_chk:
                        raise RuntimeError(f"Rollback timer still active: {rel_chk}")
                log(plog, display_name, 76, f"Verified running {args.target_version} & rollback timer cleared")
                break
            elif attempt < max_attempts:
                log(plog, display_name, 50, "First reload after U-Boot update returned to old certified — triggering 2nd reload")
                if "Rollback Scheduled" in rel_post:
                    run_cmd(ch, "reload cancel", timeout=30, confirm_y=True, log_path=plog, host=display_name, pct=50)
            else:
                raise RuntimeError(f"Switch did not boot into {args.target_version}! Microcode:\n{mic_post}")
        finally:
            c.close()

    c = connect_ssh(args.host, args.user, pw)
    try:
        ch, _ = open_shell(c)
        cert_out = run_cmd(ch, "copy running certified flash-synchro", timeout=240, log_path=plog, host=display_name, pct=80)
        if re.search(r"ERROR:|Invalid", cert_out, re.I):
            raise RuntimeError(f"Certify error: {cert_out}")
        time.sleep(15)
        d_chk = ""
        for _ in range(8):
            d_chk = run_cmd(ch, "show running-directory", timeout=30)
            if "CERTIFIED" in d_chk and "SYNCHRONIZED" in d_chk:
                break
            time.sleep(15)
        if "CERTIFIED" not in d_chk or "SYNCHRONIZED" not in d_chk:
            raise RuntimeError(f"Not certified/synced: {d_chk}")
        log(plog, display_name, 88, "CERTIFIED & SYNCHRONIZED")

        if ub_path and uboot_staged:
            run_cmd(ch, f"rm /flash/{ub_path.name}", timeout=30, log_path=plog, host=display_name, pct=90)
        if fpga_path and fpga_staged:
            run_cmd(ch, f"rm /flash/{fpga_path.name}", timeout=30, log_path=plog, host=display_name, pct=90)

        log(plog, display_name, 92, f"Settling telemetry {args.settle_seconds}s before final report")
        time.sleep(args.settle_seconds)
        hw_post = run_cmd(ch, "show hardware-info", timeout=30)
        vc_post = run_cmd(ch, "show virtual-chassis topology", timeout=30)
        if_post = run_cmd(ch, "show interfaces status", timeout=30)
        post_vc = parse_vc_members(vc_post)
        post_uboot = parse_uboot_vers(hw_post)
        post_if_up = parse_if_up(if_post)
        post_poe: list[str] = []
        if re.search(r"OS6[0-9]{3}E?-(P|PH)", sys_out):
            for slot in (post_vc or ["1"]):
                po = run_cmd(ch, f"show lanpower slot {slot}/1", timeout=30)
                post_poe.extend(parse_poe_on(po))
    finally:
        c.close()

    pre_p = {p for p, _ in pre_if_up}
    post_p = {p for p, _ in post_if_up}
    down_diff = sorted(pre_p - post_p)
    poe_lost = sorted(set(pre_poe) - set(post_poe))
    poe_new = sorted(set(post_poe) - set(pre_poe))
    report = (
        f"========================================================================\n"
        f"BEFORE VS. AFTER REPORT: {display_name} ({args.host})\n"
        f"========================================================================\n"
        f"Model / AOS   : {model} | {cur_ver} -> {args.target_version}\n"
        f"U-Boot        : {pre_uboot} -> {post_uboot} (updated={uboot_staged})\n"
        f"VC Members    : Before = {len(pre_vc)} ({','.join(pre_vc)}) | After = {len(post_vc)} ({','.join(post_vc)})\n"
        f"Interfaces    : Before UP = {len(pre_if_up)} | After UP = {len(post_if_up)}\n"
        f"PoE Powered   : Before = {len(pre_poe)} | After = {len(post_poe)}\n"
        f"PoE Lost      : {len(poe_lost)} ({', '.join(poe_lost) if poe_lost else 'none'})\n"
        f"PoE New       : {len(poe_new)} ({', '.join(poe_new) if poe_new else 'none'})\n"
        f"Status        : CERTIFIED & SYNCHRONIZED\n"
        f"========================================================================\n"
    )
    if down_diff:
        report += "DIFF - PORTS DOWN AFTER UPGRADE:\n" + "".join(f"  - {p}\n" for p in down_diff)
    (rep_dir / f"{display_name}.txt").write_text(report, encoding="utf-8")
    log(plog, display_name, 100, "UPGRADE COMPLETE")
    print(json.dumps({"ok": True, "report": report}))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        sys.exit(1)
