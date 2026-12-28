#!/usr/bin/env python3
"""Unit tests for ALE OmniSwitch AOS 8 upgrade & ISSU automation."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
PLUGIN = ROOT / "filter_plugins" / "aos_model.py"
MATRIX = ROOT / "vars" / "model_matrix.yml"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_model_classification_and_matrix():
    plug = load_module("aos_model", PLUGIN)
    cases = {
        "OS6360-P10": "OS6360",
        "OS6560-P48X4": "OS6560",
        "OS6860N-P24M": "OS6860N",
        "OS6860E-48": "OS6860",
        "OS6900-V72": "OS6900_NONSB",
        "OS6900-C32": "OS6900_NONSB",
        "OS6900-T48C6": "OS6900_SB",
        "OS6900-X48C4E": "OS6900_SB",
        "OS6900-X72": "UNKNOWN",
        "": "UNKNOWN",
    }
    for sample, expected in cases.items():
        assert plug.aos_model_key(sample) == expected

    matrix = yaml.safe_load(MATRIX.read_text(encoding="utf-8"))["model_matrix"]
    for key in ("OS6900_NONSB", "OS6900_SB"):
        assert matrix[key]["silent_ports"] is False
        assert int(matrix[key]["reload_wait_adjust"]) > 0
    assert matrix["OS6360"]["images"] == ["Nosa.img"]
    assert matrix["OS6860N"]["images"] == ["Uosn.img"]


def test_default_password_lockout_gate():
    mod = load_module("aos8_upgrade", SCRIPTS / "aos8_upgrade.py")
    risk, msg = mod.is_default_password_risk("admin", "switch", "", "8.11.208.R01")
    assert risk is True and "admin/switch" in msg

    risk_r04, _ = mod.is_default_password_risk("admin", "switch", "", "8.10.105.R04")
    assert risk_r04 is True

    risk_r03, _ = mod.is_default_password_risk("admin", "switch", "", "8.10.93.R03")
    assert risk_r03 is False

    risk_custom, _ = mod.is_default_password_risk("netadmin", "StrongPass!1", "", "8.11.208.R01")
    assert risk_custom is False

    risk_banner, _ = mod.is_default_password_risk(
        "admin", "other", "WARNING: Please change the default password", "8.11.208.R01"
    )
    assert risk_banner is True


def test_stale_usertable11_detection():
    mod = load_module("aos8_upgrade_ut", SCRIPTS / "aos8_upgrade.py")
    ls_stale = "lockoutSetting\nuserTable8\nuserTable11\n"
    ls_clean = "lockoutSetting\nuserTable8\n"
    assert mod.detect_stale_usertable11(ls_stale, "8.8.56.R02", "8.11.208.R01") is True
    assert mod.detect_stale_usertable11(ls_stale, "8.10.93.R03", "8.11.208.R01") is True
    assert mod.detect_stale_usertable11(ls_stale, "8.11.208.R01", "8.11.208.R01") is False
    assert mod.detect_stale_usertable11(ls_clean, "8.8.56.R02", "8.11.208.R01") is False


def test_uboot_target_parser():
    mod = load_module("aos8_upgrade_ub", SCRIPTS / "aos8_upgrade.py")
    assert mod.parse_uboot_target("u-boot.8.11.R01.114.tar.gz") == "8.11.114.R01"
    assert mod.parse_uboot_target("u-boot.8.10.R04.105.tar.gz") == "8.10.105.R04"


def test_wave_planner_leaf_first():
    pw = load_module("plan_waves_aos8", SCRIPTS / "plan_waves.py")
    nodes = ["sw-core", "sw-leaf-1", "sw-leaf-2"]
    parent_of = {"sw-leaf-1": "sw-core", "sw-leaf-2": "sw-core"}
    assert pw.compute_waves(nodes, parent_of) == [["sw-leaf-1", "sw-leaf-2"], ["sw-core"]]


def test_ale_version_ordering_and_no_uboot_downgrade():
    plug = load_module("aos_model_ver", PLUGIN)
    mod = load_module("aos8_upgrade_ver", SCRIPTS / "aos8_upgrade.py")

    # R04 outranks R01 even when build number is smaller; 8.11 > 8.10
    assert plug.aos_version_tuple("8.10.105.R04") > plug.aos_version_tuple("8.10.115.R01")
    assert plug.aos_version_tuple("8.11.114.R01") > plug.aos_version_tuple("8.10.105.R04")
    assert mod.parse_version_tuple("8.10.105.R04") > mod.parse_version_tuple("8.10.115.R01")
    assert mod.parse_version_tuple("8.11.114.R01") > mod.parse_version_tuple("8.10.105.R04")

    # Never downgrade uniform newer U-Boot (e.g. 8.11.114.R01 -> 8.10.105.R04)
    assert plug.aos_fw_needs_update(["8.11.114.R01"], "8.10.105.R04") is False
    assert mod.fw_needs_update(["8.11.114.R01"], "8.10.105.R04") is False
    # Exact match needs no update
    assert plug.aos_fw_needs_update(["8.10.105.R04"], "8.10.105.R04") is False
    # Older train (8.10.115.R01 < 8.10.105.R04) DOES need update
    assert plug.aos_fw_needs_update(["8.10.115.R01"], "8.10.105.R04") is True
    assert mod.fw_needs_update(["8.10.115.R01"], "8.10.105.R04") is True
    # Mismatched VC chassis (one old, one current) DOES need update
    assert plug.aos_fw_needs_update(["8.11.114.R01", "8.10.42.R02"], "8.11.114.R01") is True
    # Force override always triggers update
    assert plug.aos_fw_needs_update(["8.11.114.R01"], "8.10.105.R04", force=True) is True


def test_reload_switch_zero_rollback_timeout():
    rel = load_module("reload_switch_test", SCRIPTS / "reload_switch.py")
    assert rel.build_reload_command(15) == "reload from working rollback-timeout 15"
    assert rel.build_reload_command(0) == "reload from working no rollback-timeout"


def test_summarize_reports_supports_both_aos8_and_aos6_ports(tmp_path: Path):
    sr = load_module("summarize_reports_aos8", SCRIPTS / "summarize_reports.py")
    rep = tmp_path / "sw-dist-01.txt"
    rep.write_text(
        "BEFORE VS. AFTER REPORT: sw-dist-01\n"
        "VC Members    : Before = 2 | After = 2\n"
        "Interfaces    : Before UP = 20, DOWN = 4 | After UP = 18, DOWN = 6\n"
        "PoE Powered   : Before = 4 | After = 4\n"
        "PoE Lost      : 0 (none)\n"
        "PoE New       : 0 (none)\n"
        "DIFF - PORTS DOWN AFTER UPGRADE (2):\n"
        "  - 2/1/16\n"
        "  - 1/29\n",
        encoding="utf-8",
    )
    parsed = sr.parse_report(rep)
    assert parsed["ports_down"] == ["2/1/16", "1/29"]


def test_summarize_reports_tree_format_upgrade_and_issu(tmp_path: Path):
    sr = load_module("summarize_reports_tree_aos8", SCRIPTS / "summarize_reports.py")
    upg = tmp_path / "sw-access-01.txt"
    upg.write_text(
        "sw-access-01 — BEFORE VS. AFTER REPORT\n"
        "├── Hardware & VC\n"
        "│   └── VC Members    : Before = 2 (1,2) -> After = 2 (1,2)\n"
        "├── Interfaces & Speeds\n"
        "│   └── UP / DOWN     : Before 31 UP / 23 DOWN -> After 31 UP / 23 DOWN\n"
        "├── PoE\n"
        "│   ├── Powered       : Before = 5 -> After = 4\n"
        "│   ├── PoE Lost      : 1 (1/1/27)\n"
        "│   └── PoE New       : 0 (none)\n"
        "├── MAC & NAC\n"
        "│   ├── MAC Addresses : Before = 37 -> After = 35 (Missing: 13, New/Changed: 11)\n"
        "│   └── UNP/NAC Users : Before = 29 -> After = 28 (Missing: 1, New/Changed: 0)\n",
        encoding="utf-8",
    )
    p_upg = sr.parse_report(upg)
    assert p_upg["vc_after"] == "2"
    assert p_upg["if_before_up"] == "31" and p_upg["if_after_up"] == "31"
    assert p_upg["if_before_down"] == "23" and p_upg["if_after_down"] == "23"
    assert p_upg["poe_before"] == "5" and p_upg["poe_after"] == "4"
    assert p_upg["mac_missing"] == "13" and p_upg["mac_added"] == "11"
    assert p_upg["unp_before"] == "29" and p_upg["unp_after"] == "28"

    issu_6860 = tmp_path / "sw-dist-02_issu.txt"
    issu_6860.write_text(
        "sw-dist-02 (8.10.102.R01 -> 8.11.162.R01) — BEFORE VS. AFTER ISSU REPORT\n"
        "├── Hardware & VC\n"
        "│   ├── VC Members    : Before = 2 (1,2) -> After = 2 (1,2)\n"
        "│   └── LinkAggs UP   : Before = 12 -> After = 12\n"
        "├── L2 / L3 & Interfaces\n"
        "│   └── Interfaces UP : Before = 40 -> After = 40\n"
        "├── PoE\n"
        "│   ├── Powered       : Before = 3 -> After = 2\n"
        "│   ├── PoE Lost      : 1 (2/1/10)\n"
        "│   └── PoE New       : 0 (none)\n"
        "├── UNP/NAC\n"
        "│   └── UNP/NAC Users : Before = 8 -> After = 8 (Missing: 0, New/Changed: 0)\n",
        encoding="utf-8",
    )
    p_issu = sr.parse_report(issu_6860)
    assert p_issu["is_issu"] is True
    assert p_issu["if_before_up"] == "40" and p_issu["if_after_up"] == "40"
    assert p_issu["has_poe_lost_line"] is True
    assert p_issu["poe_lost_ports"] == ["2/1/10"]


def test_issu_poe_and_unp_regexes_match_aos8_cli_output():
    import re

    poe_out = (
        "1/1/27   30000     4200   Powered On   Low   ON   2\n"
        "1/1/28   30000        0   Searching    Low   ON   -\n"
    )
    unp_out = (
        "1/1/3    host/WORKSTATION01.example.local   02:00:00:00:00:11   192.0.2.96   100   Corp-UNP   Bridge   Active\n"
        "1/1/37   02:00:00:00:00:12                  02:00:00:00:00:12   192.0.2.47   200   IoT-UNP    Bridge   Active\n"
    )
    poe_ports = re.findall(r"(?m)^\s*(\d+/\d+/\d+)\s+\d+\s+[1-9]\d*\s+Powered", poe_out)
    unp_rows = re.findall(r"(?m)^\s*(\d+/\d+/\d+)\s+\S+\s+([0-9a-fA-F:]{17})", unp_out)
    assert poe_ports == ["1/1/27"]
    assert unp_rows == [
        ("1/1/3", "02:00:00:00:00:11"),
        ("1/1/37", "02:00:00:00:00:12"),
    ]


def test_empirical_duration_and_smooth_monotonic_issu_progress(tmp_path: Path):
    plug = load_module("aos_model_prog", PLUGIN)
    sr = load_module("summarize_reports_prog_aos8", SCRIPTS / "summarize_reports.py")

    # Reload duration estimates scale with platform, VC size, and U-Boot staging
    t_6560_1 = plug.aos_estimate_duration_sec("OS6560", 1, "reload", False, False)
    t_6560_2_ub = plug.aos_estimate_duration_sec("OS6560", 2, "reload", True, False)
    t_6360_2_ub = plug.aos_estimate_duration_sec("OS6360", 2, "reload", True, False)
    assert 900 <= t_6560_1 <= 1150
    assert t_6560_2_ub > t_6560_1
    assert t_6360_2_ub > t_6560_2_ub

    # ISSU duration estimates distinguish 8.8->8.9 first hop from 8.10->8.11
    t_6900_88 = plug.aos_estimate_duration_sec("OS6900_SB", 2, "issu", False, False, "8.8.56.R02")
    t_6900_810 = plug.aos_estimate_duration_sec("OS6900_SB", 2, "issu", False, False, "8.10.102.R01")
    assert t_6900_88 > t_6900_810

    # ISSU progress advances smoothly across polls and NEVER jumps prematurely to 95% on failover
    prev = 12
    pcts = []
    # First chassis upgrading (30s..300s)
    for el in (30, 90, 150, 210, 270):
        p = plug.aos_issu_progress(el, 2, 0, 1, False, False, prev, 330, 410, el + 60)
        assert p["pct"] >= prev
        prev = p["pct"]
        pcts.append(prev)
    assert pcts[-1] > pcts[0]  # smoothly advancing, not stuck at 22%!
    assert pcts[-1] < 45

    # Master failover: ISSU not active, only 1/2 Ready -> should stay ~42-68%, NOT jump to 95%!
    p_failover = plug.aos_issu_progress(360, 2, 1, 0, True, False, prev, 330, 410, 420)
    assert 40 <= p_failover["pct"] <= 68
    assert p_failover["pct"] >= prev

    # All 2/2 Ready -> hands off cleanly at 72%
    p_done = plug.aos_issu_progress(600, 2, 2, 0, True, True, p_failover["pct"], 330, 410, 660)
    assert p_done["pct"] == 72

    # Progress parser handles new bar format
    plog = tmp_path / "sw-core-01_upgrade_progress.log"
    plog.write_text(
        "2026-12-28 14:46:49 [#########-----------]  47% | Elapsed 06m37s | ETA ~11m40s | sw-core-01 | Old Master rebooting\n",
        encoding="utf-8",
    )
    parsed = sr.parse_progress(plog)
    assert parsed["pct"] == 47
    assert parsed["msg"] == "Old Master rebooting"
