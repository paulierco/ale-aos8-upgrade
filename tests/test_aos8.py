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
