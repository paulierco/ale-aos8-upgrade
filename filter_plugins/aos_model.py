"""Ansible filter plugin: OmniSwitch platform classification and ALE version helpers."""

from __future__ import annotations

import re

_MODEL_RULES = (
    ("OS6360", r"OS6360"),
    ("OS6560", r"OS6560"),
    ("OS6860N", r"OS6860N"),
    ("OS6860", r"OS6860"),
    ("OS6900_NONSB", r"OS6900-(?:V72|C32|V48C8|C32E)"),
    ("OS6900_SB", r"OS6900-(?:X48C6|T48C6|X48C4E|T24C2|X24C2)"),
)


def aos_model_key(text: object) -> str:
    """Return the model_matrix key for the first matching platform family.

    OS6900-X72 (and any other unrecognized platform) intentionally returns
    UNKNOWN so it is never misclassified as a Secure Boot-capable OS6900_SB.
    """
    value = "" if text is None else str(text)
    for key, pattern in _MODEL_RULES:
        if re.search(pattern, value):
            return key
    return "UNKNOWN"


def aos_version_tuple(ver: object) -> tuple[int, ...]:
    """Parse an ALE AOS/U-Boot/FPGA version into a semantically comparable tuple.

    In ALE versioning the release train (R01, R02, R04) outranks the build
    number, so 8.10.105.R04 > 8.10.115.R01 and 8.11.114.R01 > 8.10.105.R04.
    """
    s = "" if ver is None else str(ver).strip()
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


def aos_fw_needs_update(current_vers: object, target_ver: object, force: bool = False) -> bool:
    """Return True when U-Boot/FPGA should be staged, preventing accidental downgrades.

    Stages when:
      - force is True, OR
      - target_ver is unknown/empty or current_vers is empty, OR
      - any chassis version is semantically older than target_ver, OR
      - chassis in a Virtual Chassis have mismatched versions (and at least one <= target).
    Returns False if all chassis are uniform and already >= target_ver.
    """
    if force:
        return True
    target = "" if target_ver is None else str(target_ver).strip()
    if not target:
        return True
    if isinstance(current_vers, str):
        vers = [v.strip() for v in current_vers.split(",") if v.strip()]
    elif isinstance(current_vers, (list, tuple, set)):
        vers = [str(v).strip() for v in current_vers if str(v).strip()]
    else:
        vers = []
    if not vers:
        return True
    t_tup = aos_version_tuple(target)
    parsed = [aos_version_tuple(v) for v in vers]
    if any(p < t_tup for p in parsed):
        return True
    if len(set(parsed)) > 1 and any(p <= t_tup for p in parsed):
        return True
    return False


def _fmt_mmss(seconds: float) -> str:
    sec = max(0, int(round(seconds)))
    m, s = divmod(sec, 60)
    return f"{m:02d}m{s:02d}s"


def aos_estimate_duration_sec(
    model_key: object,
    vc_count: int = 1,
    strategy: str = "reload",
    needs_uboot: bool = False,
    needs_fpga: bool = False,
    from_ver: object = "",
) -> int:
    """Estimate total upgrade duration in seconds from empirical multi-platform medians.

    Calibrated across OS6360, OS6560, OS6860/OS6860N, and OS6900 upgrades (reload & ISSU).
    """
    mk = str(model_key or "UNKNOWN").upper()
    vc = max(1, int(vc_count or 1))
    strat = str(strategy or "reload").lower()
    fver = str(from_ver or "")

    if strat == "issu":
        if mk.startswith("OS6900"):
            per_chassis = 460 if fver.startswith("8.8.") else 300
        elif mk in ("OS6860N", "OS6860"):
            per_chassis = 330
        else:
            per_chassis = 330
        # upload/sha (~90s) + sequential VC chassis upgrades + certify/restore/clean (~220s) + settle/report (~190s)
        return 90 + (vc * per_chassis) + 220 + 190

    # Standard reload strategy
    if mk == "OS6360":
        total = 1180 + max(vc - 1, 0) * 90
        if needs_uboot:
            total += 360
        if needs_fpga:
            total += 120
        return total
    if mk == "OS6560":
        total = 960 + min(max(vc - 1, 0), 1) * 110 + max(vc - 2, 0) * 30
        if needs_uboot:
            total += 140
        if needs_fpga:
            total += 120
        return total
    if mk in ("OS6860", "OS6860N"):
        total = 960 + max(vc - 1, 0) * 120
        if needs_uboot:
            total += 180
        if needs_fpga:
            total += 120
        return total
    if mk.startswith("OS6900"):
        return 1380 + max(vc - 1, 0) * 180
    return 1200 + max(vc - 1, 0) * 120


def aos_issu_per_chassis_sec(model_key: object, from_ver: object = "") -> int:
    mk = str(model_key or "").upper()
    fver = str(from_ver or "")
    if mk.startswith("OS6900"):
        return 460 if fver.startswith("8.8.") else 300
    return 330


def aos_issu_progress(
    elapsed_issu_sec: float,
    total_units: int,
    done_units: int,
    inprog_units: int,
    not_active: bool,
    all_ready: bool,
    prev_pct: int = 12,
    per_chassis_sec: int = 330,
    post_sec: int = 410,
    elapsed_total_sec: float | None = None,
) -> dict[str, object]:
    """Compute smooth, monotonic, time-interpolated ISSU progress across 12%..72% of total play.

    Prevents the progress bar from stalling at a static percentage while a chassis
    reboots or jumping prematurely to 95% on Master failover.
    """
    units = max(1, int(total_units or 1))
    el_issu = max(0.0, float(elapsed_issu_sec or 0.0))
    el_tot = max(el_issu, float(elapsed_total_sec if elapsed_total_sec is not None else el_issu))
    per_ch = max(60, int(per_chassis_sec or 330))
    expected_issu_total = units * per_ch
    issu_start_pct = 12.0
    issu_end_pct = 72.0
    issu_span = issu_end_pct - issu_start_pct

    if not_active and all_ready:
        pct = int(issu_end_pct)
        rem_sec = max(0, int(post_sec))
        stage = f"All {units}/{units} chassis Ready"
    else:
        # Infer how many chassis have effectively finished based on status + elapsed time
        if not_active:
            # Master failover already occurred; old Master is rebooting to rejoin
            eff_done = max(int(done_units or 0), units - 1)
            stage = "Old Master rebooting / rejoining"
        else:
            eff_done = min(int(done_units or 0), units - 1)
            cur_idx = min(units, eff_done + 1)
            stage = f"Chassis {cur_idx}/{units} upgrading"

        # Time-based fraction within the ISSU phase, bounded cleanly by current chassis slice
        slice_lo = eff_done / units
        slice_hi = min(0.96, (eff_done + 0.92) / units)
        time_frac = min(0.96, el_issu / max(expected_issu_total, 1))
        # Blend time progress inside current chassis bounds so every poll ticks smoothly
        if time_frac < slice_lo:
            # Running ahead of estimate: smoothly creep within the current slice
            rem_in_slice = max(0.0, el_issu - (eff_done * per_ch * 0.65))
            frac = min(slice_hi, slice_lo + (rem_in_slice / max(per_ch, 1)) * (1.0 / units))
        else:
            frac = min(slice_hi, time_frac)

        computed = int(round(issu_start_pct + frac * issu_span))
        pct = max(int(prev_pct or 12), min(int(issu_end_pct) - 2, computed))

        rem_issu = max(30, int(round(expected_issu_total - el_issu))) if el_issu < expected_issu_total else 60
        rem_sec = rem_issu + int(post_sec)

    filled = max(0, min(20, pct // 5))
    bar = ("#" * filled) + ("-" * (20 - filled))
    return {
        "pct": pct,
        "bar": bar,
        "elapsed_str": _fmt_mmss(el_tot),
        "eta_str": f"~{_fmt_mmss(rem_sec)}" if rem_sec > 0 else "00m00s",
        "eta_min": max(0, int(round(rem_sec / 60.0))),
        "stage": stage,
    }


def aos_progress_bar(pct: int) -> str:
    p = max(0, min(100, int(pct or 0)))
    filled = p // 5
    return ("#" * filled) + ("-" * (20 - filled))


class FilterModule:
    def filters(self):
        return {
            "aos_model_key": aos_model_key,
            "aos_version_tuple": aos_version_tuple,
            "aos_fw_needs_update": aos_fw_needs_update,
            "aos_estimate_duration_sec": aos_estimate_duration_sec,
            "aos_issu_per_chassis_sec": aos_issu_per_chassis_sec,
            "aos_issu_progress": aos_issu_progress,
            "aos_progress_bar": aos_progress_bar,
        }
