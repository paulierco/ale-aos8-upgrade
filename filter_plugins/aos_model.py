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


class FilterModule:
    def filters(self):
        return {
            "aos_model_key": aos_model_key,
            "aos_version_tuple": aos_version_tuple,
            "aos_fw_needs_update": aos_fw_needs_update,
        }
