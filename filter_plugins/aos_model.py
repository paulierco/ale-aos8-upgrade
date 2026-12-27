"""Ansible filter plugin: map Alcatel-Lucent OmniSwitch platform text to model matrix key."""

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


class FilterModule:
    def filters(self):
        return {"aos_model_key": aos_model_key}
