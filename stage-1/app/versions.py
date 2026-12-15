"""Versions and ranges: MAJOR.MINOR.PATCH, compared component by component as numbers."""
from __future__ import annotations

import functools
import re

_VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")


def is_version(text) -> bool:
    return isinstance(text, str) and _VERSION.fullmatch(text) is not None


@functools.lru_cache(maxsize=65536)
def key(text: str) -> tuple[int, int, int]:
    """Sort key of a valid version. Raises ValueError for anything else."""
    found = _VERSION.fullmatch(text) if isinstance(text, str) else None
    if found is None:
        raise ValueError(f"not a version: {text!r}")
    return tuple(int(part) for part in found.groups())


def in_range(version: str, rng: dict) -> bool:
    at = key(version)
    introduced, fixed = rng.get("introduced"), rng.get("fixed")
    return (introduced is None or at >= key(introduced)) and (fixed is None or at < key(fixed))


def affected(version: str, ranges: list[dict]) -> bool:
    """Whether `version` lies inside any of `ranges`."""
    return any(in_range(version, rng) for rng in ranges)
