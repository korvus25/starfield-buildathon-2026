"""Ecosystems, version grammars and version order (stage-2 "Versions").

`key(text, ecosystem)` is a sort key: two versions are the same version exactly when their
keys are equal, and one is older exactly when its key is smaller. Keys of one ecosystem are
mutually comparable; keys of different ecosystems are never compared.
"""
from __future__ import annotations

import functools
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
LONGEST = 64

_N = r"(?:0|[1-9][0-9]{0,8})"
_IDENT = r"[0-9A-Za-z-]+"
_PLAIN = re.compile(rf"({_N})\.({_N})\.({_N})")
_WREN = re.compile(
    rf"({_N})\.({_N})\.({_N})(?:-({_IDENT}(?:\.{_IDENT})*))?(?:\+{_IDENT}(?:\.{_IDENT})*)?"
)
_HERON = re.compile(
    rf"(?:({_N})!)?({_N}(?:\.{_N}){{0,4}})(?:(a|b|rc)({_N})|\.(post|dev)({_N}))?"
)
_CRANE_CHARS = r"[0-9A-Za-z.+~]"
_CRANE = re.compile(rf"(?:({_N}):)?([0-9]{_CRANE_CHARS}*)(?:-({_CRANE_CHARS}+))?")
_DIGIT_RUN = re.compile(r"[0-9]+")
_NUMBER = re.compile(_N)

_HERON_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
_HERON_WIDTH = 5

# crane non-digit characters: `~` < end of run < letters < `.` < `+`
_TILDE, _END, _LETTER, _DOT, _PLUS = 0, 1, 2, 3, 4
_END_TOKEN = (_END, "")


def _plain(text: str):
    found = _PLAIN.fullmatch(text)
    if found is None:
        return None
    return tuple(int(part) for part in found.groups())


def _wren(text: str):
    found = _WREN.fullmatch(text)
    if found is None:
        return None
    major, minor, patch, pre = found.groups()
    if pre is None:
        return (int(major), int(minor), int(patch), (1,))
    identifiers = []
    for ident in pre.split("."):
        if ident.isdigit():
            if _NUMBER.fullmatch(ident) is None:
                return None
            identifiers.append((1, int(ident)))
        else:
            identifiers.append((0, ident))
    return (int(major), int(minor), int(patch), (0, tuple(identifiers)))


def _heron(text: str):
    found = _HERON.fullmatch(text)
    if found is None:
        return None
    epoch, release, letter, letter_number, dotted, dotted_number = found.groups()
    parts = [int(part) for part in release.split(".")]
    parts += [0] * (_HERON_WIDTH - len(parts))
    kind = letter or dotted
    number = letter_number if letter is not None else dotted_number
    return (
        int(epoch or 0),
        tuple(parts),
        _HERON_RANK[kind],
        int(number) if number is not None else 0,
    )


def _crane_char(char: str):
    if char == "~":
        return (_TILDE, "")
    if char == ".":
        return (_DOT, "")
    if char == "+":
        return (_PLUS, "")
    return (_LETTER, char)


def _crane_part(part: str) -> tuple:
    """Tokens of alternating runs: non-digit characters, end of run, then a number.

    Ending every part with an end-of-run token makes a missing tail compare as empty runs:
    a continuation always starts with a non-digit character, which compares against it as
    the spec orders it against the end of a run.
    """
    tokens = []
    position = 0
    length = len(part)
    while position < length:
        while position < length and not part[position].isdigit():
            tokens.append(_crane_char(part[position]))
            position += 1
        tokens.append(_END_TOKEN)
        found = _DIGIT_RUN.match(part, position)
        if found is None:
            tokens.append(0)
        else:
            if len(found.group()) > 9:
                return None
            tokens.append(int(found.group()))
            position = found.end()
    tokens.append(_END_TOKEN)
    return tuple(tokens)


def _crane(text: str):
    found = _CRANE.fullmatch(text)
    if found is None:
        return None
    epoch, upstream, revision = found.groups()
    upstream_key = _crane_part(upstream)
    revision_key = _crane_part(revision if revision is not None else "0")
    if upstream_key is None or revision_key is None:
        return None
    return (int(epoch or 0), upstream_key, revision_key)


_RULES = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


# A worst-case crane key holds about 4 KB, so the cache stays near 128 MiB at most.
@functools.lru_cache(maxsize=32768)
def _cached(text: str, ecosystem: str):
    return _RULES[ecosystem](text)


def _parse(text, ecosystem):
    """Key of `text`, or None. Overlong text never reaches the cache."""
    if not isinstance(text, str) or len(text) > LONGEST or not is_ecosystem(ecosystem):
        return None
    return _cached(text, ecosystem)


def is_ecosystem(value) -> bool:
    return isinstance(value, str) and value in _RULES


def is_version(text, ecosystem: str = "plain") -> bool:
    return _parse(text, ecosystem) is not None


def key(text: str, ecosystem: str = "plain"):
    """Sort key of a valid version. Raises ValueError for anything else."""
    parsed = _parse(text, ecosystem)
    if parsed is None:
        raise ValueError(f"not a {ecosystem} version: {text!r}")
    return parsed


def same(left: str, right: str, ecosystem: str = "plain") -> bool:
    return key(left, ecosystem) == key(right, ecosystem)


def in_range(version: str, rng: dict, ecosystem: str = "plain") -> bool:
    at = key(version, ecosystem)
    introduced, fixed = rng.get("introduced"), rng.get("fixed")
    return (
        (introduced is None or at >= key(introduced, ecosystem))
        and (fixed is None or at < key(fixed, ecosystem))
    )


def affected(version: str, ranges: list[dict], ecosystem: str = "plain") -> bool:
    """Whether `version` lies inside any of `ranges`."""
    return any(in_range(version, rng, ecosystem) for rng in ranges)
