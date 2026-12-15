"""Differential check: app.versions against the official world_2 simulator's order.

Run from stage-2/ with the challenge venv:
    ../../../starfield-buildathon-2026/.venv/bin/python bench/check_versions.py
"""
from __future__ import annotations

import itertools
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
WORLD = os.path.join(HERE, "..", "..", "..", "..", "starfield-buildathon-2026", "challenges",
                     "exposure", "test")
sys.path.insert(0, os.path.abspath(WORLD))

import world_2  # noqa: E402

from app import versions  # noqa: E402


def _num(rng: random.Random) -> str:
    return rng.choice(["0", "1", "2", "9", "10", "11", "99", str(rng.randint(0, 999999999))])


def _wren(rng: random.Random) -> str:
    text = ".".join(_num(rng) for _ in range(3))
    if rng.random() < 0.6:
        idents = [rng.choice(["rc", "alpha", "beta", "a-b", "x", "A", _num(rng), "0a", "-"])
                  for _ in range(rng.randint(1, 4))]
        text += "-" + ".".join(idents)
    if rng.random() < 0.3:
        text += "+" + ".".join(rng.choice(["exp", "7", "001", "b-1"]) for _ in range(rng.randint(1, 3)))
    return text


def _heron(rng: random.Random) -> str:
    text = ""
    if rng.random() < 0.2:
        text += _num(rng) + "!"
    text += ".".join(rng.choice(["0", "1", "2", "10"]) for _ in range(rng.randint(1, 5)))
    suffix = rng.choice([None, None, "a", "b", "rc", ".post", ".dev"])
    if suffix is not None:
        text += suffix + rng.choice(["0", "1", "2", "10"])
    return text


def _crane(rng: random.Random) -> str:
    alphabet = "0123456789abcZ.+~"
    text = ""
    if rng.random() < 0.2:
        text += _num(rng) + ":"
    text += rng.choice("0123456789")
    text += "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 6)))
    if rng.random() < 0.5:
        text += "-" + rng.choice("0123456789a~.") + "".join(
            rng.choice(alphabet) for _ in range(rng.randint(0, 4)))
    return text


def _plain(rng: random.Random) -> str:
    return ".".join(_num(rng) for _ in range(3))


GENERATORS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}

FIXED = {
    "wren": ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2",
             "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.0+build", "1.4.0-rc.2+exp.7"],
    "heron": ["1.0.dev0", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.0", "1.0.post1", "1!0.1",
              "2.0", "2.0.0.0.0", "3.1.dev0"],
    "crane": ["1.0~rc1", "1.0", "1.0-1", "1.0a", "1.0.1", "1.0+dfsg", "1.10+dfsg.1", "2:0.9~rc1-1",
              "1.01", "1.1", "1.0~~", "1.0~", "1.0-0", "1.0-~", "1.002"],
    "plain": ["0.0.0", "1.2.3", "1.10.0", "10.0.0"],
}


def _sign(a, b) -> int:
    return (a > b) - (a < b)


def main() -> int:
    rng = random.Random(20261215)
    mismatches = 0
    checked = 0
    for ecosystem, make in GENERATORS.items():
        pool = list(FIXED[ecosystem])
        pool += [make(rng) for _ in range(600)]
        valid = []
        for text in pool:
            ours = versions.is_version(text, ecosystem)
            try:
                world_2.order(ecosystem, text)
                theirs = True
            except Exception:  # noqa: BLE001
                theirs = False
            if ours != theirs:
                mismatches += 1
                print(f"validity {ecosystem} {text!r}: ours={ours} world={theirs}")
            if ours and theirs:
                valid.append(text)
        for left, right in itertools.combinations(valid, 2):
            checked += 1
            ours = _sign(versions.key(left, ecosystem), versions.key(right, ecosystem))
            theirs = _sign(world_2.order(ecosystem, left), world_2.order(ecosystem, right))
            if ours != theirs:
                mismatches += 1
                if mismatches <= 30:
                    print(f"order {ecosystem} {left!r} vs {right!r}: ours={ours} world={theirs}")
    print(f"{checked} ordered pairs, {mismatches} mismatches")
    return 1 if mismatches else 0


if __name__ == "__main__":
    raise SystemExit(main())
