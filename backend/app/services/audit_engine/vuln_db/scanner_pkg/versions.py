"""Package name normalization, version parsing, and affected range evaluation."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from .common import _scan_attr

_ParsedVersion = tuple[
    int,
    tuple[int, ...],
    int,
    int,
    tuple[tuple[int, int | str], ...],
    int,
    int,
    tuple[tuple[int, int | str], ...],
]

_VERSION_TOKEN_RE = re.compile(
    r"^(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-._]?(dev|alpha|a|beta|b|rc|pre|c|snapshot|milestone|m)\.?(\d+)?)?(?:[-._]?(post|rev|r)\.?(\d+))?(?:[-+]([0-9A-Za-z._-]+))?$",
    re.IGNORECASE,
)
_PRE_RANK: dict[str, int] = {
    "dev": -4,
    "snapshot": -3,
    "alpha": -2,
    "a": -2,
    "milestone": -2,
    "m": -2,
    "beta": -1,
    "b": -1,
    "rc": 0,
    "pre": 0,
    "c": 0,
}
_GO_PRERELEASE_PSEUDO_RE = re.compile(r"^0\.(\d{14})(?:-[0-9a-f]+)?$", re.IGNORECASE)
_EXTRA_PRE_RE = re.compile(
    r"^(dev|snapshot|alpha|a|milestone|m|beta|b|rc|pre|c)(?:\.?(\d+))?(?:[._-](.+))?$",
    re.IGNORECASE,
)


def _normalize_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def _normalize_pkg(ecosystem: str, name: str) -> str:
    if ecosystem.lower() == "pypi":
        normalize_fn: Callable[[str], str] = _scan_attr("_normalize_pypi", _normalize_pypi)
        return normalize_fn(name)
    return name.strip().lower()


def _parse_extra_segments(text: str) -> tuple[tuple[int, int | str], ...]:
    """Split suffix tokens into typed comparable tuples preserving numeric/chronological order."""
    if not text:
        return ()
    parts: list[tuple[int, int | str]] = []
    for tok in re.split(r"[._-]+", text):
        if not tok:
            continue
        if tok.isdigit():
            parts.append((0, int(tok)))
        else:
            for chunk in re.findall(r"\d+|[a-z]+", tok.lower()):
                if chunk.isdigit():
                    parts.append((0, int(chunk)))
                else:
                    parts.append((1, chunk))
    return tuple(parts)


def _parse_version(raw: str) -> _ParsedVersion | None:
    """Parse SemVer / PEP440 / Maven / Go pseudo-version strings into a comparable tuple."""
    text = raw.strip()
    if not text:
        return None
    if text[0] in {"v", "V"} and len(text) > 1 and text[1].isdigit():
        text = text[1:]
    # Strip build metadata (+...) before parsing core components
    text = text.split("+", 1)[0].strip()
    match = _VERSION_TOKEN_RE.match(text)
    if not match:
        # Fallback: extract leading dotted numeric sequence if concrete (e.g. 2.13.4.Final)
        lead = re.match(r"^(\d+(?:\.\d+)*)(?:[.-](?:final|release|ga))?$", text, re.IGNORECASE)
        if not lead:
            return None
        nums = tuple(int(p) for p in lead.group(1).split("."))
        return (0, nums, 1, 0, (), 0, 0, ())

    epoch = int(match.group(1)) if match.group(1) else 0
    release = tuple(int(p) for p in match.group(2).split("."))
    pre_label = (match.group(3) or "").lower()
    pre_num = int(match.group(4)) if match.group(4) else 0
    post_label = match.group(5)
    post_num = int(match.group(6)) if match.group(6) else 0
    extra = match.group(7) or ""

    post_flag = 1 if post_label else 0
    pre_sub: tuple[tuple[int, int | str], ...] = ()
    extra_sub: tuple[tuple[int, int | str], ...] = ()

    if pre_label:
        # Pre-release sorts before final release (phase=0 vs final phase=1)
        phase = 0
        pre_rank = _PRE_RANK.get(pre_label, -1)
        pre_sub = ((0, pre_num), *_parse_extra_segments(extra))
    elif extra and _GO_PRERELEASE_PSEUDO_RE.match(extra):
        phase = 0
        pre_rank = -5
        pre_sub = _parse_extra_segments(extra)
    elif extra and (epre := _EXTRA_PRE_RE.match(extra)):
        phase = 0
        pre_rank = _PRE_RANK.get(epre.group(1).lower(), -1)
        ep_num = int(epre.group(2)) if epre.group(2) else 0
        ep_rest = epre.group(3) or ""
        pre_sub = ((0, ep_num), *_parse_extra_segments(ep_rest))
    else:
        phase = 1
        pre_rank = 0
        extra_sub = _parse_extra_segments(extra)

    return (epoch, release, phase, pre_rank, pre_sub, post_flag, post_num, extra_sub)


def compare_versions(version_a: str, version_b: str) -> int | None:
    """Compare two version strings: returns -1, 0, 1, or None if unparseable."""
    parse_fn: Callable[[str], _ParsedVersion | None] = _scan_attr("_parse_version", _parse_version)
    parsed_a = parse_fn(version_a)
    parsed_b = parse_fn(version_b)
    if parsed_a is None or parsed_b is None:
        return None
    epoch_a, rel_a, phase_a, pre_rank_a, psub_a, post_f_a, post_a, ex_a = parsed_a
    epoch_b, rel_b, phase_b, pre_rank_b, psub_b, post_f_b, post_b, ex_b = parsed_b
    max_len = max(len(rel_a), len(rel_b))
    padded_a = rel_a + (0,) * (max_len - len(rel_a))
    padded_b = rel_b + (0,) * (max_len - len(rel_b))
    key_a = (epoch_a, padded_a, phase_a, pre_rank_a, psub_a, post_f_a, post_a, ex_a)
    key_b = (epoch_b, padded_b, phase_b, pre_rank_b, psub_b, post_f_b, post_b, ex_b)
    if key_a < key_b:
        return -1
    if key_a > key_b:
        return 1
    return 0


def is_version_affected(version: str, affected_ranges: list[Any]) -> bool:
    """Return True if ``version`` falls inside any affected range entry."""
    if not affected_ranges:
        return False
    parse_fn: Callable[[str], _ParsedVersion | None] = _scan_attr("_parse_version", _parse_version)
    if parse_fn(version) is None:
        return False
    cmp_fn: Callable[[str, str], int | None] = _scan_attr("compare_versions", compare_versions)
    for item in affected_ranges:
        if not isinstance(item, dict):
            continue
        introduced = str(item.get("introduced") or "0")
        if introduced != "0":
            cmp_intro = cmp_fn(version, introduced)
            if cmp_intro is None or cmp_intro < 0:
                continue
        fixed = item.get("fixed")
        if fixed:
            cmp_fixed = cmp_fn(version, str(fixed))
            if cmp_fixed is not None and cmp_fixed < 0:
                return True
            continue
        last_affected = item.get("last_affected")
        if last_affected:
            cmp_last = cmp_fn(version, str(last_affected))
            if cmp_last is not None and cmp_last <= 0:
                return True
            continue
        return True
    return False
