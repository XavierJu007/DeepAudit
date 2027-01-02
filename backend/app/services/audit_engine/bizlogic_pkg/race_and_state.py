"""Race condition / TOCTOU (CWE-362) and state machine skip (CWE-841) detectors."""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import PurePosixPath
from typing import Any

from .model_inspector import _is_dto_or_non_model

# 5. Race condition / TOCTOU detector patterns.
_RACE_RESOURCE_NAMES = (
    r"balance|quota|coupons?|vouchers?|promo|stock|inventory|points?|credits?|"
    r"rewards?|wallet|funds|allowance|seats?|tickets?|limit|tokens?|gift_?card|"
    r"redemption|redeem"
)
_RACE_RESOURCE_RE = re.compile(
    rf"\b(?:{_RACE_RESOURCE_NAMES})\b"
    r"|\b(?:get|set)(?:Balance|Stock|Quota|Points|Credit|Credits|Inventory|Seats|Used|Redeemed|Claimed)\b",
    re.I,
)
_RACE_NUMERIC_FIELD_NAMES = (
    r"balance|quota|stock|inventory|points?|credits?|wallet|funds|allowance|"
    r"seats?|tickets?|limit|remaining|available"
)
_RACE_FLAG_FIELD_NAMES = (
    r"used|is_used|isUsed|redeemed|is_redeemed|isRedeemed|claimed|is_claimed|"
    r"isClaimed|consumed"
)
_RACE_CHECK_RE = re.compile(
    rf"\bif\b[^\n]*(?:\b(?:{_RACE_NUMERIC_FIELD_NAMES})\b[^\n]*(?:>=|<=|>|<|==|!=|===|!==|\.compareTo\s*\()"
    rf"|(?:>=|<=|>|<)\s*[\w.]*\b(?:{_RACE_NUMERIC_FIELD_NAMES})\b)"
    rf"|\b(?:getBalance|getStock|getQuota|getPoints|getCredit|getCredits|getInventory|getSeats)\s*\([^)]*\)\s*(?:\.compareTo\s*\(|>=|<=|>|<|==|!=)"
    rf"|\b(?:{_RACE_NUMERIC_FIELD_NAMES})\.compareTo\s*\("
    rf"|\bif\b[^\n]*\b(?:{_RACE_FLAG_FIELD_NAMES}|already_used|already_redeemed|already_claimed)\b"
    rf"|\bif\b[^\n]*(?:isUsed|isRedeemed|isClaimed)\s*\(\s*\)"
    rf"|\bif\b[^\n]*(?:coupon|voucher|promo|gift_?card|token)\b[^\n]*(?:status|expired|exists|==\s*(?:None|null|nil)|!=\s*(?:None|null|nil))",
    re.I,
)
_RACE_ACT_RE = re.compile(
    rf"\b(?:{_RACE_NUMERIC_FIELD_NAMES}|uses?|usage|count)\s*(?:-=|\+=|=(?!=))"
    rf"|\b(?:{_RACE_FLAG_FIELD_NAMES})\s*=\s*(?:True|true|1|[\"'](?:used|redeemed|claimed|consumed|spent)[\"'])"
    rf"|\.(?:setBalance|setStock|setQuota|setPoints|setCredits|setUsed|setRedeemed|setClaimed|"
    r"deduct|debit|withdraw|redeem|consume|decrement|increment)\s*\("
    rf"|\bUPDATE\s+[A-Za-z_][\w.`\"']*\s+SET\b",
    re.I,
)
_RACE_DELETE_ACT_RE = re.compile(r"\.(?:delete|remove|Delete)\s*\(")
_RACE_LOCK_RE = re.compile(
    r"\bFOR\s+UPDATE\b"
    r"|\bPESSIMISTIC_WRITE\b"
    r"|\bselect_for_update\b"
    r"|\bwith_for_update\b"
    r"|@Version\b"
    r"|@Lock\b"
    r"|\bsynchronized\b"
    r"|\bSETNX\b"
    r"|\bSetNX\b"
    r"|\bnx\s*=\s*True\b"
    r"|\b(?:ReentrantLock|RLock|Mutex|RWMutex|Redlock|redlock|distributed_lock|"
    r"acquire_lock|with_lock|advisory_lock|pg_advisory_xact_lock)\b"
    r"|\b(?:threading|asyncio|redis)\.(?:Lock|RLock|lock)\b"
    r"|\.(?:Lock|RLock|acquire)\s*\(\s*\)",
)
_RACE_ATOMIC_SQL_RE = re.compile(
    rf"\bUPDATE\b(?:(?!\b(?:SELECT|UPDATE|DELETE|INSERT)\b)[^;])*\bWHERE\b"
    rf"(?:(?!\b(?:SELECT|UPDATE|DELETE|INSERT)\b)[^;])*\b"
    rf"(?:{_RACE_NUMERIC_FIELD_NAMES}|{_RACE_FLAG_FIELD_NAMES}|version)\s*(?:>=|<=|>|<|=)",
    re.I | re.S,
)
_RACE_ORM_ATOMIC_RE = re.compile(
    rf"(?:\.filter|\.where|\.Where)\s*\([^)]*(?:{_RACE_NUMERIC_FIELD_NAMES}|{_RACE_FLAG_FIELD_NAMES}|version)"
    r"(?:__(?:gte|lte|gt|lt|exact)\s*=|\s*(?:>=|<=|>|<|==|=|is_\(\s*False\s*\)))"
    r"[^)]*\)\s*(?:\.\s*values\s*\([^)]*\))?\s*\.\s*(?:update|Update|Updates)\s*\("
    rf"|\bupdate\s*\([^)]*\)\s*\.where\s*\([^)]*(?:{_RACE_NUMERIC_FIELD_NAMES}|{_RACE_FLAG_FIELD_NAMES}|version)\s*(?:>=|<=|>|<|==|is_\(\s*False\s*\))",
    re.I,
)
_RACE_DOC_ATOMIC_RE = re.compile(
    rf"(?:updateOne|updateMany|findOneAndUpdate)\s*\(\s*\{{[^}}]*\b(?:{_RACE_NUMERIC_FIELD_NAMES}|{_RACE_FLAG_FIELD_NAMES}|version)\s*:\s*(?:\{{\s*\$(?:gte|gt|lte|lt|eq)|false|0)",
    re.I,
)
_ENTITY_REF_RE = re.compile(r"\b([A-Z][A-Za-z0-9_]{2,})\b")

# 6. State machine skip detector patterns.
_TERMINAL_STATES = r"paid|approved|completed|verified|refunded|shipped|settled|activated"
_STATE_FIELD_NAMES = (
    r"status|state|order_status|orderStatus|payment_status|paymentStatus|"
    r"approval_status|approvalStatus|verify_status|verifyStatus|tx_status|txStatus"
)
_TERMINAL_VAL_EXPR = rf"(?:[\"'](?:{_TERMINAL_STATES})[\"']|(?:[A-Za-z_][\w.]*\.)?(?:PAID|APPROVED|COMPLETED|VERIFIED|REFUNDED|SHIPPED|SETTLED|ACTIVATED)\b)"
_STATE_ASSIGN_RE = re.compile(
    rf"\b(?:{_STATE_FIELD_NAMES})\s*=(?!=)\s*{_TERMINAL_VAL_EXPR}"
    rf"|\.(?:setStatus|setState|setOrderStatus|setPaymentStatus|setApprovalStatus)\s*\(\s*{_TERMINAL_VAL_EXPR}",
    re.I,
)
_STATE_SQL_UPDATE_RE = re.compile(
    rf"\bUPDATE\b(?:(?!\b(?:SELECT|UPDATE|DELETE|INSERT)\b)[^;])*\bSET\b"
    rf"(?:(?!\b(?:SELECT|UPDATE|DELETE|INSERT)\b)[^;])*\b"
    rf"(?:{_STATE_FIELD_NAMES})\s*=\s*[\"'](?:{_TERMINAL_STATES})[\"']"
    rf"(?:(?!\b(?:SELECT|UPDATE|DELETE|INSERT)\b)[^;])*",
    re.I | re.S,
)
_STATE_SQL_WHERE_GUARD_RE = re.compile(
    rf"\bUPDATE\b(?:(?!\b(?:SELECT|UPDATE|DELETE|INSERT)\b)[^;])+?\bSET\b"
    rf"(?:(?!\b(?:SELECT|UPDATE|DELETE|INSERT)\b)[^;])+?\b(?:{_STATE_FIELD_NAMES})\s*=(?!=)"
    rf"(?:(?!\b(?:SELECT|UPDATE|DELETE|INSERT)\b)[^;])+?\bWHERE\b"
    rf"(?:\s+(?:NOT\s+)?|(?:(?!\b(?:SELECT|UPDATE|DELETE|INSERT)\b)[^;])+?\b(?:AND|OR)(?:\s+NOT)?\s+)"
    rf"\(*\s*(?:[A-Za-z_]\w*\.)?(?:{_STATE_FIELD_NAMES})\s*(?:=(?!=)|!=|<>|\bIN\b|\bNOT\s+IN\b)",
    re.I | re.S,
)
_STATE_ORM_WRITE_RE = re.compile(
    rf"\.(?:update|Updates|Update|updateOne|updateMany|findOneAndUpdate|findByIdAndUpdate)\s*\("
    rf"[\s\S]{{0,180}}?[\"']?(?:{_STATE_FIELD_NAMES})[\"']?\s*(?:[:=,])\s*[\"']?(?:{_TERMINAL_STATES})[\"']?",
    re.I,
)
_STATE_IMPERATIVE_GUARD_RE = re.compile(
    rf"\bif\b[^\n]*\b(?:{_STATE_FIELD_NAMES})\s*(?:==|!=|===|!==|\bin\b|\bnot\s+in\b|\.equals\s*\()"
    rf"|\b(?:getStatus|getState|getOrderStatus|getPaymentStatus)\s*\(\s*\)\s*(?:==|!=|\.equals\s*\()"
    rf"|\.(?:status|state)\s*\.equals\s*\("
    rf"|\.equals\s*\([^)]*(?:status|state|getStatus|getState)"
    rf"|\bswitch\s*\([^)]*(?:status|state|getStatus|getState)"
    rf"|\bmatch\s+[^\n]*(?:status|state)\s*:"
    rf"|\b(?:can_transition|canTransition|validate_transition|validateTransition|"
    r"validate_state|validateState|check_state|checkState|check_status|checkStatus|"
    r"allowed_transitions|ALLOWED_TRANSITIONS|STATE_TRANSITIONS|valid_states|VALID_STATES|"
    r"transition_to|transitionTo|assert_state|assertState|ensure_state|ensureState)\b",
    re.I,
)
_STATE_ORM_WHERE_GUARD_RE = re.compile(
    rf"(?:\.filter|\.exclude|\.where|\.Where|\.andWhere)\s*\([^)]*\b(?:{_STATE_FIELD_NAMES})(?:__(?:in|exact|ne))?\s*(?:=|!=|<>|==|\.in_\(|\.notin_\(|\bIN\b|\bNOT\s+IN\b)"
    rf"|\bwhere\s*:\s*\{{[^}}]*\b(?:{_STATE_FIELD_NAMES})\b",
    re.I,
)
_STATE_MONGO_CALL_RE = re.compile(
    r"(?:updateOne|updateMany|findOneAndUpdate)\s*\(\s*\{([^}]*)\}",
    re.I,
)
_TERMINAL_NAME_EXTRACT_RE = re.compile(rf"\b({_TERMINAL_STATES})\b", re.I)


def _detect_race_condition_toctou(
    route: dict[str, Any],
    header_text: str,
    body_text: str,
    same_file_lines: list[str] | None,
    model_lookup: Callable[[str, str, list[str] | None], dict[str, Any] | None],
) -> tuple[str, str] | None:
    if not _RACE_RESOURCE_RE.search(body_text):
        return None
    check_m = _RACE_CHECK_RE.search(body_text)
    if not check_m:
        return None
    act_m = _RACE_ACT_RE.search(body_text)
    if act_m is None:
        # Allow delete/remove of a coupon/voucher/token after existence/state check.
        if re.search(r"\b(?:coupon|voucher|promo|gift_?card|token)\b", body_text, re.I):
            act_m = _RACE_DELETE_ACT_RE.search(body_text)
    if act_m is None:
        return None
    # Require check before last matching act.
    all_acts = list(_RACE_ACT_RE.finditer(body_text))
    if not all_acts and act_m is not None:
        all_acts = [act_m]
    if check_m.start() >= all_acts[-1].end():
        return None
    combined = f"{header_text}\n{body_text}"
    if (
        _RACE_LOCK_RE.search(combined)
        or _RACE_ATOMIC_SQL_RE.search(body_text)
        or _RACE_ORM_ATOMIC_RE.search(body_text)
        or _RACE_DOC_ATOMIC_RE.search(body_text)
    ):
        return None
    # Check referenced Entity definitions for optimistic locking (@Version).
    rel = route["file_path"]
    if PurePosixPath(rel).suffix.lower() == ".java":
        seen_entities: set[str] = set()
        for em in _ENTITY_REF_RE.finditer(body_text):
            ename = em.group(1)
            if ename in seen_entities or _is_dto_or_non_model(ename):
                continue
            seen_entities.add(ename)
            info = model_lookup(ename, rel, same_file_lines)
            if info and info.get("has_version"):
                return None
    return (
        "high",
        f"TOCTOU race condition candidate on {route['method']} {route['path']} "
        f"({rel}:{route['line']}): check-then-act on resource lacks locking "
        "(FOR UPDATE / select_for_update / PESSIMISTIC_WRITE / @Version / Mutex / atomic UPDATE).",
    )


def _mongo_filter_has_state_guard(body_text: str) -> bool:
    for m in _STATE_MONGO_CALL_RE.finditer(body_text):
        if re.search(rf"\b(?:{_STATE_FIELD_NAMES})\b", m.group(1), re.I):
            return True
    return False


def _detect_state_machine_skip(
    route: dict[str, Any],
    header_text: str,
    body_text: str,
) -> tuple[str, str] | None:
    combined = f"{header_text}\n{body_text}"
    # 1. Check SQL UPDATE statements (including Java @Update annotations in header_text).
    for sql_m in _STATE_SQL_UPDATE_RE.finditer(combined):
        stmt = sql_m.group(0)
        if _STATE_SQL_WHERE_GUARD_RE.search(stmt):
            continue
        state_m = _TERMINAL_NAME_EXTRACT_RE.search(stmt)
        target = state_m.group(1).lower() if state_m else "terminal"
        if _STATE_IMPERATIVE_GUARD_RE.search(body_text):
            # Allow imperative guard in body before SQL call (skip if SQL is pure annotation without body guard).
            guard_m = _STATE_IMPERATIVE_GUARD_RE.search(body_text)
            if guard_m and (
                sql_m.start() < len(header_text)
                or guard_m.start() < sql_m.start() - len(header_text) - 1
            ):
                continue
        return (
            "high",
            f"State machine skip candidate on {route['method']} {route['path']} "
            f"({route['file_path']}:{route['line']}): SQL UPDATE transitions to '{target}' "
            "without checking prior state in guard or WHERE clause.",
        )

    # 2. Check imperative assignment / setter / ORM update in body_text.
    write_m: re.Match[str] | None = None
    target = ""
    for line in body_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("if ", "if(", "elif ", "when ", "case ")):
            continue
        am = _STATE_ASSIGN_RE.search(line)
        if am:
            # Find position in body_text.
            pos = body_text.find(line)
            write_m = am
            sm = _TERMINAL_NAME_EXTRACT_RE.search(am.group(0))
            target = sm.group(1).lower() if sm else "terminal"
            write_pos = pos
            break
    else:
        write_pos = -1

    if write_m is None:
        orm_m = _STATE_ORM_WRITE_RE.search(body_text)
        if orm_m:
            write_m = orm_m
            write_pos = orm_m.start()
            sm = _TERMINAL_NAME_EXTRACT_RE.search(orm_m.group(0))
            target = sm.group(1).lower() if sm else "terminal"

    if write_m is None:
        return None

    # Suppress if SQL WHERE / ORM WHERE / Mongo filter checks prior state.
    if (
        _STATE_SQL_WHERE_GUARD_RE.search(body_text)
        or _STATE_ORM_WHERE_GUARD_RE.search(body_text)
        or _mongo_filter_has_state_guard(body_text)
    ):
        return None

    guard_m = _STATE_IMPERATIVE_GUARD_RE.search(body_text)
    if guard_m and guard_m.start() < write_pos:
        return None

    return (
        "high",
        f"State machine skip candidate on {route['method']} {route['path']} "
        f"({route['file_path']}:{route['line']}): transitions state to '{target}' "
        "without checking prior/current state in a guard or WHERE clause.",
    )
