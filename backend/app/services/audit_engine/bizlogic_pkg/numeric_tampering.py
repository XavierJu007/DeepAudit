"""Numeric and billing tampering detector (CWE-840)."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from .model_inspector import _NON_MODEL_TYPES

_NUMERIC_FIELD_NAMES = (
    r"unit_?price|unitPrice|price|amount|quantity|qty|discount|total|fee|rate|subtotal|tax|tip|cost"
)
_CATALOG_SENSITIVE_FIELDS = frozenset(
    {"price", "unit_price", "unitprice", "discount", "total", "fee", "rate", "subtotal", "cost"}
)
_NUMERIC_INPUT_RE = re.compile(
    rf"(?:request\.(?:json|get_json\(\)|data|POST|GET|args|form|values)(?:\.get\s*\(\s*|\[\s*)[\"']({_NUMERIC_FIELD_NAMES})[\"']"
    rf"|request\.getParameter\s*\(\s*[\"']({_NUMERIC_FIELD_NAMES})[\"']"
    rf"|(?:c|ctx)\.(?:Query|DefaultQuery|PostForm|QueryParam|FormValue)\s*\(\s*[\"']({_NUMERIC_FIELD_NAMES})[\"']"
    rf"|r\.(?:FormValue|URL\.Query\(\)\.Get)\s*\(\s*[\"']({_NUMERIC_FIELD_NAMES})[\"']"
    rf"|req\.(?:body|query)\.({_NUMERIC_FIELD_NAMES})\b"
    rf"|\b(?:payload|body|data|req|dto|input|cmd|form|params|orderReq|order_req)\.(?:({_NUMERIC_FIELD_NAMES})\b|(get(?:UnitPrice|Price|Amount|Quantity|Qty|Discount|Total|Fee|Rate|Subtotal|Tax|Tip|Cost))\s*\())",
    re.I,
)
_NUMERIC_SIG_PARAM_RE = re.compile(
    rf"(?:@(?:RequestParam|PathVariable)\s*(?:\([^)]*\))?\s*(?:BigDecimal|Double|Float|Integer|Long|int|double|float|long)\s+({_NUMERIC_FIELD_NAMES})\b"
    rf"|\b({_NUMERIC_FIELD_NAMES})\s*:\s*(?:int|float|Decimal|str|Query|Body|Form)\b)",
    re.I,
)
_NUMERIC_DESTRUCTURE_RE = re.compile(r"(?:const|let|var)\s*\{([^}]+)\}\s*=\s*req\.(?:body|query)\b")
_NUMERIC_NAME_RE = re.compile(rf"^\s*({_NUMERIC_FIELD_NAMES})\s*$", re.I)
_NUMERIC_BOUNDS_PATTERN = (
    r"(?<![=!<>-])(?:<=|<|>=|>)\s*(?:(?:0(?:\.0*[1-9]?\d*)?|1)\b|"
    r"Decimal\s*\(\s*[\"']0(?:\.0*[1-9]?\d*)?[\"']\s*\)|BigDecimal\.ZERO\b)"
)
_NUMERIC_NEG_CONST_CHECK_RE = (
    r"\b(?:0(?:\.0*[1-9]?\d*)?|1|Decimal\s*\(\s*[\"']0(?:\.0*[1-9]?\d*)?[\"']\s*\)|BigDecimal\.ZERO)\s*"
    r"(?:<=|<|>=|>)\s*[\w.]*\b{var}\b"
)
_NUMERIC_USE_OP_RE = (
    r"(?:(?<!/)\*(?!\*)|/(?!/)|\+|-|\+=|-=|\.(?:multiply|add|subtract|divide)\s*\()"
)
_NUMERIC_BILLING_CALL_RE = re.compile(
    r"\b(?:charge|pay|bill|transfer|withdraw|refund|debit|credit|checkout|"
    r"createOrder|create_order|place_order|placeOrder|invoice|createPayment|"
    r"paymentIntent|stripe|save|saveAndFlush|create|insert|update|Updates|Create|Save|execute)\s*\(",
    re.I,
)
_NUMERIC_VALIDATOR_RE = re.compile(
    r"@(?:Positive|PositiveOrZero|DecimalMin|Min)\s*\("
    r"|binding\s*:\s*[\"'][^\"']*\b(?:gt=0|gte=0|min=[01])\b"
    r"|Field\s*\([^)]*\b(?:gt|ge)\s*=\s*0"
    r"|\.(?:positive|nonnegative)\s*\("
    r"|\bmin\s*\(\s*(?:0|1)\s*\)"
    r"|\.IsPositive\s*\(\s*\)"
    r"|\.IsNegative\s*\(\s*\)"
    r"|\.signum\s*\(\s*\)\s*(?:<=|<|>=|>)"
    r"|\.compareTo\s*\(\s*BigDecimal\.ZERO\s*\)\s*(?:<=|<|>=|>)"
    r"|\.LessThanOrEqual\s*\(|\.LessThan\s*\(",
)
_CATALOG_LOOKUP_RE = re.compile(
    r"\b(?:product|item|sku|catalog|plan|tariff|pricing|price_?list|coupon|discount)"
    r"(?:_?(?:repo|repository|service|svc|dao|mapper|model|db))?"
    r"\s*\.\s*(?:findById|find_by_id|findOne|findUnique|find_one|get|getById|get_by_id|lookup|fetch|objects\.get|First)\s*\("
    r"|\b(?:db|session|tx)\.(?:query|get|First|Find|find)\s*\(\s*&?(?:Product|Item|Sku|Catalog|Plan|Pricing)\b"
    r"|\bSELECT\b[^;]*\bFROM\s+[`\"']?(?:products?|items?|skus?|catalog|plans?|pricing|coupons?|discounts?)[`\"']?",
    re.I,
)
_SERVER_PRICE_REF_RE = re.compile(
    r"\b(?:product|item|sku|catalog|plan|tariff|pricing)\.(?:price|unit_price|unitPrice|cost|rate|fee|discount|getPrice|getUnitPrice|getRate)\b",
    re.I,
)


def _field_has_bounds_check(var_name: str, combined: str, body_text: str) -> bool:
    escaped = re.escape(var_name)
    # Direct comparison against 0/1/Decimal('0')/BigDecimal.ZERO.
    direct_re = re.compile(
        rf"\b{escaped}\s*(?:\(\s*\))?\s*(?:{_NUMERIC_BOUNDS_PATTERN}|\.compareTo\s*\(\s*BigDecimal\.ZERO\s*\)\s*(?:<=|<|>=|>)|\.signum\s*\(\s*\)\s*(?:<=|<|>=|>)|\.IsPositive\s*\(|\.IsNegative\s*\(|\.LessThanOrEqual\s*\(|\.LessThan\s*\()",
        re.I,
    )
    if direct_re.search(body_text):
        return True
    rev_re = re.compile(_NUMERIC_NEG_CONST_CHECK_RE.format(var=escaped), re.I)
    if rev_re.search(body_text):
        return True
    # Inline signature/decorator validator attached near the field name.
    sig_val_re = re.compile(
        rf"(?:@(?:Positive|PositiveOrZero|DecimalMin|Min)\s*\([^\n]*\n?\s*[^\n]*\b{escaped}\b"
        rf"|\b{escaped}\b[^\n]{{0,60}}(?:Field\s*\([^)]*\b(?:gt|ge)\s*=\s*0|gt=0|gte=0|min=[01]|\.positive\s*\(|\.nonnegative\s*\(|Query\([^)]*\b(?:gt|ge)\s*=\s*0|Body\([^)]*\b(?:gt|ge)\s*=\s*0))",
        re.I,
    )
    return bool(sig_val_re.search(combined))


def _model_field_has_validator(
    var_name: str,
    header_text: str,
    body_text: str,
    rel: str,
    same_file_lines: list[str] | None,
    model_lookup: Callable[[str, str, list[str] | None], dict[str, Any] | None],
) -> bool:
    # Look for DTO/Model type names declared in header_text or body_text (e.g., payload: OrderReq, var req OrderReq).
    type_names = set(
        re.findall(
            r"(?::\s*|@RequestBody\s+(?:final\s+)?|var\s+\w+\s+\*?(?:\w+\.)?)([A-Z][A-Za-z0-9_]*)",
            f"{header_text}\n{body_text}",
        )
    )
    for tname in sorted(type_names):
        if tname in _NON_MODEL_TYPES:
            continue
        info = model_lookup(tname, rel, same_file_lines)
        if not info:
            continue
        block = info.get("block_text") or ""
        for line in block.splitlines():
            if re.search(
                rf"\b{re.escape(var_name)}\b", line, re.I
            ) and _NUMERIC_VALIDATOR_RE.search(line):
                return True
        if re.search(
            rf"@(?:Positive|PositiveOrZero|DecimalMin|Min)\b[\s\S]{{0,80}}?\b{re.escape(var_name)}\b",
            block,
            re.I,
        ):
            return True
    return False


def _detect_numeric_tampering(
    route: dict[str, Any],
    header_text: str,
    body_text: str,
    same_file_lines: list[str] | None,
    model_lookup: Callable[[str, str, list[str] | None], dict[str, Any] | None],
) -> tuple[str, str] | None:
    if not body_text:
        return None
    rel = route["file_path"]
    combined = f"{header_text}\n{body_text}"
    fields: dict[str, str] = {}
    getter_names: dict[str, set[str]] = {}

    for m in _NUMERIC_INPUT_RE.finditer(body_text):
        raw = next((g for g in m.groups() if g), "")
        if not raw:
            continue
        if raw.startswith("get") and len(raw) > 3:
            norm = raw[3:]
            key = norm[:1].lower() + norm[1:]
            getter_names.setdefault(key.lower(), set()).add(raw)
        else:
            key = raw
        fields.setdefault(key.lower(), key)

    for m in _NUMERIC_SIG_PARAM_RE.finditer(header_text):
        raw = next((g for g in m.groups() if g), "")
        if raw:
            fields.setdefault(raw.lower(), raw)

    for m in _NUMERIC_DESTRUCTURE_RE.finditer(body_text):
        for part in m.group(1).split(","):
            lhs = part.split(":", 1)[0].split("=", 1)[0].strip()
            name_m = _NUMERIC_NAME_RE.match(lhs)
            if name_m:
                name = name_m.group(1)
                fields.setdefault(name.lower(), name)

    if not fields:
        return None

    has_catalog_lookup = bool(_CATALOG_LOOKUP_RE.search(body_text))
    has_server_price = bool(_SERVER_PRICE_REF_RE.search(body_text))
    has_billing_call = bool(_NUMERIC_BILLING_CALL_RE.search(body_text))

    # Build simple alias map: local_var = payload.price -> check bounds on local_var too.
    aliases: dict[str, set[str]] = {
        k: {v, *getter_names.get(k, ())} for k, v in fields.items()
    }
    for low_key, orig_name in fields.items():
        for am in re.finditer(
            rf"\b([A-Za-z_]\w*)\s*=(?!=)\s*[^\n;]*\b(?:{re.escape(orig_name)}|get{re.escape(orig_name[:1].upper() + orig_name[1:])})\b",
            body_text,
            re.I,
        ):
            aliases[low_key].add(am.group(1))

    flagged: list[str] = []
    for low_key, orig_name in sorted(fields.items()):
        names = aliases[low_key]
        # Must be used in arithmetic, billing/write call, or value assignment (not just read/logged).
        used = False
        for nm in names:
            esc = re.escape(nm)
            if re.search(
                rf"\b{esc}\b\s*(?:\(\s*\))?\s*{_NUMERIC_USE_OP_RE}|{_NUMERIC_USE_OP_RE}\s*[\w.]*\b{esc}\b",
                body_text,
            ):
                used = True
                break
            if has_billing_call and re.search(
                r"\b(?:charge|pay|bill|transfer|withdraw|refund|debit|credit|checkout|"
                r"createOrder|create_order|place_order|placeOrder|invoice|createPayment|"
                rf"paymentIntent|stripe|save|saveAndFlush|create|insert|update|Updates|Create|Save|execute)\s*\([^;\n]*\b{esc}\b",
                body_text,
                re.I,
            ):
                used = True
                break
            if re.search(
                rf"(?:\.\s*(?:total|amount|price|balance|subtotal|fee|discount|charge)\s*=(?!=)|\.\s*set(?:Total|Amount|Price|Balance|Subtotal|Fee|Discount|Charge)\s*\()[^\n;]*\b{esc}\b",
                body_text,
                re.I,
            ):
                used = True
                break
        if not used:
            continue

        # Check server-side catalog validation / comparison for price-like fields.
        if low_key in _CATALOG_SENSITIVE_FIELDS and has_catalog_lookup and has_server_price:
            # If handler explicitly compares client field against server price or ignores client field, suppress.
            if any(
                re.search(
                    rf"\b{re.escape(nm)}\b\s*(?:\(\s*\))?\s*(?:==|!=|===|!==|\.compareTo\s*\(|\.equals\s*\()\s*[^\n]*(?:product|item|sku|catalog|plan|tariff|pricing)",
                    body_text,
                    re.I,
                )
                or re.search(
                    rf"(?:product|item|sku|catalog|plan|tariff|pricing)\.(?:price|unit_price|unitPrice|cost|rate|fee|discount|getPrice|getUnitPrice|getRate)\s*(?:\(\s*\))?\s*(?:==|!=|===|!==|\.compareTo\s*\(|\.equals\s*\()\s*[^\n]*\b{re.escape(nm)}\b",
                    body_text,
                    re.I,
                )
                for nm in names
            ):
                continue

        # Check positive / non-negative bounds check.
        if any(_field_has_bounds_check(nm, combined, body_text) for nm in names):
            continue
        if _model_field_has_validator(
            orig_name, header_text, body_text, rel, same_file_lines, model_lookup
        ):
            continue

        flagged.append(orig_name)

    if not flagged:
        return None
    fields_label = ", ".join(flagged[:4])
    return (
        "high",
        f"Numeric tampering candidate on {route['method']} {route['path']} ({rel}:{route['line']}): "
        f"client-controlled [{fields_label}] used in arithmetic/billing/write without "
        "server-side catalog validation or positive bounds check.",
    )
