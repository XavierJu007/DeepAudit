"""C/C++ libFuzzer harness synthesis and entry-function signature classification."""

from __future__ import annotations

import re

from ..native_live_verifier import _validate_source

_C_KEYWORDS = frozenset(
    {
        "if",
        "else",
        "for",
        "while",
        "do",
        "switch",
        "case",
        "return",
        "sizeof",
        "typedef",
        "struct",
        "union",
        "enum",
        "main",
        "LLVMFuzzerTestOneInput",
    }
)

# Matches common C/C++ fuzzable entry signatures:
#   (const uint8_t *data, size_t len)
#   (const unsigned char *data, size_t len)
#   (const char *data, size_t len) / (const char *data, int len)
#   (char *data, size_t len)
#   (const char *str) / (char *str)
_C_FUNC_SIG_RE = re.compile(
    r"(?:^|\n)[ \t]*(?:(?:static|inline|extern|__attribute__\s*\(\([^)]*\)\))\s+)*"
    r"(?:const\s+)?(?:unsigned\s+|signed\s+)?[A-Za-z_][A-Za-z0-9_]*[\s\*]+"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*\(([^()]*)\)\s*(?=\{)",
    re.MULTILINE,
)

_LEN_PARAM_RE = re.compile(
    r"^(?:const\s+)?(?:size_t|ssize_t|int|unsigned(?:\s+int)?|uint32_t|int32_t|uint64_t|long)"
    r"(?:\s+[A-Za-z_][A-Za-z0-9_]*)?$"
)
_BYTE_PTR_RE = re.compile(
    r"^(const\s+)?(?:uint8_t|unsigned\s+char|signed\s+char|char|void)\s*\*\s*(?:const\s+)?(?:[A-Za-z_][A-Za-z0-9_]*)?$"
)
_CHAR_PTR_RE = re.compile(r"^(const\s+)?char\s*\*\s*(?:const\s+)?(?:[A-Za-z_][A-Za-z0-9_]*)?$")

_MUT_PTR_CAST_BY_KIND: dict[str, str] = {
    "mut_uint8_len": "",
    "mut_uchar_len": "(unsigned char *)",
    "mut_schar_len": "(signed char *)",
    "mut_void_len": "(void *)",
    "mut_char_len": "(char *)",
}


def _classify_c_signature(param_list: str) -> str | None:
    stripped = param_list.strip()
    if not stripped or stripped == "void":
        return None
    parts = [part.strip() for part in stripped.split(",")]
    if len(parts) == 2:
        first, second = parts
        if _BYTE_PTR_RE.match(first) and _LEN_PARAM_RE.match(second):
            if first.startswith("const "):
                if re.match(r"^const\s+(?:uint8_t|unsigned\s+char)\s*\*", first):
                    return "const_bytes_len"
                if re.match(r"^const\s+signed\s+char\s*\*", first):
                    return "const_schar_len"
                if re.match(r"^const\s+void\s*\*", first):
                    return "const_void_len"
                return "const_char_len"
            if re.match(r"^uint8_t\s*\*", first):
                return "mut_uint8_len"
            if re.match(r"^unsigned\s+char\s*\*", first):
                return "mut_uchar_len"
            if re.match(r"^signed\s+char\s*\*", first):
                return "mut_schar_len"
            if re.match(r"^void\s*\*", first):
                return "mut_void_len"
            return "mut_char_len"
    if len(parts) == 3:
        first, second, third = parts
        if (
            first.startswith("const ")
            and _CHAR_PTR_RE.match(first)
            and _CHAR_PTR_RE.match(second)
            and not second.startswith("const ")
            and _LEN_PARAM_RE.match(third)
        ):
            return "c_str_out_buf"
    if len(parts) == 1 and _CHAR_PTR_RE.match(parts[0]):
        return "c_str"
    return None


def synthesize_c_libfuzzer_harness(
    source_code: str,
    *,
    target_func: str | None = None,
) -> str:
    """Wrap a C/C++ target function into a valid ``LLVMFuzzerTestOneInput`` harness."""
    _validate_source(source_code)
    if re.search(r"\bLLVMFuzzerTestOneInput\s*\(", source_code):
        return source_code

    matched_name: str | None = None
    matched_kind: str | None = None
    for match in _C_FUNC_SIG_RE.finditer(source_code):
        name = match.group(1)
        if name in _C_KEYWORDS:
            continue
        if target_func is not None and name != target_func:
            continue
        kind = _classify_c_signature(match.group(2))
        if kind is not None:
            matched_name = name
            matched_kind = kind
            break

    if matched_name is None or matched_kind is None:
        if target_func is not None:
            raise ValueError(
                f"Target function '{target_func}' not found or has unsupported signature"
            )
        raise ValueError("No compatible C/C++ target function found for libFuzzer harness")

    if matched_kind == "const_bytes_len":
        body = f"    {matched_name}(data, size);\n    return 0;"
    elif matched_kind == "const_schar_len":
        body = f"    {matched_name}((const signed char *)data, size);\n    return 0;"
    elif matched_kind == "const_void_len":
        body = f"    {matched_name}((const void *)data, size);\n    return 0;"
    elif matched_kind == "const_char_len":
        body = f"    {matched_name}((const char *)data, size);\n    return 0;"
    elif matched_kind in _MUT_PTR_CAST_BY_KIND:
        cast = _MUT_PTR_CAST_BY_KIND[matched_kind]
        body = (
            "    uint8_t *buf = (uint8_t *)malloc(size > 0 ? size : 1);\n"
            "    if (!buf) return 0;\n"
            "    if (size > 0) memcpy(buf, data, size);\n"
            f"    {matched_name}({cast}buf, size);\n"
            "    free(buf);\n"
            "    return 0;"
        )
    elif matched_kind == "c_str_out_buf":
        body = (
            "    char *buf = (char *)malloc(size + 1);\n"
            "    if (!buf) return 0;\n"
            "    if (size > 0) memcpy(buf, data, size);\n"
            "    buf[size] = '\\0';\n"
            "    char out[256];\n"
            f"    {matched_name}(buf, out, sizeof(out));\n"
            "    free(buf);\n"
            "    return 0;"
        )
    else:
        body = (
            "    char *buf = (char *)malloc(size + 1);\n"
            "    if (!buf) return 0;\n"
            "    if (size > 0) memcpy(buf, data, size);\n"
            "    buf[size] = '\\0';\n"
            f"    {matched_name}(buf);\n"
            "    free(buf);\n"
            "    return 0;"
        )

    headers = (
        "#include <stddef.h>\n#include <stdint.h>\n#include <stdlib.h>\n#include <string.h>\n\n"
    )
    wrapper = (
        "\n\n#ifdef __cplusplus\n"
        'extern "C"\n'
        "#endif\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
        f"{body}\n"
        "}\n"
    )
    return headers + source_code.rstrip() + wrapper
