"""Coverage-guided libFuzzer C/C++ runner and isolated Python grammar fuzzer.

Implementation lives in ``coverage_fuzzer_pkg/``; this module is a thin
backward-compatible facade re-exporting the public API and internal helpers.

Dispatches ``libfuzzer_c_cpp`` jobs to ephemeral, network-isolated, read-only
``deepaudit/sandbox-native:latest`` containers via the hardened runner in
``native_live_verifier.py``. Runs Python grammar fuzzing strictly inside an
ephemeral, network-isolated, read-only ``python3 -I -S`` container with safe
sink mocks, resource limits, and hard wall-clock timeouts (never calling
``eval`` or ``exec`` on the host).
"""

from __future__ import annotations

from .coverage_fuzzer_pkg.c_harness import (
    _BYTE_PTR_RE as _BYTE_PTR_RE,
)
from .coverage_fuzzer_pkg.c_harness import (
    _C_FUNC_SIG_RE as _C_FUNC_SIG_RE,
)
from .coverage_fuzzer_pkg.c_harness import (
    _C_KEYWORDS as _C_KEYWORDS,
)
from .coverage_fuzzer_pkg.c_harness import (
    _CHAR_PTR_RE as _CHAR_PTR_RE,
)
from .coverage_fuzzer_pkg.c_harness import (
    _LEN_PARAM_RE as _LEN_PARAM_RE,
)
from .coverage_fuzzer_pkg.c_harness import (
    _MUT_PTR_CAST_BY_KIND as _MUT_PTR_CAST_BY_KIND,
)
from .coverage_fuzzer_pkg.c_harness import (
    _classify_c_signature as _classify_c_signature,
)
from .coverage_fuzzer_pkg.c_harness import (
    synthesize_c_libfuzzer_harness as synthesize_c_libfuzzer_harness,
)
from .coverage_fuzzer_pkg.libfuzzer_runner import (
    run_libfuzzer_c_cpp as run_libfuzzer_c_cpp,
)
from .coverage_fuzzer_pkg.models import (
    _CPP_ALIASES as _CPP_ALIASES,
)
from .coverage_fuzzer_pkg.models import (
    _HEX_RE as _HEX_RE,
)
from .coverage_fuzzer_pkg.models import (
    _VALID_C_CPP_LANGS as _VALID_C_CPP_LANGS,
)
from .coverage_fuzzer_pkg.models import (
    _VALID_SINK_KINDS as _VALID_SINK_KINDS,
)
from .coverage_fuzzer_pkg.models import (
    ENGINE_LIBFUZZER as ENGINE_LIBFUZZER,
)
from .coverage_fuzzer_pkg.models import (
    ENGINE_PYTHON_GRAMMAR as ENGINE_PYTHON_GRAMMAR,
)
from .coverage_fuzzer_pkg.models import (
    MAX_FUZZ_LEN as MAX_FUZZ_LEN,
)
from .coverage_fuzzer_pkg.models import (
    MAX_FUZZ_RUNS as MAX_FUZZ_RUNS,
)
from .coverage_fuzzer_pkg.models import (
    MAX_FUZZ_SEEDS as MAX_FUZZ_SEEDS,
)
from .coverage_fuzzer_pkg.models import (
    MAX_FUZZ_TIME_S as MAX_FUZZ_TIME_S,
)
from .coverage_fuzzer_pkg.models import (
    MAX_PREVIEW_CHARS as MAX_PREVIEW_CHARS,
)
from .coverage_fuzzer_pkg.models import (
    MAX_PYTHON_ITERS as MAX_PYTHON_ITERS,
)
from .coverage_fuzzer_pkg.models import (
    MAX_PYTHON_OUTPUT_BYTES as MAX_PYTHON_OUTPUT_BYTES,
)
from .coverage_fuzzer_pkg.models import (
    PYTHON_ISOLATED_IMAGE as PYTHON_ISOLATED_IMAGE,
)
from .coverage_fuzzer_pkg.models import (
    FuzzProofResult as FuzzProofResult,
)
from .coverage_fuzzer_pkg.models import (
    _clean_hex as _clean_hex,
)
from .coverage_fuzzer_pkg.models import (
    _encode_seed_corpus as _encode_seed_corpus,
)
from .coverage_fuzzer_pkg.models import (
    _safe_int as _safe_int,
)
from .coverage_fuzzer_pkg.models import (
    _safe_opt_int as _safe_opt_int,
)
from .coverage_fuzzer_pkg.python_runner import (
    _extract_python_source as _extract_python_source,
)
from .coverage_fuzzer_pkg.python_runner import (
    run_python_grammar_fuzzer as run_python_grammar_fuzzer,
)
from .coverage_fuzzer_pkg.python_worker import (
    _PYTHON_GRAMMAR_WORKER as _PYTHON_GRAMMAR_WORKER,
)
from .native_live_verifier import (
    MAX_ERROR_LEN as MAX_ERROR_LEN,
)
from .native_live_verifier import (
    NATIVE_PROBE_COMMAND as NATIVE_PROBE_COMMAND,
)
from .native_live_verifier import (
    NATIVE_SANDBOX_IMAGE as NATIVE_SANDBOX_IMAGE,
)
from .native_live_verifier import (
    NOT_VERIFIED as NOT_VERIFIED,
)
from .native_live_verifier import (
    TIER_A_LIVE_VERIFIED as TIER_A_LIVE_VERIFIED,
)
from .native_live_verifier import (
    _clamp_float as _clamp_float,
)
from .native_live_verifier import (
    _clamp_int as _clamp_int,
)
from .native_live_verifier import (
    _parse_last_json_object as _parse_last_json_object,
)
from .native_live_verifier import (
    _run_ephemeral_container as _run_ephemeral_container,
)
from .native_live_verifier import (
    _sanitize_frames as _sanitize_frames,
)
from .native_live_verifier import (
    _sanitize_text as _sanitize_text,
)
from .native_live_verifier import (
    _validate_source as _validate_source,
)

__all__ = [
    "ENGINE_LIBFUZZER",
    "ENGINE_PYTHON_GRAMMAR",
    "PYTHON_ISOLATED_IMAGE",
    "MAX_FUZZ_TIME_S",
    "MAX_FUZZ_RUNS",
    "MAX_FUZZ_LEN",
    "MAX_FUZZ_SEEDS",
    "MAX_PYTHON_ITERS",
    "MAX_PYTHON_OUTPUT_BYTES",
    "MAX_PREVIEW_CHARS",
    "MAX_ERROR_LEN",
    "NATIVE_PROBE_COMMAND",
    "NATIVE_SANDBOX_IMAGE",
    "NOT_VERIFIED",
    "TIER_A_LIVE_VERIFIED",
    "FuzzProofResult",
    "synthesize_c_libfuzzer_harness",
    "run_libfuzzer_c_cpp",
    "run_python_grammar_fuzzer",
    "_VALID_C_CPP_LANGS",
    "_CPP_ALIASES",
    "_VALID_SINK_KINDS",
    "_HEX_RE",
    "_C_KEYWORDS",
    "_C_FUNC_SIG_RE",
    "_LEN_PARAM_RE",
    "_BYTE_PTR_RE",
    "_CHAR_PTR_RE",
    "_MUT_PTR_CAST_BY_KIND",
    "_PYTHON_GRAMMAR_WORKER",
    "_classify_c_signature",
    "_encode_seed_corpus",
    "_clean_hex",
    "_safe_int",
    "_safe_opt_int",
    "_extract_python_source",
    "_clamp_float",
    "_clamp_int",
    "_parse_last_json_object",
    "_run_ephemeral_container",
    "_sanitize_frames",
    "_sanitize_text",
    "_validate_source",
]
