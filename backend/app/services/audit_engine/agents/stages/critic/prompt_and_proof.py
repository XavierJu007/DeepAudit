"""Verifier static fast-path, sanitizer/symbolic proofs, and Critic prompt context."""

from __future__ import annotations

import asyncio
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from app.utils.redaction import redact_secrets

from ....review_batcher import effective_finding_domain
from ...prompts import is_chinese_output
from .. import _sanitize_ux_value, _should_fast_path_verifier
from . import _resolve_critic_attr
from .contracts import (
    _CriticHostMixin,
    _extract_sanitizer_proof_inputs,
    _references_sanitizer_claim,
)


class CriticPromptAndProofMixin(_CriticHostMixin):
    """Static fast-path, sanitizer bypass & symbolic proofs, and Critic prompt facts."""

    async def _apply_low_info_static_fast_path(self, finding_id: str) -> Any:
        should_fast_path = _resolve_critic_attr(
            "_should_fast_path_verifier", _should_fast_path_verifier
        )
        eff_domain_fn = _resolve_critic_attr(
            "effective_finding_domain", effective_finding_domain
        )
        is_zh = _resolve_critic_attr("is_chinese_output", is_chinese_output)
        async with self.board._lock:
            cand = self.board._state.findings.get(finding_id)
            if cand is None:
                return None
            dump = cand.model_dump()
            if not should_fast_path(dump, audit_domain=self.audit_domain):
                return dump
            eff_domain = eff_domain_fn(dump, audit_domain=self.audit_domain)
            cand.verification_tier = "tier_c_static"
            if eff_domain in {"quality", "performance"}:
                cand.verification_status = "static_reviewed"
                if not (cand.expected_observation or "").strip():
                    cand.expected_observation = (
                        f"已完成 {eff_domain} 静态评审；无需启动动态安全沙箱验证。"
                        if is_zh(self.config.output_language)
                        else f"Static review completed for {eff_domain} finding; dynamic security sandbox verification skipped."
                    )
            else:
                cand.verification_status = "confirmed"
            cand.poc_output = None
            self.finding_checkpoints.pop(("verifier", finding_id), None)
            return cand.model_dump()

    async def _apply_sanitizer_proof(self, finding: dict[str, Any]) -> dict[str, Any]:
        """Run deterministic sanitizer bypass and Z3/fallback symbolic path-constraint proofs."""
        fid = str(finding.get("finding_id") or "")
        if not fid:
            return finding
        existing_art = finding.get("verification_artifact")
        has_sanitizer_proof = isinstance(existing_art, Mapping) and isinstance(
            existing_art.get("sanitizer_proof"), Mapping
        )
        has_symbolic_proof = isinstance(existing_art, Mapping) and isinstance(
            existing_art.get("symbolic_proof"), Mapping
        )
        if has_sanitizer_proof and has_symbolic_proof:
            return finding

        extract_inputs = _resolve_critic_attr(
            "_extract_sanitizer_proof_inputs", _extract_sanitizer_proof_inputs
        )
        refs_sanitizer = _resolve_critic_attr(
            "_references_sanitizer_claim", _references_sanitizer_claim
        )
        sanitize_ux = _resolve_critic_attr("_sanitize_ux_value", _sanitize_ux_value)
        redact_fn = _resolve_critic_attr("redact_secrets", redact_secrets)

        extracted = extract_inputs(finding)
        if extracted is None:
            return finding
        snippet, sink_kind, lang, function_name, file_path, line = extracted
        needs_sanitizer = refs_sanitizer(finding) and not has_sanitizer_proof

        safe_proof: dict[str, Any] | None = None
        verdict = ""
        safe_symbolic: dict[str, Any] | None = (
            dict(existing_art["symbolic_proof"])
            if has_symbolic_proof and isinstance(existing_art, Mapping)
            else None
        )

        if needs_sanitizer:
            try:
                from ....sanitizer_bypass_prover import prove_sanitizer_strength
            except ImportError as exc:
                await self._warn(f"Sanitizer bypass prover unavailable: {exc}")
            else:
                try:
                    proof = await asyncio.wait_for(
                        asyncio.to_thread(
                            prove_sanitizer_strength,
                            snippet,
                            sink_kind=sink_kind,
                            lang=lang,
                            function_name=function_name,
                            file_path=file_path,
                            line=line,
                            allow_concrete_exec=True,
                        ),
                        timeout=10.0,
                    )
                    verdict = str(getattr(proof, "verdict", "") or "").strip().lower()
                    raw_proof = (
                        proof.to_dict() if hasattr(proof, "to_dict") else {"verdict": verdict}
                    )
                    safe_proof = (
                        sanitize_ux(dict(raw_proof), getattr(self, "root", None))
                        if isinstance(raw_proof, Mapping)
                        else {"verdict": verdict}
                    )
                    raw_sym = getattr(proof, "symbolic_proof", None)
                    if not isinstance(raw_sym, Mapping) and isinstance(safe_proof, Mapping):
                        raw_sym = safe_proof.get("symbolic_proof")
                    if safe_symbolic is None and isinstance(raw_sym, Mapping):
                        safe_symbolic = sanitize_ux(dict(raw_sym), getattr(self, "root", None))
                except Exception as exc:
                    await self._warn(
                        redact_fn(f"Sanitizer bypass proof failed for {fid}: {exc}")[:240]
                    )

        if safe_symbolic is None:
            prove_constraints: Any = None
            try:
                from ....symbolic_constraint_prover import prove_code_path_constraints

                prove_constraints = prove_code_path_constraints
            except ImportError:
                prove_constraints = None
            if callable(prove_constraints):
                try:
                    sym_res = await asyncio.wait_for(
                        asyncio.to_thread(
                            prove_constraints,
                            snippet,
                            sink_kind,
                            language=lang or "python",
                            timeout_ms=500,
                        ),
                        timeout=5.0,
                    )
                    raw_sym = sym_res.to_dict() if hasattr(sym_res, "to_dict") else sym_res
                    if isinstance(raw_sym, Mapping):
                        safe_symbolic = sanitize_ux(dict(raw_sym), getattr(self, "root", None))
                except Exception as exc:
                    await self._warn(
                        redact_fn(f"Symbolic constraint proof skipped for {fid}: {exc}")[:240]
                    )

        if safe_proof is None and (safe_symbolic is None or has_symbolic_proof):
            return finding

        stored = await self.board.get_finding(fid)
        if stored is None:
            return finding

        artifact = (
            dict(stored.verification_artifact)
            if isinstance(stored.verification_artifact, dict)
            else {}
        )
        if safe_proof is not None:
            artifact["sanitizer_proof"] = safe_proof
            if verdict == "bypassable":
                detail = redact_fn(
                    str(
                        safe_proof.get("reason")
                        or safe_proof.get("summary")
                        or safe_proof.get("witness")
                        or safe_proof.get("bypass_payload")
                        or "concretely bypassable"
                    )
                )[:320]
                note = (
                    f"[Sanitizer Proof: bypassable] Deterministic evidence: claimed sanitizer "
                    f"for {sink_kind} is concretely bypassable ({detail}); do NOT reject as a "
                    "false positive solely based on this guard."
                )
                base_reasoning = (stored.critic_reasoning or "").strip()
                if "[Sanitizer Proof: bypassable]" not in base_reasoning:
                    stored.critic_reasoning = f"{base_reasoning}\n{note}" if base_reasoning else note
            elif verdict == "sound":
                detail = redact_fn(
                    str(
                        safe_proof.get("reason")
                        or safe_proof.get("summary")
                        or f"verified sound sanitizer for {sink_kind}"
                    )
                )[:320]
                already_present = any(
                    isinstance(item, Mapping)
                    and item.get("kind") == "sanitizer_proof"
                    and item.get("verdict") == "sound"
                    for item in stored.counter_evidence
                )
                if not already_present:
                    stored.counter_evidence.append(
                        {
                            "kind": "sanitizer_proof",
                            "verdict": "sound",
                            "file_path": file_path,
                            "line_start": line,
                            "evidence": f"[Sanitizer Proof: sound] {detail}",
                            "proof": safe_proof,
                        }
                    )

        if safe_symbolic is not None and not has_symbolic_proof:
            artifact["symbolic_proof"] = safe_symbolic
            sym_status = str(safe_symbolic.get("status") or "").strip().lower()
            unsat_core = [
                str(item)
                for item in (safe_symbolic.get("unsat_core") or ())
                if str(item).strip()
            ]
            if sym_status == "unsat_guarded" and unsat_core:
                core_preview = redact_fn("; ".join(unsat_core[:4]))[:320]
                already_sym = any(
                    isinstance(item, Mapping)
                    and item.get("kind") == "symbolic_proof"
                    and item.get("status") == "unsat_guarded"
                    for item in stored.counter_evidence
                )
                if not already_sym:
                    stored.counter_evidence.append(
                        {
                            "kind": "symbolic_proof",
                            "status": "unsat_guarded",
                            "solver": safe_symbolic.get("solver"),
                            "unsat_core": unsat_core[:8],
                            "file_path": file_path,
                            "line_start": line,
                            "evidence": (
                                f"[Symbolic Proof: unsat_guarded] Deterministic path constraints "
                                f"block {sink_kind} exploitability (unsat_core: {core_preview})."
                            ),
                            "proof": safe_symbolic,
                        }
                    )
                sym_note = (
                    f"[Symbolic Proof: unsat_guarded] Deterministic FP downgrade evidence "
                    f"(unsat_core: {core_preview}); finding preserved for audit traceability."
                )
                base_reasoning = (stored.critic_reasoning or "").strip()
                if "[Symbolic Proof: unsat_guarded]" not in base_reasoning:
                    stored.critic_reasoning = (
                        f"{base_reasoning}\n{sym_note}" if base_reasoning else sym_note
                    )

        stored.verification_artifact = artifact
        updated = await self.board.add_finding(stored)
        result: dict[str, Any] = updated.model_dump()
        return result

    def _server_only_facts_for_prompt(
        self,
        files: Sequence[str] | set[str],
        *,
        texts: Iterable[str] = (),
        limit: int = 16,
    ) -> list[dict[str, Any]]:
        raw_facts = list(getattr(self, "_server_only_storage_facts", ()) or ())
        if not raw_facts:
            bridges = self.repo_stats.get("second_order_bridges")
            if isinstance(bridges, Mapping):
                raw_facts = list(bridges.get("server_only_storage_facts") or ())
        if not raw_facts and isinstance(self.recon_model, Mapping):
            raw_facts = list(self.recon_model.get("server_only_storage_facts") or ())
        if not raw_facts:
            return []
        file_set = {str(p).replace("\\", "/").lstrip("./") for p in files if p}
        blob = " ".join(str(t or "").lower() for t in texts)
        matched: list[dict[str, Any]] = []
        others: list[dict[str, Any]] = []
        for fact in raw_facts:
            if not isinstance(fact, Mapping):
                continue
            item = dict(fact)
            writers = {
                str(w).replace("\\", "/").lstrip("./") for w in (item.get("writer_files") or ())
            }
            target_name = str(item.get("target_name") or "").lower()
            columns = [str(c).lower() for c in (item.get("columns") or ())]
            is_hit = (
                bool(file_set and writers.intersection(file_set))
                or (bool(target_name) and target_name in blob)
                or any(col and col in blob for col in columns)
            )
            (matched if is_hit else others).append(item)
        return [*matched, *others][:limit]

    def _live_guarded_routes_for_prompt(
        self,
        files: Sequence[str] | set[str],
        *,
        limit: int = 40,
    ) -> list[dict[str, Any]]:
        probe = self.repo_stats.get("live_authz_probe")
        if not isinstance(probe, Mapping):
            return []
        raw_guarded = probe.get("guarded_routes") or ()
        if not raw_guarded:
            return []
        file_set = {str(p).replace("\\", "/").lstrip("./") for p in files if p}
        matched: list[dict[str, Any]] = []
        others: list[dict[str, Any]] = []
        for entry in raw_guarded:
            if not isinstance(entry, Mapping):
                continue
            item = {
                "method": entry.get("method"),
                "path": entry.get("path"),
                "verdict": entry.get("verdict"),
                "reason": entry.get("reason"),
            }
            if entry.get("file_path"):
                item["file_path"] = entry.get("file_path")
            if entry.get("status_code") is not None:
                item["status_code"] = entry.get("status_code")
            norm_file = str(entry.get("file_path") or "").replace("\\", "/").lstrip("./")
            (matched if (norm_file and norm_file in file_set) else others).append(item)
        return [*matched, *others][:limit]


__all__ = ["CriticPromptAndProofMixin"]
