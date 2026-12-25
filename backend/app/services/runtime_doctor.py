"""Runtime health diagnostics ("Engine Doctor") and analysis cache administration."""

from __future__ import annotations

import logging
import platform
import re
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.core.config import settings
from app.services.audit_engine.sandbox.client import create_docker_client
from app.services.audit_engine.sandbox.manager import get_managed_sandbox_counts
from app.services.audit_engine.sandbox.models import SandboxProfile
from app.utils.redaction import redact_log_value, redact_secrets
from docker.errors import DockerException, ImageNotFound

logger = logging.getLogger(__name__)

CLI_TOOLS: tuple[str, ...] = ("semgrep", "codeql", "joern", "bandit", "gitleaks", "ast-grep")

_PROFILE_FEATURES: dict[SandboxProfile, str] = {
    SandboxProfile.BASE: "Python, Node.js, Semgrep, Bandit, Gitleaks, ast-grep",
    SandboxProfile.JVM_GO: "Java, Kotlin and Go LSP tools",
    SandboxProfile.NATIVE: "native-language LSP tools",
    SandboxProfile.DEEP: "deep analysis tools (Joern; add --with-codeql for CodeQL)",
}

_DOCKER_TIMEOUT_SECONDS = 5
_CLI_TIMEOUT_SECONDS = 3.0
_MAX_VERSION_LEN = 120

_SOCKET_URI_RE = re.compile(r"(?:unix|npipe|http\+docker)://[^\s'\"(),]+", re.I)
_UNIX_USER_PATH_RE = re.compile(r"(?:/Users|/home)/[^/\s'\"(),]+(?:/[^\s'\"(),]*)?")
_RUN_USER_PATH_RE = re.compile(r"/run/user/\d+(?:/[^\s'\"(),]*)?")
_WIN_USER_PATH_RE = re.compile(r"[A-Za-z]:\\Users\\[^\\\s'\"(),]+(?:\\[^\s'\"(),]*)?", re.I)


def _sanitize_text(text: str, *extra_secrets: str | None) -> str:
    """Redact credentials, socket URIs, and user-identifying host paths."""
    cleaned = redact_secrets(text, *extra_secrets)
    home_str = str(Path.home())
    if len(home_str) > 1:
        cleaned = cleaned.replace(home_str, "[HOST_PATH]")
    cleaned = _SOCKET_URI_RE.sub("[SOCKET]", cleaned)
    cleaned = _UNIX_USER_PATH_RE.sub("[HOST_PATH]", cleaned)
    cleaned = _RUN_USER_PATH_RE.sub("[HOST_PATH]", cleaned)
    cleaned = _WIN_USER_PATH_RE.sub("[HOST_PATH]", cleaned)
    return cleaned


def _published_image_for(profile: SandboxProfile) -> str | None:
    base = SandboxProfile.BASE.image
    if base == "deepaudit/sandbox-base:latest":
        base = "ghcr.io/lintsinghua/deepaudit-sandbox:latest"
    repository, _, tag = base.rpartition(":")
    if repository.endswith("/deepaudit-sandbox") and "@" not in base:
        if profile is SandboxProfile.BASE:
            return base
        return f"{repository}:{profile.value}-{tag}"
    return None


def _profile_stub(profile: SandboxProfile, status: str) -> dict[str, Any]:
    return {
        "profile": profile.value,
        "image": profile.image,
        "published_image": _published_image_for(profile),
        "status": status,
        "local_tag_present": False,
        "published_tag_present": False,
        "size_bytes": None,
        "build_command": f"bash docker/sandbox/build.sh {profile.value}",
        "features": _PROFILE_FEATURES[profile],
    }


def _extract_image_size(image_obj: Any) -> int | None:
    attrs = getattr(image_obj, "attrs", None)
    if not isinstance(attrs, dict):
        return None
    size = attrs.get("Size")
    if isinstance(size, int) and not isinstance(size, bool) and size >= 0:
        return size
    return None


def _probe_docker_and_profiles() -> tuple[dict[str, Any], list[dict[str, Any]], list[str]]:
    docker_info: dict[str, Any] = {
        "available": False,
        "status": "NOT_AVAILABLE",
        "server_version": None,
        "os_type": None,
        "architecture": None,
        "mem_total_bytes": None,
        "cpus": None,
        "managed_containers": 0,
        "managed_volumes": 0,
        "managed_networks": 0,
        "error": None,
    }
    recommendations: list[str] = []
    client = None

    try:
        client = create_docker_client(timeout=_DOCKER_TIMEOUT_SECONDS)
        if not client.ping():
            raise RuntimeError("Docker daemon ping returned false")
        docker_info["available"] = True
        docker_info["status"] = "READY"
        try:
            info = client.info()
            if isinstance(info, dict):
                docker_info["server_version"] = info.get("ServerVersion")
                docker_info["os_type"] = info.get("OSType")
                docker_info["architecture"] = info.get("Architecture")
                mem_total = info.get("MemTotal")
                if isinstance(mem_total, int) and not isinstance(mem_total, bool):
                    docker_info["mem_total_bytes"] = mem_total
                cpus = info.get("NCPU")
                if isinstance(cpus, int) and not isinstance(cpus, bool):
                    docker_info["cpus"] = cpus
        except Exception as exc:
            docker_info["status"] = "DEGRADED"
            docker_info["error"] = _sanitize_text(str(exc))
            recommendations.append("Docker responded to ping but failed to report daemon metadata.")

        profiles: list[dict[str, Any]] = []
        for profile in SandboxProfile:
            entry = _profile_stub(profile, "NOT_BUILT")
            local_image = entry["image"]
            published_image = entry["published_image"]
            size_bytes: int | None = None

            try:
                img = client.images.get(local_image)
            except ImageNotFound:
                pass
            except DockerException as exc:
                logger.warning("Failed to inspect sandbox image %s: %s", local_image, exc)
                if docker_info["error"] is None:
                    docker_info["status"] = "DEGRADED"
                    docker_info["error"] = _sanitize_text(str(exc))
            else:
                entry["local_tag_present"] = True
                size_bytes = _extract_image_size(img)

            if published_image == local_image:
                entry["published_tag_present"] = entry["local_tag_present"]
            elif published_image:
                try:
                    pub_img = client.images.get(published_image)
                except ImageNotFound:
                    pass
                except DockerException as exc:
                    logger.warning("Failed to inspect published image %s: %s", published_image, exc)
                    if docker_info["error"] is None:
                        docker_info["status"] = "DEGRADED"
                        docker_info["error"] = _sanitize_text(str(exc))
                else:
                    entry["published_tag_present"] = True
                    if size_bytes is None:
                        size_bytes = _extract_image_size(pub_img)

            entry["size_bytes"] = size_bytes
            if entry["local_tag_present"] or entry["published_tag_present"]:
                entry["status"] = "READY"
            else:
                entry["status"] = "NOT_BUILT"
                if published_image:
                    recommendations.append(
                        f"Sandbox profile '{profile.value}' is not built locally. "
                        f"Pull {published_image} or run: {entry['build_command']}"
                    )
                else:
                    recommendations.append(
                        f"Sandbox profile '{profile.value}' is not built locally. "
                        f"Run: {entry['build_command']}"
                    )
            profiles.append(entry)

        counts = get_managed_sandbox_counts(client=client)
        docker_info["managed_containers"] = int(counts.get("managed_containers", 0))
        docker_info["managed_volumes"] = int(counts.get("managed_volumes", 0))
        docker_info["managed_networks"] = int(counts.get("managed_networks", 0))

        return docker_info, profiles, recommendations
    except Exception as exc:
        docker_info["available"] = False
        docker_info["status"] = "NOT_AVAILABLE"
        docker_info["error"] = _sanitize_text(str(exc))
        profiles = [_profile_stub(profile, "DOCKER_UNAVAILABLE") for profile in SandboxProfile]
        recommendations.append(
            "Start the Docker daemon or configure DOCKER_HOST to enable sandboxed analysis profiles."
        )
        return docker_info, profiles, recommendations
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                logger.debug("Ignoring error while closing Docker client", exc_info=True)


def _probe_cli_version(binary_path: str) -> str | None:
    try:
        proc = subprocess.run(
            [binary_path, "--version"],
            capture_output=True,
            text=True,
            timeout=_CLI_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    raw_output = (proc.stdout or proc.stderr or "").strip()
    if not raw_output:
        return None
    first_line = next((line.strip() for line in raw_output.splitlines() if line.strip()), "")
    if not first_line:
        return None
    sanitized = _sanitize_text(first_line, binary_path)
    return sanitized[:_MAX_VERSION_LEN]


def _probe_cli_tools() -> tuple[list[dict[str, Any]], list[str]]:
    tools: list[dict[str, Any]] = []
    recommendations: list[str] = []
    for name in CLI_TOOLS:
        binary = shutil.which(name)
        if not binary:
            tools.append(
                {
                    "name": name,
                    "status": "MISSING",
                    "version": None,
                    "source": "missing",
                }
            )
            recommendations.append(
                f"CLI tool '{name}' is not installed on the host PATH (sandbox images may provide it)."
            )
            continue
        tools.append(
            {
                "name": name,
                "status": "READY",
                "version": _probe_cli_version(binary),
                "source": "host",
            }
        )
    return tools, recommendations


def _collect_extension_pack_summary() -> tuple[dict[str, Any], list[str]]:
    from app.services.audit_engine.extensions.pack_loader import (
        ExternalPackError,
        load_external_pack,
    )

    recommendations: list[str] = []
    try:
        pack = load_external_pack()
        raw = pack.status_summary()
        raw_warnings = raw.get("warnings")
        if raw_warnings is None:
            raw_warnings = getattr(pack, "warnings", ())
        warnings = [_sanitize_text(str(item)) for item in (raw_warnings or ())]
        compatible = bool(raw.get("compatible", getattr(pack, "compatible", True)))
        summary: dict[str, Any] = {
            "loaded": bool(
                raw.get("loaded", raw.get("pack_loaded", getattr(pack, "loaded", False)))
            ),
            "enabled": bool(raw.get("enabled", getattr(pack, "enabled", False))),
            "pack_id": raw.get("pack_id", getattr(pack, "pack_id", None)),
            "version": raw.get("version", getattr(pack, "version", None)),
            "compatible": compatible,
            "core_version": raw.get("core_version", getattr(pack, "core_version", None)),
            "prompt_count": int(raw.get("prompt_count", raw.get("prompt_override_count", 0)) or 0),
            "rule_count": int(raw.get("rule_count", raw.get("external_rule_count", 0)) or 0),
            "warnings": warnings,
        }
        if not compatible:
            recommendations.append(
                "External extension pack core_version is incompatible with this runtime."
            )
        return summary, recommendations
    except ExternalPackError as exc:
        safe_warning = _sanitize_text(exc.safe_reason)
        recommendations.append("Fix or disable the configured external extension pack.")
        return (
            {
                "loaded": False,
                "enabled": False,
                "pack_id": None,
                "version": None,
                "compatible": False,
                "core_version": None,
                "prompt_count": 0,
                "rule_count": 0,
                "warnings": [safe_warning],
            },
            recommendations,
        )


def _collect_analysis_cache_stats() -> dict[str, Any]:
    from app.services.audit_engine.sandbox.analysis_cache import AnalysisCacheManager

    return AnalysisCacheManager().cache_stats()


def _collect_semantic_cache_stats() -> dict[str, Any]:
    from app.services.audit_engine.semantic_cache import SemanticCache

    stats = dict(SemanticCache().get_stats())
    raw_path = stats.get("db_path")
    if isinstance(raw_path, str) and raw_path:
        # Expose only the filename in runtime health and exported diagnostics (no host paths).
        stats["db_path"] = Path(raw_path).name
    return stats


def collect_runtime_health() -> dict[str, Any]:
    """Collect runtime health diagnostics for Docker, sandbox profiles, CLI tools, packs, and cache."""
    docker_info, profiles, docker_recs = _probe_docker_and_profiles()
    cli_tools, cli_recs = _probe_cli_tools()
    extension_pack, pack_recs = _collect_extension_pack_summary()
    analysis_cache = _collect_analysis_cache_stats()
    semantic_cache = _collect_semantic_cache_stats()

    profiles_ready = all(profile["status"] == "READY" for profile in profiles)
    cli_ready = all(tool["status"] == "READY" for tool in cli_tools)
    overall_status = (
        "READY" if docker_info["available"] and profiles_ready and cli_ready else "DEGRADED"
    )

    return {
        "checked_at": datetime.now(UTC).isoformat(),
        "overall_status": overall_status,
        "docker": docker_info,
        "managed_containers": int(docker_info.get("managed_containers", 0)),
        "managed_volumes": int(docker_info.get("managed_volumes", 0)),
        "managed_networks": int(docker_info.get("managed_networks", 0)),
        "sandbox_profiles": profiles,
        "cli_tools": cli_tools,
        "extension_pack": extension_pack,
        "analysis_cache": analysis_cache,
        "semantic_cache": semantic_cache,
        "recommendations": [*docker_recs, *cli_recs, *pack_recs],
    }


def export_diagnostic_bundle() -> dict[str, Any]:
    """Return a redacted, downloadable diagnostic bundle wrapping runtime health."""
    health = collect_runtime_health()
    bundle: dict[str, Any] = {
        "bundle_version": "1",
        "app_name": settings.PROJECT_NAME,
        "app_version": settings.SHADOWLENS_CORE_VERSION,
        "python_version": platform.python_version(),
        "platform": f"{platform.system()} {platform.machine()}".strip(),
        **health,
    }
    return redact_log_value(bundle)


def purge_analysis_cache(project_id: str | None = None) -> dict[str, Any]:
    """Purge either a single project's analysis cache or the entire cache."""
    from app.services.audit_engine.sandbox.analysis_cache import AnalysisCacheManager

    manager = AnalysisCacheManager()
    normalized_project = project_id.strip() if project_id else None
    if normalized_project:
        result = manager.purge_project_cache(normalized_project)
        scope = f"project:{normalized_project}"
        return {
            "deleted_entries": int(result.get("deleted_entries", 0)),
            "freed_bytes": int(result.get("freed_bytes", 0)),
            "scope": scope,
        }

    from app.services.audit_engine.semantic_cache import SemanticCache

    result = manager.purge_all_cache()
    semantic_result = SemanticCache().purge()
    scope = "all"
    return {
        "deleted_entries": int(result.get("deleted_entries", 0)),
        "freed_bytes": int(result.get("freed_bytes", 0)),
        "scope": scope,
        "semantic_cache": semantic_result,
    }
