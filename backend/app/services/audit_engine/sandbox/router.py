from dataclasses import dataclass

import docker  # type: ignore[import-untyped]
from docker.errors import ImageNotFound  # type: ignore[import-untyped]

from .client import create_docker_client
from .models import SandboxProfile


@dataclass(frozen=True)
class SandboxImageSelection:
    profile: SandboxProfile
    fallback_notice: str | None = None
    selected_image: str | None = None
    requested_profile: SandboxProfile | None = None
    actual_profile: SandboxProfile | None = None
    degraded: bool = False
    degraded_reason: str | None = None
    build_command: str | None = None
    published_image: str | None = None

    def __post_init__(self) -> None:
        if self.requested_profile is None:
            object.__setattr__(self, "requested_profile", self.profile)
        if self.actual_profile is None:
            object.__setattr__(self, "actual_profile", self.profile)

    @property
    def image(self) -> str:
        return self.selected_image or self.profile.image


class SandboxImageRouter:
    def __init__(self, client: docker.DockerClient | None = None):
        self._client = client

    def route(self, languages: list[str], engine_mode: str = "standard") -> SandboxImageSelection:
        names = {name.strip().casefold() for name in languages}
        if engine_mode == "browser":
            profile, features = SandboxProfile.BROWSER, "headless Chromium browser verification"
        elif engine_mode in ("deep_joern", "deep_codeql"):
            profile, features = SandboxProfile.DEEP, "deep analysis tools"
        elif names & {"java", "kotlin", "go", "golang"}:
            profile, features = SandboxProfile.JVM_GO, "Java, Kotlin and Go LSP tools"
        elif names & {"c", "cpp", "c++", "rust"}:
            profile, features = SandboxProfile.NATIVE, "native-language LSP tools"
        else:
            return SandboxImageSelection(SandboxProfile.BASE)

        base = SandboxProfile.BASE.image
        # Match the configured registry (including mirrors) and version. Source
        # deployments use local tags but can also pull the official extensions.
        if base == "deepaudit/sandbox-base:latest":
            base = "ghcr.io/lintsinghua/deepaudit-sandbox:latest"
        repository, _, tag = base.rpartition(":")
        published = None
        if (
            profile is not SandboxProfile.BROWSER
            and engine_mode != "deep_codeql"
            and repository.endswith("/deepaudit-sandbox")
            and "@" not in base
        ):
            published = f"{repository}:{profile.value}-{tag}"

        client = self._client or create_docker_client()
        try:
            for image in (profile.image, published):
                if not image:
                    continue
                try:
                    client.images.get(image)
                except ImageNotFound:
                    continue
                return SandboxImageSelection(profile, selected_image=image)
        finally:
            if self._client is None:
                client.close()

        build = f"bash docker/sandbox/build.sh {profile.value}"
        if engine_mode == "deep_codeql":
            build += " --with-codeql"
        hint = f"Pull {published} or run" if published else "Run"
        notice = (
            f"Using {SandboxProfile.BASE.image}. {hint} {build} to enable {features} "
            f"({profile.image})."
        )
        reason = (
            f"Requested sandbox profile '{profile.value}' ({profile.image}) is not available "
            f"locally; fell back to '{SandboxProfile.BASE.value}' ({SandboxProfile.BASE.image})."
        )
        return SandboxImageSelection(
            SandboxProfile.BASE,
            notice,
            requested_profile=profile,
            actual_profile=SandboxProfile.BASE,
            degraded=True,
            degraded_reason=reason,
            build_command=build,
            published_image=published,
        )
