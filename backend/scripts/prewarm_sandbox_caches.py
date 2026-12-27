#!/usr/bin/env python3
"""Prewarm read-only base Maven dependency cache volume (``shadowlens-base-m2``).

Runs a hardened ephemeral ``maven:3.9-eclipse-temurin-17`` container strictly against
curated official minimal POMs (never untrusted target repositories). The volume is
labeled ``shadowlens.prewarm_base=true`` and intentionally omits
``shadowlens.managed=true`` so task builds mount it read-only at ``/m2-base:ro`` and
sandbox GC never removes it.
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
from contextlib import suppress
from pathlib import Path
from typing import Any

from docker.errors import NotFound
from docker.types import Mount, Ulimit

_BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(_BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(_BACKEND_ROOT))

from app.services.audit_engine.sandbox.client import create_docker_client  # noqa: E402
from app.services.audit_engine.sandbox.live_stack_deployer import (  # noqa: E402
    DEFAULT_MAVEN_BUILD_IMAGE,
    PREWARM_BASE_M2_VOLUME,
    _build_maven_settings_xml,
    _make_writable_subdir_tar,
    _read_mirror_url_env,
)

PREWARM_VOLUME_LABELS: dict[str, str] = {
    "shadowlens.prewarm_base": "true",
    "shadowlens.role": "prewarm-base-m2",
}

_PLACEHOLDER_APP_JAVA = (
    "package com.shadowlens.prewarm;\n\n"
    "public class App {\n"
    "    public static void main(String[] args) {}\n"
    "}\n"
)


def build_spring_boot_325_pom() -> str:
    """Return curated minimal POM covering Spring Boot 3.2.5 web/mybatis/h2/mysql/jdbc."""
    return """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
    <modelVersion>4.0.0</modelVersion>
    <parent>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-starter-parent</artifactId>
        <version>3.2.5</version>
        <relativePath/>
    </parent>
    <groupId>com.shadowlens.prewarm</groupId>
    <artifactId>spring-boot-325-base</artifactId>
    <version>1.0.0</version>
    <properties>
        <java.version>17</java.version>
        <mybatis.spring.boot.version>3.0.3</mybatis.spring.boot.version>
    </properties>
    <dependencies>
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-web</artifactId>
        </dependency>
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-jdbc</artifactId>
        </dependency>
        <dependency>
            <groupId>org.mybatis.spring.boot</groupId>
            <artifactId>mybatis-spring-boot-starter</artifactId>
            <version>${mybatis.spring.boot.version}</version>
        </dependency>
        <dependency>
            <groupId>com.h2database</groupId>
            <artifactId>h2</artifactId>
            <scope>runtime</scope>
        </dependency>
        <dependency>
            <groupId>com.mysql</groupId>
            <artifactId>mysql-connector-j</artifactId>
            <scope>runtime</scope>
        </dependency>
    </dependencies>
    <build>
        <plugins>
            <plugin>
                <groupId>org.springframework.boot</groupId>
                <artifactId>spring-boot-maven-plugin</artifactId>
            </plugin>
        </plugins>
    </build>
</project>
"""


def build_ruoyi_484_pom() -> str:
    """Return curated minimal POM covering RuoYi v4.8.4 (Spring Boot 4.1.2) common starters and deps."""
    return """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
    <modelVersion>4.0.0</modelVersion>
    <parent>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-starter-parent</artifactId>
        <version>4.1.2</version>
        <relativePath/>
    </parent>
    <groupId>com.shadowlens.prewarm</groupId>
    <artifactId>ruoyi-484-base</artifactId>
    <version>1.0.0</version>
    <properties>
        <java.version>17</java.version>
        <shiro.version>3.0.1</shiro.version>
        <mybatis-spring-boot.version>4.1.0</mybatis-spring-boot.version>
        <thymeleaf.extras.shiro.version>2.1.0</thymeleaf.extras.shiro.version>
        <druid.version>1.2.28</druid.version>
        <yauaa.version>8.3.0</yauaa.version>
        <kaptcha.version>2.3.3</kaptcha.version>
        <pagehelper.boot.version>4.1.1</pagehelper.boot.version>
        <fastjson.version>2.0.66</fastjson.version>
        <oshi.version>7.7.3</oshi.version>
        <commons.io.version>2.22.0</commons.io.version>
        <poi.version>6.0.0</poi.version>
        <velocity.version>2.4.1</velocity.version>
        <springdoc.version>3.2.0</springdoc.version>
    </properties>
    <dependencies>
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-webmvc</artifactId>
        </dependency>
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-thymeleaf</artifactId>
        </dependency>
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-aspectj</artifactId>
        </dependency>
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-validation</artifactId>
        </dependency>
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-quartz</artifactId>
        </dependency>
        <dependency>
            <groupId>org.springframework</groupId>
            <artifactId>spring-context-support</artifactId>
        </dependency>
        <dependency>
            <groupId>org.springframework</groupId>
            <artifactId>spring-web</artifactId>
        </dependency>
        <dependency>
            <groupId>org.springdoc</groupId>
            <artifactId>springdoc-openapi-starter-webmvc-ui</artifactId>
            <version>${springdoc.version}</version>
        </dependency>
        <dependency>
            <groupId>com.mysql</groupId>
            <artifactId>mysql-connector-j</artifactId>
        </dependency>
        <dependency>
            <groupId>com.alibaba</groupId>
            <artifactId>druid-spring-boot-4-starter</artifactId>
            <version>${druid.version}</version>
        </dependency>
        <dependency>
            <groupId>pro.fessional</groupId>
            <artifactId>kaptcha</artifactId>
            <version>${kaptcha.version}</version>
            <exclusions>
                <exclusion>
                    <groupId>javax.servlet</groupId>
                    <artifactId>servlet-api</artifactId>
                </exclusion>
            </exclusions>
        </dependency>
        <dependency>
            <groupId>org.apache.shiro</groupId>
            <artifactId>shiro-core</artifactId>
            <version>${shiro.version}</version>
        </dependency>
        <dependency>
            <groupId>org.apache.shiro</groupId>
            <artifactId>shiro-web</artifactId>
            <version>${shiro.version}</version>
        </dependency>
        <dependency>
            <groupId>org.apache.shiro</groupId>
            <artifactId>shiro-spring</artifactId>
            <version>${shiro.version}</version>
        </dependency>
        <dependency>
            <groupId>org.apache.shiro</groupId>
            <artifactId>shiro-jcache</artifactId>
            <version>${shiro.version}</version>
        </dependency>
        <dependency>
            <groupId>org.ehcache</groupId>
            <artifactId>ehcache</artifactId>
            <classifier>jakarta</classifier>
        </dependency>
        <dependency>
            <groupId>com.github.theborakompanioni</groupId>
            <artifactId>thymeleaf-extras-shiro</artifactId>
            <version>${thymeleaf.extras.shiro.version}</version>
        </dependency>
        <dependency>
            <groupId>org.mybatis.spring.boot</groupId>
            <artifactId>mybatis-spring-boot-starter</artifactId>
            <version>${mybatis-spring-boot.version}</version>
        </dependency>
        <dependency>
            <groupId>com.github.pagehelper</groupId>
            <artifactId>pagehelper-spring-boot-starter</artifactId>
            <version>${pagehelper.boot.version}</version>
        </dependency>
        <dependency>
            <groupId>com.github.oshi</groupId>
            <artifactId>oshi-core</artifactId>
            <version>${oshi.version}</version>
        </dependency>
        <dependency>
            <groupId>nl.basjes.parse.useragent</groupId>
            <artifactId>yauaa</artifactId>
            <version>${yauaa.version}</version>
        </dependency>
        <dependency>
            <groupId>org.apache.commons</groupId>
            <artifactId>commons-lang3</artifactId>
        </dependency>
        <dependency>
            <groupId>commons-io</groupId>
            <artifactId>commons-io</artifactId>
            <version>${commons.io.version}</version>
        </dependency>
        <dependency>
            <groupId>com.fasterxml.jackson.core</groupId>
            <artifactId>jackson-databind</artifactId>
        </dependency>
        <dependency>
            <groupId>com.alibaba.fastjson2</groupId>
            <artifactId>fastjson2</artifactId>
            <version>${fastjson.version}</version>
        </dependency>
        <dependency>
            <groupId>org.apache.poi</groupId>
            <artifactId>poi-ooxml</artifactId>
            <version>${poi.version}</version>
        </dependency>
        <dependency>
            <groupId>org.apache.velocity</groupId>
            <artifactId>velocity-engine-core</artifactId>
            <version>${velocity.version}</version>
        </dependency>
        <dependency>
            <groupId>jakarta.servlet</groupId>
            <artifactId>jakarta.servlet-api</artifactId>
        </dependency>
    </dependencies>
    <build>
        <plugins>
            <plugin>
                <groupId>org.apache.maven.plugins</groupId>
                <artifactId>maven-compiler-plugin</artifactId>
                <version>3.16.0</version>
                <configuration>
                    <parameters>true</parameters>
                    <source>${java.version}</source>
                    <target>${java.version}</target>
                </configuration>
            </plugin>
            <plugin>
                <groupId>org.apache.maven.plugins</groupId>
                <artifactId>maven-jar-plugin</artifactId>
                <version>3.5.1</version>
            </plugin>
            <plugin>
                <groupId>org.apache.maven.plugins</groupId>
                <artifactId>maven-war-plugin</artifactId>
                <version>3.5.1</version>
            </plugin>
            <plugin>
                <groupId>org.springframework.boot</groupId>
                <artifactId>spring-boot-maven-plugin</artifactId>
                <version>4.1.2</version>
            </plugin>
        </plugins>
    </build>
</project>
"""


def get_prewarm_poms(*, include_ruoyi: bool = True) -> dict[str, str]:
    poms = {"spring-boot-325": build_spring_boot_325_pom()}
    if include_ruoyi:
        poms["ruoyi-484"] = build_ruoyi_484_pom()
    return poms


def ensure_prewarm_base_volume(client: Any, vol_name: str = PREWARM_BASE_M2_VOLUME) -> Any:
    """Create or verify ``shadowlens-base-m2`` carries ``shadowlens.prewarm_base=true`` only."""
    try:
        vol = client.volumes.get(vol_name)
    except NotFound:
        return client.volumes.create(name=vol_name, labels=dict(PREWARM_VOLUME_LABELS))
    attrs = getattr(vol, "attrs", None)
    labels = attrs.get("Labels") if isinstance(attrs, dict) else None
    if (
        not isinstance(labels, dict)
        or labels.get("shadowlens.prewarm_base") != "true"
        or labels.get("shadowlens.managed") == "true"
    ):
        raise RuntimeError(
            f"Refusing to reuse volume {vol_name!r} with unexpected labels {labels!r} "
            "(expected shadowlens.prewarm_base='true' and shadowlens.managed absent)"
        )
    return vol


def _build_prewarm_script(pom_names: list[str], *, use_settings: bool) -> str:
    mvn_args = ["mvn", "-B", "-q"]
    if use_settings:
        mvn_args.extend(["-s", "/tmp/settings.xml"])
    mvn_args.extend(
        ["-Dmaven.repo.local=/m2/repo", "dependency:go-offline", "package", "-DskipTests"]
    )
    mvn_cmd = " ".join(mvn_args)

    lines = ["set -e", "mkdir -p /tmp/prewarm /tmp/.m2 /m2/repo"]
    if use_settings:
        lines.append('printf "%s" "$SHADOWLENS_MVN_SETTINGS_B64" | base64 -d > /tmp/settings.xml')
    lines.append('printf "%s" "$SHADOWLENS_PREWARM_APP_B64" | base64 -d > /tmp/prewarm/App.java')
    for idx, name in enumerate(pom_names):
        proj_dir = f"/tmp/prewarm/{name}"
        lines.append(f"mkdir -p {proj_dir}/src/main/java/com/shadowlens/prewarm")
        lines.append(
            f'printf "%s" "$SHADOWLENS_PREWARM_POM_{idx}_B64" | base64 -d > {proj_dir}/pom.xml'
        )
        lines.append(
            f"cp /tmp/prewarm/App.java {proj_dir}/src/main/java/com/shadowlens/prewarm/App.java"
        )
        lines.append(f"(cd {proj_dir} && {mvn_cmd})")
    lines.append(
        r"find /m2/repo \( -name '_remote.repositories' -o -name '*.lastUpdated' \) -type f -delete"
    )
    lines.append("chmod -R a+rX /m2/repo")
    return "; ".join(lines)


def prewarm_maven_cache(
    *,
    client: Any | None = None,
    include_ruoyi: bool = True,
    dry_run: bool = False,
    timeout: float = 600.0,
) -> dict[str, Any]:
    """Build curated Maven coordinates into ``shadowlens-base-m2`` using a hardened container."""
    mirror_url = _read_mirror_url_env("SHADOWLENS_MAVEN_MIRROR_URL")
    poms = get_prewarm_poms(include_ruoyi=include_ruoyi)
    pom_names = list(poms.keys())
    plan: dict[str, Any] = {
        "volume": PREWARM_BASE_M2_VOLUME,
        "labels": dict(PREWARM_VOLUME_LABELS),
        "image": DEFAULT_MAVEN_BUILD_IMAGE,
        "poms": pom_names,
        "mirror_url": mirror_url,
        "dry_run": dry_run,
    }
    if dry_run:
        return plan

    owns_client = client is None
    docker_client = client if client is not None else create_docker_client(timeout=60)
    container = None
    try:
        ensure_prewarm_base_volume(docker_client, PREWARM_BASE_M2_VOLUME)
        env: dict[str, str] = {
            "HOME": "/tmp",
            "MAVEN_CONFIG": "/tmp/.m2",
            "MAVEN_OPTS": "-Duser.home=/tmp -Djansi.tmpdir=/var/tmp -Xmx1024m",
            "SHADOWLENS_PREWARM_APP_B64": base64.b64encode(
                _PLACEHOLDER_APP_JAVA.encode("utf-8")
            ).decode("ascii"),
        }
        for idx, name in enumerate(pom_names):
            env[f"SHADOWLENS_PREWARM_POM_{idx}_B64"] = base64.b64encode(
                poms[name].encode("utf-8")
            ).decode("ascii")
        if mirror_url is not None:
            settings_xml = _build_maven_settings_xml(m2_local="/m2/repo", mirror_url=mirror_url)
            env["SHADOWLENS_MVN_SETTINGS_B64"] = base64.b64encode(
                settings_xml.encode("utf-8")
            ).decode("ascii")

        script = _build_prewarm_script(pom_names, use_settings=mirror_url is not None)
        container = docker_client.containers.create(
            image=DEFAULT_MAVEN_BUILD_IMAGE,
            name="shadowlens-prewarm-m2",
            entrypoint=[],
            command=["sh", "-ec", script],
            detach=True,
            init=True,
            cap_drop=["ALL"],
            security_opt=["no-new-privileges:true"],
            privileged=False,
            devices=[],
            ipc_mode="private",
            read_only=True,
            user="65534:65534",
            mem_limit="2g",
            memswap_limit="2g",
            pids_limit=256,
            ulimits=[
                Ulimit(name="core", soft=0, hard=0),
                Ulimit(name="nofile", soft=1024, hard=1024),
            ],
            environment=env,
            mounts=[
                Mount(
                    target="/m2",
                    source=PREWARM_BASE_M2_VOLUME,
                    type="volume",
                    read_only=False,
                )
            ],
            tmpfs={
                "/tmp": "rw,nosuid,nodev,mode=1777,size=1g",
                "/var/tmp": "rw,exec,nosuid,nodev,mode=1777,size=256m",
            },
            network_mode="bridge",
            labels={"shadowlens.role": "prewarm-m2-builder"},
        )
        if not container.put_archive("/m2", _make_writable_subdir_tar("repo")):
            raise RuntimeError("Failed to initialize writable /m2/repo inside prewarm volume")
        container.start()
        wait_res = container.wait(timeout=timeout)
        code = int(wait_res.get("StatusCode", 1)) if isinstance(wait_res, dict) else 1
        if code != 0:
            logs = ""
            with suppress(Exception):
                logs = container.logs(tail=120).decode("utf-8", errors="replace")
            raise RuntimeError(f"Maven prewarm failed (exit={code}):\n{logs}")
        return plan
    finally:
        if container is not None:
            with suppress(Exception):
                container.remove(force=True, v=True)
        if owns_client:
            with suppress(Exception):
                docker_client.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Prewarm ShadowLens base Maven cache volume.")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the volume, labels, image, and POM plan without touching Docker.",
    )
    parser.add_argument(
        "--include-ruoyi",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Include RuoYi v4.8.4 (Spring Boot 4.1.2) dependencies (default: enabled).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=600.0,
        help="Timeout in seconds for the Maven prewarm container (default: 600).",
    )
    args = parser.parse_args(argv)
    result = prewarm_maven_cache(
        include_ruoyi=args.include_ruoyi,
        dry_run=args.dry_run,
        timeout=args.timeout,
    )
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
