"""Cloud, CI/CD, container, and IaC supply-chain security rules for ShadowLens v34."""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import PurePosixPath
from typing import Any

from ..iac_secrets import redact_secret_text
from . import _emit, _is_test_path

_Emitter = Callable[..., None]
_PREFIX_META = dict(
    x.split(":")
    for x in "gha:cicd_github_actions|yaml docker:container_dockerfile|dockerfile k8s:iac_kubernetes|yaml tf:iac_terraform|hcl".split()
)
# rule_id -> "cwe|severity|title|title_zh|remediation"
_RULES: dict[str, str] = {
    "v34-cicd-gha-run-expression-injection": 'CWE-78|high|GitHub Actions interpolates untrusted event expression in run:|GitHub Actions 在 run 脚本中直接插值不可信事件表达式（命令注入）|Pass ${{ github.event.* }} via step env: and quote "$VAR" inside run:.',
    "v34-cicd-gha-pr-target-checkout": "CWE-829|critical|GitHub Actions pull_request_target checks out untrusted PR head ref|GitHub Actions pull_request_target 触发器检出不可信 PR head 代码|Use pull_request without secrets or avoid checking out PR head in pull_request_target.",
    "v34-cicd-gha-unpinned-action-ref": "CWE-829|medium|GitHub Actions uses unpinned mutable action ref|GitHub Actions 第三方 Action 未固定版本或 SHA|Pin third-party actions to a 40-char commit SHA or immutable semver tag.",
    "v34-cicd-gha-write-all-permissions": "CWE-250|high|GitHub Actions workflow grants permissions: write-all|GitHub Actions 工作流授予过宽的 permissions: write-all 权限|Set top-level permissions: contents: read and grant minimal scopes per job.",
    "v34-cicd-docker-remote-pipe-shell": "CWE-494|high|Dockerfile pipes remote script directly into shell|Dockerfile 将远程下载脚本直接通过管道交由 Shell 执行|Download artifacts, verify checksums/signatures, and then execute.",
    "v34-cicd-docker-add-remote-url": "CWE-494|medium|Dockerfile uses ADD with unverified remote URL|Dockerfile 使用 ADD 指令直接拉取未校验远程 URL|Use COPY for local files, or download with checksum verification (or ADD --checksum=).",
    "v34-cicd-docker-privileged-root-user": "CWE-250|high|Dockerfile runs as root or pairs missing USER with privileged/cap-add=ALL|Dockerfile 以 root 用户运行或缺少非 root USER 且使用特权能力参数|Drop --privileged/cap-add=ALL and switch to a non-root USER in the final stage.",
    "v34-cicd-docker-secret-env-arg": "CWE-798|high|Dockerfile embeds literal secret in ENV/ARG instruction|Dockerfile 在 ENV/ARG 指令中硬编码敏感凭据|Pass build secrets via BuildKit --mount=type=secret or inject at runtime.",
    "v34-cicd-k8s-privileged-container": "CWE-250|critical|Kubernetes container runs in privileged mode|Kubernetes 容器以 privileged: true 特权模式运行|Set securityContext.privileged: false and drop unnecessary capabilities.",
    "v34-cicd-k8s-host-namespace-share": "CWE-284|high|Kubernetes pod shares host PID/Network/IPC namespace|Kubernetes Pod 共享宿主机命名空间（hostPID/hostNetwork/hostIPC）|Disable hostPID, hostNetwork, and hostIPC unless strictly required.",
    "v34-cicd-k8s-sensitive-hostpath": "CWE-284|critical|Kubernetes hostPath mounts sensitive host path or runtime socket|Kubernetes hostPath 挂载宿主机根目录或容器运行时套接字|Avoid hostPath mounts for / and runtime sockets; use CSI drivers or emptyDir.",
    "v34-cicd-k8s-rbac-wildcard-grant": "CWE-250|critical|Kubernetes Role/ClusterRole grants wildcard RBAC verbs or resources|Kubernetes Role/ClusterRole RBAC 授予通配符（*）资源或操作权限|Enumerate explicit least-privilege resources and verbs in RBAC rules.",
    "v34-cicd-k8s-workload-privilege-hardening": "CWE-250|medium|Kubernetes workload lacks privilege hardening controls|Kubernetes 工作负载缺少最小权限加固配置|Set automountServiceAccountToken: false, non-zero runAsUser, allowPrivilegeEscalation: false.",
    "v34-cicd-tf-sg-open-sensitive-port": "CWE-284|high|Terraform security group exposes sensitive port to 0.0.0.0/0 or ::/0|Terraform 安全组向公网（0.0.0.0/0 或 ::/0）暴露敏感端口|Restrict ingress cidr_blocks/ipv6_cidr_blocks to trusted VPC or bastion CIDRs.",
    "v34-cicd-tf-s3-public-exposure": 'CWE-284|high|Terraform S3 bucket grants public ACL or wildcard Principal Allow policy|Terraform S3 存储桶配置了公开 ACL 或允许通配符主体 Principal="*"|Use acl = "private", restrict Principal to explicit IAM ARNs, block public access.',
    "v34-cicd-tf-storage-unencrypted": "CWE-311|medium|Terraform RDS or EBS storage disables encryption at rest|Terraform RDS 或 EBS 存储禁用了静态加密|Enable storage_encrypted = true on RDS and encrypted = true on EBS storage.",
    "v34-cicd-tf-iam-wildcard-admin": 'CWE-250|high|Terraform IAM policy grants wildcard Action "*" on Resource "*"|Terraform IAM 策略授予全局通配符权限（Action="*" 且 Resource="*"）|Scope IAM Allow statements to explicit least-privilege actions and resource ARNs.',
    "v34-cicd-tf-rds-public-access": "CWE-284|high|Terraform RDS instance is publicly accessible|Terraform RDS 数据库配置为公网可访问（publicly_accessible = true）|Set publicly_accessible = false and deploy RDS in private VPC subnets.",
}

# Pre-compiled linear-time regex table (zero nested quantifiers).
_RX: dict[str, re.Pattern[str]] = {
    k: re.compile(v)
    for k, v in {
        "gha_run": r"^(\s*(?:-\s+)?)run\s*:\s*(.*)$",
        "gha_scalar": r"^[|>][+-]?\d?(?:\s+#.*)?$",
        "gha_untrusted": r"\$\{\{\s*github\.(?:head_ref|event\.(?:head_ref|issue\.(?:title|body)|pull_request\.(?:title|body|head\.(?:ref|label))|comment\.body|review(?:_comment)?\.body|discussion\.(?:title|body)|head_commit\.(?:message|author\.(?:name|email))|commits(?:\[[^\]]{0,24}\])?(?:\.[A-Za-z0-9_*]{1,32}){0,3}))\s*\}\}",
        "gha_pr_target": r"\bpull_request_target\b",
        "gha_uses": r"""^(\s*(?:-\s+)?)uses\s*:\s*["']?([^"'\s#]+)["']?""",
        "gha_ref": r"^\s*ref\s*:\s*(.*)$",
        "gha_pr_head": r"(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|refs/pull/\$\{\{\s*github\.event\.(?:pull_request\.number|number)\s*\}\}/(?:head|merge))",
        "gha_mutable": r"(?i)^(?:main|master|latest|head|develop|dev|trunk|nightly)$",
        "gha_write_all": r"""(?i)^\s*permissions\s*:\s*["']?write-all["']?\s*(?:#.*)?$""",
        "dk_run": r"(?i)^\s*RUN\s+(.+)$",
        "dk_split": r"&&|\|\||;",
        "dk_fetch": r"(?i)\b(?:curl|wget)\b",
        "dk_shell": r"(?i)^\s*(?:sudo\s+)?(?:(?:/usr)?/bin/)?(?:ba|da|a|z)?sh\b",
        "dk_add": r"(?i)^\s*ADD\s+(.+)$",
        "dk_user": r"(?i)^\s*USER\s+([^\s#]+)",
        "dk_from": r"(?i)^\s*FROM\s+",
        "dk_priv": r"(?i)(?:--privileged\b|--?cap[-_]add(?:=|\s+)ALL\b|--security=insecure\b)",
        "dk_env": r"(?i)^\s*(ENV|ARG)\s+(.+)$",
        "dk_placehold": r"(?i)^(?:\$|\{\{|changeme|placeholder|example|dummy|sample|your[_-]|test[_-]?key|xxx|(?:<[^>]+>|none|null|false|true|todo)$)",
        "k8s_apiver": r"(?m)^\s*apiVersion\s*:",
        "k8s_kind_any": r"(?m)^\s*kind\s*:",
        "k8s_helm": r"^\s*\{\{-?\s*(?:if|else|end|with|range|define|block)\b",
        "k8s_kind": r"""^\s*kind\s*:\s*["']?([A-Za-z0-9_]+)["']?\s*$""",
        "k8s_priv": r"(?i)\bprivileged\s*:\s*true\b",
        "k8s_host_ns": r"(?i)\b(hostPID|hostNetwork|hostIPC)\s*:\s*true\b",
        "k8s_hp": r"^(?:-\s+)?hostPath\s*:\s*(.*)$",
        "k8s_path": r"""(?:^|\b)path\s*:\s*["']?([^"'\s#},]+)["']?""",
        "k8s_rbac_in": r"^(?:-\s+)?(?:verbs|resources)\s*:\s*\[([^\]]{0,500})\]",
        "k8s_rbac_key": r"^(?:-\s+)?(?:verbs|resources)\s*:\s*$",
        "k8s_item": r"""^-\s+["']?([^"'\s#]+)["']?\s*$""",
        "k8s_auto": r"(?i)\bautomountServiceAccountToken\s*:\s*true\b",
        "k8s_root": r"(?i)\brunAsUser\s*:\s*0\b",
        "k8s_ape": r"(?i)\ballowPrivilegeEscalation\s*:\s*(true|false)\b",
        "k8s_ctrs": r"^(?:initContainers|containers)\s*:\s*$",
        "tf_top": r"""^\s*(?:resource|data)\s+["']([^"']+)["']\s+["'][^"']+["']\s*\{""",
        "tf_sub": r"(?i)^\s*(ingress|statement|root_block_device|ebs_block_device)\s*\{",
        "tf_stmt": r"""(?:"Statement"|'Statement'|\bStatement)\s*[:=]""",
        "tf_cidr": r"""["'](?:0\.0\.0\.0/0|::/0)["']""",
        "tf_port": r"(?i)\b(?:from_port|to_port)\s*=\s*(-?\d+)",
        "tf_proto_all": r"""(?i)\b(?:ip_)?protocol\s*=\s*["'](?:-1|all)["']""",
        "tf_sg_in": r"""(?i)\btype\s*=\s*["']ingress["']""",
        "tf_acl": r"""(?i)\bacl\s*=\s*["']public-read(?:-write)?["']""",
        "tf_deny": r"""(?i)(?:"Effect"|'Effect'|\beffect|\bEffect)\s*[:=]\s*["']Deny["']""",
        "tf_allow": r"""(?i)(?:"Effect"|'Effect'|\beffect|\bEffect)\s*[:=]\s*["']Allow["']""",
        "tf_princ": r"""(?i)(?:"Principal"|'Principal'|\bPrincipal)\s*[:=]\s*(?:["']\*["']|\{[^}]{0,120}(?:"AWS"|'AWS'|\bAWS)\s*[:=]\s*(?:["']\*["']|\[[^\]]{0,120}["']\*["']))""",
        "tf_hcl_princ": r"""(?i)\bidentifiers\s*=\s*\[[^\]]{0,120}["']\*["']""",
        "tf_s3_act": r"""(?i)["']s3:""",
        "tf_act_star": r"""(?i)(?:"Action"|'Action'|\bAction|\bactions)\s*[:=]\s*(?:["']\*["']|\[[^\]]{0,500}["']\*["'])""",
        "tf_res_star": r"""(?i)(?:"Resource"|'Resource'|\bResource|\bresources)\s*[:=]\s*(?:["']\*["']|\[[^\]]{0,500}["']\*["'])""",
        "tf_rds_unenc": r"(?i)\bstorage_encrypted\s*=\s*false\b",
        "tf_ebs_unenc": r"(?i)\bencrypted\s*=\s*false\b",
        "tf_rds_pub": r"(?i)\bpublicly_accessible\s*=\s*true\b",
    }.items()
}

_DK_SEC_SUBS = "PASSWORD PASSWD SECRET TOKEN API_KEY APIKEY ACCESS_KEY ACCESSKEY PRIVATE_KEY PRIVATEKEY AUTH_KEY CREDENTIAL SIGNING_KEY ENCRYPTION_KEY".split()
_DK_SAFE_SFX = "_PATH _FILE _DIR _URL _URI _ENABLED _REQUIRED _LENGTH _TIMEOUT _HEADER _NAME"
_K8S_WL = set("Pod Deployment StatefulSet DaemonSet Job CronJob ReplicaSet".split())
_K8S_SOCKS = (
    "/var/run/docker.sock /run/docker.sock /run/containerd/containerd.sock /var/run/crio/crio.sock"
)
_TF_PORTS = {22, 3389, 5432, 3306, 6379, 27017}
_TF_RDS = {"aws_db_instance", "aws_rds_cluster", "aws_rds_cluster_instance"}
_TF_EBS_HOSTS = {"aws_instance", "aws_launch_template", "aws_launch_configuration"}
_TF_IAM = "aws_iam_policy aws_iam_role_policy aws_iam_user_policy aws_iam_group_policy aws_iam_policy_document"


def _detect_file_kind(rel_posix: str, source: str) -> str | None:
    norm = rel_posix.replace("\\", "/").lstrip("/").lower()
    while norm.startswith("./"):
        norm = norm[2:]
    name = PurePosixPath(norm).name
    if not name:
        return None
    dk_p, dk_s = ("dockerfile.", "containerfile."), (".dockerfile", ".containerfile")
    if name in {"dockerfile", "containerfile"} or name.startswith(dk_p) or name.endswith(dk_s):
        return "dockerfile"
    is_yaml = name.endswith((".yml", ".yaml"))
    if is_yaml and (norm.startswith(".github/workflows/") or "/.github/workflows/" in norm):
        return "gha"
    if name.endswith((".tf", ".tofu")):
        return "terraform"
    if is_yaml and not name.startswith(("docker-compose", "compose.", "compose.y")):
        has_k8s = _RX["k8s_apiver"].search(source) and _RX["k8s_kind_any"].search(source)
        return "k8s" if has_k8s else None
    return None


def _strip_yaml_comment(line: str) -> str:
    quote, i, n = "", 0, len(line)
    while i < n:
        ch = line[i]
        if quote:
            esc = quote == '"' and ch == "\\"
            i, quote = (i + 2, quote) if esc else (i + 1, "" if ch == quote else quote)
        elif ch in "'\"":
            i, quote = i + 1, ch
        elif ch == "#":
            return line[:i].rstrip()
        else:
            i += 1
    return line.rstrip()


def _scan_gha(orig_lines: list[str], emit: _Emitter) -> None:
    has_pr = in_run = in_chk = False
    run_ind = chk_ind = -1
    pr_chk_ln = 0
    for ln, raw in enumerate(orig_lines, start=1):
        if not raw.strip():
            continue
        if in_run:
            if len(raw) - len(raw.lstrip(" ")) > run_ind:
                if _RX["gha_untrusted"].search(raw):
                    emit("v34-cicd-gha-run-expression-injection", ln)
                continue
            in_run = False
        clean = _strip_yaml_comment(raw)
        s = clean.strip()
        if not s:
            continue
        ind = len(clean) - len(clean.lstrip(" "))
        if in_chk and (ind < chk_ind or (s.startswith("- ") and ind <= chk_ind)):
            in_chk = False
        has_pr = has_pr or bool(_RX["gha_pr_target"].search(clean))
        if _RX["gha_write_all"].match(clean):
            emit("v34-cicd-gha-write-all-permissions", ln)
        if um := _RX["gha_uses"].match(clean):
            tgt = um.group(2)
            if tgt.startswith("actions/checkout@"):
                in_chk, chk_ind = True, ind
            if not tgt.startswith(("./", "docker://")) and "@" in tgt:
                ref = tgt.rsplit("@", 1)[1]
                if _RX["gha_mutable"].match(ref):
                    msg = f"GitHub Actions uses unpinned mutable action ref @{ref}"
                    emit("v34-cicd-gha-unpinned-action-ref", ln, msg)
        if in_chk and not pr_chk_ln and (rm := _RX["gha_ref"].match(clean)):
            pr_chk_ln = ln if _RX["gha_pr_head"].search(rm.group(1)) else 0
        if run_m := _RX["gha_run"].match(clean):
            rhs = run_m.group(2).strip()
            if _RX["gha_scalar"].match(rhs):
                in_run, run_ind = True, len(run_m.group(1))
            elif _RX["gha_untrusted"].search(rhs):
                emit("v34-cicd-gha-run-expression-injection", ln)
    if has_pr and pr_chk_ln:
        emit("v34-cicd-gha-pr-target-checkout", pr_chk_ln)


def _parse_env_arg_pairs(kw: str, rest: str) -> list[tuple[str, str]]:
    if "=" not in rest:
        ps = rest.split(None, 1)
        return [(ps[0], ps[1].strip("\"'"))] if kw == "ENV" and len(ps) == 2 else []
    pairs: list[tuple[str, str]] = []
    i, n = 0, len(rest)
    while i < n:
        while i < n and rest[i].isspace():
            i += 1
        if i >= n or rest[i] == "#":
            break
        ks = i
        while i < n and (rest[i].isalnum() or rest[i] == "_"):
            i += 1
        key = rest[ks:i]
        if not key or i >= n or rest[i] != "=":
            while i < n and not rest[i].isspace():
                i += 1
            continue
        i += 1
        q = rest[i] if i < n and rest[i] in "'\"" else ""
        vs = i = i + int(bool(q))
        while i < n and (rest[i] != q if q else not rest[i].isspace() and rest[i] != "#"):
            i += 2 if q == '"' and rest[i] == "\\" else 1
        if key.isidentifier():
            pairs.append((key, rest[vs:i]))
        i += int(bool(q))
    return pairs


def _scan_dockerfile(orig_lines: list[str], emit: _Emitter) -> None:
    instrs: list[tuple[int, str]] = []
    buf: list[str] = []
    start = 0
    for ln, raw in enumerate(orig_lines, start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        start = start if buf else ln
        buf.append(s[:-1].rstrip() if s.endswith("\\") else s)
        if not s.endswith("\\"):
            instrs.append((start, " ".join(buf)))
            buf = []
    if buf:
        instrs.append((start, " ".join(buf)))

    last_from = priv_ln = 0
    last_user: tuple[int, str] | None = None
    safe_lines: list[str] | None = None
    safe_sfx = tuple(_DK_SAFE_SFX.split())
    for ln, instr in instrs:
        if _RX["dk_from"].match(instr):
            last_from, last_user, priv_ln = ln, None, 0
            continue
        priv_ln = priv_ln or (ln if _RX["dk_priv"].search(instr) else 0)
        if run_m := _RX["dk_run"].match(instr):
            for pipe in _RX["dk_split"].split(run_m.group(1)):
                saw = False
                for st in pipe.split("|") if "|" in pipe else ():
                    if saw and _RX["dk_shell"].match(st):
                        emit("v34-cicd-docker-remote-pipe-shell", ln)
                        break
                    saw = saw or bool(_RX["dk_fetch"].search(st))
        if add_m := _RX["dk_add"].match(instr):
            toks = add_m.group(1).split()
            srcs = [t for t in toks if not t.startswith("--")]
            has_sum = any(t.lower().startswith("--checksum=") for t in toks)
            urls = [s for s in (srcs[:-1] or srcs) if s.lower().startswith(("http://", "https://"))]
            if not has_sum and urls:
                emit("v34-cicd-docker-add-remote-url", ln)
        if user_m := _RX["dk_user"].match(instr):
            last_user = (ln, user_m.group(1))
        if env_m := _RX["dk_env"].match(instr):
            kw = env_m.group(1).upper()
            secrets: list[tuple[str, str]] = []
            for k, v in _parse_env_arg_pairs(kw, env_m.group(2)):
                ku = k.upper()
                ok_k = any(t in ku for t in _DK_SEC_SUBS) and not ku.endswith(safe_sfx)
                if v and ok_k and not _RX["dk_placehold"].match(v):
                    secrets.append((k, v))
            if secrets:
                redacted = redact_secret_text(orig_lines[ln - 1])
                uniq = sorted({rv for _, rv in secrets}, key=len, reverse=True)
                if len(uniq) <= 8:
                    for rv in uniq:
                        redacted = redacted.replace(rv, "<redacted>")
                else:
                    redacted = re.sub(
                        "|".join(re.escape(rv) for rv in uniq), "<redacted>", redacted
                    )
                safe_lines = list(orig_lines) if safe_lines is None else safe_lines
                safe_lines[ln - 1] = redacted
                msg = f"Dockerfile embeds literal secret in {kw} {secrets[0][0]}"
                emit("v34-cicd-docker-secret-env-arg", ln, msg, lines=safe_lines)

    if last_user is not None and last_user[1].lower() in {"root", "0", "0:0"}:
        emit("v34-cicd-docker-privileged-root-user", last_user[0])
    elif last_user is None and last_from and priv_ln:
        emit("v34-cicd-docker-privileged-root-user", priv_ln)


def _scan_k8s_rbac(parsed: list[tuple[int, int, str]], emit: _Emitter) -> None:
    r_ind, i_ind, l_ind, hit = -1, -1, -1, False
    for ln, ind, s in parsed:
        if r_ind >= 0 and ind <= r_ind and not s.startswith("-"):
            r_ind, i_ind, l_ind, hit = -1, -1, -1, False
        if s == "rules:":
            r_ind, i_ind, l_ind, hit = ind, -1, -1, False
        elif r_ind >= 0:
            if s.startswith("-") and (i_ind < 0 or ind == i_ind):
                i_ind, hit, l_ind = ind, False, -1
            if l_ind >= 0 and (ind < l_ind or (ind == l_ind and not s.startswith("-"))):
                l_ind = -1
            wild = False
            if in_r := _RX["k8s_rbac_in"].match(s):
                wild = "*" in [t.strip().strip("\"'") for t in in_r.group(1).split(",")]
            elif _RX["k8s_rbac_key"].match(s):
                l_ind = ind
            elif l_ind >= 0 and (lm := _RX["k8s_item"].match(s)):
                wild = lm.group(1) == "*"
            if wild and not hit:
                hit = True
                emit("v34-cicd-k8s-rbac-wildcard-grant", ln)


def _scan_k8s_workload(kind: str, parsed: list[tuple[int, int, str]], emit: _Emitter) -> None:
    auto_ln = root_ln = 0
    ctrs_ind = ctr_ind = -1
    ctrs: list[list[int]] = []
    for ln, ind, s in parsed:
        auto_ln = auto_ln or (ln if _RX["k8s_auto"].search(s) else 0)
        root_ln = root_ln or (ln if _RX["k8s_root"].search(s) else 0)
        if ctrs_ind >= 0 and ind <= ctrs_ind and not (ind == ctrs_ind and s.startswith("-")):
            ctrs_ind = ctr_ind = -1
        if _RX["k8s_ctrs"].match(s):
            ctrs_ind, ctr_ind = ind, -1
        elif ctrs_ind >= 0:
            if s.startswith("-") and (ctr_ind < 0 or ind == ctr_ind):
                ctr_ind = ind
                ctrs.append([ln, 0, 0])
            if ctrs and re.search(r"\breadOnlyRootFilesystem\s*:\s*true\b", s, re.I):
                ctrs[-1][1] = 1
            if ctrs and (am := _RX["k8s_ape"].search(s)):
                if am.group(1).lower() == "false":
                    ctrs[-1][1] = 1
                elif not ctrs[-1][2]:
                    ctrs[-1][2] = ln
    ape_t = [c[2] for c in ctrs if c[2]]
    miss = [c[0] for c in ctrs if not c[1] and not c[2]] if kind in _K8S_WL else []
    issues = ["runAsUser: 0"] if root_ln else []
    if auto_ln:
        issues.append("automountServiceAccountToken: true")
    if ape_t:
        issues.append("allowPrivilegeEscalation: true")
    elif miss:
        issues.append("missing allowPrivilegeEscalation: false")
    hit = root_ln or auto_ln or (ape_t[0] if ape_t else (miss[0] if miss else 0))
    if issues and hit:
        msg = f"Kubernetes {kind} lacks workload privilege hardening ({', '.join(issues)})"
        sev = "high" if (root_ln or ape_t) else "medium"
        emit("v34-cicd-k8s-workload-privilege-hardening", hit, msg, sev)


def _scan_k8s_doc(doc_lines: list[tuple[int, str]], emit: _Emitter) -> None:
    parsed: list[tuple[int, int, str]] = []
    kind = ""
    for ln, raw in doc_lines:
        clean = "" if _RX["k8s_helm"].match(raw) else _strip_yaml_comment(raw)
        if s := clean.strip():
            ind = len(clean) - len(clean.lstrip(" "))
            if not kind and ind <= 2 and (km := _RX["k8s_kind"].match(s)):
                kind = km.group(1)
            parsed.append((ln, ind, s))

    hp_ind = -1
    for ln, ind, s in parsed:
        if _RX["k8s_priv"].search(s):
            emit("v34-cicd-k8s-privileged-container", ln)
        if ns_m := _RX["k8s_host_ns"].search(s):
            msg = f"Kubernetes pod shares host namespace ({ns_m.group(1)}: true)"
            emit("v34-cicd-k8s-host-namespace-share", ln, msg)
        if hp_ind >= 0 and ind <= hp_ind:
            hp_ind = -1
        hp_path = ""
        if hp_m := _RX["k8s_hp"].match(s):
            rhs = hp_m.group(1).strip()
            hp_ind = ind if not rhs else hp_ind
            pm = _RX["k8s_path"].search(rhs) if rhs else None
            hp_path = pm.group(1).strip() if pm else ""
        elif hp_ind >= 0 and (pm := _RX["k8s_path"].search(s)):
            hp_path = pm.group(1).strip()
        c = hp_path.rstrip("/")
        is_bad = (bool(hp_path) and not c and hp_path.startswith("/")) or (
            bool(c) and c in _K8S_SOCKS.split()
        )
        if is_bad or c in {"/etc", "/proc"} or c.startswith(("/etc/", "/proc/")):
            emit("v34-cicd-k8s-sensitive-hostpath", ln)
    if kind in {"ClusterRole", "Role"}:
        _scan_k8s_rbac(parsed, emit)
    if kind in _K8S_WL or kind == "ServiceAccount":
        _scan_k8s_workload(kind, parsed, emit)


def _blank_hcl_comments(text: str) -> str:
    buf, i, n, in_str = list(text), 0, len(text), False
    while i < n:
        ch, nxt = text[i], text[i + 1] if i + 1 < n else ""
        if in_str:
            i, in_str = (i + 2, True) if ch == "\\" else (i + 1, ch != '"')
        elif ch == '"':
            i, in_str = i + 1, True
        elif ch == "#" or (ch == "/" and nxt == "/"):
            end = n if (e := text.find("\n", i)) == -1 else e
            buf[i:end], i = [" "] * (end - i), end
        elif ch == "/" and nxt == "*":
            end = n if (e := text.find("*/", i + 2)) == -1 else e + 2
            buf[i:end], i = ["\n" if c == "\n" else " " for c in buf[i:end]], end
        else:
            i += 1
    return "".join(buf)


def _brace_delta(line: str) -> int:
    delta, i, n, in_str = 0, 0, len(line), False
    while i < n:
        ch = line[i]
        if in_str:
            i, in_str = (i + 2, True) if ch == "\\" else (i + 1, ch != '"')
        elif ch == '"':
            i, in_str = i + 1, True
        else:
            delta, i = delta + (1 if ch == "{" else (-1 if ch == "}" else 0)), i + 1
    return delta


def _collect_blocks(
    lines: list[tuple[int, str]], hdr_re: re.Pattern[str], allowed: set[str] | None = None
) -> list[tuple[str, list[tuple[int, str]]]]:
    blocks: list[tuple[str, list[tuple[int, str]]]] = []
    name, depth = "", 0
    cur: list[tuple[int, str]] = []
    for ln, line in lines:
        if not name:
            if not (m := hdr_re.match(line)) or (allowed and m.group(1).lower() not in allowed):
                continue
            name, depth, cur = m.group(1), _brace_delta(line), [(ln, line)]
        else:
            cur.append((ln, line))
            depth += _brace_delta(line)
        if depth <= 0:
            blocks.append((name, cur))
            name, cur = "", []
    if name and cur:
        blocks.append((name, cur))
    return blocks


def _extract_json_stmts(block_lines: list[tuple[int, str]]) -> list[tuple[int, str]]:
    ln_at, ln_pos, cursor = block_lines[0][0], 0, 0
    text = "\n".join(line for _, line in block_lines)
    stmts: list[tuple[int, str]] = []
    n = len(text)
    for key_m in _RX["tf_stmt"].finditer(text):
        if key_m.start() < cursor:
            continue
        i = key_m.end()
        while i < n and text[i] in " \t\r\n":
            i += 1
        if i >= n or text[i] not in "[{":
            cursor = i
            continue
        in_arr = text[i] == "["
        i, depth, start, in_str = i + int(in_arr), 0, -1, False
        while i < n:
            ch = text[i]
            if in_str:
                i, in_str = (i + 2, True) if ch == "\\" else (i + 1, ch != '"')
                continue
            if ch == '"':
                in_str = True
            elif ch == "{":
                start, depth = (i if depth == 0 else start), depth + 1
            elif ch == "}":
                depth -= 1
                if depth == 0 and start >= 0:
                    ln_at, ln_pos = ln_at + text.count("\n", ln_pos, start), start
                    stmts.append((ln_at, text[start : i + 1]))
                    start = -1
                    if not in_arr:
                        break
            elif ch == "]" and depth == 0 and in_arr:
                break
            i += 1
        cursor = i
    return stmts


def _ingress_open_line(lines: list[tuple[int, str]]) -> int:
    ports: list[int] = []
    open_ln, proto_all = 0, False
    for ln, line in lines:
        open_ln = open_ln or (ln if _RX["tf_cidr"].search(line) else 0)
        proto_all = proto_all or bool(_RX["tf_proto_all"].search(line))
        ports.extend(int(pm.group(1)) for pm in _RX["tf_port"].finditer(line))
    in_rng = len(ports) >= 2 and any(min(ports) <= p <= max(ports) for p in _TF_PORTS)
    ok = proto_all or (len(ports) == 1 and ports[0] in _TF_PORTS) or in_rng
    return open_ln if open_ln and ok else 0


def _scan_terraform(source: str, emit: _Emitter) -> None:
    def hit_ln(start: int, txt: str, rx: re.Pattern[str]) -> int:
        m = rx.search(txt)
        return start if m is None else start + txt.count("\n", 0, m.start())

    numbered = list(enumerate(_blank_hcl_comments(source).splitlines(), start=1))
    iam_types = set(_TF_IAM.split())
    for rtype, blines in _collect_blocks(numbered, _RX["tf_top"]):
        sg_blocks: list[list[tuple[int, str]]] = []
        if rtype == "aws_security_group":
            sg_blocks = [sub for _, sub in _collect_blocks(blines, _RX["tf_sub"], {"ingress"})]
        elif rtype == "aws_vpc_security_group_ingress_rule":
            sg_blocks = [blines]
        elif rtype == "aws_security_group_rule":
            sg_blocks = [blines] if _RX["tf_sg_in"].search("\n".join(x for _, x in blines)) else []
        for ing in sg_blocks:
            if hit := _ingress_open_line(ing):
                emit("v34-cicd-tf-sg-open-sensitive-port", hit)
        if rtype in {"aws_s3_bucket", "aws_s3_bucket_acl"}:
            for ln, line in blines:
                if _RX["tf_acl"].search(line):
                    emit("v34-cicd-tf-s3-public-exposure", ln)
        if rtype in {"aws_s3_bucket", "aws_s3_bucket_policy"}:
            for sln, stxt in _extract_json_stmts(blines):
                allow = not _RX["tf_deny"].search(stxt) and _RX["tf_allow"].search(stxt)
                if allow and _RX["tf_princ"].search(stxt):
                    emit("v34-cicd-tf-s3-public-exposure", hit_ln(sln, stxt, _RX["tf_princ"]))
        if rtype in _TF_RDS:
            for ln, line in blines:
                if _RX["tf_rds_unenc"].search(line):
                    emit("v34-cicd-tf-storage-unencrypted", ln)
                if _RX["tf_rds_pub"].search(line):
                    emit("v34-cicd-tf-rds-public-access", ln)
        ebs_blocks = [blines] if rtype == "aws_ebs_volume" else []
        if rtype in _TF_EBS_HOSTS:
            ebs_k = {"root_block_device", "ebs_block_device"}
            ebs_blocks = [sub for _, sub in _collect_blocks(blines, _RX["tf_sub"], ebs_k)]
        for ebs in ebs_blocks:
            for ln, line in ebs:
                if _RX["tf_ebs_unenc"].search(line):
                    emit("v34-cicd-tf-storage-unencrypted", ln)
        if rtype in iam_types:
            is_doc = rtype == "aws_iam_policy_document"
            subs = _collect_blocks(blines, _RX["tf_sub"], {"statement"}) if is_doc else []
            stmts = [(s[0][0], "\n".join(x for _, x in s)) for _, s in subs] if is_doc else []
            for sln, stxt in stmts if is_doc else _extract_json_stmts(blines):
                if _RX["tf_deny"].search(stxt):
                    continue
                if is_doc and _RX["tf_hcl_princ"].search(stxt) and _RX["tf_s3_act"].search(stxt):
                    emit("v34-cicd-tf-s3-public-exposure", hit_ln(sln, stxt, _RX["tf_hcl_princ"]))
                if _RX["tf_act_star"].search(stxt) and _RX["tf_res_star"].search(stxt):
                    emit("v34-cicd-tf-iam-wildcard-admin", hit_ln(sln, stxt, _RX["tf_act_star"]))


def scan_cloud_cicd_rules(rel_posix: str, source: str) -> list[dict[str, Any]]:
    """Run high-precision cloud, CI/CD, container, and IaC supply-chain rules on one file."""
    parts = PurePosixPath(rel_posix.replace("\\", "/")).parts if rel_posix else ()
    is_skip = not source or not parts or _is_test_path(rel_posix)
    if is_skip or any(p.lower() in {"fixture", "mock"} for p in parts[:-1]):
        return []
    if not (rtype := _detect_file_kind(rel_posix, source)):
        return []
    orig = source.splitlines()
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()

    def emit(
        rid: str, ln: int, title: str = "", sev: str = "", lines: list[str] | None = None
    ) -> None:
        cwe, d_sev, d_title, title_zh, rem = _RULES[rid].split("|", 4)
        cat, lang = _PREFIX_META[rid.split("-", 3)[2]].split("|", 1)
        t = title or d_title
        _emit(
            out,
            seen,
            rule_id=rid,
            title=t,
            title_zh=title_zh,
            description=f"{t}. {rem}",
            cwe_id=cwe,
            severity=sev or d_sev,
            category=cat,
            language=lang,
            confidence="high",
            file_path=rel_posix,
            line=ln,
            orig_lines=orig if lines is None else lines,
            remediation=rem,
        )

    if rtype == "gha":
        _scan_gha(orig, emit)
    elif rtype == "dockerfile":
        _scan_dockerfile(orig, emit)
    elif rtype == "k8s":
        doc: list[tuple[int, str]] = []
        for ln, line in [*enumerate(orig, start=1), (0, "---")]:
            if line.strip() != "---":
                doc.append((ln, line))
            elif doc:
                _scan_k8s_doc(doc, emit)
                doc = []
    elif rtype == "terraform":
        _scan_terraform(source, emit)
    return out


__all__ = ["scan_cloud_cicd_rules"]
