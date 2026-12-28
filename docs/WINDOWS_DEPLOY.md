# ShadowLens（DeepAudit）Windows 快速部署指南

> 面向体验者的一键本地部署说明：在 Windows 上用 Docker Desktop 把 ShadowLens 跑起来，浏览器打开 `http://localhost:3000` 即可。
>
> 预计耗时：**首次 20–40 分钟**（主要是构建镜像），后续启动 1 分钟内。
> 本文所有命令均在 **PowerShell** 中执行（需在仓库根目录下）。

---

## 0. 前置条件

| 项目 | 要求 |
| :--- | :--- |
| 系统 | Windows 10（2004+）/ Windows 11，64 位，已开启 BIOS 虚拟化 |
| 内存 | 建议 16 GB，最低 8 GB（会同时运行数据库、后端、前端、沙箱镜像） |
| 磁盘 | 建议预留 20–30 GB（构建镜像与 Docker 缓存占用较大） |
| 软件 | [Docker Desktop](https://www.docker.com/products/docker-desktop/)（使用 WSL 2 引擎） |
| 软件 | [Git for Windows](https://git-scm.com/download/win)（可选，推荐；没有 Git 可在 GitHub 下载 ZIP） |
| 模型 | 一个 LLM API Key（OpenRouter / DeepSeek / 硅基流动 / OpenAI 等），或本机安装 [Ollama](https://ollama.com/download/windows) |

安装 Docker Desktop 后：启动它，等任务栏鲸鱼图标变为**绿色**；确认状态栏显示的是 **Linux containers**（默认）。

---

## 1. 获取代码

```powershell
# 1）先关闭 Git 的自动换行转换（重要！脚本需要 LF 行尾，见文末常见问题）
git config --global core.autocrlf input

# 2）克隆公开仓库
git clone https://github.com/XavierJu007/DeepAudit.git ShadowLens
cd ShadowLens
```

> 建议放在纯英文、无空格的路径下（例如 `C:\dev\ShadowLens`）。若克隆慢，可先用代理或改用 GitHub ZIP 下载。
> 不想用 Git：在仓库页 `Code → Download ZIP` 解压后，在 PowerShell 中 `cd` 到解压出的目录即可（后续步骤相同）。

验证 Docker 可用：

```powershell
docker --version
docker compose version
```

---

## 2. 配置环境变量（必做）

```powershell
Copy-Item backend\env.example backend\.env
notepad backend\.env
```

在打开的记事本里填写以下 3 组配置（其余保持默认即可）：

**① 签名密钥（必填，缺失会拒绝启动）**

```powershell
# 在 PowerShell 里执行，复制输出的 64 位十六进制字符串
-join ((1..32) | ForEach-Object { '{0:x2}' -f (Get-Random -Maximum 256) })
```

粘贴到 `backend\.env`：

```ini
SECRET_KEY=把生成的64位字符串贴在这里
```

**② 首次启动的管理员账号（必填，用于第一次登录）**

```ini
BOOTSTRAP_ADMIN_EMAIL=you@example.com
BOOTSTRAP_ADMIN_PASSWORD=YourStrongPassw0rd!
```

> 密码要求 12–72 字节。首次启动成功并登录后，可以把这两项删掉（不影响已有账号）。

**③ 模型配置**（二选一：这里填，或启动后在网页里填）

```ini
LLM_PROVIDER=openrouter
LLM_MODEL=deepseek/deepseek-v4.1-flash-1017
LLM_API_KEY=你的APIKey
```

> 其他示例：`LLM_PROVIDER=deepseek` + `LLM_MODEL=deepseek-v4.1-flash`；`LLM_PROVIDER=openai` 等。完整列表见 `docs/LLM_PROVIDERS.md`。
> 用第三方中转站时再填 `LLM_BASE_URL=https://你的中转站/v1`（默认 `ALLOW_CUSTOM_MODEL_ENDPOINTS=true` 允许公网 HTTPS）。

保存并关闭记事本。

---

## 3. 一键启动

```powershell
docker compose up -d --build
```

说明：

- 首次会构建 `backend`、`frontend`、基础沙箱镜像，**10–30 分钟**属正常；
- `sandbox` 服务只负责构建镜像，构建完自动退出（`Exited (0)` 是正常现象）；
- 开发用的 `docker-compose.override.yml` 会顺带启动 Adminer（`http://localhost:8081`）。

查看进度：

```powershell
docker compose ps -a
docker compose logs -f backend
```

等到后端日志出现 `Application startup complete` 即启动完成（`Ctrl+C` 只退出日志，不会停止服务）。

---

## 4. 验证与首次使用

1. 打开浏览器访问 **http://localhost:3000**
2. 用第 2 步的 `BOOTSTRAP_ADMIN_EMAIL / PASSWORD` 登录
   （如果没配管理员，可点「注册」，默认 `PUBLIC_REGISTRATION_ENABLED=true` 允许自助注册）
3. 进入 **设置 → 模型与仓库配置**，确认/填写 模型供应商、模型名、API Key，点保存并测试
4. 回到首页新建项目（上传 ZIP 或填 Git 仓库地址）→ 启动 Agent 审计

接口健康检查（浏览器直接打开）：`http://localhost:8000/health` → `{"status":"ok"}`

---

## 5. 常用命令

```powershell
docker compose ps -a          # 查看全部容器状态
docker compose logs -f backend   # 跟踪后端日志
docker compose logs -f frontend  # 跟踪前端日志
docker compose down           # 停止并移除容器（数据库数据保留在 volume）
docker compose up -d          # 再次启动（无需重新构建）
docker compose down -v        # ⚠️ 停止并删除数据卷（清空数据库与上传文件）
```

升级到最新代码：

```powershell
git pull
docker compose up -d --build
```

---

## 6. Windows 常见问题

| 现象 | 原因与处理 |
| :--- | :--- |
| `dockerDesktopLinuxEngine` / `error during connect` | Docker Desktop 没启动或未完成初始化 → 启动并等鲸鱼图标变绿；检查是否处于 Linux containers 模式 |
| 后端报 `exec /app/docker-entrypoint.sh: no such file or directory` | 脚本被 Git 转成了 CRLF（Windows 常见）→ 执行 `git config core.autocrlf input`，删掉该文件后 `git checkout -- backend/docker-entrypoint.sh`，再 `docker compose up -d --build` |
| 端口被占用（3000 / 8000 / 5432 / 6379 / 8081） | `netstat -ano \| findstr :3000` 找到 PID，`tasklist /FI "PID eq <PID>"` 确认程序；停掉它或改 `docker-compose.yml` 的端口映射 |
| 构建卡住 / 拉依赖超时（uv、PyPI、npm、Docker Hub） | Docker Desktop → Settings → Resources → Proxies 填本机代理；或在 Settings → Docker Engine 里加 `registry-mirrors` |
| WSL 内存不足 / 容器被杀 | 在 `%UserProfile%\.wslconfig` 写入：`[wsl2]`、`memory=8GB`、`processors=4`、`swap=4GB`，保存后执行 `wsl --shutdown`，重启 Docker Desktop |
| 页面 502 / 接口 404 | 后端还没完成数据库迁移 → `docker compose logs backend` 等到 `Application startup complete` |
| 审计报「Docker 服务不可用」 | 确保 Docker Desktop 在运行；`docker-compose.yml` 已挂载 `/var/run/docker.sock`，Docker Desktop 会自动映射 |
| 想用本机 Ollama | 安装 Ollama 后：`LLM_PROVIDER=ollama`、`LLM_BASE_URL=http://host.docker.internal:11434/v1`（容器内不能用 `localhost`），或在网页「设置 → 模型与仓库配置」里填同样的 Base URL |
| `no configuration file provided: not found` | PowerShell 不在仓库根目录 → `cd` 回 `ShadowLens` 目录再执行 `docker compose` |

---

## 7. 可选：语言扩展沙箱

默认只构建轻量基础沙箱镜像（Python / JS / PHP 等常规扫描够用）。需要更深分析时：

```powershell
# 直接拉取预构建扩展镜像（推荐）
docker pull ghcr.io/lintsinghua/deepaudit-sandbox:jvm-go-latest
docker pull ghcr.io/lintsinghua/deepaudit-sandbox:native-latest
docker pull ghcr.io/lintsinghua/deepaudit-sandbox:deep-latest
```

| 扩展 | 适用 |
| :--- | :--- |
| `jvm-go` | Java / Kotlin / Go 项目 |
| `native` | C / C++ / Rust 项目 |
| `deep` | Joern CPG 污点分析（`deep_joern` 模式） |

> 也可自行构建（需要 Git Bash 或 WSL）：`bash docker/sandbox/build.sh jvm-go`。

---

## 8. 注意事项

- **不要直接暴露到公网**：默认部署面向本机/内网体验；如需对外提供，请自行加反向代理 + HTTPS 并关闭公开注册。
- **代码隐私**：使用云端 LLM 时，待审计代码片段会发送到你配置的模型服务商。涉密代码请改用本机 Ollama。
- **合法使用**：仅用于学习、研究及经授权的安全评估，详见仓库 `DISCLAIMER.md` 与 `LICENSE`（AGPL-3.0）。
