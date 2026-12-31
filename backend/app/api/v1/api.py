from fastapi import APIRouter

from app.api.v1.endpoints import (
    agent_tasks,
    audit_logs,
    auth,
    automation,
    config,
    database,
    governance,
    members,
    nornelle_bridge,
    observability_lab,
    patch_verification,
    projects,
    prompts,
    research_workbench,
    rules,
    scan,
    ssh_keys,
    system_health,
    tasks,
    users,
    vuln_db,
)
from app.mcp import http_endpoint as mcp_http

api_router = APIRouter()
api_router.include_router(auth.router, prefix="/auth", tags=["auth"])
api_router.include_router(users.router, prefix="/users", tags=["users"])
api_router.include_router(projects.router, prefix="/projects", tags=["projects"])
api_router.include_router(members.router, prefix="/projects", tags=["members"])
api_router.include_router(
    patch_verification.router, prefix="/projects", tags=["patch-verification"]
)
api_router.include_router(governance.router, prefix="/projects", tags=["governance"])
api_router.include_router(automation.router, tags=["automation"])
api_router.include_router(tasks.router, prefix="/tasks", tags=["tasks"])
api_router.include_router(scan.router, prefix="/scan", tags=["scan"])
api_router.include_router(config.router, prefix="/config", tags=["config"])
api_router.include_router(database.router, prefix="/database", tags=["database"])
api_router.include_router(prompts.router, prefix="/prompts", tags=["prompts"])
api_router.include_router(rules.router, prefix="/rules", tags=["rules"])
api_router.include_router(vuln_db.router, prefix="/vuln-db", tags=["vuln-db"])
api_router.include_router(agent_tasks.router, prefix="/agent-tasks", tags=["agent-tasks"])
api_router.include_router(research_workbench.router, prefix="/agent-tasks", tags=["agent-tasks"])
api_router.include_router(observability_lab.router, tags=["observability-lab"])
api_router.include_router(ssh_keys.router, prefix="/ssh-keys", tags=["ssh-keys"])
api_router.include_router(audit_logs.router, prefix="/audit-logs", tags=["audit-logs"])
api_router.include_router(system_health.router, prefix="/system", tags=["system"])
api_router.include_router(nornelle_bridge.router, tags=["nornelle-bridge"])
api_router.include_router(mcp_http.router, prefix="/mcp", tags=["mcp"])
