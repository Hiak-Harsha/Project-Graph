"""
Canonical FastAPI Server for AI Production Engineering Auditor.
Provides:
- Multi-project intake & content-addressed revision management
- Isolated audit run execution & SQLite/JSON persistence
- Project Graph explorer & Evidence Vault inspection APIs
- Interactive Web Dashboard static serving
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, HTTPException, UploadFile, File, Form
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from packages.evidence import (
    compare_audits,
    export_markdown,
    export_sarif,
    list_github_user_repos,
    resolve_github_slug,
    resolve_or_clone_repo,
    sync_findings_to_github_issues,
)
from packages.intake import ProjectRegistry, SourceType
from packages.orchestration import AgentRegistry
from workers.audit_orchestrator import run_full_audit

app = FastAPI(
    title="Project Graph Production Auditor API",
    description="Autonomous, evidence-backed production engineering auditor for any software repository",
    version="2.5.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

PROJECT_REGISTRY = ProjectRegistry()
AGENT_REGISTRY = AgentRegistry()
WEB_DIR = ROOT_DIR / "apps" / "web"

FORBIDDEN_SYSTEM_PATHS = {
    "/", "/etc", "/proc", "/sys", "/dev", "/root", "/var", "/usr", "/bin", "/sbin", "/home", "/users",
    "c:\\", "c:\\windows", "c:\\program files", "c:\\program files (x86)", "c:\\users",
    "c:/", "c:/windows", "c:/program files", "c:/program files (x86)", "c:/users",
}


def validate_safe_repo_path(raw_path: str) -> tuple[bool, Optional[Path], str]:
    if not raw_path:
        default_p = ROOT_DIR / "tests" / "fixtures" / "sample_career_app"
        return True, default_p, ""

    clean_raw = str(raw_path).strip().lower().replace("/", "\\")
    clean_posix = str(raw_path).strip().lower().replace("\\", "/")

    if clean_posix in ("/", "/etc", "/proc", "/sys", "/dev", "/root", "/var", "/usr", "/bin", "/sbin", "/home", "/users") or \
       clean_posix.startswith(("/etc/", "/proc/", "/sys/", "/dev/", "/root/")) or \
       clean_raw in ("c:\\", "c:", "c:\\windows", "c:\\users", "c:\\users\\", "c:\\program files") or \
       clean_raw.startswith(("c:\\windows\\", "c:\\program files\\")):
        return False, None, "Access to root or system directory is blocked for security."

    try:
        resolved = Path(raw_path).resolve()
    except Exception as e:
        return False, None, f"Invalid path syntax: {e}"

    if str(resolved).lower().rstrip("/\\") in FORBIDDEN_SYSTEM_PATHS or resolved == resolved.parent:
        return False, None, "Access to root or system directory is blocked for security."

    if not resolved.exists() or not resolved.is_dir():
        return False, None, f"Repository directory does not exist or is not a folder: {resolved}"

    return True, resolved, ""


# Pydantic Request Models
class CreateProjectRequest(BaseModel):
    name: str
    source_type: str = "LOCAL_DIRECTORY"
    source_location: str
    is_benchmark: bool = False


class RunDirectAuditRequest(BaseModel):
    repo_path: Optional[str] = None


@app.on_event("startup")
def startup_init():
    # Register default benchmarks if present
    career_fixture = ROOT_DIR / "tests" / "fixtures" / "sample_career_app"
    if career_fixture.exists():
        p1 = PROJECT_REGISTRY.register_project(
            name="Career Platform Benchmark",
            source_type=SourceType.LOCAL_DIRECTORY,
            source_location=career_fixture,
            is_benchmark=True,
        )
        PROJECT_REGISTRY.run_audit_for_project(p1.project_id)

    acme_fixture = ROOT_DIR / "benchmarks" / "acme_notes"
    if acme_fixture.exists():
        p2 = PROJECT_REGISTRY.register_project(
            name="Acme Notes CRUD Benchmark",
            source_type=SourceType.LOCAL_DIRECTORY,
            source_location=acme_fixture,
            is_benchmark=True,
        )
        PROJECT_REGISTRY.run_audit_for_project(p2.project_id)


# Project Intake Endpoints
@app.get("/api/projects")
def list_projects():
    return {
        "projects": [p.to_dict() for p in PROJECT_REGISTRY.projects.values()],
        "audit_runs": [a.to_dict() for a in PROJECT_REGISTRY.audit_runs.values()],
    }


def _maybe_auto_sync_issues(source_hint: str, summary: Dict[str, Any]) -> None:
    """Automatically notify/close GitHub issues when auditing a GitHub-backed repository."""
    slug = resolve_github_slug(source_hint)
    if not slug:
        return
    try:
        summary["github_issue_sync"] = sync_findings_to_github_issues(slug, summary)
    except Exception as exc:
        summary["github_issue_sync"] = {"repository": slug, "error": str(exc)}


@app.post("/api/projects")
def create_project(req: CreateProjectRequest):
    raw_loc = (req.source_location or "").strip()
    src_type = req.source_type
    if raw_loc.startswith("https://github.com/"):
        cloned, resolved_path, clone_err = resolve_or_clone_repo(raw_loc)
        if not cloned or not resolved_path:
            raise HTTPException(status_code=400, detail=clone_err)
        src_type = SourceType.GIT_REPOSITORY
    else:
        is_valid, resolved_path, err = validate_safe_repo_path(raw_loc)
        if not is_valid or not resolved_path:
            raise HTTPException(status_code=400, detail=err)

    project = PROJECT_REGISTRY.register_project(
        name=req.name,
        source_type=src_type,
        source_location=resolved_path,
        is_benchmark=req.is_benchmark,
    )
    # Auto-run initial audit
    audit_record = PROJECT_REGISTRY.run_audit_for_project(project.project_id)
    if src_type == SourceType.GIT_REPOSITORY or raw_loc.startswith("https://github.com/"):
        _maybe_auto_sync_issues(raw_loc if raw_loc.startswith("https://github.com/") else str(resolved_path), audit_record.summary)
    return {
        "project": project.to_dict(),
        "audit": audit_record.to_dict(),
    }


@app.post("/api/projects/{project_id}/audits")
def trigger_project_audit(project_id: str):
    if project_id not in PROJECT_REGISTRY.projects:
        raise HTTPException(status_code=404, detail=f"Project '{project_id}' not found.")

    prj = PROJECT_REGISTRY.projects[project_id]
    record = PROJECT_REGISTRY.run_audit_for_project(project_id)
    if prj.source_type == SourceType.GIT_REPOSITORY:
        _maybe_auto_sync_issues(str(prj.source_location), record.summary)
    return record.to_dict()


@app.get("/api/projects/{project_id}/audits/{audit_id}")
def get_project_audit(project_id: str, audit_id: str):
    if audit_id not in PROJECT_REGISTRY.audit_runs:
        raise HTTPException(status_code=404, detail=f"Audit '{audit_id}' not found.")
    record = PROJECT_REGISTRY.audit_runs[audit_id]
    return record.to_dict()


@app.get("/api/projects/{project_id}/audits/{audit_id}/graph")
def get_project_audit_graph(project_id: str, audit_id: str):
    if audit_id not in PROJECT_REGISTRY.audit_graphs:
        raise HTTPException(status_code=404, detail=f"Audit graph '{audit_id}' not found.")
    graph = PROJECT_REGISTRY.audit_graphs[audit_id]
    return graph.to_dict()


@app.get("/api/projects/{project_id}/audits/{audit_id}/evidence")
def get_project_audit_evidence(project_id: str, audit_id: str):
    if audit_id not in PROJECT_REGISTRY.audit_evidence_stores:
        raise HTTPException(status_code=404, detail=f"Audit evidence store '{audit_id}' not found.")
    store = PROJECT_REGISTRY.audit_evidence_stores[audit_id]
    return store.to_dict()


# Direct Compatibility Endpoints
@app.post("/api/audits/run")
def run_direct_audit(req: RunDirectAuditRequest):
    raw_repo = (req.repo_path or "").strip()
    if raw_repo.startswith("https://github.com/"):
        cloned, target_path, clone_err = resolve_or_clone_repo(raw_repo)
        if not cloned or not target_path:
            raise HTTPException(status_code=400, detail=clone_err)
        src_type = SourceType.GIT_REPOSITORY
    else:
        is_valid, target_path, err = validate_safe_repo_path(raw_repo)
        if not is_valid or not target_path:
            raise HTTPException(status_code=400, detail=err)
        src_type = SourceType.LOCAL_DIRECTORY

    project_name = target_path.name.replace("_", " ").title()
    project = PROJECT_REGISTRY.register_project(
        name=project_name,
        source_type=src_type,
        source_location=target_path,
        is_benchmark=False,
    )
    record = PROJECT_REGISTRY.run_audit_for_project(project.project_id)
    if src_type == SourceType.GIT_REPOSITORY or raw_repo.startswith("https://github.com/"):
        _maybe_auto_sync_issues(raw_repo if raw_repo.startswith("https://github.com/") else str(target_path), record.summary)
    return record.summary


@app.get("/api/audits/export/sarif")
def export_latest_sarif():
    if not PROJECT_REGISTRY.audit_runs:
        raise HTTPException(status_code=404, detail="No audit runs available.")
    latest_id = list(PROJECT_REGISTRY.audit_runs.keys())[-1]
    return JSONResponse(
        content=export_sarif(PROJECT_REGISTRY.audit_runs[latest_id].summary),
        headers={"Content-Disposition": 'attachment; filename="project-graph-audit.sarif"'},
    )


@app.get("/api/audits/export/markdown")
def export_latest_markdown():
    if not PROJECT_REGISTRY.audit_runs:
        raise HTTPException(status_code=404, detail="No audit runs available.")
    latest_id = list(PROJECT_REGISTRY.audit_runs.keys())[-1]
    md = export_markdown(PROJECT_REGISTRY.audit_runs[latest_id].summary)
    return PlainTextResponse(
        content=md,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="project-graph-audit.md"'},
    )


@app.get("/api/audits/compare")
def compare_audit_runs(base: str, target: str):
    if base not in PROJECT_REGISTRY.audit_runs or target not in PROJECT_REGISTRY.audit_runs:
        raise HTTPException(status_code=404, detail="Specified base or target audit_id not found.")
    return compare_audits(
        PROJECT_REGISTRY.audit_runs[base].summary,
        PROJECT_REGISTRY.audit_runs[target].summary,
    )


@app.get("/api/audits/latest")
def get_latest_audit():
    if not PROJECT_REGISTRY.audit_runs:
        raise HTTPException(status_code=404, detail="No audit runs available.")
    latest_id = list(PROJECT_REGISTRY.audit_runs.keys())[-1]
    return PROJECT_REGISTRY.audit_runs[latest_id].summary


@app.get("/api/graph")
def get_latest_graph():
    if not PROJECT_REGISTRY.audit_graphs:
        raise HTTPException(status_code=404, detail="No graph available.")
    latest_id = list(PROJECT_REGISTRY.audit_graphs.keys())[-1]
    return PROJECT_REGISTRY.audit_graphs[latest_id].to_dict()


@app.get("/api/evidence")
def get_latest_evidence():
    if not PROJECT_REGISTRY.audit_evidence_stores:
        raise HTTPException(status_code=404, detail="No evidence store available.")
    latest_id = list(PROJECT_REGISTRY.audit_evidence_stores.keys())[-1]
    return PROJECT_REGISTRY.audit_evidence_stores[latest_id].to_dict()


@app.get("/api/github/repos")
def get_github_repos(username: str):
    ok, repos, err = list_github_user_repos(username)
    if not ok:
        raise HTTPException(status_code=400, detail=err)
    return {"username": username, "repos": repos}


class AuditAllGitHubRequest(BaseModel):
    username: str
    auto_sync_issues: bool = True
    limit: int = 30


@app.post("/api/github/audit-all")
def audit_all_github_repos(req: AuditAllGitHubRequest):
    """Clone/update, audit, and dynamically sync GitHub Issues across all repos for a GitHub user."""
    ok, repos, err = list_github_user_repos(req.username.strip())
    if not ok:
        raise HTTPException(status_code=400, detail=err)

    target_repos = repos[: max(1, min(req.limit, 50))]
    results = []
    totals = {"created": 0, "reopened": 0, "closed": 0, "already_open": 0}

    for repo in target_repos:
        html_url = repo.get("html_url") or f"https://github.com/{repo['full_name']}"
        cloned, resolved_path, clone_err = resolve_or_clone_repo(html_url)
        if not cloned or not resolved_path:
            results.append({"repo": repo.get("full_name", repo.get("name")), "status": "clone_failed", "error": clone_err})
            continue

        project = PROJECT_REGISTRY.register_project(
            name=repo.get("name", resolved_path.name),
            source_type=SourceType.GIT_REPOSITORY,
            source_location=resolved_path,
            is_benchmark=False,
        )
        record = PROJECT_REGISTRY.run_audit_for_project(project.project_id)
        summary = record.summary
        issue_sync: Dict[str, Any] = {}
        if req.auto_sync_issues:
            try:
                issue_sync = sync_findings_to_github_issues(repo.get("full_name") or html_url, summary)
                totals["created"] += int(issue_sync.get("created_count", 0))
                totals["reopened"] += int(issue_sync.get("reopened_count", 0))
                totals["closed"] += int(issue_sync.get("closed_count", 0))
                totals["already_open"] += int(issue_sync.get("already_open_count", 0))
            except Exception as exc:
                issue_sync = {"error": str(exc)}

        findings = summary.get("findings") or []
        upgrade_priorities = [
            f"[{f.get('severity', 'MEDIUM')}] {f.get('title', 'Upgrade')}"
            for f in findings[:3]
        ]
        results.append({
            "repo": repo.get("full_name", repo.get("name")),
            "project_id": project.project_id,
            "audit_id": record.audit_id,
            "status": "audited",
            "score": (summary.get("verdict") or {}).get("overall_score"),
            "verdict": summary.get("verdict"),
            "findings_count": len(findings),
            "upgrade_priorities": upgrade_priorities,
            "issue_sync": issue_sync,
        })

    return {
        "username": req.username.strip(),
        "total_repos_found": len(repos),
        "audited_count": sum(1 for r in results if r["status"] == "audited"),
        "issues_totals": totals,
        "results": results,
    }


class SyncIssuesRequest(BaseModel):
    repo_slug: Optional[str] = None


@app.post("/api/audits/sync-issues")
def sync_audit_issues(req: Optional[SyncIssuesRequest] = None):
    if not PROJECT_REGISTRY.audit_runs:
        raise HTTPException(status_code=404, detail="No audit runs available.")
    latest_id = list(PROJECT_REGISTRY.audit_runs.keys())[-1]
    record = PROJECT_REGISTRY.audit_runs[latest_id]
    slug_hint = (req.repo_slug if req else None) or ""
    if not slug_hint and record.project_id in PROJECT_REGISTRY.projects:
        prj = PROJECT_REGISTRY.projects[record.project_id]
        slug_hint = str(getattr(prj, "source_location", "") or prj.name)
    try:
        return sync_findings_to_github_issues(slug_hint, record.summary)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@app.get("/api/audits/learning")
def get_learning_stats():
    from packages.intelligence import LearningStore
    return LearningStore().get_stats()


class AuditFeedbackRequest(BaseModel):
    rule_key: str
    verdict: str  # "useful" or "false_positive"


@app.post("/api/audits/feedback")
def submit_audit_feedback(req: AuditFeedbackRequest):
    from packages.intelligence import LearningStore
    return LearningStore().record_feedback(req.rule_key, req.verdict)


@app.get("/api/agents")
def get_agents():
    return {
        "agents": [a.to_dict() for a in AGENT_REGISTRY.all()],
        "proposals": [p.to_dict() for p in AGENT_REGISTRY.get_proposals()],
    }


# Static Web Serving
if WEB_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")

    @app.get("/")
    def serve_index():
        return FileResponse(str(WEB_DIR / "index.html"))

    @app.get("/{full_path:path}")
    def serve_static(full_path: str):
        target = WEB_DIR / full_path
        if target.exists() and target.is_file():
            return FileResponse(str(target))
        return FileResponse(str(WEB_DIR / "index.html"))
