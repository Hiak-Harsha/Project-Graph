"""Export and diff utilities for Project Graph audit summaries (SARIF 2.1.0, Markdown, and Audit Delta)."""
from __future__ import annotations

import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_GITHUB_URL_RE = re.compile(r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?/?$")

_SEVERITY_TO_SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}


def resolve_or_clone_repo(raw_location: str) -> Tuple[bool, Optional[Path], str]:
    """Resolve a local path or shallow-clone a public GitHub HTTPS URL into a temporary directory."""
    loc = (raw_location or "").strip()
    if loc.startswith("https://github.com/"):
        if not _GITHUB_URL_RE.match(loc):
            return False, None, "Only valid public https://github.com/<owner>/<repo> URLs are supported."
        tmp_dir = Path(tempfile.mkdtemp(prefix="pg_clone_"))
        clone_url = loc if loc.endswith(".git") else loc.rstrip("/") + ".git"
        res = subprocess.run(
            ["git", "clone", "--depth", "1", clone_url, str(tmp_dir / "repo")],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if res.returncode != 0:
            return False, None, f"Failed to clone GitHub repository: {res.stderr.strip()}"
        return True, tmp_dir / "repo", ""
    return False, None, ""


def export_sarif(summary: Dict[str, Any]) -> Dict[str, Any]:
    """Convert a Project Graph audit summary into SARIF 2.1.0 JSON format."""
    findings: List[Dict[str, Any]] = summary.get("findings") or []
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for idx, f in enumerate(findings, start=1):
        sev = str(f.get("severity", "MEDIUM")).upper()
        cat = str(f.get("category", "Audit"))
        rule_id = f.get("id") or f"PG-{cat.upper().replace(' ', '_')}-{idx}"
        title = f.get("title") or "Production Audit Finding"
        impact = f.get("impact") or ""
        fix = f.get("fix") or ""
        file_path = f.get("file") or f.get("location") or "."
        line_num = int(f.get("line") or 1)

        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": title,
                "shortDescription": {"text": title},
                "fullDescription": {"text": impact or title},
                "help": {"text": fix or "Review finding in Project Graph dashboard."},
                "properties": {"category": cat, "severity": sev},
            }

        results.append(
            {
                "ruleId": rule_id,
                "level": _SEVERITY_TO_SARIF_LEVEL.get(sev, "warning"),
                "message": {"text": f"[{sev}] {title}: {impact}".strip()},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(file_path).replace("\\", "/")},
                            "region": {"startLine": max(1, line_num)},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Antigravity Project Graph",
                        "version": "2.5.0",
                        "informationUri": "https://github.com/Hiak-Harsha/Project-Graph",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def export_markdown(summary: Dict[str, Any]) -> str:
    """Render a PR-ready Markdown Executive Audit Report from an audit summary."""
    verdict = summary.get("verdict") or {}
    overall = verdict.get("overall_score", summary.get("overall_score", "N/A"))
    badge = verdict.get("badge", verdict.get("status", "UNKNOWN"))
    archetype = summary.get("archetype", summary.get("project_name", "Target Repository"))
    findings: List[Dict[str, Any]] = summary.get("findings") or []
    domain_scores: Dict[str, Any] = verdict.get("domain_scores") or summary.get("domain_scores") or {}

    lines = [
        f"# Project Graph — Executive Audit Report",
        "",
        f"- **Target:** `{archetype}`",
        f"- **Verdict:** **{badge}**",
        f"- **Overall Readiness Score:** **{overall} / 10.0**",
        f"- **Total Findings:** {len(findings)}",
        "",
    ]

    if domain_scores:
        lines.extend(["## Domain Scores", "", "| Domain | Score |", "|---|---:|"])
        for dom, sc in domain_scores.items():
            lines.append(f"| {dom} | {sc} |")
        lines.append("")

    if findings:
        lines.extend(["## Findings", "", "| Severity | Category | Title | Recommended Fix |", "|---|---|---|---|"])
        for f in findings:
            sev = str(f.get("severity", "MEDIUM")).upper()
            cat = str(f.get("category", "General")).replace("|", "\\|")
            title = str(f.get("title", "")).replace("|", "\\|")
            fix = str(f.get("fix", "")).replace("|", "\\|")
            lines.append(f"| `{sev}` | {cat} | {title} | {fix} |")
        lines.append("")

    return "\n".join(lines)


def compare_audits(base_summary: Dict[str, Any], target_summary: Dict[str, Any]) -> Dict[str, Any]:
    """Compute score delta and finding diff between two audit summaries."""
    base_score = float((base_summary.get("verdict") or {}).get("overall_score", base_summary.get("overall_score", 0.0)))
    target_score = float((target_summary.get("verdict") or {}).get("overall_score", target_summary.get("overall_score", 0.0)))

    def _sig(f: Dict[str, Any]) -> str:
        return f"{f.get('severity', '')}::{f.get('category', '')}::{f.get('title', '')}"

    base_map = {_sig(f): f for f in (base_summary.get("findings") or [])}
    target_map = {_sig(f): f for f in (target_summary.get("findings") or [])}

    resolved = [base_map[k] for k in base_map.keys() - target_map.keys()]
    new_findings = [target_map[k] for k in target_map.keys() - base_map.keys()]
    persisting = [target_map[k] for k in base_map.keys() & target_map.keys()]

    return {
        "base_score": base_score,
        "target_score": target_score,
        "score_delta": round(target_score - base_score, 2),
        "resolved_count": len(resolved),
        "new_count": len(new_findings),
        "persisting_count": len(persisting),
        "resolved_findings": resolved,
        "new_findings": new_findings,
    }


_GH_REPOS_CACHE: Dict[str, Tuple[float, List[Dict[str, Any]]]] = {}


def list_github_user_repos(username: str) -> Tuple[bool, List[Dict[str, Any]], str]:
    """Fetch public GitHub repositories for a given username via GitHub REST API (cached 120s)."""
    import json
    import os
    import shutil
    import time
    import urllib.request

    clean = (username or "").strip()
    if not re.match(r"^[A-Za-z0-9-]+$", clean):
        return False, [], "Invalid GitHub username."

    now = time.time()
    cached = _GH_REPOS_CACHE.get(clean.lower())
    if cached and (now - cached[0]) < 120.0:
        return True, cached[1], ""

    token = os.getenv("GITHUB_TOKEN") or os.getenv("GH_TOKEN") or ""
    if not token:
        gh_bin = shutil.which("gh") or r"C:\Program Files\GitHub CLI\gh.exe"
        if Path(gh_bin).exists():
            try:
                tok_res = subprocess.run([gh_bin, "auth", "token"], capture_output=True, text=True, timeout=3)
                if tok_res.returncode == 0:
                    token = tok_res.stdout.strip()
            except Exception:
                pass

    headers = {"User-Agent": "Project-Graph-Auditor", "Accept": "application/vnd.github.v3+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    url = f"https://api.github.com/users/{clean}/repos?type=owner&sort=updated&per_page=30"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = json.loads(resp.read().decode("utf-8"))
        repos = [
            {
                "name": r.get("name", ""),
                "full_name": r.get("full_name", ""),
                "html_url": r.get("html_url", ""),
                "description": r.get("description") or "",
                "language": r.get("language") or "Multi",
            }
            for r in raw
            if not r.get("fork")
        ]
        _GH_REPOS_CACHE[clean.lower()] = (now, repos)
        return True, repos, ""
    except Exception as exc:
        if cached:
            return True, cached[1], ""
        return False, [], f"GitHub lookup failed: {exc}"
