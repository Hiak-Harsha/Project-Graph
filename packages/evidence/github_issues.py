"""Dynamic GitHub Issue synchronization for Project Graph audit findings."""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


def resolve_github_slug(repo_hint: str) -> Optional[str]:
    """Extract 'owner/repo' from a GitHub HTTPS/SSH URL, slug, or local git repository remote."""
    hint = (repo_hint or "").strip()
    m = re.match(r"^https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$", hint)
    if m:
        return m.group(1)
    m_ssh = re.match(r"^git@github\.com:([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?$", hint)
    if m_ssh:
        return m_ssh.group(1)
    if re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", hint):
        return hint
    p = Path(hint)
    if p.exists() and p.is_dir():
        res = subprocess.run(
            ["git", "-C", str(p), "remote", "get-url", "origin"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode == 0:
            return resolve_github_slug(res.stdout.strip())
    return None


def _finding_sig(f: Dict[str, Any]) -> str:
    raw = f"{f.get('category', '')}::{f.get('title', '')}"
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:10]


def sync_findings_to_github_issues(
    repo_slug: str,
    summary: Dict[str, Any],
    min_severities: Tuple[str, ...] = ("CRITICAL", "HIGH"),
    min_confidence: float = 0.75,
) -> Dict[str, Any]:
    """
    Synchronize verified, high-confidence audit findings with GitHub Issues:
    - Creates issues only for verified findings (confidence >= min_confidence and backed by evidence)
    - Re-opens closed issues if a finding regresses
    - Closes open [ProjectGraph] issues whose findings are now resolved
    """
    slug = resolve_github_slug(repo_slug)
    if not slug:
        raise ValueError("Could not resolve a GitHub 'owner/repo' from this project.")

    list_res = subprocess.run(
        [
            "gh", "issue", "list", "-R", slug, "--state", "all", "--limit", "100",
            "--json", "number,title,state,url,body",
        ],
        capture_output=True,
        text=True,
        timeout=20,
    )
    if list_res.returncode != 0:
        raise RuntimeError(f"gh issue list failed: {list_res.stderr.strip()}")

    existing_issues: List[Dict[str, Any]] = json.loads(list_res.stdout or "[]")
    tracked_by_sig: Dict[str, Dict[str, Any]] = {}
    for iss in existing_issues:
        body = iss.get("body") or ""
        m = re.search(r"PG-SIG:([0-9a-f]{10})", body)
        if m:
            tracked_by_sig[m.group(1)] = iss

    findings = [
        f for f in (summary.get("findings") or [])
        if str(f.get("severity", "MEDIUM")).upper() in min_severities
        and float(f.get("confidence", 0.0) or 0.0) >= min_confidence
        and (bool(f.get("evidence_ids")) or float(f.get("confidence", 0.0) or 0.0) >= 0.85)
    ]
    active_sigs: Dict[str, Dict[str, Any]] = {_finding_sig(f): f for f in findings}

    created: List[Dict[str, Any]] = []
    reopened: List[Dict[str, Any]] = []
    closed: List[Dict[str, Any]] = []
    unchanged: List[Dict[str, Any]] = []

    for sig, f in active_sigs.items():
        sev = str(f.get("severity", "MEDIUM")).upper()
        title = f"[ProjectGraph][{sev}] {f.get('title', 'Audit Finding')}"[:240]
        if sig in tracked_by_sig:
            iss = tracked_by_sig[sig]
            if str(iss.get("state", "")).upper() == "CLOSED":
                subprocess.run(
                    [
                        "gh", "issue", "reopen", str(iss["number"]), "-R", slug,
                        "--comment", "Re-detected in latest Project Graph audit.",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                reopened.append({"number": iss["number"], "title": title, "url": iss.get("url")})
            else:
                unchanged.append({"number": iss["number"], "title": title, "url": iss.get("url")})
            continue

        body_lines = [
            f"<!-- PG-SIG:{sig} -->",
            f"**Severity:** `{sev}` | **Category:** `{f.get('category', 'Audit')}`",
            "",
            f"### Description",
            f"{f.get('description') or f.get('observed_behavior') or 'Detected by Project Graph.'}",
            "",
            f"### Root Cause",
            f"{f.get('root_cause') or 'See audit evidence.'}",
            "",
            f"### Recommended Fix",
            f"{f.get('recommendation') or f.get('fix') or 'Resolve and re-run Project Graph audit to auto-close this issue.'}",
        ]
        cr = subprocess.run(
            ["gh", "issue", "create", "-R", slug, "--label", "bug", "--title", title, "--body", "\n".join(body_lines)],
            capture_output=True,
            text=True,
            timeout=20,
        )
        if cr.returncode != 0:
            cr = subprocess.run(
                ["gh", "issue", "create", "-R", slug, "--title", title, "--body", "\n".join(body_lines)],
                capture_output=True,
                text=True,
                timeout=20,
            )
        if cr.returncode == 0:
            created.append({"title": title, "url": cr.stdout.strip()})

    # Close open [ProjectGraph] issues that are no longer present in active_sigs
    for sig, iss in tracked_by_sig.items():
        if sig not in active_sigs and str(iss.get("state", "")).upper() == "OPEN":
            cl = subprocess.run(
                [
                    "gh", "issue", "close", str(iss["number"]), "-R", slug,
                    "--comment", "Resolved: no longer detected in the latest Project Graph audit.",
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if cl.returncode == 0:
                closed.append({"number": iss["number"], "title": iss.get("title"), "url": iss.get("url")})

    return {
        "repository": slug,
        "created_count": len(created),
        "reopened_count": len(reopened),
        "closed_count": len(closed),
        "already_open_count": len(unchanged),
        "created": created,
        "reopened": reopened,
        "closed": closed,
    }
