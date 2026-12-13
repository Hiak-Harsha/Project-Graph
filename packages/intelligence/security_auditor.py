"""Static Security & Code-Hygiene Auditor for Project Graph."""
from __future__ import annotations

import re
from pathlib import Path
from typing import List, Tuple

from packages.evidence import EvidenceStore, EvidenceType
from packages.project_graph.models import Finding, FindingCategory, NodeType, Severity
from packages.project_graph.store import ProjectGraph

_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".next", "dist", "build", ".pytest_cache"}
_SCAN_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx"}

_SECRET_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("Hardcoded OpenAI / Anthropic / Stripe Key", re.compile(r"""['"](?:sk-[A-Za-z0-9]{20,}|sk_live_[A-Za-z0-9]{16,})['"]""")),
    ("Hardcoded Google / Gemini API Key", re.compile(r"""['"]AIza[0-9A-Za-z_-]{30,}['"]""")),
    ("Hardcoded GitHub Token", re.compile(r"""['"](?:ghp_|github_pat_)[0-9A-Za-z_]{20,}['"]""")),
    ("Hardcoded AWS Access Key", re.compile(r"""['"]AKIA[0-9A-Z]{16}['"]""")),
]

_DANGEROUS_PATTERNS: List[Tuple[str, Severity, FindingCategory, re.Pattern[str], str]] = [
    (
        "Command Injection Risk: subprocess with shell=True",
        Severity.HIGH,
        FindingCategory.SECURITY,
        re.compile(r"\bsubprocess\.(?:run|Popen|call|check_output)\([^)]*shell\s*=\s*True"),
        "Pass an argument list with shell=False instead of shell=True.",
    ),
    (
        "Unsafe Dynamic Code Execution (eval/exec)",
        Severity.MEDIUM,
        FindingCategory.SECURITY,
        re.compile(r"(?<![.\w])(?:eval|exec)\s*\("),
        "Replace eval()/exec() with ast.literal_eval() or explicit structured parsing.",
    ),
    (
        "SQL Injection Risk: Formatted SQL Query String",
        Severity.HIGH,
        FindingCategory.SECURITY,
        re.compile(r"""(?:execute|raw)\(\s*f['"][^'"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^'"]*\{"""),
        "Use parameterized SQL queries instead of f-string interpolation.",
    ),
]


class SecurityAuditor:
    """Scans repository source files for secrets, injection risks, and oversized modules."""

    def __init__(self, repo_path: Path, graph: ProjectGraph, evidence_store: EvidenceStore) -> None:
        self.repo_path = repo_path
        self.graph = graph
        self.evidence_store = evidence_store

    def audit(self) -> List[Finding]:
        findings: List[Finding] = []
        if not self.repo_path.exists():
            return findings

        finding_idx = len(self.graph.findings) + 1
        file_nodes = self.graph.nodes_of_type(NodeType.FILE)
        fallback_target = file_nodes[0].id if file_nodes else "repo-root"
        scanned = 0

        for path in self.repo_path.rglob("*"):
            if scanned >= 250:
                break
            if any(part in _SKIP_DIRS for part in path.parts):
                continue
            if not path.is_file() or path.suffix.lower() not in _SCAN_EXTS:
                continue
            if "test" in path.name.lower():
                continue

            scanned += 1
            rel = str(path.relative_to(self.repo_path)).replace("\\", "/")
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue

            lines = text.splitlines()

            # 1. Hardcoded secret scan
            for label, pat in _SECRET_PATTERNS:
                for line_no, line in enumerate(lines, start=1):
                    if pat.search(line):
                        ev = self.evidence_store.add(
                            evidence_type=EvidenceType.STATIC_ANALYSIS,
                            target_id=fallback_target,
                            summary=f"{label} detected in {rel}:{line_no}",
                            source_location=f"{rel}:{line_no}",
                            payload={"file": rel, "line": line_no, "pattern": label},
                        )
                        f = Finding(
                            id=f"FINDING-{finding_idx:04d}",
                            title=f"{label} in {rel}",
                            category=FindingCategory.SECURITY,
                            severity=Severity.CRITICAL,
                            status="CONFIRMED",
                            confidence=0.95,
                            affected_feature="Credential & Secret Hygiene",
                            affected_nodes=[fallback_target],
                            description=f"Potential hardcoded credential matched at {rel}:{line_no}.",
                            observed_behavior="Sensitive token/key literal appears directly in source code.",
                            expected_behavior="Load all secrets from environment variables or a secret manager.",
                            evidence_ids=[ev.id],
                            root_cause="Credential literal committed inside source file.",
                            recommendation="Revoke/rotate the exposed key and move it to .env (excluded via .gitignore).",
                            reproduction_steps=[f"1. Open {rel} at line {line_no}."],
                        )
                        self.graph.add_finding(f)
                        findings.append(f)
                        finding_idx += 1
                        break

            # 2. Dangerous sink scan (at most 1 per pattern per file to avoid noise)
            for title, sev, cat, pat, rec in _DANGEROUS_PATTERNS:
                for line_no, line in enumerate(lines, start=1):
                    if pat.search(line):
                        ev = self.evidence_store.add(
                            evidence_type=EvidenceType.STATIC_ANALYSIS,
                            target_id=fallback_target,
                            summary=f"{title} at {rel}:{line_no}",
                            source_location=f"{rel}:{line_no}",
                            payload={"file": rel, "line": line_no},
                        )
                        f = Finding(
                            id=f"FINDING-{finding_idx:04d}",
                            title=f"{title} ({rel}:{line_no})",
                            category=cat,
                            severity=sev,
                            status="CONFIRMED",
                            confidence=0.87,
                            affected_feature="Runtime Security",
                            affected_nodes=[fallback_target],
                            description=f"Potentially unsafe pattern detected at {rel}:{line_no}.",
                            observed_behavior=f"Code uses risky sink at {rel}:{line_no}.",
                            expected_behavior=rec,
                            evidence_ids=[ev.id],
                            root_cause="Unvalidated or unsafe execution sink.",
                            recommendation=rec,
                            reproduction_steps=[f"1. Inspect {rel} around line {line_no}."],
                        )
                        self.graph.add_finding(f)
                        findings.append(f)
                        finding_idx += 1
                        break

            # 3. God-module complexity check (> 900 lines)
            if len(lines) > 900:
                ev = self.evidence_store.add(
                    evidence_type=EvidenceType.STATIC_ANALYSIS,
                    target_id=fallback_target,
                    summary=f"Oversized module {rel} ({len(lines)} lines)",
                    source_location=f"{rel}:1",
                    payload={"file": rel, "lines": len(lines)},
                )
                f = Finding(
                    id=f"FINDING-{finding_idx:04d}",
                    title=f"Maintainability Risk: Oversized Module {rel} ({len(lines)} lines)",
                    category=FindingCategory.ARCHITECTURE,
                    severity=Severity.LOW,
                    status="CONFIRMED",
                    confidence=0.90,
                    affected_feature="Code Modularity",
                    affected_nodes=[fallback_target],
                    description=f"{rel} is {len(lines)} lines long, indicating mixed responsibilities.",
                    observed_behavior="Large monolithic file increases cognitive load and merge conflicts.",
                    expected_behavior="Split cohesive domains into focused sub-modules (< 400 lines).",
                    evidence_ids=[ev.id],
                    root_cause="Accumulated logic in a single module without decomposition.",
                    recommendation="Extract service/helper modules and keep route/UI files thin.",
                    reproduction_steps=[f"1. Inspect line count of {rel} ({len(lines)} lines)."],
                )
                self.graph.add_finding(f)
                findings.append(f)
                finding_idx += 1

        return findings
