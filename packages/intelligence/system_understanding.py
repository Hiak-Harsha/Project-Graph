"""
System Understanding Engine (spec Milestone 3 §3)

Synthesizes product identity, archetype, intended purpose, and primary user workflows
directly from discovered evidence (AST, dependencies, routes, UI controls, files, README).
Provides explicit confidence scores and provenance.
"""
from __future__ import annotations

import re
from typing import Any, List, Tuple
from packages.project_graph.models import NodeType
from packages.project_graph.store import ProjectGraph


_ARCHETYPE_RULES: List[Tuple[str, float, List[str], str]] = [
    (
        "Career Platform & Resume Intelligence Engine",
        0.92,
        ["resume", "career", "candidate", "recruiter", "portfolio"],
        "Models candidate capabilities, evidence-backed resumes, and role-fit evaluation.",
    ),
    (
        "AI Production & Static Code Audit Platform",
        0.92,
        ["sarif", "audit", "ast", "finding", "evidence", "completeness", "invariant"],
        "Analyzes repositories for architectural debt, security risks, and release-gate readiness.",
    ),
    (
        "Cybersecurity, Forensics & Threat Detection Platform",
        0.91,
        ["intrusion", "forensic", "taint", "anomaly", "mitre", "cve", "threat", "security"],
        "Detects anomalous activity, traces forensic chains, and enforces security invariants.",
    ),
    (
        "Quantitative Finance & Backtesting Engine",
        0.91,
        ["backtest", "sharpe", "portfolio", "alpha", "quant", "ohlcv", "ticker"],
        "Evaluates market signals with walk-forward validation and risk-constrained allocation.",
    ),
    (
        "Geospatial & Satellite Intelligence Platform",
        0.90,
        ["sentinel", "geotiff", "rasterio", "pyproj", "geolocation", "ndvi", "gnss"],
        "Processes geospatial or radio-frequency telemetry for mapping and spatial analytics.",
    ),
    (
        "AI / ML Pipeline & Agent Runtime",
        0.89,
        ["pytorch", "torch", "transformers", "scikit", "xgboost", "lightgbm", "ollama", "langchain", "mediapipe", "llm", "agent", "embedding"],
        "Orchestrates machine learning models, inference pipelines, or autonomous AI agents.",
    ),
    (
        "E-Commerce & Digital Commerce Platform",
        0.90,
        ["cart", "product", "checkout", "order", "ecommerce", "shop", "razorpay", "stripe", "payment"],
        "Manages product catalogs, customer orders, inventory, and payment checkout flows.",
    ),
    (
        "Note-Taking & Document Management Application",
        0.90,
        ["note", "notes", "memo", "notebook"],
        "Organizes structured notes, documents, and personal knowledge workflows.",
    ),
    (
        "Developer CLI & System Automation Utility",
        0.88,
        ["typer", "argparse", "powershell", "cli", "hook", "keybinding", "touchpad", "terminal"],
        "Automates developer workflows, system configuration, or OS-level diagnostics from the terminal.",
    ),
    (
        "Mobile / Android Application",
        0.88,
        ["kotlin", "android", "gradle", "apk", "adb"],
        "Delivers native mobile functionality and device-level integrations on Android.",
    ),
]


class SystemUnderstandingEngine:
    def __init__(self, graph: ProjectGraph) -> None:
        self.graph = graph

    def synthesize(self, fingerprint: Any = None) -> dict:
        features = [n.name for n in self.graph.nodes_of_type(NodeType.FEATURE)]
        apis = [n.name for n in self.graph.nodes_of_type(NodeType.API_ENDPOINT)]
        db_models = [n.name for n in self.graph.nodes_of_type(NodeType.DATABASE_ENTITY)]
        services = [n.name for n in self.graph.nodes_of_type(NodeType.EXTERNAL_SERVICE)]
        requirements = [n.metadata.get("statement", n.name) for n in self.graph.nodes_of_type(NodeType.REQUIREMENT)]
        ui_nodes = self.graph.nodes_of_type(NodeType.UI_ELEMENT)
        packages = [p.name.lower() for p in self.graph.nodes_of_type(NodeType.PACKAGE)]
        files = [f.name.lower() for f in self.graph.nodes_of_type(NodeType.FILE)]
        tests = self.graph.nodes_of_type(NodeType.TEST)

        # Collect evidence terms across requirements, routes, models, packages, and filenames
        evidence_terms: list[str] = []
        for source_list in (requirements, apis, db_models, packages, files, features):
            for item in source_list:
                evidence_terms.extend(re.findall(r"\b[A-Za-z]{3,}\b", str(item).lower()))
        term_set = set(evidence_terms)

        # Determine Product Archetype using ranked evidence
        archetype = "General Software Application"
        intended_purpose = "Software system discovered from repository structure and dependencies."
        confidence = 0.70
        archetype_evidence: list[str] = []

        best_score = 0
        for label, base_conf, keywords, purpose in _ARCHETYPE_RULES:
            hits = [kw for kw in keywords if kw in term_set]
            if len(hits) > best_score:
                best_score = len(hits)
                archetype = label
                intended_purpose = purpose
                confidence = min(0.97, base_conf + 0.02 * max(0, len(hits) - 1))
                archetype_evidence = [f"Matched domain signals: {', '.join(hits[:5])}"]

        if best_score == 0:
            if apis and ui_nodes:
                archetype = "Full-Stack Web Application"
                intended_purpose = "Interactive web frontend backed by REST/API endpoints."
                confidence = 0.80
                archetype_evidence.append(f"Discovered {len(apis)} API endpoints and {len(ui_nodes)} UI elements")
            elif apis and not ui_nodes:
                archetype = "REST API Backend Service"
                intended_purpose = "Backend service exposing structured HTTP/REST API endpoints."
                confidence = 0.85
                archetype_evidence.append(f"Discovered {len(apis)} API endpoints without frontend UI")

        # Synthesize primary workflows dynamically from actionable UI buttons and API endpoints
        workflows: list[str] = []
        for ui in ui_nodes:
            label = ui.metadata.get("label", "").strip()
            if label:
                workflows.append(f"User Action: '{label}' in {ui.metadata.get('file', 'UI')}")

        for a in apis:
            if any(k in a.lower() for k in ["login", "auth", "token"]):
                if "User Authentication & Session Management" not in workflows:
                    workflows.insert(0, "User Authentication & Session Management")

        has_ci = any(".github/workflows" in f or "ci.yml" in f for f in files)
        has_docker = any("dockerfile" in f or "docker-compose" in f for f in files)
        has_license = any("license" in f for f in files)

        return {
            "product_archetype": archetype,
            "intended_purpose": intended_purpose,
            "archetype_confidence": round(confidence, 2),
            "archetype_provenance": "INFERRED",
            "archetype_evidence": archetype_evidence,
            "core_features": features,
            "explicit_requirements": requirements,
            "detected_services": services,
            "database_models": db_models,
            "total_endpoints": len(apis),
            "total_tests": len(tests),
            "engineering_signals": {
                "has_tests": len(tests) > 0,
                "has_ci": has_ci,
                "has_docker": has_docker,
                "has_license": has_license,
            },
            "primary_workflows": workflows[:6],
        }

    def analyze(self, fingerprint: Any = None) -> dict:
        return self.synthesize(fingerprint)
