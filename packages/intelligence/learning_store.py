"""Continuous Feedback & Confidence Learning Store for Project Graph."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

DEFAULT_STORE_PATH = Path(__file__).resolve().parents[2] / ".project-graph" / "learning_weights.json"


class LearningStore:
    """Persists finding feedback and adjusts rule confidence via bounded gradient updates."""

    def __init__(self, store_path: Path = DEFAULT_STORE_PATH) -> None:
        self.store_path = store_path

    def _load(self) -> Dict[str, Any]:
        if self.store_path.exists():
            try:
                return json.loads(self.store_path.read_text(encoding="utf-8"))
            except Exception:
                pass
        return {"rule_weights": {}, "feedback_count": 0, "useful_count": 0, "dismissed_count": 0}

    def _save(self, data: Dict[str, Any]) -> None:
        self.store_path.parent.mkdir(parents=True, exist_ok=True)
        self.store_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def record_feedback(self, rule_key: str, verdict: str) -> Dict[str, Any]:
        """Update weight for a finding rule ('useful' or 'false_positive')."""
        data = self._load()
        weights = data.setdefault("rule_weights", {})
        current = float(weights.get(rule_key, 1.0))

        v = verdict.strip().lower()
        if v in ("useful", "confirmed", "up"):
            updated = min(1.35, round(current + 0.05, 4))
            data["useful_count"] = int(data.get("useful_count", 0)) + 1
        else:
            updated = max(0.25, round(current - 0.12, 4))
            data["dismissed_count"] = int(data.get("dismissed_count", 0)) + 1

        weights[rule_key] = updated
        data["feedback_count"] = int(data.get("feedback_count", 0)) + 1
        self._save(data)
        return {"rule_key": rule_key, "weight": updated, "stats": self.get_stats()}

    def apply_learned_weights(self, findings: List[Any]) -> List[Any]:
        """Adjust finding confidence using learned weights and filter suppressed low-signal rules."""
        data = self._load()
        weights = data.get("rule_weights", {})
        if not weights:
            return findings

        kept: List[Any] = []
        for f in findings:
            title = getattr(f, "title", None) or (f.get("title") if isinstance(f, dict) else "")
            cat = getattr(f, "category", None) or (f.get("category") if isinstance(f, dict) else "")
            key = f"{cat}::{title.split('(')[0].strip()}"
            w = float(weights.get(key, 1.0))
            if w <= 0.30:
                continue
            if hasattr(f, "confidence"):
                f.confidence = min(0.99, round(float(f.confidence) * w, 2))
            kept.append(f)
        return kept

    def get_stats(self) -> Dict[str, Any]:
        data = self._load()
        total = int(data.get("feedback_count", 0))
        useful = int(data.get("useful_count", 0))
        return {
            "feedback_count": total,
            "useful_count": useful,
            "dismissed_count": int(data.get("dismissed_count", 0)),
            "precision_rate": round(useful / total, 3) if total > 0 else 1.0,
            "tracked_rules": len(data.get("rule_weights", {})),
        }
