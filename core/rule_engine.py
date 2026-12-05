"""Declarative YAML rule loader across the 13 TIR assessment workspaces."""
from pathlib import Path
from typing import Any, Dict, List
import yaml


RULES_ROOT = Path(__file__).resolve().parents[1] / "rules"


def load_workspace_rules(rules_dir: Path = RULES_ROOT) -> List[Dict[str, Any]]:
    """Load declarative rule definitions from rules/<tab>/rules.yaml."""
    loaded: List[Dict[str, Any]] = []
    if not rules_dir.is_dir():
        return loaded

    for yaml_path in sorted(rules_dir.glob("*/rules.yaml")):
        try:
            data = yaml.safe_load(yaml_path.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError):
            continue
        if not isinstance(data, dict):
            continue
        tab_index = data.get("tab_index")
        category = data.get("category", yaml_path.parent.name)
        for rule in data.get("rules", []) or []:
            if not isinstance(rule, dict) or not rule.get("id"):
                continue
            loaded.append({
                "id": rule["id"],
                "name": rule.get("name", rule["id"]),
                "category": category,
                "tab_index": tab_index,
                "execution_mode": rule.get("execution_mode", "Manual"),
                "severity": rule.get("severity", "Informational"),
                "description": rule.get("description", ""),
                "check_type": rule.get("check_type", ""),
                "source_yaml": str(yaml_path.relative_to(rules_dir.parent)).replace("\\", "/"),
            })
    return loaded
