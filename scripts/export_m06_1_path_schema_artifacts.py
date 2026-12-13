from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.path_schema import AttackPathResult, PathTemplate, load_path_templates


CATALOG = PROJECT_ROOT / "rules" / "attack_path_rules.json"
NOW = "2026-09-06T06:00:00Z"


def save_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def sample_path() -> AttackPathResult:
    return AttackPathResult(
        path_rule_id="AP-005",
        path_rule_version="1.0.0",
        name="Cross-account AssumeRole to sensitive S3",
        severity="CRITICAL",
        status="CONFIRMED",
        account_ids=["111111111111", "222222222222"],
        cross_account=True,
        entry_point="graph-node-source-principal",
        target="graph-node-sensitive-bucket",
        path_node_ids=[
            "graph-node-source-principal",
            "graph-node-target-role",
            "graph-node-sensitive-bucket",
        ],
        path_edge_ids=["graph-edge-cross-account-assume", "graph-edge-s3-read"],
        contributing_findings=[],
        detection_context=["finding-cloudtrail-disabled"],
        explanation=[
            "The source principal can assume the target role after identity and trust checks.",
            "The target role can read the sensitive S3 bucket.",
        ],
        confidence="HIGH",
        assumptions=[],
        evidence={"graph_id": "graph-m05-cross-account-fixture"},
        generated_at=NOW,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Export M06.1 path schema artifacts")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    templates = load_path_templates(CATALOG)
    restored_templates = [PathTemplate.from_dict(item.to_dict()) for item in templates]
    path = sample_path()
    restored_path = AttackPathResult.from_dict(path.to_dict())

    save_json(args.output / "path_templates.json", {
        "schema_version": "1.0",
        "templates": [item.to_dict() for item in templates],
    })
    save_json(args.output / "path_schema_examples.json", {
        "schema_version": "1.0",
        "attack_path": path.to_dict(),
    })
    save_json(args.output / "validation_summary.json", {
        "schema_version": "1.0",
        "template_count": len(templates),
        "path_rule_ids": [item.path_rule_id for item in templates],
        "template_round_trip": [restored.to_dict() == original.to_dict() for original, restored in zip(templates, restored_templates)],
        "attack_path_round_trip": restored_path.to_dict() == path.to_dict(),
        "stable_path_id_ignores_generated_at": AttackPathResult(
            **{**path.to_dict(), "generated_at": "2026-09-06T07:00:00Z"}
        ).id == path.id,
        "annotation_transition_count": sum(
            edge_class.value == "ANNOTATION"
            for item in templates
            for step in item.transitions
            for edge_class in step.edge_classes
        ),
        "real_aws_api_calls": 0,
        "bfs_executions": 0,
    })


if __name__ == "__main__":
    main()
