from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from core.graph_schema import GraphDocument
from core.path_engine import PathEngine
from core.path_schema import AttackPathResult, PathTemplate, load_path_templates
from core.schemas import Finding, SchemaValidationError


DEFAULT_PATH_CATALOG = Path(__file__).resolve().parents[1] / "rules" / "attack_path_rules.json"
DETECTION_CATEGORIES = {"LOGGING_MONITORING", "THREAT_DETECTION"}


@dataclass(frozen=True)
class PathAnalysisResult:
    graph_id: str
    templates: tuple[PathTemplate, ...]
    paths: tuple[AttackPathResult, ...]
    detection_finding_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "graph_id": self.graph_id,
            "template_ids": [item.id for item in self.templates],
            "path_count": len(self.paths),
            "paths": [item.to_dict() for item in self.paths],
        }

    def summary(self) -> dict[str, Any]:
        by_rule = Counter(item.path_rule_id for item in self.paths)
        by_status = Counter(item.status.value for item in self.paths)
        by_severity = Counter(item.severity.value for item in self.paths)
        return {
            "schema_version": "1.0",
            "graph_id": self.graph_id,
            "template_count": len(self.templates),
            "evaluated_rule_ids": [item.path_rule_id for item in self.templates],
            "path_count": len(self.paths),
            "by_rule_id": {
                item.path_rule_id: by_rule.get(item.path_rule_id, 0)
                for item in self.templates
            },
            "by_status": dict(sorted(by_status.items())),
            "by_severity": dict(sorted(by_severity.items())),
            "cross_account_count": sum(item.cross_account for item in self.paths),
            "paths_with_detection_context": sum(
                bool(item.detection_context) for item in self.paths
            ),
            "detection_context_link_count": sum(
                len(item.detection_context) for item in self.paths
            ),
            "detection_finding_count_considered": self.detection_finding_count,
        }


class PathAnalysisPipeline:
    """Run the official path catalog and attach detection metadata after traversal."""

    def __init__(
        self,
        *,
        templates: Iterable[PathTemplate] | None = None,
        catalog_path: str | Path = DEFAULT_PATH_CATALOG,
        engine: PathEngine | None = None,
    ):
        loaded = list(templates) if templates is not None else load_path_templates(catalog_path)
        if not loaded or not all(isinstance(item, PathTemplate) for item in loaded):
            raise SchemaValidationError(
                "PathAnalysisPipeline", ["templates must contain PathTemplate objects"]
            )
        rule_ids = [item.path_rule_id for item in loaded]
        if len(rule_ids) != len(set(rule_ids)):
            raise SchemaValidationError(
                "PathAnalysisPipeline", ["path_rule_id values must be unique"]
            )
        self.templates = tuple(sorted(loaded, key=lambda item: item.path_rule_id))
        self.engine = engine or PathEngine()

    def analyze(
        self,
        graph: GraphDocument,
        findings: Iterable[Finding | dict[str, Any]] = (),
    ) -> PathAnalysisResult:
        if not isinstance(graph, GraphDocument):
            raise SchemaValidationError(
                "PathAnalysisPipeline", ["graph must be a GraphDocument"]
            )
        typed_findings = [
            item if isinstance(item, Finding) else Finding.from_dict(item)
            for item in findings
        ]
        detection_findings = sorted(
            (item for item in typed_findings if self._is_detection_gap(item)),
            key=lambda item: item.id,
        )
        unique_paths: dict[str, AttackPathResult] = {}
        for template in self.templates:
            for path in self.engine.find_paths(graph, template):
                unique_paths.setdefault(path.id, path)
        paths = [
            self._attach_detection_context(graph, path, detection_findings)
            for path in sorted(
                unique_paths.values(), key=lambda item: (item.path_rule_id, item.id)
            )
        ]
        return PathAnalysisResult(
            graph_id=graph.graph_id,
            templates=self.templates,
            paths=tuple(paths),
            detection_finding_count=len(detection_findings),
        )

    @staticmethod
    def _is_detection_gap(finding: Finding) -> bool:
        return (
            finding.category.value in DETECTION_CATEGORIES
            or "detection_gap" in finding.tags
        )

    @classmethod
    def _attach_detection_context(
        cls,
        graph: GraphDocument,
        path: AttackPathResult,
        findings: list[Finding],
    ) -> AttackPathResult:
        if not findings:
            return path
        nodes = {item.id: item for item in graph.nodes}
        scope = {
            (nodes[node_id].account_id, nodes[node_id].region)
            for node_id in path.path_node_ids
            if nodes[node_id].account_id
        }
        matched = [item for item in findings if cls._scope_matches(item, scope)]
        if not matched:
            return path
        payload = path.to_dict()
        payload["detection_context"] = [item.id for item in matched]
        evidence = dict(payload["evidence"])
        evidence["detection_context"] = {
            item.id: {
                "rule_id": item.rule_id,
                "service": item.service,
                "category": item.category.value,
                "account_id": item.account_id,
                "region": item.region,
                "scope_match": (
                    "ACCOUNT" if item.category.value == "LOGGING_MONITORING" else "ACCOUNT_REGION"
                ),
            }
            for item in matched
        }
        payload["evidence"] = evidence
        return AttackPathResult.from_dict(payload)

    @staticmethod
    def _scope_matches(finding: Finding, path_scope: set[tuple[str | None, str]]) -> bool:
        accounts = {account for account, _ in path_scope if account}
        if not finding.account_id or finding.account_id not in accounts:
            return False
        if finding.category.value == "LOGGING_MONITORING":
            return True
        if not finding.region:
            return True
        return (finding.account_id, finding.region) in path_scope


__all__ = [
    "DEFAULT_PATH_CATALOG",
    "PathAnalysisPipeline",
    "PathAnalysisResult",
]
