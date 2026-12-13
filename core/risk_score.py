from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Any, Iterable

from core.graph_schema import GraphDocument, GraphNode
from core.path_schema import AttackPathResult, PathStatus
from core.risk_schema import RiskAssessment, severity_for_score
from core.schemas import Confidence, Finding, SchemaValidationError, Severity


SCORING_MODEL_VERSION = "1.0.0"
COMPONENT_WEIGHTS = {
    "exposure": 20,
    "likelihood": 20,
    "impact": 25,
    "asset_value": 20,
    "detection_gap": 10,
    "confidence": 5,
}
ASSUMPTION_PENALTY_WEIGHT = 15

_SEVERITY_VALUE = {
    Severity.CRITICAL: 100,
    Severity.HIGH: 80,
    Severity.MEDIUM: 60,
    Severity.LOW: 40,
    Severity.INFO: 20,
    Severity.UNKNOWN: 40,
}
_CONFIDENCE_VALUE = {
    Confidence.HIGH: 100,
    Confidence.MEDIUM: 75,
    Confidence.LOW: 50,
    Confidence.UNKNOWN: 25,
}
_DETECTION_CAUSE_VALUE = {
    "CLOUDTRAIL": 60,
    "GUARDDUTY": 40,
}


@dataclass(frozen=True)
class RiskScoringResult:
    graph_id: str
    scoring_model_version: str
    assessments: tuple[RiskAssessment, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "graph_id": self.graph_id,
            "scoring_model_version": self.scoring_model_version,
            "assessment_count": len(self.assessments),
            "assessments": [item.to_dict() for item in self.assessments],
        }

    def summary(self) -> dict[str, Any]:
        severities = Counter(item.severity.value for item in self.assessments)
        scores = [item.score for item in self.assessments]
        return {
            "schema_version": "1.0",
            "graph_id": self.graph_id,
            "scoring_model_version": self.scoring_model_version,
            "assessment_count": len(self.assessments),
            "by_severity": dict(sorted(severities.items())),
            "highest_score": max(scores, default=0),
            "lowest_score": min(scores, default=0),
            "average_score": (
                round(sum(scores) / len(scores), 2) if scores else 0
            ),
        }


class RiskScoringEngine:
    """Calculate deterministic, explainable path risk without AWS access."""

    def __init__(self, *, model_version: str = SCORING_MODEL_VERSION):
        if not isinstance(model_version, str) or not model_version.strip():
            raise SchemaValidationError(
                "RiskScoringEngine", ["model_version must be a non-empty string"]
            )
        self.model_version = model_version

    def score_paths(
        self,
        graph: GraphDocument,
        paths: Iterable[AttackPathResult],
        findings: Iterable[Finding | dict[str, Any]] = (),
    ) -> RiskScoringResult:
        if not isinstance(graph, GraphDocument):
            raise SchemaValidationError(
                "RiskScoringEngine", ["graph must be a GraphDocument"]
            )
        path_values = list(paths)
        if not all(isinstance(item, AttackPathResult) for item in path_values):
            raise SchemaValidationError(
                "RiskScoringEngine", ["paths must contain AttackPathResult objects"]
            )
        if len({item.id for item in path_values}) != len(path_values):
            raise SchemaValidationError(
                "RiskScoringEngine", ["paths must not contain duplicate IDs"]
            )
        typed_findings = [
            item if isinstance(item, Finding) else Finding.from_dict(item)
            for item in findings
        ]
        if len({item.id for item in typed_findings}) != len(typed_findings):
            raise SchemaValidationError(
                "RiskScoringEngine", ["findings must not contain duplicate finding IDs"]
            )
        finding_index = {item.id: item for item in typed_findings}
        assessments = [
            self.score_path(graph, path, finding_index=finding_index)
            for path in path_values
        ]
        assessments.sort(key=lambda item: (-item.score, item.path_id))
        return RiskScoringResult(
            graph_id=graph.graph_id,
            scoring_model_version=self.model_version,
            assessments=tuple(assessments),
        )

    def score_path(
        self,
        graph: GraphDocument,
        path: AttackPathResult,
        findings: Iterable[Finding | dict[str, Any]] = (),
        *,
        finding_index: dict[str, Finding] | None = None,
    ) -> RiskAssessment:
        if not isinstance(graph, GraphDocument):
            raise SchemaValidationError(
                "RiskScoringEngine", ["graph must be a GraphDocument"]
            )
        if not isinstance(path, AttackPathResult):
            raise SchemaValidationError(
                "RiskScoringEngine", ["path must be an AttackPathResult"]
            )
        nodes = {item.id: item for item in graph.nodes}
        edges = {item.id: item for item in graph.edges}
        missing_nodes = [item for item in path.path_node_ids if item not in nodes]
        missing_edges = [item for item in path.path_edge_ids if item not in edges]
        evidence_graph_id = path.evidence.get("graph_id") if isinstance(path.evidence, dict) else None
        errors = []
        if missing_nodes:
            errors.append("path references nodes outside graph: " + ", ".join(missing_nodes))
        if missing_edges:
            errors.append("path references edges outside graph: " + ", ".join(missing_edges))
        if evidence_graph_id and evidence_graph_id != graph.graph_id:
            errors.append("path evidence graph_id does not match graph")
        if not set(path.account_ids).issubset(set(graph.account_ids)):
            errors.append("path account_ids must be present in graph")
        if errors:
            raise SchemaValidationError("RiskScoringEngine", errors)

        if finding_index is None:
            typed_findings = [
                item if isinstance(item, Finding) else Finding.from_dict(item)
                for item in findings
            ]
            finding_index = {item.id: item for item in typed_findings}

        entry = nodes[path.entry_point]
        target = nodes[path.target]
        exposure = self._exposure(path, entry)
        likelihood = 85 if path.status == PathStatus.CONFIRMED else 55
        impact = _SEVERITY_VALUE[path.severity]
        asset_value = self._asset_value(path, target)
        detection_gap, detection_causes = self._detection_gap(path, finding_index)
        confidence = _CONFIDENCE_VALUE[path.confidence]

        assumptions = set(path.assumptions)
        missing_context = sorted(
            item for item in path.detection_context if item not in finding_index
        )
        if missing_context:
            assumptions.add(
                "Detection context details were unavailable for: " + ", ".join(missing_context)
            )
        assumption_penalty = min(100, len(assumptions) * 20)
        components = {
            "exposure": exposure,
            "likelihood": likelihood,
            "impact": impact,
            "asset_value": asset_value,
            "detection_gap": detection_gap,
            "confidence": confidence,
            "assumption_penalty": assumption_penalty,
        }
        positive = sum(
            components[name] * weight for name, weight in COMPONENT_WEIGHTS.items()
        )
        raw = positive - assumption_penalty * ASSUMPTION_PENALTY_WEIGHT
        score = max(0, min(100, (raw + 50) // 100 if raw > 0 else 0))
        severity = severity_for_score(score)
        causes_text = ", ".join(detection_causes) if detection_causes else "none"
        rationale = [
            f"Exposure={exposure}/100 from entry type {entry.node_type} and account boundary.",
            f"Likelihood={likelihood}/100 from path status {path.status.value}.",
            f"Impact={impact}/100 from path severity {path.severity.value}.",
            f"AssetValue={asset_value}/100 from target type/tags {target.node_type}.",
            f"DetectionGap={detection_gap}/100 from de-duplicated causes: {causes_text}.",
            f"Confidence={confidence}/100 from path confidence {path.confidence.value}.",
            f"AssumptionPenalty={assumption_penalty}/100 from {len(assumptions)} unique assumptions.",
            (
                "Weighted score="
                f"{score}/100 using model {self.model_version}; component weights="
                "exposure 20%, likelihood 20%, impact 25%, asset value 20%, "
                "detection gap 10%, confidence 5%, minus assumption penalty 15%."
            ),
        ]
        contributing = sorted(set(
            path.contributing_findings
            + [item for item in path.detection_context if item in finding_index]
        ))
        return RiskAssessment(
            path_id=path.id,
            scoring_model_version=self.model_version,
            score=score,
            severity=severity,
            components=components,
            rationale=rationale,
            contributing_finding_ids=contributing,
            assumptions=sorted(assumptions),
        )

    @staticmethod
    def _exposure(path: AttackPathResult, entry: GraphNode) -> int:
        if entry.node_type == "Internet":
            return 100
        if path.cross_account:
            return 85
        if entry.node_type == "EC2Instance":
            return 70
        return 50

    @staticmethod
    def _asset_value(path: AttackPathResult, target: GraphNode) -> int:
        sensitive = str(target.tags.get("Sensitive", "")).lower() == "true"
        critical = str(target.tags.get("Critical", "")).lower() == "true"
        declared = str(target.tags.get("AssetValue", "")).upper()
        if sensitive or critical or declared == "CRITICAL":
            return 100
        declared_values = {"HIGH": 80, "MEDIUM": 60, "LOW": 40, "INFO": 20}
        if declared in declared_values:
            return declared_values[declared]
        if target.node_type == "S3Bucket" and path.path_rule_id == "AP-002":
            return 70
        if target.node_type == "EC2Instance":
            return 60
        return 50

    @staticmethod
    def _detection_gap(
        path: AttackPathResult,
        finding_index: dict[str, Finding],
    ) -> tuple[int, list[str]]:
        causes: dict[str, int] = {}
        for finding_id in path.detection_context:
            finding = finding_index.get(finding_id)
            if finding is None:
                continue
            service = finding.service.upper()
            if service in _DETECTION_CAUSE_VALUE:
                key = service
                value = _DETECTION_CAUSE_VALUE[service]
            else:
                key = f"{finding.category.value}:{finding.attack_effect or finding.rule_id}"
                value = 30
            causes[key] = max(causes.get(key, 0), value)
        return min(100, sum(causes.values())), sorted(causes)


__all__ = [
    "ASSUMPTION_PENALTY_WEIGHT",
    "COMPONENT_WEIGHTS",
    "RiskScoringEngine",
    "RiskScoringResult",
    "SCORING_MODEL_VERSION",
]
