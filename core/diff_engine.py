from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any, Iterable

from core.diff_schema import (
    ChangedEntity,
    Comparison,
    ComparisonType,
    EntityDiff,
    GraphDiff,
    PathDiff,
    SnapshotDiff,
)
from core.graph_schema import GraphDocument
from core.inventory import InventorySnapshot
from core.path_pipeline import PathAnalysisResult
from core.risk_score import RiskScoringResult
from core.schemas import Finding, SchemaValidationError
from core.what_if_engine import WhatIfResult


DIFF_MODEL_VERSION = "1.0.0"
_VOLATILE_FIELDS = {
    "observed_at",
    "generated_at",
    "assessed_at",
    "created_at",
    "requested_at",
    "source_snapshot_ids",
    "graph_id",
}


@dataclass(frozen=True)
class DiffAnalysisResult:
    comparison: Comparison
    graph_diff: GraphDiff
    path_diff: PathDiff
    snapshot_diff: SnapshotDiff | None = None

    def summary(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "diff_model_version": DIFF_MODEL_VERSION,
            "comparison_type": self.comparison.comparison_type.value,
            "comparison_id": self.comparison.id,
            "base_graph_id": self.comparison.base_graph_id,
            "target_graph_id": self.comparison.target_graph_id,
            "resources": _counts(self.snapshot_diff.resources) if self.snapshot_diff else None,
            "findings": _counts(self.snapshot_diff.findings) if self.snapshot_diff else None,
            "nodes": _counts(self.graph_diff.nodes),
            "edges": _counts(self.graph_diff.edges),
            "paths": _counts(self.path_diff.paths),
            "risk_before": self.comparison.risk_before,
            "risk_after": self.comparison.risk_after,
            "risk_delta": self.comparison.risk_delta,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "diff_model_version": DIFF_MODEL_VERSION,
            "comparison": self.comparison.to_dict(),
            "snapshot_diff": self.snapshot_diff.to_dict() if self.snapshot_diff else None,
            "graph_diff": self.graph_diff.to_dict(),
            "path_diff": self.path_diff.to_dict(),
            "summary": self.summary(),
        }


def _counts(value: EntityDiff) -> dict[str, int]:
    return {
        "added": len(value.added_ids),
        "removed": len(value.removed_ids),
        "changed": len(value.changed),
        "remaining": len(value.remaining_ids),
    }


class DiffEngine:
    """Compare observed or simulated analysis artifacts without AWS access."""

    def entity_diff(
        self,
        base: Iterable[Any],
        target: Iterable[Any],
        *,
        label: str = "entities",
    ) -> EntityDiff:
        base_index = self._index(base, f"base {label}")
        target_index = self._index(target, f"target {label}")
        base_ids = set(base_index)
        target_ids = set(target_index)
        remaining = sorted(base_ids & target_ids)
        changed = []
        for entity_id in remaining:
            before = self._semantic_payload(base_index[entity_id])
            after = self._semantic_payload(target_index[entity_id])
            changed_fields = sorted(
                key for key in set(before) | set(after)
                if before.get(key) != after.get(key)
            )
            if changed_fields:
                changed.append(ChangedEntity(
                    entity_id=entity_id,
                    changed_fields=changed_fields,
                    before=before,
                    after=after,
                ))
        return EntityDiff(
            added_ids=sorted(target_ids - base_ids),
            removed_ids=sorted(base_ids - target_ids),
            changed=changed,
            remaining_ids=remaining,
        )

    def snapshot_diff(
        self,
        base: InventorySnapshot,
        target: InventorySnapshot,
        base_findings: Iterable[Finding | dict[str, Any]],
        target_findings: Iterable[Finding | dict[str, Any]],
    ) -> SnapshotDiff:
        if not isinstance(base, InventorySnapshot) or not isinstance(target, InventorySnapshot):
            raise SchemaValidationError(
                "DiffEngine", ["base and target snapshots must be InventorySnapshot objects"]
            )
        base_typed = self._findings(base_findings, "base findings")
        target_typed = self._findings(target_findings, "target findings")
        return SnapshotDiff(
            base_snapshot_ids=[base.context.session_id],
            target_snapshot_ids=[target.context.session_id],
            resources=self.entity_diff(base.resources, target.resources, label="resources"),
            findings=self.entity_diff(base_typed, target_typed, label="findings"),
        )

    def graph_diff(self, base: GraphDocument, target: GraphDocument) -> GraphDiff:
        if not isinstance(base, GraphDocument) or not isinstance(target, GraphDocument):
            raise SchemaValidationError(
                "DiffEngine", ["base and target graphs must be GraphDocument objects"]
            )
        return GraphDiff(
            base_graph_id=base.graph_id,
            target_graph_id=target.graph_id,
            nodes=self.entity_diff(base.nodes, target.nodes, label="graph nodes"),
            edges=self.entity_diff(base.edges, target.edges, label="graph edges"),
        )

    def path_diff(
        self,
        base: PathAnalysisResult,
        target: PathAnalysisResult,
    ) -> PathDiff:
        if not isinstance(base, PathAnalysisResult) or not isinstance(target, PathAnalysisResult):
            raise SchemaValidationError(
                "DiffEngine", ["base and target paths must be PathAnalysisResult objects"]
            )
        return PathDiff(
            base_graph_id=base.graph_id,
            target_graph_id=target.graph_id,
            paths=self.entity_diff(base.paths, target.paths, label="attack paths"),
        )

    def compare_simulated(
        self,
        base_graph: GraphDocument,
        simulation: WhatIfResult,
    ) -> DiffAnalysisResult:
        if not isinstance(base_graph, GraphDocument) or not isinstance(simulation, WhatIfResult):
            raise SchemaValidationError(
                "DiffEngine", ["compare_simulated requires GraphDocument and WhatIfResult"]
            )
        if simulation.base_graph_id != base_graph.graph_id:
            raise SchemaValidationError(
                "DiffEngine", ["simulation base_graph_id does not match base graph"]
            )
        graph_diff = self.graph_diff(base_graph, simulation.simulated_graph)
        path_diff = self.path_diff(simulation.base_paths, simulation.simulated_paths)
        comparison = Comparison(
            comparison_type=ComparisonType.SIMULATED,
            base_graph_id=base_graph.graph_id,
            target_graph_id=simulation.simulated_graph.graph_id,
            graph_diff=graph_diff,
            path_diff=path_diff,
            risk_before=simulation.risk_before,
            risk_after=simulation.risk_after,
            risk_delta=simulation.risk_after - simulation.risk_before,
            assumptions=list(simulation.assumptions),
        )
        return DiffAnalysisResult(comparison, graph_diff, path_diff)

    def compare_observed(
        self,
        *,
        base_snapshot: InventorySnapshot,
        target_snapshot: InventorySnapshot,
        base_findings: Iterable[Finding | dict[str, Any]],
        target_findings: Iterable[Finding | dict[str, Any]],
        base_graph: GraphDocument,
        target_graph: GraphDocument,
        base_paths: PathAnalysisResult,
        target_paths: PathAnalysisResult,
        base_risks: RiskScoringResult,
        target_risks: RiskScoringResult,
        assumptions: Iterable[str] = (),
    ) -> DiffAnalysisResult:
        if not isinstance(base_risks, RiskScoringResult) or not isinstance(
            target_risks, RiskScoringResult
        ):
            raise SchemaValidationError(
                "DiffEngine", ["base and target risks must be RiskScoringResult objects"]
            )
        if base_risks.graph_id != base_graph.graph_id or target_risks.graph_id != target_graph.graph_id:
            raise SchemaValidationError(
                "DiffEngine", ["risk graph IDs must match their corresponding graphs"]
            )
        snapshot_diff = self.snapshot_diff(
            base_snapshot, target_snapshot, base_findings, target_findings
        )
        graph_diff = self.graph_diff(base_graph, target_graph)
        path_diff = self.path_diff(base_paths, target_paths)
        risk_before = max((item.score for item in base_risks.assessments), default=0)
        risk_after = max((item.score for item in target_risks.assessments), default=0)
        comparison = Comparison(
            comparison_type=ComparisonType.OBSERVED_BEFORE_AFTER,
            base_graph_id=base_graph.graph_id,
            target_graph_id=target_graph.graph_id,
            snapshot_diff=snapshot_diff,
            graph_diff=graph_diff,
            path_diff=path_diff,
            risk_before=risk_before,
            risk_after=risk_after,
            risk_delta=risk_after - risk_before,
            assumptions=sorted(set(assumptions)),
        )
        return DiffAnalysisResult(comparison, graph_diff, path_diff, snapshot_diff)

    @staticmethod
    def _findings(values: Iterable[Finding | dict[str, Any]], label: str) -> list[Finding]:
        typed = [item if isinstance(item, Finding) else Finding.from_dict(item) for item in values]
        ids = [item.id for item in typed]
        if len(ids) != len(set(ids)):
            raise SchemaValidationError("DiffEngine", [f"{label} contain duplicate IDs"])
        return typed

    @staticmethod
    def _index(values: Iterable[Any], label: str) -> dict[str, Any]:
        items = list(values)
        index: dict[str, Any] = {}
        errors = []
        for item in items:
            entity_id = item.get("id") if isinstance(item, dict) else getattr(item, "id", None)
            if not isinstance(entity_id, str) or not entity_id.strip():
                errors.append(f"{label} must contain entities with non-empty IDs")
                continue
            if entity_id in index:
                errors.append(f"{label} contain duplicate ID {entity_id}")
            index[entity_id] = item
        if errors:
            raise SchemaValidationError("DiffEngine", errors)
        return index

    @classmethod
    def _semantic_payload(cls, item: Any) -> dict[str, Any]:
        if isinstance(item, dict):
            payload = copy.deepcopy(item)
        else:
            to_dict = getattr(item, "to_dict", None)
            if not callable(to_dict):
                raise SchemaValidationError(
                    "DiffEngine", ["entities must be dictionaries or provide to_dict()"]
                )
            payload = copy.deepcopy(to_dict())
        if not isinstance(payload, dict):
            raise SchemaValidationError("DiffEngine", ["entity payload must be an object"])
        return cls._strip_volatile(payload)

    @classmethod
    def _strip_volatile(cls, value: Any) -> Any:
        if isinstance(value, dict):
            return {
                key: cls._strip_volatile(item)
                for key, item in sorted(value.items())
                if key not in _VOLATILE_FIELDS
            }
        if isinstance(value, list):
            return [cls._strip_volatile(item) for item in value]
        return value


__all__ = ["DIFF_MODEL_VERSION", "DiffAnalysisResult", "DiffEngine"]
