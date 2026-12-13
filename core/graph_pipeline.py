from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from core.capability_resolver import CapabilityResolution
from core.graph_builder import GraphBuilder
from core.graph_schema import GraphDocument
from core.inventory import CollectorResult, InventorySnapshot
from core.runtime import ScanContext
from core.schemas import Finding, Relationship, Resource, SchemaValidationError, stable_id


@dataclass(frozen=True)
class GraphBuildResult:
    """Output of the offline part of the analysis pipeline."""

    snapshot: InventorySnapshot
    findings: list[Finding]
    capability_resolution: CapabilityResolution
    graph: GraphDocument

    def summary(self) -> dict[str, Any]:
        return {
            "schema_version": self.graph.schema_version,
            "graph_id": self.graph.graph_id,
            "source_snapshot_ids": list(self.graph.source_snapshot_ids),
            "account_ids": list(self.graph.account_ids),
            "regions": list(self.graph.regions),
            "finding_count": len(self.findings),
            "capability_count": len(self.capability_resolution.capabilities),
            "capability_status": self.capability_resolution.status,
            "capability_coverage_complete": self.capability_resolution.coverage_complete,
            "summary": dict(self.graph.summary),
        }


class GraphPipeline:
    """Build a typed graph from in-memory or exported scan data without AWS calls."""

    REQUIRED_FILENAMES = ("resources.json", "relationships.json", "findings.json")

    def __init__(self, *, builder: GraphBuilder | None = None):
        self.builder = builder or GraphBuilder()

    def build(
        self,
        snapshot: InventorySnapshot,
        findings: Iterable[Finding | dict[str, Any]] = (),
    ) -> GraphBuildResult:
        typed_findings = [
            item if isinstance(item, Finding) else Finding.from_dict(item)
            for item in findings
        ]
        graph = self.builder.build(snapshot, typed_findings)
        resolution = self.builder.last_capability_resolution
        if resolution is None:
            raise RuntimeError("GraphBuilder did not expose capability resolution")
        return GraphBuildResult(snapshot, typed_findings, resolution, graph)

    def build_from_directory(self, input_dir: str | Path) -> GraphBuildResult:
        source = Path(input_dir)
        missing = [name for name in self.REQUIRED_FILENAMES if not (source / name).is_file()]
        if missing:
            raise SchemaValidationError(
                "OfflineGraphInput", ["missing files: " + ", ".join(missing)]
            )
        return self.build_from_files(
            source / "resources.json",
            source / "relationships.json",
            source / "findings.json",
        )

    def build_from_files(
        self,
        resources_path: str | Path,
        relationships_path: str | Path,
        findings_path: str | Path,
    ) -> GraphBuildResult:
        resources_payload = self._load_array(resources_path, "resources")
        relationships_payload = self._load_array(relationships_path, "relationships")
        findings_payload = self._load_array(findings_path, "findings")
        resources = [Resource.from_dict(item) for item in resources_payload]
        relationships = [Relationship.from_dict(item) for item in relationships_payload]
        findings = [Finding.from_dict(item) for item in findings_payload]

        accounts = sorted({item.account_id for item in resources})
        regions = sorted({item.region for item in resources})
        if len(accounts) != 1:
            raise SchemaValidationError(
                "OfflineGraphInput", ["resources must belong to exactly one account"]
            )
        if not regions:
            raise SchemaValidationError(
                "OfflineGraphInput", ["resources must include at least one region"]
            )

        snapshot_id = stable_id(
            "snapshot",
            sorted(item.id for item in resources),
            sorted(item.id for item in relationships),
        )
        context = ScanContext.offline(regions[0])
        context.account_id = accounts[0]
        context.session_id = snapshot_id
        context.regions = regions
        observed_at = min(item.observed_at for item in resources)
        snapshot = InventorySnapshot(
            context=context,
            collector_results=[CollectorResult(
                collector="offline-json",
                resources=resources,
                relationships=relationships,
                attempted_operations=1,
                successful_operations=1,
            )],
            observed_at=observed_at,
        )
        snapshot.validate_references()
        return self.build(snapshot, findings)

    @staticmethod
    def _load_array(path: str | Path, label: str) -> list[dict[str, Any]]:
        source = Path(path)
        try:
            with source.open("r", encoding="utf-8") as handle:
                payload = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            raise SchemaValidationError(
                "OfflineGraphInput", [f"cannot read {label} from {source}: {exc}"]
            ) from exc
        if not isinstance(payload, list) or not all(isinstance(item, dict) for item in payload):
            raise SchemaValidationError(
                "OfflineGraphInput", [f"{label} must be a JSON array of objects"]
            )
        return payload


__all__ = ["GraphBuildResult", "GraphPipeline"]
