from __future__ import annotations

import copy
from collections import Counter
from dataclasses import dataclass
from typing import Any, Iterable

from core.graph_schema import GraphDocument, GraphEdge, GraphEdgeClass, GraphNode
from core.path_pipeline import PathAnalysisPipeline, PathAnalysisResult
from core.risk_schema import (
    RemediationActionType,
    RemediationProposal,
)
from core.risk_score import RiskScoringEngine, RiskScoringResult
from core.schemas import Finding, SchemaValidationError, stable_id, utc_now
from core.simulation_schema import (
    EDGE_TARGET_OPERATIONS,
    NODE_TARGET_OPERATIONS,
    SimulationOperation,
    SimulationOperationType,
    SimulationPatch,
)


WHAT_IF_MODEL_VERSION = "1.0.0"
_IAM_EDGE_TYPES = {
    "CAN_ACCESS",
    "CAN_READ",
    "CAN_WRITE",
    "CAN_ASSUME_CROSS_ACCOUNT",
}
_DETECTION_NODE_TYPES = {
    "CloudTrailConfiguration",
    "CloudTrailTrail",
    "GuardDutyConfiguration",
    "GuardDutyDetector",
}


@dataclass(frozen=True)
class SimulationOperationEffect:
    operation_id: str
    operation_type: SimulationOperationType
    changed_node_ids: tuple[str, ...]
    removed_node_ids: tuple[str, ...]
    removed_edge_ids: tuple[str, ...]
    removed_finding_ids: tuple[str, ...]
    assumptions: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "operation_id": self.operation_id,
            "operation_type": self.operation_type.value,
            "changed_node_ids": list(self.changed_node_ids),
            "removed_node_ids": list(self.removed_node_ids),
            "removed_edge_ids": list(self.removed_edge_ids),
            "removed_finding_ids": list(self.removed_finding_ids),
            "assumptions": list(self.assumptions),
        }


@dataclass(frozen=True)
class WhatIfResult:
    patch: SimulationPatch
    base_graph_id: str
    simulated_graph: GraphDocument
    base_paths: PathAnalysisResult
    simulated_paths: PathAnalysisResult
    base_risks: RiskScoringResult
    simulated_risks: RiskScoringResult
    simulated_findings: tuple[Finding, ...]
    operation_effects: tuple[SimulationOperationEffect, ...]
    assumptions: tuple[str, ...]
    id: str
    generated_at: str

    @property
    def risk_before(self) -> int:
        return max((item.score for item in self.base_risks.assessments), default=0)

    @property
    def risk_after(self) -> int:
        return max((item.score for item in self.simulated_risks.assessments), default=0)

    @property
    def aggregate_risk_before(self) -> int:
        return sum(item.score for item in self.base_risks.assessments)

    @property
    def aggregate_risk_after(self) -> int:
        return sum(item.score for item in self.simulated_risks.assessments)

    def summary(self) -> dict[str, Any]:
        base_ids = {item.id for item in self.base_paths.paths}
        simulated_ids = {item.id for item in self.simulated_paths.paths}
        proposal_ids = sorted({
            proposal_id
            for operation in self.patch.operations
            for proposal_id in operation.parameters.get("proposal_ids", [])
        })
        proposal_action_types = sorted({
            action_type
            for operation in self.patch.operations
            for action_type in operation.parameters.get("proposal_action_types", [])
        })
        return {
            "schema_version": "1.0",
            "result_type": "SIMULATED",
            "what_if_model_version": WHAT_IF_MODEL_VERSION,
            "simulation_id": self.id,
            "patch_id": self.patch.id,
            "selected_proposal_ids": proposal_ids,
            "selected_proposal_actions": proposal_action_types,
            "operation_types": [
                item.operation_type.value for item in self.patch.operations
            ],
            "base_graph_id": self.base_graph_id,
            "simulated_graph_id": self.simulated_graph.graph_id,
            "base_path_count": len(base_ids),
            "simulated_path_count": len(simulated_ids),
            "removed_path_ids": sorted(base_ids - simulated_ids),
            "remaining_path_ids": sorted(base_ids & simulated_ids),
            "added_path_ids": sorted(simulated_ids - base_ids),
            "risk_before": self.risk_before,
            "risk_after": self.risk_after,
            "risk_delta": self.risk_after - self.risk_before,
            "aggregate_risk_before": self.aggregate_risk_before,
            "aggregate_risk_after": self.aggregate_risk_after,
            "aggregate_risk_delta": (
                self.aggregate_risk_after - self.aggregate_risk_before
            ),
            "removed_node_ids": sorted({
                item for effect in self.operation_effects for item in effect.removed_node_ids
            }),
            "removed_edge_ids": sorted({
                item for effect in self.operation_effects for item in effect.removed_edge_ids
            }),
            "removed_finding_ids": sorted({
                item for effect in self.operation_effects for item in effect.removed_finding_ids
            }),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "result_type": "SIMULATED",
            "what_if_model_version": WHAT_IF_MODEL_VERSION,
            "id": self.id,
            "generated_at": self.generated_at,
            "patch": self.patch.to_dict(),
            "base_graph_id": self.base_graph_id,
            "simulated_graph": self.simulated_graph.to_dict(),
            "base_paths": self.base_paths.to_dict(),
            "simulated_paths": self.simulated_paths.to_dict(),
            "base_risks": self.base_risks.to_dict(),
            "simulated_risks": self.simulated_risks.to_dict(),
            "simulated_findings": [
                item.to_dict() for item in sorted(self.simulated_findings, key=lambda value: value.id)
            ],
            "operation_effects": [item.to_dict() for item in self.operation_effects],
            "assumptions": list(self.assumptions),
            "summary": self.summary(),
        }


@dataclass
class _MutableEffect:
    operation: SimulationOperation
    changed_node_ids: set[str]
    removed_node_ids: set[str]
    removed_edge_ids: set[str]
    removed_finding_ids: set[str]


class WhatIfEngine:
    """Apply an allow-listed patch to an in-memory clone and rerun analysis."""

    def __init__(
        self,
        *,
        path_pipeline: PathAnalysisPipeline | None = None,
        risk_engine: RiskScoringEngine | None = None,
    ):
        self.path_pipeline = path_pipeline or PathAnalysisPipeline()
        self.risk_engine = risk_engine or RiskScoringEngine()

    def patch_from_proposals(
        self,
        graph: GraphDocument,
        proposals: Iterable[RemediationProposal],
        *,
        assumptions: Iterable[str] = (),
    ) -> SimulationPatch:
        if not isinstance(graph, GraphDocument):
            raise SchemaValidationError("WhatIfEngine", ["graph must be a GraphDocument"])
        values = list(proposals)
        if not values or not all(isinstance(item, RemediationProposal) for item in values):
            raise SchemaValidationError(
                "WhatIfEngine",
                ["proposals must contain at least one RemediationProposal"],
            )
        if len({item.id for item in values}) != len(values):
            raise SchemaValidationError(
                "WhatIfEngine", ["proposals must not contain duplicate IDs"]
            )
        edges = {item.id: item for item in graph.edges}
        missing_edges = sorted({
            edge_id for item in values for edge_id in item.target_edge_ids
            if edge_id not in edges
        })
        if missing_edges:
            raise SchemaValidationError(
                "WhatIfEngine",
                ["proposals reference edges outside graph: " + ", ".join(missing_edges)],
            )

        operations: dict[str, SimulationOperation] = {}
        for proposal in sorted(values, key=lambda item: item.id):
            operation_type, node_ids, edge_ids = self._proposal_operation(
                graph, proposal, edges
            )
            operation = SimulationOperation(
                operation_type=operation_type,
                target_node_ids=node_ids,
                target_edge_ids=edge_ids,
                parameters={
                    "proposal_ids": [proposal.id],
                    "proposal_action_types": [proposal.action_type.value],
                },
                assumptions=list(proposal.assumptions),
            )
            operations.setdefault(operation.id, operation)
        patch_assumptions = sorted(set(assumptions) | {
            "Patch was generated from remediation proposals and remains simulation-only."
        })
        return SimulationPatch(
            base_graph_id=graph.graph_id,
            operations=list(operations.values()),
            assumptions=patch_assumptions,
        )

    def simulate(
        self,
        graph: GraphDocument,
        findings: Iterable[Finding | dict[str, Any]],
        patch: SimulationPatch,
    ) -> WhatIfResult:
        if not isinstance(graph, GraphDocument):
            raise SchemaValidationError("WhatIfEngine", ["graph must be a GraphDocument"])
        if not isinstance(patch, SimulationPatch):
            raise SchemaValidationError("WhatIfEngine", ["patch must be a SimulationPatch"])
        if patch.base_graph_id != graph.graph_id:
            raise SchemaValidationError(
                "WhatIfEngine", ["patch.base_graph_id does not match graph"]
            )
        typed_findings = [
            item if isinstance(item, Finding) else Finding.from_dict(item)
            for item in findings
        ]
        finding_ids = [item.id for item in typed_findings]
        if len(finding_ids) != len(set(finding_ids)):
            raise SchemaValidationError(
                "WhatIfEngine", ["findings must not contain duplicate IDs"]
            )

        base_paths = self.path_pipeline.analyze(graph, typed_findings)
        base_risks = self.risk_engine.score_paths(
            graph, base_paths.paths, typed_findings
        )
        simulated_graph, simulated_findings, effects = self._apply_patch(
            graph, typed_findings, patch
        )
        simulated_paths = self.path_pipeline.analyze(
            simulated_graph, simulated_findings
        )
        simulated_risks = self.risk_engine.score_paths(
            simulated_graph, simulated_paths.paths, simulated_findings
        )
        assumptions = tuple(sorted(set(
            patch.assumptions
            + [item for operation in patch.operations for item in operation.assumptions]
            + [
                "This result is a graph simulation, not an observed AWS configuration change.",
                "A removed modeled edge predicts path interruption only within collected coverage and rule semantics.",
            ]
        )))
        result_id = stable_id(
            "what-if-result",
            WHAT_IF_MODEL_VERSION,
            patch.id,
            simulated_graph.graph_id,
            [item.id for item in simulated_paths.paths],
            [(item.path_id, item.score) for item in simulated_risks.assessments],
        )
        return WhatIfResult(
            patch=patch,
            base_graph_id=graph.graph_id,
            simulated_graph=simulated_graph,
            base_paths=base_paths,
            simulated_paths=simulated_paths,
            base_risks=base_risks,
            simulated_risks=simulated_risks,
            simulated_findings=tuple(simulated_findings),
            operation_effects=tuple(effects),
            assumptions=assumptions,
            id=result_id,
            generated_at=utc_now(),
        )

    @staticmethod
    def _proposal_operation(
        graph: GraphDocument,
        proposal: RemediationProposal,
        edges: dict[str, GraphEdge],
    ) -> tuple[SimulationOperationType, list[str], list[str]]:
        action = proposal.action_type
        if action == RemediationActionType.MANUAL_REVIEW:
            raise SchemaValidationError(
                "WhatIfEngine",
                [f"proposal {proposal.id} is MANUAL_REVIEW and cannot be simulated"],
            )
        if action == RemediationActionType.RESTRICT_NETWORK_INGRESS:
            return (
                SimulationOperationType.RESTRICT_NETWORK_INGRESS,
                [],
                list(proposal.target_edge_ids),
            )
        if action == RemediationActionType.REMOVE_IAM_CAPABILITY:
            return (
                SimulationOperationType.REMOVE_IAM_CAPABILITY,
                [],
                list(proposal.target_edge_ids),
            )
        if action in {
            RemediationActionType.REMOVE_PUBLIC_RESOURCE_ACCESS,
            RemediationActionType.DETACH_WORKLOAD_IDENTITY,
        }:
            return (
                SimulationOperationType.REMOVE_EDGE,
                [],
                list(proposal.target_edge_ids),
            )
        if action == RemediationActionType.REQUIRE_IMDSV2:
            node_ids = sorted({edges[item].source_id for item in proposal.target_edge_ids})
            if not node_ids:
                raise SchemaValidationError(
                    "WhatIfEngine",
                    [f"proposal {proposal.id} cannot resolve an EC2 target"],
                )
            return SimulationOperationType.REQUIRE_IMDSV2, node_ids, []
        if action == RemediationActionType.ENABLE_DETECTION_CONTROL:
            target_findings = set(proposal.target_finding_ids)
            node_ids = sorted({
                item.source_id for item in graph.edges
                if item.edge_type == "HAS_DETECTION_GAP"
                and bool(set(item.finding_ids) & target_findings)
            })
            if not node_ids:
                raise SchemaValidationError(
                    "WhatIfEngine",
                    [f"proposal {proposal.id} cannot resolve a detection control node"],
                )
            return SimulationOperationType.ENABLE_DETECTION_CONTROL, node_ids, []
        if action == RemediationActionType.ENABLE_S3_PUBLIC_ACCESS_BLOCK:
            node_ids = sorted({edges[item].target_id for item in proposal.target_edge_ids})
            if not node_ids:
                raise SchemaValidationError(
                    "WhatIfEngine",
                    [f"proposal {proposal.id} cannot resolve an S3 bucket target"],
                )
            return SimulationOperationType.ENABLE_S3_PUBLIC_ACCESS_BLOCK, node_ids, []
        raise SchemaValidationError(
            "WhatIfEngine", [f"proposal action {action.value} is not supported"]
        )

    def _apply_patch(
        self,
        graph: GraphDocument,
        findings: list[Finding],
        patch: SimulationPatch,
    ) -> tuple[GraphDocument, list[Finding], list[SimulationOperationEffect]]:
        nodes = {item.id: item for item in graph.nodes}
        edges = {item.id: item for item in graph.edges}
        finding_index = {item.id: item for item in findings}
        node_properties = {
            item.id: copy.deepcopy(item.properties) for item in graph.nodes
        }
        mutable_effects = []
        for operation in patch.operations:
            effect = _MutableEffect(operation, set(), set(), set(), set())
            self._validate_target_kinds(operation)
            if operation.operation_type in EDGE_TARGET_OPERATIONS:
                self._apply_edge_operation(operation, effect, nodes, edges)
            elif operation.operation_type in NODE_TARGET_OPERATIONS:
                self._apply_node_operation(
                    operation,
                    effect,
                    nodes,
                    edges,
                    finding_index,
                    node_properties,
                )
            self._attach_linked_finding_entities(effect, nodes, edges)
            if not (
                effect.changed_node_ids
                or effect.removed_node_ids
                or effect.removed_edge_ids
                or effect.removed_finding_ids
            ):
                raise SchemaValidationError(
                    "WhatIfEngine",
                    [f"operation {operation.id} has no modeled effect"],
                )
            mutable_effects.append(effect)

        removed_nodes = {
            item for effect in mutable_effects for item in effect.removed_node_ids
        }
        removed_edges = {
            item for effect in mutable_effects for item in effect.removed_edge_ids
        }
        removed_findings = {
            item for effect in mutable_effects for item in effect.removed_finding_ids
        }
        for edge in graph.edges:
            if edge.source_id in removed_nodes or edge.target_id in removed_nodes:
                removed_edges.add(edge.id)

        payload = copy.deepcopy(graph.to_dict())
        payload["graph_id"] = None
        payload["nodes"] = [
            dict(item, properties=copy.deepcopy(node_properties[item["id"]]))
            for item in payload["nodes"]
            if item["id"] not in removed_nodes
        ]
        payload["edges"] = [
            item for item in payload["edges"] if item["id"] not in removed_edges
        ]
        payload["summary"] = self._updated_summary(
            payload["summary"], payload["nodes"], payload["edges"]
        )
        simulated_graph = GraphDocument.from_dict(payload)
        simulated_findings = sorted(
            (item for item in findings if item.id not in removed_findings),
            key=lambda item: item.id,
        )
        effects = [
            SimulationOperationEffect(
                operation_id=item.operation.id,
                operation_type=item.operation.operation_type,
                changed_node_ids=tuple(sorted(item.changed_node_ids)),
                removed_node_ids=tuple(sorted(item.removed_node_ids)),
                removed_edge_ids=tuple(sorted(item.removed_edge_ids)),
                removed_finding_ids=tuple(sorted(item.removed_finding_ids)),
                assumptions=tuple(sorted(set(item.operation.assumptions))),
            )
            for item in mutable_effects
        ]
        return simulated_graph, simulated_findings, effects

    @staticmethod
    def _validate_target_kinds(operation: SimulationOperation) -> None:
        if operation.operation_type in EDGE_TARGET_OPERATIONS and operation.target_node_ids:
            raise SchemaValidationError(
                "WhatIfEngine",
                [f"{operation.operation_type.value} cannot include target_node_ids"],
            )
        if operation.operation_type in NODE_TARGET_OPERATIONS and operation.target_edge_ids:
            raise SchemaValidationError(
                "WhatIfEngine",
                [f"{operation.operation_type.value} cannot include target_edge_ids"],
            )

    @staticmethod
    def _apply_edge_operation(
        operation: SimulationOperation,
        effect: _MutableEffect,
        nodes: dict[str, GraphNode],
        edges: dict[str, GraphEdge],
    ) -> None:
        missing = sorted(set(operation.target_edge_ids) - edges.keys())
        if missing:
            raise SchemaValidationError(
                "WhatIfEngine", ["operation references missing edges: " + ", ".join(missing)]
            )
        selected = [edges[item] for item in operation.target_edge_ids]
        if operation.operation_type == SimulationOperationType.RESTRICT_NETWORK_INGRESS:
            invalid = [
                item.id for item in selected
                if item.edge_class != GraphEdgeClass.NETWORK
                or item.edge_type != "REACHABLE_FROM_INTERNET"
            ]
            if invalid:
                raise SchemaValidationError(
                    "WhatIfEngine",
                    ["RESTRICT_NETWORK_INGRESS requires public network edges: " + ", ".join(invalid)],
                )
        if operation.operation_type == SimulationOperationType.REMOVE_IAM_CAPABILITY:
            invalid = [
                item.id for item in selected
                if item.edge_class != GraphEdgeClass.PERMISSION
                or item.edge_type not in _IAM_EDGE_TYPES
                or nodes[item.source_id].node_type == "Internet"
            ]
            if invalid:
                raise SchemaValidationError(
                    "WhatIfEngine",
                    ["REMOVE_IAM_CAPABILITY requires IAM permission edges: " + ", ".join(invalid)],
                )
        effect.removed_edge_ids.update(operation.target_edge_ids)
        if operation.operation_type == SimulationOperationType.RESTRICT_NETWORK_INGRESS:
            for edge in selected:
                effect.removed_finding_ids.update(edge.finding_ids)

    def _apply_node_operation(
        self,
        operation: SimulationOperation,
        effect: _MutableEffect,
        nodes: dict[str, GraphNode],
        edges: dict[str, GraphEdge],
        findings: dict[str, Finding],
        node_properties: dict[str, dict[str, Any]],
    ) -> None:
        missing = sorted(set(operation.target_node_ids) - nodes.keys())
        if missing:
            raise SchemaValidationError(
                "WhatIfEngine", ["operation references missing nodes: " + ", ".join(missing)]
            )
        selected = [nodes[item] for item in operation.target_node_ids]
        expected_type = {
            SimulationOperationType.ENABLE_S3_PUBLIC_ACCESS_BLOCK: {"S3Bucket"},
            SimulationOperationType.REQUIRE_IMDSV2: {"EC2Instance"},
            SimulationOperationType.ENABLE_DETECTION_CONTROL: _DETECTION_NODE_TYPES,
        }[operation.operation_type]
        invalid = [item.id for item in selected if item.node_type not in expected_type]
        if invalid:
            raise SchemaValidationError(
                "WhatIfEngine",
                [
                    f"{operation.operation_type.value} has incompatible target nodes: "
                    + ", ".join(invalid)
                ],
            )
        for node in selected:
            if operation.operation_type == SimulationOperationType.ENABLE_S3_PUBLIC_ACCESS_BLOCK:
                self._enable_s3_bpa(node, effect, nodes, edges, findings, node_properties)
            elif operation.operation_type == SimulationOperationType.REQUIRE_IMDSV2:
                self._require_imdsv2(node, effect, nodes, edges, findings, node_properties)
            else:
                self._enable_detection(node, effect, edges, findings, node_properties)

    @staticmethod
    def _enable_s3_bpa(
        node: GraphNode,
        effect: _MutableEffect,
        nodes: dict[str, GraphNode],
        edges: dict[str, GraphEdge],
        findings: dict[str, Finding],
        node_properties: dict[str, dict[str, Any]],
    ) -> None:
        public_edges = [
            item for item in edges.values()
            if item.target_id == node.id
            and nodes[item.source_id].node_type == "Internet"
            and item.edge_class == GraphEdgeClass.PERMISSION
            and item.edge_type in {"CAN_READ", "CAN_WRITE", "CAN_ACCESS"}
        ]
        effect.removed_edge_ids.update(item.id for item in public_edges)
        effect.removed_finding_ids.update(
            item.id for item in findings.values()
            if item.account_id == node.account_id
            and (item.resource_arn == node.resource_arn or item.resource_id == node.resource_id)
            and (
                item.rule_id.startswith("S3_PUBLIC_")
                or item.rule_id == "S3_BLOCK_PUBLIC_ACCESS_INCOMPLETE"
            )
        )
        for edge in public_edges:
            effect.removed_finding_ids.update(edge.finding_ids)
        desired = {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        }
        if node_properties[node.id].get("public_access_block") != desired:
            node_properties[node.id]["public_access_block"] = desired
            effect.changed_node_ids.add(node.id)

    @staticmethod
    def _require_imdsv2(
        node: GraphNode,
        effect: _MutableEffect,
        nodes: dict[str, GraphNode],
        edges: dict[str, GraphEdge],
        findings: dict[str, Finding],
        node_properties: dict[str, dict[str, Any]],
    ) -> None:
        condition_edges = [
            item for item in edges.values()
            if item.source_id == node.id and item.edge_type == "POTENTIAL_CREDENTIAL_ACCESS"
        ]
        effect.removed_edge_ids.update(item.id for item in condition_edges)
        effect.removed_finding_ids.update(
            item.id for item in findings.values()
            if item.account_id == node.account_id
            and (item.resource_arn == node.resource_arn or item.resource_id == node.resource_id)
            and item.rule_id == "EC2_IMDSV1_ALLOWED"
        )
        for edge in condition_edges:
            effect.removed_finding_ids.update(edge.finding_ids)
        metadata = dict(node_properties[node.id].get("metadata_options") or {})
        if metadata.get("HttpTokens") != "required":
            metadata["HttpTokens"] = "required"
            node_properties[node.id]["metadata_options"] = metadata
            effect.changed_node_ids.add(node.id)

    @staticmethod
    def _enable_detection(
        node: GraphNode,
        effect: _MutableEffect,
        edges: dict[str, GraphEdge],
        findings: dict[str, Finding],
        node_properties: dict[str, dict[str, Any]],
    ) -> None:
        service = "CLOUDTRAIL" if node.node_type.startswith("CloudTrail") else "GUARDDUTY"
        directly_linked_ids = {
            finding_id
            for edge in edges.values()
            if edge.edge_type == "HAS_DETECTION_GAP" and edge.source_id == node.id
            for finding_id in edge.finding_ids
        }
        gap_findings = [
            item for item in findings.values()
            if item.service.upper() == service
            and item.account_id == node.account_id
            and (service == "CLOUDTRAIL" or item.region in {None, node.region})
            and item.category.value in {"LOGGING_MONITORING", "THREAT_DETECTION"}
            and (
                item.id in directly_linked_ids
                or item.resource_arn == node.resource_arn
                or item.resource_id == node.resource_id
            )
        ]
        effect.removed_finding_ids.update(item.id for item in gap_findings)
        related_edges = [
            item for item in edges.values()
            if item.edge_type == "HAS_DETECTION_GAP"
            and (
                item.source_id == node.id
                or bool(set(item.finding_ids) & effect.removed_finding_ids)
            )
        ]
        effect.removed_edge_ids.update(item.id for item in related_edges)
        properties = node_properties[node.id]
        before = copy.deepcopy(properties)
        if node.node_type == "CloudTrailTrail":
            status = dict(properties.get("status") or {})
            status["IsLogging"] = True
            properties["status"] = status
        elif node.node_type == "CloudTrailConfiguration":
            properties["active_trail_count"] = max(1, int(properties.get("active_trail_count", 0)))
        elif node.node_type == "GuardDutyDetector":
            properties["status"] = "ENABLED"
        else:
            properties["enabled_detector_count"] = max(
                1, int(properties.get("enabled_detector_count", 0))
            )
        if properties != before:
            effect.changed_node_ids.add(node.id)

    @staticmethod
    def _attach_linked_finding_entities(
        effect: _MutableEffect,
        nodes: dict[str, GraphNode],
        edges: dict[str, GraphEdge],
    ) -> None:
        finding_nodes = {
            item.id for item in nodes.values()
            if item.node_type == "Finding" and item.resource_id in effect.removed_finding_ids
        }
        effect.removed_node_ids.update(finding_nodes)
        effect.removed_edge_ids.update(
            item.id for item in edges.values()
            if item.source_id in finding_nodes or item.target_id in finding_nodes
        )

    @staticmethod
    def _updated_summary(
        original: dict[str, Any],
        nodes: list[dict[str, Any]],
        edges: list[dict[str, Any]],
    ) -> dict[str, Any]:
        result = copy.deepcopy(original)
        node_types = Counter(item["node_type"] for item in nodes)
        edge_classes = Counter(item["edge_class"] for item in edges)
        result.update({
            "node_count": len(nodes),
            "edge_count": len(edges),
            "resource_node_count": sum(
                item["node_type"] not in {"Finding", "Internet"} for item in nodes
            ),
            "finding_node_count": node_types.get("Finding", 0),
            "traversal_edge_count": sum(bool(item["traversal_allowed"]) for item in edges),
            "node_type_counts": dict(sorted(node_types.items())),
            "edge_class_counts": dict(sorted(edge_classes.items())),
        })
        if "cross_account_edge_count" in result:
            result["cross_account_edge_count"] = sum(bool(item["cross_account"]) for item in edges)
        return result


__all__ = [
    "SimulationOperationEffect",
    "WHAT_IF_MODEL_VERSION",
    "WhatIfEngine",
    "WhatIfResult",
]
