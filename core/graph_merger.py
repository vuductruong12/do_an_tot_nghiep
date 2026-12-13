from __future__ import annotations

import json
from collections import Counter
from copy import deepcopy
from typing import Iterable

import networkx as nx

from core.capability_resolver import CapabilityResolution, capability_matches_resource
from core.graph_builder import GraphBuilder
from core.graph_schema import Capability, GraphDocument, GraphEdge, GraphNode
from core.schemas import Confidence, SchemaValidationError


ASSUME_ACTIONS = {"*", "sts:*", "sts:assumerole"}
PRINCIPAL_NODE_TYPES = {"IAMUser", "IAMRole"}


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _lower_confidence(left: Confidence, right: Confidence) -> Confidence:
    order = {
        Confidence.UNKNOWN: 0,
        Confidence.LOW: 1,
        Confidence.MEDIUM: 2,
        Confidence.HIGH: 3,
    }
    return left if order[left] <= order[right] else right


def _canonical(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _merge_json(left: dict, right: dict) -> dict:
    result = deepcopy(left)
    for key, value in right.items():
        if key not in result:
            result[key] = deepcopy(value)
        elif isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = _merge_json(result[key], value)
        elif result[key] != value:
            # Input documents are sorted before merging, and canonical choice
            # makes conflict resolution independent from caller input order.
            result[key] = deepcopy(min((result[key], value), key=_canonical))
    return result


class GraphMerger:
    """Merge typed graphs and resolve IAM trust without any AWS calls."""

    def __init__(self):
        self.last_networkx_graph: nx.MultiDiGraph | None = None

    def merge(
        self,
        documents: Iterable[GraphDocument],
        capabilities: Iterable[Capability] | CapabilityResolution = (),
    ) -> GraphDocument:
        document_values = list(documents)
        if not document_values:
            raise SchemaValidationError("GraphMerger", ["at least one GraphDocument is required"])
        if not all(isinstance(item, GraphDocument) for item in document_values):
            raise SchemaValidationError("GraphMerger", ["documents must contain GraphDocument objects"])
        if isinstance(capabilities, CapabilityResolution):
            capability_values = list(capabilities.capabilities)
        else:
            capability_values = list(capabilities)
        if not all(isinstance(item, Capability) for item in capability_values):
            raise SchemaValidationError("GraphMerger", ["capabilities must contain Capability objects"])

        ordered_documents = sorted(document_values, key=lambda item: item.graph_id)
        partitions = {
            node.partition
            for document in ordered_documents
            for node in document.nodes
        }
        if len(partitions) > 1:
            raise SchemaValidationError(
                "GraphMerger", ["graphs from different cloud partitions cannot be merged"]
            )

        nodes: dict[str, GraphNode] = {}
        edges: dict[str, GraphEdge] = {}
        coverage = {}
        for document in ordered_documents:
            coverage = _merge_json(coverage, document.coverage)
            for node in document.nodes:
                self._add_node(nodes, GraphNode.from_dict(node.to_dict()))
            for edge in document.edges:
                self._add_edge(edges, GraphEdge.from_dict(edge.to_dict()))

        resolved_placeholders = self._resolve_external_principals(
            nodes, edges, sorted(capability_values, key=lambda item: item.id)
        )
        node_values = sorted(nodes.values(), key=lambda item: item.id)
        edge_values = sorted(edges.values(), key=lambda item: item.id)
        edge_classes = Counter(item.edge_class.value for item in edge_values)
        node_types = Counter(item.node_type for item in node_values)
        document = GraphDocument(
            source_snapshot_ids=sorted({
                source
                for item in ordered_documents
                for source in item.source_snapshot_ids
            } | {
                source
                for item in capability_values
                for source in item.source_snapshot_ids
            }),
            account_ids=sorted({
                account
                for item in ordered_documents
                for account in item.account_ids
            }),
            regions=sorted({
                region
                for item in ordered_documents
                for region in item.regions
            }),
            nodes=node_values,
            edges=edge_values,
            coverage=coverage,
            summary={
                "node_count": len(node_values),
                "edge_count": len(edge_values),
                "source_graph_count": len(ordered_documents),
                "source_graph_ids": [item.graph_id for item in ordered_documents],
                "capability_count": len(capability_values),
                "cross_account_edge_count": sum(item.cross_account for item in edge_values),
                "resolved_external_principal_count": len(resolved_placeholders),
                "traversal_edge_count": sum(item.traversal_allowed for item in edge_values),
                "node_type_counts": dict(sorted(node_types.items())),
                "edge_class_counts": dict(sorted(edge_classes.items())),
            },
            generated_at=max(item.generated_at for item in ordered_documents),
        )
        self.last_networkx_graph = GraphBuilder.to_networkx(document)
        return document

    def _resolve_external_principals(
        self,
        nodes: dict[str, GraphNode],
        edges: dict[str, GraphEdge],
        capabilities: list[Capability],
    ) -> set[str]:
        actual_by_arn = {
            node.resource_arn: node
            for node in nodes.values()
            if node.node_type in PRINCIPAL_NODE_TYPES and node.resource_arn
        }
        resolved = set()
        trust_edges = [item for item in edges.values() if item.edge_type == "TRUSTS"]
        for placeholder in sorted(
            (item for item in nodes.values() if item.node_type == "ExternalPrincipal"),
            key=lambda item: item.id,
        ):
            actual = actual_by_arn.get(placeholder.resource_arn)
            if actual is None:
                continue
            resolved.add(placeholder.id)
            resolution_snapshots = sorted(set(
                placeholder.source_snapshot_ids + actual.source_snapshot_ids
            ))
            self._add_edge(edges, GraphEdge(
                source_id=placeholder.id,
                target_id=actual.id,
                edge_type="RESOLVES_TO",
                edge_class="STRUCTURAL",
                source_account_id=placeholder.account_id,
                target_account_id=actual.account_id,
                cross_account=placeholder.account_id != actual.account_id,
                traversal_allowed=False,
                evidence={"principal_arn": placeholder.resource_arn, "match": "EXACT_ARN"},
                source_snapshot_ids=resolution_snapshots,
                observed_at=max(placeholder.observed_at, actual.observed_at),
            ))
            for trust_edge in sorted(
                (item for item in trust_edges if item.target_id == placeholder.id),
                key=lambda item: item.id,
            ):
                role = nodes.get(trust_edge.source_id)
                if role is None or role.node_type != "IAMRole":
                    continue
                records = self._trust_records(trust_edge)
                if not any(self._trust_allows_assume(item) for item in records):
                    continue
                trust_conditions = [item.get("condition") or {} for item in records if item.get("condition")]
                trust_assumptions = list(trust_edge.assumptions)
                if trust_conditions:
                    trust_assumptions.append("The target role trust policy condition must be satisfied at request time.")
                trust_snapshots = sorted(set(
                    trust_edge.source_snapshot_ids + actual.source_snapshot_ids
                ))
                self._add_edge(edges, GraphEdge(
                    source_id=role.id,
                    target_id=actual.id,
                    edge_type="TRUSTS_PRINCIPAL",
                    edge_class="STRUCTURAL",
                    source_account_id=role.account_id,
                    target_account_id=actual.account_id,
                    cross_account=role.account_id != actual.account_id,
                    traversal_allowed=False,
                    finding_ids=list(trust_edge.finding_ids),
                    evidence={
                        "source_trust_edge_id": trust_edge.id,
                        "principal_arn": actual.resource_arn,
                        "trust_records": records,
                    },
                    assumptions=trust_assumptions,
                    confidence=trust_edge.confidence,
                    source_snapshot_ids=trust_snapshots,
                    observed_at=trust_edge.observed_at,
                ))

                principal_inventory_id = actual.properties.get("inventory_resource_id")
                for capability in capabilities:
                    if (
                        capability.principal_id != principal_inventory_id
                        or capability.service != "sts"
                        or not any(item.value == "ASSUME" for item in capability.access)
                        or not role.resource_arn
                        or not capability_matches_resource(capability, role.resource_arn)
                    ):
                        continue
                    cross_account = actual.account_id != role.account_id
                    edge_type = "CAN_ASSUME_CROSS_ACCOUNT" if cross_account else "CAN_ASSUME"
                    assumptions = sorted(set(
                        capability.assumptions + trust_assumptions
                    ))
                    source_snapshots = sorted(set(
                        capability.source_snapshot_ids
                        + trust_edge.source_snapshot_ids
                        + actual.source_snapshot_ids
                        + role.source_snapshot_ids
                    ))
                    self._add_edge(edges, GraphEdge(
                        source_id=actual.id,
                        target_id=role.id,
                        edge_type=edge_type,
                        edge_class="PERMISSION",
                        source_account_id=actual.account_id,
                        target_account_id=role.account_id,
                        cross_account=cross_account,
                        traversal_allowed=True,
                        finding_ids=sorted(set(
                            capability.source_finding_ids + trust_edge.finding_ids
                        )),
                        capability_ids=[capability.id],
                        evidence={
                            "identity_capabilities": {capability.id: {
                                "actions": list(capability.actions),
                                "resource_patterns": list(capability.resource_patterns),
                                "source_policy_ids": list(capability.source_policy_ids),
                                "conditions": dict(capability.conditions),
                            }},
                            "trust": {
                                "source_trust_edge_id": trust_edge.id,
                                "external_principal_node_id": placeholder.id,
                                "principal_match": "EXACT_ARN",
                                "records": records,
                            },
                        },
                        assumptions=assumptions,
                        confidence=_lower_confidence(capability.confidence, trust_edge.confidence),
                        source_snapshot_ids=source_snapshots,
                        observed_at=max(capability.observed_at, trust_edge.observed_at),
                    ))
        return resolved

    @staticmethod
    def _trust_records(edge: GraphEdge) -> list[dict]:
        relationships = edge.evidence.get("relationships")
        if isinstance(relationships, dict):
            return [item for item in relationships.values() if isinstance(item, dict)]
        if isinstance(edge.evidence, dict):
            return [edge.evidence]
        return []

    @staticmethod
    def _trust_allows_assume(record: dict) -> bool:
        actions = {
            str(item).lower()
            for item in _as_list(record.get("action"))
            if isinstance(item, str)
        }
        return bool(actions & ASSUME_ACTIONS)

    @staticmethod
    def _add_node(nodes: dict[str, GraphNode], candidate: GraphNode) -> None:
        existing = nodes.get(candidate.id)
        if existing is None:
            nodes[candidate.id] = candidate
            return
        identity = (
            "provider", "partition", "node_type", "resource_id", "resource_arn", "account_id", "region"
        )
        if any(getattr(existing, item) != getattr(candidate, item) for item in identity):
            raise SchemaValidationError(
                "GraphMerger", [f"node {candidate.id} has conflicting logical identity"]
            )
        existing.source_snapshot_ids = sorted(set(
            existing.source_snapshot_ids + candidate.source_snapshot_ids
        ))
        existing.properties = _merge_json(existing.properties, candidate.properties)
        existing.tags = _merge_json(existing.tags, candidate.tags)
        existing.name = min(
            (item for item in (existing.name, candidate.name) if item is not None),
            default=None,
        )
        existing.observed_at = max(existing.observed_at, candidate.observed_at)

    @staticmethod
    def _add_edge(edges: dict[str, GraphEdge], candidate: GraphEdge) -> None:
        existing = edges.get(candidate.id)
        if existing is None:
            edges[candidate.id] = candidate
            return
        identity = (
            "source_id", "target_id", "edge_type", "edge_class",
            "source_account_id", "target_account_id", "cross_account", "traversal_allowed",
        )
        if any(getattr(existing, item) != getattr(candidate, item) for item in identity):
            raise SchemaValidationError(
                "GraphMerger", [f"edge {candidate.id} has conflicting logical identity"]
            )
        existing.finding_ids = sorted(set(existing.finding_ids + candidate.finding_ids))
        existing.capability_ids = sorted(set(existing.capability_ids + candidate.capability_ids))
        existing.assumptions = sorted(set(existing.assumptions + candidate.assumptions))
        existing.source_snapshot_ids = sorted(set(
            existing.source_snapshot_ids + candidate.source_snapshot_ids
        ))
        existing.evidence = _merge_json(existing.evidence, candidate.evidence)
        existing.confidence = _lower_confidence(existing.confidence, candidate.confidence)
        existing.observed_at = max(existing.observed_at, candidate.observed_at)


__all__ = ["GraphMerger"]
