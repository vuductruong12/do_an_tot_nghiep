from __future__ import annotations

from collections import Counter
from typing import Iterable

import networkx as nx

from core.capability_resolver import CapabilityResolution, CapabilityResolver, capability_matches_resource
from core.graph_adapters import AdapterContext, EdgeProposal, SemanticAdapterRegistry
from core.graph_schema import Capability, GraphDocument, GraphEdge, GraphNode
from core.inventory import InventorySnapshot
from core.schemas import Confidence, Finding, Resource, SchemaValidationError


def _arn_partition(arn: str | None) -> str | None:
    if isinstance(arn, str) and arn.startswith("arn:"):
        parts = arn.split(":", 2)
        if len(parts) > 1 and parts[1]:
            return parts[1]
    return None


def _partition(resource: Resource, default: str) -> str:
    return _arn_partition(resource.resource_arn) or default


def _finding(value: Finding | dict) -> Finding:
    return value if isinstance(value, Finding) else Finding.from_dict(value)


def _lower_confidence(left: Confidence, right: Confidence) -> Confidence:
    order = {
        Confidence.UNKNOWN: 0,
        Confidence.LOW: 1,
        Confidence.MEDIUM: 2,
        Confidence.HIGH: 3,
    }
    return left if order[left] <= order[right] else right


class GraphBuilder:
    """Build one-account typed graphs from already-collected data."""

    def __init__(
        self,
        *,
        adapter_registry: SemanticAdapterRegistry | None = None,
        capability_resolver: CapabilityResolver | None = None,
    ):
        self.adapter_registry = adapter_registry or SemanticAdapterRegistry()
        self.capability_resolver = capability_resolver or CapabilityResolver()
        self.last_networkx_graph: nx.MultiDiGraph | None = None
        self.last_capability_resolution: CapabilityResolution | None = None

    def build(
        self,
        snapshot: InventorySnapshot,
        findings: Iterable[Finding | dict] = (),
        capabilities: Iterable[Capability] | CapabilityResolution | None = None,
    ) -> GraphDocument:
        snapshot.validate_references()
        resources = snapshot.resources
        accounts = {item.account_id for item in resources}
        if len(accounts) > 1:
            raise SchemaValidationError(
                "GraphBuilder", ["M05.3 accepts exactly one account per graph"]
            )
        if accounts and snapshot.context.account_id not in accounts:
            raise SchemaValidationError(
                "GraphBuilder", ["snapshot context account does not match resource account"]
            )
        observed_partitions = {
            value
            for value in [
                _arn_partition(snapshot.context.principal_arn),
                *(_arn_partition(item.resource_arn) for item in resources),
            ]
            if value
        }
        if len(observed_partitions) > 1:
            raise SchemaValidationError(
                "GraphBuilder", ["one-account graph contains resources from multiple AWS partitions"]
            )
        graph_partition = next(iter(observed_partitions), "aws")

        finding_index = {}
        for item in findings:
            parsed = _finding(item)
            finding_index.setdefault(parsed.id, parsed)
        finding_values = sorted(finding_index.values(), key=lambda item: item.id)
        if capabilities is None:
            resolution = self.capability_resolver.resolve(snapshot, finding_values)
            capability_values = resolution.capabilities
            self.last_capability_resolution = resolution
        elif isinstance(capabilities, CapabilityResolution):
            capability_values = list(capabilities.capabilities)
            self.last_capability_resolution = capabilities
        else:
            capability_values = list(capabilities)
            self.last_capability_resolution = None
        if not all(isinstance(item, Capability) for item in capability_values):
            raise SchemaValidationError("GraphBuilder", ["capabilities must contain Capability objects"])

        snapshot_id = snapshot.context.session_id
        internet_node = GraphNode(
            provider="AWS",
            partition=graph_partition,
            node_type="Internet",
            resource_id="internet",
            resource_arn=None,
            account_id=None,
            region="global",
            name="Internet",
            properties={"synthetic": True},
            source_snapshot_ids=[snapshot_id],
            observed_at=snapshot.observed_at,
        )
        nodes: dict[str, GraphNode] = {internet_node.id: internet_node}
        node_by_resource_id: dict[str, GraphNode] = {}
        resource_by_id = {item.id: item for item in resources}
        for resource in sorted(resources, key=lambda item: item.id):
            node = GraphNode(
                provider="AWS",
                partition=_partition(resource, graph_partition),
                node_type=resource.resource_type,
                resource_id=resource.resource_id,
                resource_arn=resource.resource_arn,
                account_id=resource.account_id,
                region=resource.region,
                name=resource.name,
                properties={**resource.properties, "inventory_resource_id": resource.id},
                tags=dict(resource.tags),
                source_snapshot_ids=[snapshot_id],
                observed_at=resource.observed_at,
            )
            nodes[node.id] = node
            node_by_resource_id[resource.id] = node

        finding_nodes: dict[str, GraphNode] = {}
        finding_resources: dict[str, Resource] = {}
        for finding in finding_values:
            resource = self._find_resource(finding, resources)
            if resource is None:
                raise SchemaValidationError(
                    "GraphBuilder", [f"finding {finding.id} does not match an inventory resource"]
                )
            finding_resources[finding.id] = resource
            finding_node = GraphNode(
                provider="AWS",
                partition=_partition(resource, graph_partition),
                node_type="Finding",
                resource_id=finding.id,
                resource_arn=None,
                account_id=finding.account_id or resource.account_id,
                region=finding.region or resource.region,
                name=finding.title,
                properties={
                    "rule_id": finding.rule_id,
                    "rule_version": finding.rule_version,
                    "severity": finding.severity.value,
                    "category": finding.category.value,
                    "attack_effect": finding.attack_effect,
                    "description": finding.description,
                    "evidence": dict(finding.evidence),
                    "assumptions": list(finding.assumptions),
                },
                tags={tag: "true" for tag in finding.tags},
                source_snapshot_ids=[snapshot_id],
                observed_at=finding.observed_at,
            )
            nodes[finding_node.id] = finding_node
            finding_nodes[finding.id] = finding_node

        edges: dict[str, GraphEdge] = {}
        for relationship in sorted(snapshot.relationships, key=lambda item: item.id):
            source = node_by_resource_id[relationship.source_id]
            target = node_by_resource_id[relationship.target_id]
            self._add_edge(edges, GraphEdge(
                source_id=source.id,
                target_id=target.id,
                edge_type=relationship.relationship_type.value,
                edge_class="STRUCTURAL",
                source_account_id=source.account_id,
                target_account_id=target.account_id,
                traversal_allowed=False,
                finding_ids=list(relationship.finding_ids),
                evidence={"relationships": {relationship.id: dict(relationship.evidence)}},
                assumptions=list(relationship.assumptions),
                confidence=relationship.confidence,
                source_snapshot_ids=[snapshot_id],
                observed_at=relationship.observed_at,
            ))

        for finding in finding_values:
            resource = finding_resources[finding.id]
            resource_node = node_by_resource_id[resource.id]
            finding_node = finding_nodes[finding.id]
            context = AdapterContext(
                finding=finding,
                resource=resource,
                resource_node=resource_node,
                finding_node=finding_node,
                internet_node=internet_node,
                relationships=snapshot.relationships,
                resource_by_id=resource_by_id,
                node_by_resource_id=node_by_resource_id,
            )
            annotation_type = self.adapter_registry.annotation_edge_type(finding)
            self._add_edge(edges, GraphEdge(
                source_id=resource_node.id,
                target_id=finding_node.id,
                edge_type=annotation_type,
                edge_class="ANNOTATION",
                source_account_id=resource_node.account_id,
                target_account_id=finding_node.account_id,
                traversal_allowed=False,
                finding_ids=[finding.id],
                evidence={"attack_effect": finding.attack_effect},
                assumptions=list(finding.assumptions),
                confidence=finding.confidence,
                source_snapshot_ids=[snapshot_id],
                observed_at=finding.observed_at,
            ))
            for proposal in self.adapter_registry.adapt(context):
                self._add_edge(edges, self._proposal_edge(proposal, finding, snapshot_id))

        s3_targets = [item for item in resources if item.resource_type == "S3Bucket" and item.resource_arn]
        for capability in sorted(capability_values, key=lambda item: item.id):
            principal_node = node_by_resource_id.get(capability.principal_id)
            if principal_node is None:
                raise SchemaValidationError(
                    "GraphBuilder", [f"capability {capability.id} has unknown principal {capability.principal_id}"]
                )
            if capability.service != "s3":
                continue
            for target_resource in s3_targets:
                if not capability_matches_resource(
                    capability, target_resource.resource_arn, resource_type="S3Bucket"
                ):
                    continue
                target_node = node_by_resource_id[target_resource.id]
                for access in capability.access:
                    if access.value not in {"READ", "WRITE"}:
                        continue
                    self._add_edge(edges, GraphEdge(
                        source_id=principal_node.id,
                        target_id=target_node.id,
                        edge_type=f"CAN_{access.value}",
                        edge_class="PERMISSION",
                        source_account_id=principal_node.account_id,
                        target_account_id=target_node.account_id,
                        traversal_allowed=True,
                        finding_ids=list(capability.source_finding_ids),
                        capability_ids=[capability.id],
                        evidence={"capabilities": {capability.id: {
                            "actions": list(capability.actions),
                            "resource_patterns": list(capability.resource_patterns),
                            "source_policy_ids": list(capability.source_policy_ids),
                            "conditions": dict(capability.conditions),
                        }}},
                        assumptions=list(capability.assumptions),
                        confidence=capability.confidence,
                        source_snapshot_ids=sorted(set([snapshot_id, *capability.source_snapshot_ids])),
                        observed_at=capability.observed_at,
                    ))

        node_values = sorted(nodes.values(), key=lambda item: item.id)
        edge_values = sorted(edges.values(), key=lambda item: item.id)
        edge_classes = Counter(item.edge_class.value for item in edge_values)
        node_types = Counter(item.node_type for item in node_values)
        account_id = snapshot.context.account_id
        coverage = self._coverage(snapshot)
        document = GraphDocument(
            source_snapshot_ids=sorted(set([
                snapshot_id,
                *(source for item in capability_values for source in item.source_snapshot_ids),
            ])),
            account_ids=[account_id] if account_id else sorted(accounts),
            regions=sorted({item.region for item in node_values if item.region != "global"}),
            nodes=node_values,
            edges=edge_values,
            coverage=coverage,
            summary={
                "node_count": len(node_values),
                "edge_count": len(edge_values),
                "resource_node_count": len(resources),
                "finding_node_count": len(finding_nodes),
                "capability_count": len(capability_values),
                "traversal_edge_count": sum(item.traversal_allowed for item in edge_values),
                "node_type_counts": dict(sorted(node_types.items())),
                "edge_class_counts": dict(sorted(edge_classes.items())),
            },
            generated_at=snapshot.observed_at,
        )
        self.last_networkx_graph = self.to_networkx(document)
        return document

    @staticmethod
    def _find_resource(finding: Finding, resources: list[Resource]) -> Resource | None:
        candidates = [
            item for item in resources
            if item.account_id == finding.account_id
            and item.resource_type == finding.resource_type
            and (finding.region is None or item.region == finding.region)
        ]
        if finding.resource_arn:
            return next((item for item in candidates if item.resource_arn == finding.resource_arn), None)
        if finding.resource_id:
            return next((item for item in candidates if item.resource_id == finding.resource_id), None)
        return None

    @staticmethod
    def _proposal_edge(proposal: EdgeProposal, finding: Finding, snapshot_id: str) -> GraphEdge:
        return GraphEdge(
            source_id=proposal.source_id,
            target_id=proposal.target_id,
            edge_type=proposal.edge_type,
            edge_class=proposal.edge_class,
            source_account_id=proposal.source_account_id,
            target_account_id=proposal.target_account_id,
            traversal_allowed=proposal.traversal_allowed,
            finding_ids=[finding.id],
            evidence=dict(proposal.evidence),
            assumptions=list(proposal.assumptions),
            confidence=finding.confidence,
            source_snapshot_ids=[snapshot_id],
            observed_at=finding.observed_at,
        )

    @staticmethod
    def _add_edge(edges: dict[str, GraphEdge], candidate: GraphEdge) -> None:
        existing = edges.get(candidate.id)
        if existing is None:
            edges[candidate.id] = candidate
            return
        existing.finding_ids = sorted(set(existing.finding_ids + candidate.finding_ids))
        existing.capability_ids = sorted(set(existing.capability_ids + candidate.capability_ids))
        existing.assumptions = sorted(set(existing.assumptions + candidate.assumptions))
        existing.source_snapshot_ids = sorted(set(existing.source_snapshot_ids + candidate.source_snapshot_ids))
        existing.confidence = _lower_confidence(existing.confidence, candidate.confidence)
        for key, value in candidate.evidence.items():
            if isinstance(value, dict) and isinstance(existing.evidence.get(key), dict):
                existing.evidence[key].update(value)
            else:
                existing.evidence.setdefault(key, value)

    @staticmethod
    def _coverage(snapshot: InventorySnapshot) -> dict:
        account_id = snapshot.context.account_id or "unknown"
        region = snapshot.context.region
        return {
            account_id: {
                region: {
                    item.collector: item.manifest_entry()
                    for item in sorted(snapshot.collector_results, key=lambda value: value.collector)
                }
            }
        }

    @staticmethod
    def to_networkx(document: GraphDocument) -> nx.MultiDiGraph:
        graph = nx.MultiDiGraph(
            graph_id=document.graph_id,
            schema_version=document.schema_version,
            coverage=document.coverage,
            summary=document.summary,
        )
        for node in document.nodes:
            graph.add_node(node.id, **node.to_dict())
        for edge in document.edges:
            graph.add_edge(edge.source_id, edge.target_id, key=edge.id, **edge.to_dict())
        return graph


__all__ = ["GraphBuilder"]
