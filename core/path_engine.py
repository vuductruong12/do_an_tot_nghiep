from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any

from core.graph_schema import GraphDocument, GraphEdge, GraphEdgeClass, GraphNode
from core.path_schema import AttackPathResult, PathStatus, PathTemplate
from core.schemas import Confidence, SchemaValidationError


_CONFIDENCE_ORDER = {
    Confidence.UNKNOWN: 0,
    Confidence.LOW: 1,
    Confidence.MEDIUM: 2,
    Confidence.HIGH: 3,
}


@dataclass(frozen=True)
class _QueueState:
    current_node_id: str
    transition_index: int
    visited_node_ids: tuple[str, ...]
    path_edge_ids: tuple[str, ...]
    assumptions: tuple[str, ...]


class PathEngine:
    """Find template-constrained paths in a validated GraphDocument."""

    def find_paths(
        self,
        graph: GraphDocument,
        template: PathTemplate,
        *,
        max_depth: int | None = None,
        max_paths: int | None = None,
    ) -> list[AttackPathResult]:
        if not isinstance(graph, GraphDocument):
            raise SchemaValidationError("PathEngine", ["graph must be a GraphDocument"])
        if not isinstance(template, PathTemplate):
            raise SchemaValidationError("PathEngine", ["template must be a PathTemplate"])
        depth_limit = self._limit("max_depth", max_depth, template.max_depth)
        path_limit = self._limit("max_paths", max_paths, template.max_paths)

        nodes = {item.id: item for item in graph.nodes}
        edges = {item.id: item for item in graph.edges}
        adjacency: dict[str, list[GraphEdge]] = {}
        for edge in graph.edges:
            adjacency.setdefault(edge.source_id, []).append(edge)
        for values in adjacency.values():
            values.sort(key=lambda item: item.id)

        first = template.transitions[0]
        starts = sorted(
            (item for item in graph.nodes if item.node_type in first.from_node_types),
            key=lambda item: item.id,
        )
        queue = deque(
            _QueueState(item.id, 0, (item.id,), (), tuple(template.required_assumptions))
            for item in starts
        )
        found: dict[str, AttackPathResult] = {}

        while queue and len(found) < path_limit:
            state = queue.popleft()
            if state.transition_index >= len(template.transitions):
                current = nodes[state.current_node_id]
                if self._matches_target(current, template):
                    result = self._build_result(graph, template, state, nodes, edges)
                    found.setdefault(result.id, result)
                continue
            if len(state.path_edge_ids) >= depth_limit:
                continue

            transition = template.transitions[state.transition_index]
            current = nodes[state.current_node_id]
            if current.node_type not in transition.from_node_types:
                continue
            for edge in adjacency.get(current.id, []):
                target = nodes[edge.target_id]
                if target.id in state.visited_node_ids:
                    continue
                if not self._matches_transition(edge, target, transition):
                    continue
                queue.append(_QueueState(
                    current_node_id=target.id,
                    transition_index=state.transition_index + 1,
                    visited_node_ids=(*state.visited_node_ids, target.id),
                    path_edge_ids=(*state.path_edge_ids, edge.id),
                    assumptions=tuple(sorted(set((*state.assumptions, *edge.assumptions)))),
                ))

        return sorted(found.values(), key=lambda item: item.id)

    @staticmethod
    def _limit(name: str, requested: int | None, template_value: int) -> int:
        if requested is None:
            return template_value
        if not isinstance(requested, int) or isinstance(requested, bool) or requested < 1:
            raise SchemaValidationError("PathEngine", [f"{name} must be a positive integer"])
        return min(requested, template_value)

    @staticmethod
    def _matches_transition(edge, target, transition) -> bool:
        if edge.edge_class == GraphEdgeClass.ANNOTATION:
            return False
        if edge.edge_type not in transition.edge_types:
            return False
        if edge.edge_class not in transition.edge_classes:
            return False
        if target.node_type not in transition.to_node_types:
            return False
        # Structural edges are inert by default and become usable only when a
        # template explicitly names their type/class. Other edge classes must
        # also be marked traversable by the graph builder.
        if edge.edge_class != GraphEdgeClass.STRUCTURAL and not edge.traversal_allowed:
            return False
        return True

    @staticmethod
    def _matches_target(node: GraphNode, template: PathTemplate) -> bool:
        target = template.target
        if node.node_type not in target.node_types:
            return False
        if any(node.tags.get(key) != value for key, value in target.tags.items()):
            return False
        if any(node.properties.get(key) != value for key, value in target.properties.items()):
            return False
        return True

    @staticmethod
    def _build_result(graph, template, state, nodes, edges):
        path_nodes = [nodes[item] for item in state.visited_node_ids]
        path_edges = [edges[item] for item in state.path_edge_ids]
        account_ids = sorted({item.account_id for item in path_nodes if item.account_id})
        finding_ids = sorted({value for edge in path_edges for value in edge.finding_ids})
        confidence = min(
            (edge.confidence for edge in path_edges),
            key=lambda item: _CONFIDENCE_ORDER[item],
            default=Confidence.HIGH,
        )
        steps = []
        explanation = []
        for source, edge, target in zip(path_nodes, path_edges, path_nodes[1:]):
            explanation.append(
                f"{source.node_type} {source.name or source.resource_id or source.id} "
                f"--{edge.edge_type}--> "
                f"{target.node_type} {target.name or target.resource_id or target.id}."
            )
            steps.append({
                "source_id": source.id,
                "target_id": target.id,
                "edge_id": edge.id,
                "edge_type": edge.edge_type,
                "edge_class": edge.edge_class.value,
                "finding_ids": list(edge.finding_ids),
                "capability_ids": list(edge.capability_ids),
                "evidence": dict(edge.evidence),
                "assumptions": list(edge.assumptions),
                "confidence": edge.confidence.value,
            })
        status = template.default_status
        if status == PathStatus.CONFIRMED and confidence == Confidence.UNKNOWN:
            status = PathStatus.POTENTIAL
        if status == PathStatus.CONFIRMED and any(
            PathEngine._has_unresolved_assume_condition(edge) for edge in path_edges
        ):
            status = PathStatus.POTENTIAL
        return AttackPathResult(
            path_rule_id=template.path_rule_id,
            path_rule_version=template.version,
            name=template.name,
            severity=template.severity,
            status=status,
            account_ids=account_ids,
            cross_account=len(account_ids) > 1,
            entry_point=path_nodes[0].id,
            target=path_nodes[-1].id,
            path_node_ids=list(state.visited_node_ids),
            path_edge_ids=list(state.path_edge_ids),
            contributing_findings=finding_ids,
            detection_context=[],
            explanation=explanation,
            confidence=confidence,
            assumptions=list(state.assumptions),
            evidence={
                "graph_id": graph.graph_id,
                "template_id": template.id,
                "steps": steps,
            },
        )

    @staticmethod
    def _has_unresolved_assume_condition(edge: GraphEdge) -> bool:
        """Keep conditional role assumption visible without overstating certainty."""
        if edge.edge_type not in {"CAN_ASSUME", "CAN_ASSUME_CROSS_ACCOUNT"}:
            return False
        evidence = edge.evidence if isinstance(edge.evidence, dict) else {}
        trust = evidence.get("trust", {})
        records = trust.get("records", []) if isinstance(trust, dict) else []
        if any(isinstance(item, dict) and bool(item.get("condition")) for item in records):
            return True
        capabilities = evidence.get("identity_capabilities", {})
        if isinstance(capabilities, dict):
            return any(
                isinstance(item, dict) and bool(item.get("conditions"))
                for item in capabilities.values()
            )
        return False


__all__ = ["PathEngine"]
