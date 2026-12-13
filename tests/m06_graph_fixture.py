from __future__ import annotations

import json
from pathlib import Path

from core.graph_schema import GraphDocument, GraphEdge, GraphNode


NOW = "2026-09-06T06:30:00Z"
SNAPSHOT_ID = "snapshot-m06-fixture"


def load_json(path: str | Path):
    with Path(path).open("r", encoding="utf-8") as handle:
        return json.load(handle)


def build_graph(payload: dict) -> GraphDocument:
    nodes = {}
    for value in payload.get("nodes", []):
        node = GraphNode(
            provider="AWS",
            partition="aws",
            node_type=value["node_type"],
            resource_id=value.get("resource_id"),
            resource_arn=value.get("resource_arn"),
            account_id=value.get("account_id"),
            region=value["region"],
            name=value.get("name", value["key"]),
            properties=value.get("properties", {}),
            tags=value.get("tags", {}),
            source_snapshot_ids=[SNAPSHOT_ID],
            observed_at=NOW,
        )
        nodes[value["key"]] = node

    edges = []
    for value in payload.get("edges", []):
        source = nodes[value["source"]]
        target = nodes[value["target"]]
        cross_account = bool(
            source.account_id
            and target.account_id
            and source.account_id != target.account_id
        )
        edges.append(GraphEdge(
            source_id=source.id,
            target_id=target.id,
            edge_type=value["edge_type"],
            edge_class=value["edge_class"],
            source_account_id=source.account_id,
            target_account_id=target.account_id,
            cross_account=cross_account,
            traversal_allowed=value.get("traversal_allowed", False),
            finding_ids=value.get("finding_ids", []),
            capability_ids=value.get("capability_ids", []),
            evidence=value.get("evidence", {}),
            assumptions=value.get("assumptions", []),
            confidence=value.get("confidence", "HIGH"),
            source_snapshot_ids=[SNAPSHOT_ID],
            observed_at=NOW,
        ))

    node_values = sorted(nodes.values(), key=lambda item: item.id)
    edge_values = sorted(edges, key=lambda item: item.id)
    return GraphDocument(
        source_snapshot_ids=[SNAPSHOT_ID],
        account_ids=sorted({item.account_id for item in node_values if item.account_id}),
        regions=sorted({item.region for item in node_values if item.region != "global"}),
        nodes=node_values,
        edges=edge_values,
        coverage={"mode": "fixture", "complete": True},
        summary={"node_count": len(node_values), "edge_count": len(edge_values)},
        generated_at=NOW,
    )


__all__ = ["NOW", "build_graph", "load_json"]
