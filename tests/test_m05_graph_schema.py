import json
import unittest

from core.graph_schema import (
    GRAPH_SCHEMA_VERSION,
    Capability,
    GraphDocument,
    GraphEdge,
    GraphNode,
)
from core.schemas import SchemaValidationError


UTC_1 = "2026-09-06T00:00:00Z"
UTC_2 = "2026-09-06T01:00:00Z"
ACCOUNT_A = "111111111111"
ACCOUNT_B = "222222222222"
REGION = "ap-southeast-1"


def node(
    resource_id,
    node_type,
    *,
    account_id=ACCOUNT_A,
    region=REGION,
    name=None,
    snapshot_id="snapshot-a",
    observed_at=UTC_1,
):
    return GraphNode(
        provider="aws",
        partition="AWS",
        node_type=node_type,
        resource_id=resource_id,
        resource_arn=None,
        account_id=account_id,
        region=region,
        name=name,
        properties={"state": "available"},
        tags={"Environment": "lab"},
        source_snapshot_ids=[snapshot_id],
        observed_at=observed_at,
    )


def internet_node():
    return GraphNode(
        provider="AWS",
        partition="aws",
        node_type="Internet",
        resource_id="internet",
        resource_arn=None,
        account_id=None,
        region="global",
        source_snapshot_ids=["synthetic"],
        observed_at=UTC_1,
    )


def same_account_edge(source, target, edge_type="HAS_ROLE"):
    return GraphEdge(
        source_id=source.id,
        target_id=target.id,
        edge_type=edge_type,
        edge_class="STRUCTURAL",
        source_account_id=ACCOUNT_A,
        target_account_id=ACCOUNT_A,
        traversal_allowed=False,
        evidence={"collector": "fixture"},
        source_snapshot_ids=["snapshot-a"],
        observed_at=UTC_1,
    )


class M05GraphSchemaTests(unittest.TestCase):
    def test_graph_node_round_trip_and_stable_identity(self):
        first = node("i-001", "EC2Instance", name="web", observed_at=UTC_1)
        second = node("i-001", "EC2Instance", name="renamed", observed_at=UTC_2)

        self.assertEqual(first.provider, "AWS")
        self.assertEqual(first.partition, "aws")
        self.assertEqual(first.id, second.id)
        self.assertEqual(GraphNode.from_dict(first.to_dict()).to_dict(), first.to_dict())

    def test_same_resource_name_in_different_accounts_has_different_id(self):
        first = node("shared-role", "IAMRole", account_id=ACCOUNT_A, name="shared")
        second = node(
            "shared-role",
            "IAMRole",
            account_id=ACCOUNT_B,
            name="shared",
            snapshot_id="snapshot-b",
        )

        self.assertNotEqual(first.id, second.id)

    def test_internet_is_global_but_other_nodes_require_account(self):
        self.assertIsNone(internet_node().account_id)
        with self.assertRaisesRegex(SchemaValidationError, "account_id is required"):
            node("i-invalid", "EC2Instance", account_id=None)

    def test_capability_is_canonical_and_stable_across_order_and_time(self):
        first = Capability(
            principal_id="graph-node-role",
            service="S3",
            actions=["s3:PutObject", "s3:GetObject"],
            access=["WRITE", "READ"],
            resource_patterns=["arn:aws:s3:::data/*", "arn:aws:s3:::data"],
            source_policy_ids=["policy-2", "policy-1"],
            source_finding_ids=["finding-2", "finding-1"],
            confidence="medium",
            assumptions=["SCP is not resolved"],
            conditions={"StringEquals": {"aws:PrincipalOrgID": "o-example"}},
            source_snapshot_ids=["snapshot-a"],
            observed_at=UTC_1,
        )
        second = Capability(
            principal_id="graph-node-role",
            service="s3",
            actions=["S3:GetObject", "S3:PutObject"],
            access=["READ", "WRITE"],
            resource_patterns=["arn:aws:s3:::data", "arn:aws:s3:::data/*"],
            source_policy_ids=["policy-1"],
            source_finding_ids=["finding-1"],
            confidence="MEDIUM",
            assumptions=["SCP is not resolved"],
            conditions={"StringEquals": {"aws:PrincipalOrgID": "o-example"}},
            source_snapshot_ids=["snapshot-a"],
            observed_at=UTC_2,
        )

        self.assertEqual(first.id, second.id)
        self.assertEqual(first.actions, ["s3:getobject", "s3:putobject"])
        self.assertEqual([item.value for item in first.access], ["READ", "WRITE"])
        self.assertEqual(Capability.from_dict(first.to_dict()).to_dict(), first.to_dict())

    def test_capability_rejects_empty_or_invalid_access(self):
        common = {
            "principal_id": "role",
            "service": "s3",
            "actions": ["s3:GetObject"],
            "resource_patterns": ["*"],
            "source_policy_ids": ["policy-a"],
            "source_snapshot_ids": ["snapshot-a"],
            "observed_at": UTC_1,
        }
        with self.assertRaisesRegex(SchemaValidationError, "access must not be empty"):
            Capability(access=[], **common)
        with self.assertRaisesRegex(SchemaValidationError, "access must be one of"):
            Capability(access=["EXECUTE_UNKNOWN"], **common)

    def test_graph_edge_round_trip_and_stable_identity(self):
        source = node("profile", "IAMInstanceProfile")
        target = node("role", "IAMRole")
        first = same_account_edge(source, target)
        second_payload = first.to_dict()
        second_payload["observed_at"] = UTC_2
        second_payload["evidence"] = {"collector": "new-snapshot"}
        second = GraphEdge.from_dict(second_payload)

        self.assertEqual(first.id, second.id)
        self.assertEqual(GraphEdge.from_dict(first.to_dict()).to_dict(), first.to_dict())

    def test_edge_rejects_self_loop_invalid_enum_and_annotation_traversal(self):
        source = node("role", "IAMRole")
        common = {
            "source_id": source.id,
            "target_id": source.id,
            "edge_type": "HAS_ROLE",
            "edge_class": "STRUCTURAL",
            "source_account_id": ACCOUNT_A,
            "target_account_id": ACCOUNT_A,
            "source_snapshot_ids": ["snapshot-a"],
            "observed_at": UTC_1,
        }
        with self.assertRaisesRegex(SchemaValidationError, "must be different"):
            GraphEdge(**common)

        common["target_id"] = "graph-node-other"
        common["edge_class"] = "UNKNOWN_CLASS"
        with self.assertRaisesRegex(SchemaValidationError, "edge_class must be one of"):
            GraphEdge(**common)

        common["edge_class"] = "ANNOTATION"
        common["traversal_allowed"] = True
        with self.assertRaisesRegex(SchemaValidationError, "ANNOTATION"):
            GraphEdge(**common)

    def test_cross_account_edge_requires_two_different_accounts(self):
        role_a = node("caller", "IAMRole", account_id=ACCOUNT_A)
        role_b = node(
            "target",
            "IAMRole",
            account_id=ACCOUNT_B,
            snapshot_id="snapshot-b",
        )
        edge = GraphEdge(
            source_id=role_a.id,
            target_id=role_b.id,
            edge_type="CAN_ASSUME_CROSS_ACCOUNT",
            edge_class="PERMISSION",
            source_account_id=ACCOUNT_A,
            target_account_id=ACCOUNT_B,
            cross_account=True,
            traversal_allowed=True,
            source_snapshot_ids=["snapshot-a", "snapshot-b"],
            observed_at=UTC_1,
        )
        self.assertTrue(edge.cross_account)

        payload = edge.to_dict()
        payload["cross_account"] = False
        payload["id"] = None
        with self.assertRaisesRegex(SchemaValidationError, "require cross_account=true"):
            GraphEdge.from_dict(payload)

    def test_graph_document_round_trip_is_sorted_and_deterministic(self):
        internet = internet_node()
        instance = node("i-001", "EC2Instance")
        exposure = GraphEdge(
            source_id=internet.id,
            target_id=instance.id,
            edge_type="REACHABLE_FROM_INTERNET",
            edge_class="NETWORK",
            source_account_id=None,
            target_account_id=ACCOUNT_A,
            traversal_allowed=True,
            finding_ids=["finding-network"],
            evidence={"public_ip": "203.0.113.10"},
            source_snapshot_ids=["snapshot-a"],
            observed_at=UTC_1,
        )
        first = GraphDocument(
            source_snapshot_ids=["snapshot-a"],
            account_ids=[ACCOUNT_A],
            regions=[REGION],
            nodes=[instance, internet],
            edges=[exposure],
            coverage={ACCOUNT_A: {REGION: {"EC2": "COMPLETE"}}},
            summary={"node_count": 2, "edge_count": 1},
            generated_at=UTC_1,
        )
        second = GraphDocument(
            source_snapshot_ids=["snapshot-a"],
            account_ids=[ACCOUNT_A],
            regions=[REGION],
            nodes=[internet, instance],
            edges=[exposure],
            coverage={ACCOUNT_A: {REGION: {"EC2": "COMPLETE"}}},
            summary={"node_count": 2, "edge_count": 1},
            generated_at=UTC_2,
        )

        payload = first.to_dict()
        restored = GraphDocument.from_dict(json.loads(json.dumps(payload))).to_dict()
        self.assertEqual(restored, payload)
        self.assertEqual(first.graph_id, second.graph_id)
        self.assertEqual(
            [item["id"] for item in payload["nodes"]],
            sorted(item["id"] for item in payload["nodes"]),
        )

    def test_graph_document_rejects_dangling_edge_and_duplicates(self):
        source = node("profile", "IAMInstanceProfile")
        target = node("role", "IAMRole")
        valid_edge = same_account_edge(source, target)
        dangling = GraphEdge(
            source_id=source.id,
            target_id="graph-node-missing",
            edge_type="HAS_ROLE",
            edge_class="STRUCTURAL",
            source_account_id=ACCOUNT_A,
            target_account_id=ACCOUNT_A,
            source_snapshot_ids=["snapshot-a"],
            observed_at=UTC_1,
        )
        common = {
            "source_snapshot_ids": ["snapshot-a"],
            "account_ids": [ACCOUNT_A],
            "regions": [REGION],
            "coverage": {},
            "summary": {},
            "generated_at": UTC_1,
        }
        with self.assertRaisesRegex(SchemaValidationError, "missing target"):
            GraphDocument(nodes=[source], edges=[dangling], **common)
        with self.assertRaisesRegex(SchemaValidationError, "duplicate IDs"):
            GraphDocument(nodes=[source, source, target], edges=[valid_edge], **common)
        with self.assertRaisesRegex(SchemaValidationError, "duplicate IDs"):
            GraphDocument(nodes=[source, target], edges=[valid_edge, valid_edge], **common)

    def test_graph_document_rejects_account_mismatch_bad_summary_and_unknown_field(self):
        source = node("profile", "IAMInstanceProfile")
        target = node("role", "IAMRole")
        edge = same_account_edge(source, target)
        with self.assertRaisesRegex(SchemaValidationError, "account_ids must include"):
            GraphDocument(
                source_snapshot_ids=["snapshot-a"],
                account_ids=[],
                regions=[REGION],
                nodes=[source, target],
                edges=[edge],
                coverage={},
                summary={},
                generated_at=UTC_1,
            )
        with self.assertRaisesRegex(SchemaValidationError, "summary.node_count"):
            GraphDocument(
                source_snapshot_ids=["snapshot-a"],
                account_ids=[ACCOUNT_A],
                regions=[REGION],
                nodes=[source, target],
                edges=[edge],
                coverage={},
                summary={"node_count": 99, "edge_count": 1},
                generated_at=UTC_1,
            )

        payload = node("i-unknown", "EC2Instance").to_dict()
        payload["unexpected"] = True
        with self.assertRaisesRegex(SchemaValidationError, "unknown fields"):
            GraphNode.from_dict(payload)

    def test_invalid_schema_timestamp_and_nonserializable_evidence_are_rejected(self):
        payload = node("i-invalid", "EC2Instance").to_dict()
        payload["schema_version"] = "2.0"
        with self.assertRaisesRegex(SchemaValidationError, "schema_version"):
            GraphNode.from_dict(payload)

        payload = node("i-invalid", "EC2Instance").to_dict()
        payload["observed_at"] = "2026-09-06 00:00:00"
        with self.assertRaisesRegex(SchemaValidationError, "UTC timestamp"):
            GraphNode.from_dict(payload)

        source = node("source", "IAMRole")
        target = node("target", "S3Bucket")
        with self.assertRaisesRegex(SchemaValidationError, "JSON-serializable"):
            GraphEdge(
                source_id=source.id,
                target_id=target.id,
                edge_type="CAN_READ",
                edge_class="PERMISSION",
                source_account_id=ACCOUNT_A,
                target_account_id=ACCOUNT_A,
                evidence={"not_json": {1, 2}},
                source_snapshot_ids=["snapshot-a"],
                observed_at=UTC_1,
            )

    def test_schema_version_constant_is_explicit(self):
        self.assertEqual(GRAPH_SCHEMA_VERSION, "1.0")


if __name__ == "__main__":
    unittest.main()
