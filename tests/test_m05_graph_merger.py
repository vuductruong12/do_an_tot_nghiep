import inspect
import json
import unittest
from pathlib import Path

import networkx as nx

from core.graph_builder import GraphBuilder
from core.graph_merger import GraphMerger
from core.graph_schema import Capability, GraphDocument, GraphNode
from core.inventory import CollectorResult, InventorySnapshot
from core.runtime import ScanContext
from core.schemas import Relationship, Resource, SchemaValidationError


NOW = "2026-09-06T05:00:00Z"
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "m05" / "cross_account"


def load_fixture(name="positive.json"):
    with (FIXTURES / name).open("r", encoding="utf-8") as handle:
        return json.load(handle)


def resource(account, kind, resource_id, arn=None, *, properties=None, tags=None):
    return Resource(
        resource_type=kind,
        resource_id=resource_id,
        resource_arn=arn,
        account_id=account,
        region="ap-southeast-1",
        name=resource_id,
        properties=properties or {},
        tags=tags or {},
        observed_at=NOW,
    )


def make_snapshot(account, snapshot_id, resources, relationships=()):
    context = ScanContext.offline()
    context.account_id = account
    context.session_id = snapshot_id
    return InventorySnapshot(context, [CollectorResult(
        collector="fixture",
        resources=list(resources),
        relationships=list(relationships),
        attempted_operations=1,
        successful_operations=1,
    )], observed_at=NOW)


def build_case(overrides=None):
    values = load_fixture()
    values.update(overrides or {})
    account_a = values["account_a"]
    account_b = values["account_b"]
    principal = resource(
        account_a,
        values.get("principal_type", "IAMRole"),
        values["principal_name"],
        values["principal_arn"],
    )
    target_role = resource(
        account_b,
        "IAMRole",
        values["target_role_name"],
        values["target_role_arn"],
        properties={"trust_policy": {"Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": values["trusted_principal_arn"]},
            "Action": values["trust_action"],
        }}},
    )
    external = resource(
        account_b,
        "ExternalPrincipal",
        f"AWS:{values['trusted_principal_arn']}",
        values["trusted_principal_arn"] if values["trusted_principal_arn"].startswith("arn:") else None,
        properties={"principal_type": "AWS"},
    )
    bucket = resource(
        account_b,
        "S3Bucket",
        values["bucket_name"],
        values["bucket_arn"],
        tags={"Sensitive": "true"},
    )
    trust = Relationship(
        source_id=target_role.id,
        target_id=external.id,
        relationship_type="TRUSTS",
        account_id=account_b,
        region="ap-southeast-1",
        evidence={"action": values["trust_action"], "condition": values.get("trust_condition", {})},
        observed_at=NOW,
    )
    source_snapshot = make_snapshot(account_a, "snapshot-account-a", [principal])
    target_snapshot = make_snapshot(account_b, "snapshot-account-b", [target_role, external, bucket], [trust])
    assume = Capability(
        principal_id=principal.id,
        service="sts",
        actions=["sts:AssumeRole"],
        access=["ASSUME"],
        resource_patterns=[values["assume_resource"]],
        source_policy_ids=["policy-account-a-assume"],
        confidence="MEDIUM",
        assumptions=["identity policy scope is collected"],
        conditions=values.get("assume_conditions", {}),
        source_snapshot_ids=["snapshot-account-a"],
        observed_at=NOW,
    )
    s3 = Capability(
        principal_id=target_role.id,
        service="s3",
        actions=["s3:GetObject"],
        access=["READ"],
        resource_patterns=[values["s3_resource"]],
        source_policy_ids=["policy-account-b-s3"],
        confidence="MEDIUM",
        source_snapshot_ids=["snapshot-account-b"],
        observed_at=NOW,
    )
    source_graph = GraphBuilder().build(source_snapshot, capabilities=[assume])
    target_graph = GraphBuilder().build(target_snapshot, capabilities=[s3])
    return values, principal, target_role, external, bucket, assume, s3, source_graph, target_graph


def types(graph):
    return [item.edge_type for item in graph.edges]


class GraphMergerTests(unittest.TestCase):
    def test_positive_cross_account_requires_permission_and_trust(self):
        values, principal, target_role, _, _, assume, s3, source, target = build_case()
        merger = GraphMerger()
        graph = merger.merge([source, target], [assume, s3])
        edge = next(item for item in graph.edges if item.edge_type == "CAN_ASSUME_CROSS_ACCOUNT")
        principal_node = next(
            item for item in graph.nodes
            if item.resource_arn == principal.resource_arn and item.node_type == "IAMRole"
        )
        role_node = next(
            item for item in graph.nodes
            if item.resource_arn == target_role.resource_arn and item.node_type == "IAMRole"
        )
        self.assertEqual((edge.source_id, edge.target_id), (principal_node.id, role_node.id))
        self.assertTrue(edge.cross_account)
        self.assertTrue(edge.traversal_allowed)
        self.assertEqual(edge.source_account_id, values["account_a"])
        self.assertEqual(edge.target_account_id, values["account_b"])
        self.assertIn(assume.id, edge.capability_ids)
        self.assertIn("trust", edge.evidence)
        self.assertIsInstance(merger.last_networkx_graph, nx.MultiDiGraph)

    def test_external_principal_resolves_by_exact_arn_and_keeps_provenance(self):
        _, principal, _, external, _, assume, s3, source, target = build_case()
        graph = GraphMerger().merge([target, source], [s3, assume])
        placeholder = next(item for item in graph.nodes if item.resource_arn == external.resource_arn and item.node_type == "ExternalPrincipal")
        actual = next(item for item in graph.nodes if item.resource_arn == principal.resource_arn and item.node_type == "IAMRole")
        resolution = next(item for item in graph.edges if item.edge_type == "RESOLVES_TO")
        self.assertEqual((resolution.source_id, resolution.target_id), (placeholder.id, actual.id))
        self.assertEqual(resolution.evidence["match"], "EXACT_ARN")
        self.assertEqual(set(resolution.source_snapshot_ids), {"snapshot-account-a", "snapshot-account-b"})
        self.assertIn("TRUSTS_PRINCIPAL", types(graph))

    def test_wrong_trust_principal_does_not_resolve_or_assume(self):
        negative = load_fixture("negative.json")["cases"]["wrong_trust_principal"]
        _, _, _, _, _, assume, s3, source, target = build_case(negative)
        graph = GraphMerger().merge([source, target], [assume, s3])
        self.assertNotIn("CAN_ASSUME_CROSS_ACCOUNT", types(graph))
        self.assertNotIn("RESOLVES_TO", types(graph))

    def test_trust_without_identity_permission_does_not_assume(self):
        _, _, _, _, _, _, s3, source, target = build_case()
        graph = GraphMerger().merge([source, target], [s3])
        self.assertIn("TRUSTS_PRINCIPAL", types(graph))
        self.assertNotIn("CAN_ASSUME_CROSS_ACCOUNT", types(graph))

    def test_wrong_target_role_pattern_does_not_assume(self):
        negative = load_fixture("negative.json")["cases"]["wrong_target_role"]
        _, _, _, _, _, assume, s3, source, target = build_case(negative)
        graph = GraphMerger().merge([source, target], [assume, s3])
        self.assertNotIn("CAN_ASSUME_CROSS_ACCOUNT", types(graph))

    def test_non_assume_trust_action_does_not_create_trust_or_assume_edge(self):
        _, _, _, _, _, assume, s3, source, target = build_case({"trust_action": "sts:TagSession"})
        graph = GraphMerger().merge([source, target], [assume, s3])
        self.assertIn("RESOLVES_TO", types(graph))
        self.assertNotIn("TRUSTS_PRINCIPAL", types(graph))
        self.assertNotIn("CAN_ASSUME_CROSS_ACCOUNT", types(graph))

    def test_trust_action_list_must_contain_assume_role(self):
        _, _, _, _, _, assume, s3, source, target = build_case({
            "trust_action": ["sts:TagSession", "sts:AssumeRole"]
        })
        graph = GraphMerger().merge([source, target], [assume, s3])
        self.assertIn("CAN_ASSUME_CROSS_ACCOUNT", types(graph))

    def test_wildcard_principal_is_not_resolved_to_a_specific_identity(self):
        _, _, _, _, _, assume, s3, source, target = build_case({
            "trusted_principal_arn": "*"
        })
        graph = GraphMerger().merge([source, target], [assume, s3])
        self.assertNotIn("RESOLVES_TO", types(graph))
        self.assertNotIn("CAN_ASSUME_CROSS_ACCOUNT", types(graph))

    def test_target_bucket_pattern_mismatch_has_no_read_edge(self):
        negative = load_fixture("negative.json")["cases"]["wrong_bucket"]
        _, _, _, _, _, assume, s3, source, target = build_case(negative)
        graph = GraphMerger().merge([source, target], [assume, s3])
        self.assertNotIn("CAN_READ", types(graph))
        self.assertIn("CAN_ASSUME_CROSS_ACCOUNT", types(graph))

    def test_same_resource_name_in_two_accounts_stays_distinct(self):
        account_a = "111111111111"
        account_b = "222222222222"
        first = resource(account_a, "IAMRole", "shared-name", f"arn:aws:iam::{account_a}:role/shared-name")
        second = resource(account_b, "IAMRole", "shared-name", f"arn:aws:iam::{account_b}:role/shared-name")
        graph_a = GraphBuilder().build(make_snapshot(account_a, "a", [first]), capabilities=[])
        graph_b = GraphBuilder().build(make_snapshot(account_b, "b", [second]), capabilities=[])
        merged = GraphMerger().merge([graph_a, graph_b])
        roles = [item for item in merged.nodes if item.node_type == "IAMRole"]
        self.assertEqual(len(roles), 2)
        self.assertEqual(len({item.id for item in roles}), 2)
        self.assertEqual({item.account_id for item in roles}, {account_a, account_b})

    def test_target_only_keeps_external_placeholder(self):
        _, _, _, external, _, assume, s3, _, target = build_case()
        graph = GraphMerger().merge([target], [assume, s3])
        self.assertTrue(any(
            item.node_type == "ExternalPrincipal" and item.resource_arn == external.resource_arn
            for item in graph.nodes
        ))
        self.assertNotIn("RESOLVES_TO", types(graph))
        self.assertNotIn("CAN_ASSUME_CROSS_ACCOUNT", types(graph))

    def test_merge_is_order_independent_and_round_trips(self):
        _, _, _, _, _, assume, s3, source, target = build_case()
        first = GraphMerger().merge([source, target], [assume, s3])
        second = GraphMerger().merge([target, source], [s3, assume])
        self.assertEqual(first.graph_id, second.graph_id)
        self.assertEqual(first.to_dict(), second.to_dict())
        self.assertEqual(GraphDocument.from_dict(first.to_dict()).to_dict(), first.to_dict())

    def test_duplicate_internet_node_merges_snapshot_provenance(self):
        _, _, _, _, _, assume, s3, source, target = build_case()
        graph = GraphMerger().merge([source, target], [assume, s3])
        internet = [item for item in graph.nodes if item.node_type == "Internet"]
        self.assertEqual(len(internet), 1)
        self.assertEqual(set(internet[0].source_snapshot_ids), {"snapshot-account-a", "snapshot-account-b"})

    def test_trust_condition_is_preserved_as_assumption(self):
        _, _, _, _, _, assume, s3, source, target = build_case({
            "trust_condition": {"StringEquals": {"sts:ExternalId": "expected"}}
        })
        graph = GraphMerger().merge([source, target], [assume, s3])
        edge = next(item for item in graph.edges if item.edge_type == "CAN_ASSUME_CROSS_ACCOUNT")
        self.assertTrue(any("condition" in item.lower() for item in edge.assumptions))
        self.assertEqual(edge.evidence["trust"]["records"][0]["condition"], {
            "StringEquals": {"sts:ExternalId": "expected"}
        })

    def test_different_partitions_and_empty_input_are_rejected(self):
        with self.assertRaisesRegex(SchemaValidationError, "at least one"):
            GraphMerger().merge([])
        aws = GraphNode(
            provider="AWS", partition="aws", node_type="Internet", resource_id="internet",
            resource_arn=None, account_id=None, region="global", source_snapshot_ids=["aws"], observed_at=NOW,
        )
        gov = GraphNode(
            provider="AWS", partition="aws-us-gov", node_type="Internet", resource_id="internet",
            resource_arn=None, account_id=None, region="global", source_snapshot_ids=["gov"], observed_at=NOW,
        )
        first = GraphDocument(["aws"], [], [], [aws], [], {}, {"node_count": 1, "edge_count": 0}, generated_at=NOW)
        second = GraphDocument(["gov"], [], [], [gov], [], {}, {"node_count": 1, "edge_count": 0}, generated_at=NOW)
        with self.assertRaisesRegex(SchemaValidationError, "different cloud partitions"):
            GraphMerger().merge([first, second])

    def test_merger_source_has_no_aws_sdk_or_bfs(self):
        source = inspect.getsource(__import__("core.graph_merger", fromlist=["GraphMerger"])).lower()
        self.assertNotIn("boto3", source)
        self.assertNotIn("botocore", source)
        self.assertNotIn("breadth_first", source)
        self.assertNotIn("bfs_", source)


if __name__ == "__main__":
    unittest.main()
