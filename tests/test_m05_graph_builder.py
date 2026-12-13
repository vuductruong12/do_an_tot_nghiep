import inspect
import json
import unittest
from pathlib import Path

import networkx as nx

from core.graph_builder import GraphBuilder
from core.graph_schema import Capability, GraphDocument
from core.inventory import CollectorResult, InventorySnapshot
from core.pipeline import CollectionRulePipeline
from core.runtime import ScanContext
from core.schemas import Finding, Relationship, Resource, SchemaValidationError
from tests.fixture_aws import FixtureSession


ACCOUNT = "123456789012"
REGION = "ap-southeast-1"
NOW = "2026-09-06T04:00:00Z"
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "m03"


def combined_fixture(scenario):
    services = {}
    for filename in (
        f"ec2_sg_{scenario}.json",
        f"iam_{scenario}.json",
        f"s3_{scenario}.json",
        f"detection_{scenario}.json",
    ):
        with (FIXTURES / filename).open("r", encoding="utf-8") as handle:
            services.update(json.load(handle)["services"])
    return {"scenario": f"combined_{scenario}", "services": services}


def context():
    value = ScanContext.offline(REGION)
    value.account_id = ACCOUNT
    value.session_id = "snapshot-builder"
    return value


def resource(resource_type, resource_id, *, arn=None, account=ACCOUNT, properties=None, tags=None):
    return Resource(
        resource_type=resource_type,
        resource_id=resource_id,
        resource_arn=arn,
        account_id=account,
        region=REGION,
        name=resource_id,
        properties=properties or {},
        tags=tags or {},
        observed_at=NOW,
    )


def snapshot(resources, relationships=()):
    return InventorySnapshot(context(), [CollectorResult(
        collector="fixture",
        resources=list(resources),
        relationships=list(relationships),
        attempted_operations=1,
        successful_operations=1,
    )], observed_at=NOW)


def relationship(source, target, relation, evidence=None):
    return Relationship(
        source_id=source.id,
        target_id=target.id,
        relationship_type=relation,
        account_id=ACCOUNT,
        region=REGION,
        evidence=evidence or {},
        observed_at=NOW,
    )


def finding(target, effect, *, category="NETWORK_EXPOSURE", tags=None, confidence="HIGH"):
    return Finding(
        rule_id=f"RULE_{effect.upper()}",
        rule_version="1.0.0",
        title=effect,
        service="AWS",
        resource_type=target.resource_type,
        resource_id=target.resource_id,
        resource_arn=target.resource_arn,
        account_id=target.account_id,
        region=target.region,
        severity="HIGH",
        category=category,
        confidence=confidence,
        description=f"Fixture finding for {effect}",
        evidence={"effect": effect},
        assumptions=["fixture assumption"],
        attack_effect=effect,
        tags=tags or [],
        observed_at=NOW,
    )


def capability(principal, actions, access, patterns, *, findings=None):
    return Capability(
        principal_id=principal.id,
        service="s3",
        actions=actions,
        access=access,
        resource_patterns=patterns,
        source_policy_ids=["policy-fixture"],
        source_finding_ids=findings or [],
        confidence="MEDIUM",
        assumptions=["effective permission is conditional"],
        source_snapshot_ids=["snapshot-builder"],
        observed_at=NOW,
    )


def edge_types(graph):
    return [item.edge_type for item in graph.edges]


class GraphBuilderTests(unittest.TestCase):
    def test_adds_internet_and_resource_nodes_to_multidigraph(self):
        instance = resource("EC2Instance", "i-1")
        builder = GraphBuilder()
        graph = builder.build(snapshot([instance]), capabilities=[])
        self.assertEqual({item.node_type for item in graph.nodes}, {"Internet", "EC2Instance"})
        self.assertIsInstance(builder.last_networkx_graph, nx.MultiDiGraph)
        self.assertEqual(builder.last_networkx_graph.number_of_nodes(), 2)

    def test_structural_edge_preserves_evidence_and_is_not_traversal(self):
        instance = resource("EC2Instance", "i-1")
        subnet = resource("Subnet", "subnet-1")
        relation = relationship(instance, subnet, "IN_SUBNET", {"source": "collector"})
        graph = GraphBuilder().build(snapshot([instance, subnet], [relation]), capabilities=[])
        edge = next(item for item in graph.edges if item.edge_type == "IN_SUBNET")
        self.assertEqual(edge.edge_class.value, "STRUCTURAL")
        self.assertFalse(edge.traversal_allowed)
        self.assertEqual(edge.evidence["relationships"][relation.id], {"source": "collector"})

    def test_internet_to_ec2_finding_creates_network_and_annotation_edges(self):
        instance = resource("EC2Instance", "i-public")
        item = finding(instance, "internet_to_ec2")
        graph = GraphBuilder().build(snapshot([instance]), [item], capabilities=[])
        network = next(edge for edge in graph.edges if edge.edge_type == "REACHABLE_FROM_INTERNET")
        annotation = next(edge for edge in graph.edges if edge.edge_type == "HAS_FINDING")
        self.assertEqual(network.edge_class.value, "NETWORK")
        self.assertTrue(network.traversal_allowed)
        self.assertIn(item.id, network.finding_ids)
        self.assertFalse(annotation.traversal_allowed)

    def test_security_group_finding_alone_does_not_create_reachability(self):
        group = resource("SecurityGroup", "sg-open")
        graph = GraphBuilder().build(
            snapshot([group]), [finding(group, "internet_ingress")], capabilities=[]
        )
        self.assertNotIn("REACHABLE_FROM_INTERNET", edge_types(graph))
        self.assertIn("HAS_FINDING", edge_types(graph))

    def test_metadata_condition_requires_instance_profile_role_chain(self):
        instance = resource("EC2Instance", "i-1")
        profile = resource("IAMInstanceProfile", "profile-1")
        role = resource("IAMRole", "role-1", arn=f"arn:aws:iam::{ACCOUNT}:role/role-1")
        relations = [
            relationship(instance, profile, "USES_INSTANCE_PROFILE"),
            relationship(profile, role, "HAS_ROLE"),
        ]
        item = finding(instance, "potential_metadata_credential_access", category="IDENTITY_ACCESS")
        graph = GraphBuilder().build(snapshot([instance, profile, role], relations), [item], capabilities=[])
        condition = next(edge for edge in graph.edges if edge.edge_type == "POTENTIAL_CREDENTIAL_ACCESS")
        self.assertEqual(condition.edge_class.value, "CONDITION")
        self.assertTrue(condition.traversal_allowed)

        no_role_graph = GraphBuilder().build(snapshot([instance]), [item], capabilities=[])
        self.assertNotIn("POTENTIAL_CREDENTIAL_ACCESS", edge_types(no_role_graph))

    def test_exact_capability_creates_read_and_write_only_for_matching_bucket(self):
        role = resource("IAMRole", "role-1", arn=f"arn:aws:iam::{ACCOUNT}:role/role-1")
        target = resource("S3Bucket", "target", arn="arn:aws:s3:::target")
        other = resource("S3Bucket", "other", arn="arn:aws:s3:::other")
        cap = capability(
            role,
            ["s3:GetObject", "s3:PutObject"],
            ["READ", "WRITE"],
            ["arn:aws:s3:::target/*"],
        )
        graph = GraphBuilder().build(snapshot([role, target, other]), capabilities=[cap])
        permissions = [edge for edge in graph.edges if edge.edge_class.value == "PERMISSION"]
        self.assertEqual({edge.edge_type for edge in permissions}, {"CAN_READ", "CAN_WRITE"})
        target_node = next(item for item in graph.nodes if item.resource_arn == target.resource_arn)
        self.assertTrue(all(edge.target_id == target_node.id for edge in permissions))
        self.assertTrue(all(edge.capability_ids == [cap.id] for edge in permissions))

    def test_wildcard_capability_creates_edges_without_findings(self):
        role = resource("IAMRole", "role-1", arn=f"arn:aws:iam::{ACCOUNT}:role/role-1")
        bucket = resource("S3Bucket", "target", arn="arn:aws:s3:::target")
        cap = capability(role, ["s3:*"], ["READ", "WRITE"], ["*"])
        graph = GraphBuilder().build(snapshot([role, bucket]), [], [cap])
        permission_edges = [edge for edge in graph.edges if edge.edge_class.value == "PERMISSION"]
        self.assertEqual({edge.edge_type for edge in permission_edges}, {"CAN_READ", "CAN_WRITE"})
        self.assertTrue(all(edge.finding_ids == [] for edge in permission_edges))

    def test_sts_candidate_does_not_create_assume_edge_before_trust_match(self):
        source = resource("IAMUser", "alice", arn=f"arn:aws:iam::{ACCOUNT}:user/alice")
        role = resource("IAMRole", "target", arn=f"arn:aws:iam::{ACCOUNT}:role/target")
        cap = Capability(
            principal_id=source.id,
            service="sts",
            actions=["sts:AssumeRole"],
            access=["ASSUME"],
            resource_patterns=[role.resource_arn],
            source_policy_ids=["policy-assume"],
            source_snapshot_ids=["snapshot-builder"],
            observed_at=NOW,
        )
        graph = GraphBuilder().build(snapshot([source, role]), capabilities=[cap])
        self.assertNotIn("CAN_ASSUME", edge_types(graph))

    def test_public_s3_findings_create_internet_permission_edges(self):
        bucket = resource("S3Bucket", "public", arn="arn:aws:s3:::public")
        read = finding(bucket, "public_s3_read", category="DATA_EXPOSURE")
        write = finding(bucket, "public_s3_write", category="DATA_EXPOSURE")
        graph = GraphBuilder().build(snapshot([bucket]), [read, write], capabilities=[])
        public_edges = [edge for edge in graph.edges if edge.source_account_id is None and edge.traversal_allowed]
        self.assertEqual({edge.edge_type for edge in public_edges}, {"CAN_READ", "CAN_WRITE"})

    def test_detection_gap_is_annotation_and_never_traversal(self):
        detector = resource("GuardDutyDetector", "detector-1")
        gap = finding(
            detector,
            "reduced_threat_detection",
            category="THREAT_DETECTION",
            tags=["detection_gap"],
        )
        graph = GraphBuilder().build(snapshot([detector]), [gap], capabilities=[])
        edge = next(item for item in graph.edges if item.edge_type == "HAS_DETECTION_GAP")
        self.assertEqual(edge.edge_class.value, "ANNOTATION")
        self.assertFalse(edge.traversal_allowed)
        self.assertNotIn(edge, [item for item in graph.edges if item.traversal_allowed])

    def test_unknown_attack_effect_is_annotation_only(self):
        bucket = resource("S3Bucket", "bucket", arn="arn:aws:s3:::bucket")
        graph = GraphBuilder().build(snapshot([bucket]), [finding(bucket, "future_effect")], capabilities=[])
        self.assertEqual(
            [edge.edge_type for edge in graph.edges if edge.edge_class.value != "ANNOTATION"],
            [],
        )

    def test_duplicate_permission_edges_merge_capability_provenance(self):
        role = resource("IAMRole", "role-1", arn=f"arn:aws:iam::{ACCOUNT}:role/role-1")
        bucket = resource("S3Bucket", "target", arn="arn:aws:s3:::target")
        first = capability(role, ["s3:GetObject"], ["READ"], ["arn:aws:s3:::target/*"])
        second = capability(role, ["s3:GetObject"], ["READ"], ["*"])
        graph = GraphBuilder().build(snapshot([role, bucket]), capabilities=[first, second])
        read_edges = [edge for edge in graph.edges if edge.edge_type == "CAN_READ"]
        self.assertEqual(len(read_edges), 1)
        self.assertEqual(read_edges[0].capability_ids, sorted([first.id, second.id]))

    def test_unmatched_finding_and_unknown_principal_are_rejected(self):
        missing = resource("EC2Instance", "missing")
        with self.assertRaisesRegex(SchemaValidationError, "does not match"):
            GraphBuilder().build(snapshot([]), [finding(missing, "internet_to_ec2")], capabilities=[])

        bucket = resource("S3Bucket", "target", arn="arn:aws:s3:::target")
        cap = Capability(
            principal_id="resource-unknown",
            service="s3",
            actions=["s3:GetObject"],
            access=["READ"],
            resource_patterns=["*"],
            source_policy_ids=["policy"],
            source_snapshot_ids=["snapshot-builder"],
            observed_at=NOW,
        )
        with self.assertRaisesRegex(SchemaValidationError, "unknown principal"):
            GraphBuilder().build(snapshot([bucket]), capabilities=[cap])

    def test_mixed_account_snapshot_is_rejected(self):
        first = resource("S3Bucket", "same", arn="arn:aws:s3:::same-a")
        second = resource(
            "S3Bucket", "same", arn="arn:aws:s3:::same-b", account="222222222222"
        )
        with self.assertRaisesRegex(SchemaValidationError, "exactly one account"):
            GraphBuilder().build(snapshot([first, second]), capabilities=[])

    def test_document_is_deterministic_and_round_trips(self):
        role = resource("IAMRole", "role-1", arn=f"arn:aws:iam::{ACCOUNT}:role/role-1")
        bucket = resource("S3Bucket", "target", arn="arn:aws:s3:::target")
        cap = capability(role, ["s3:GetObject"], ["READ"], ["*"])
        first = GraphBuilder().build(snapshot([role, bucket]), capabilities=[cap])
        second = GraphBuilder().build(snapshot([bucket, role]), capabilities=[cap])
        self.assertEqual(first.graph_id, second.graph_id)
        self.assertEqual([item.id for item in first.nodes], sorted(item.id for item in first.nodes))
        self.assertEqual([item.id for item in first.edges], sorted(item.id for item in first.edges))
        self.assertEqual(GraphDocument.from_dict(first.to_dict()).to_dict(), first.to_dict())

    def test_builder_source_has_no_aws_sdk_or_bfs(self):
        source = inspect.getsource(__import__("core.graph_builder", fromlist=["GraphBuilder"])).lower()
        self.assertNotIn("boto3", source)
        self.assertNotIn("botocore", source)
        self.assertNotIn("breadth_first", source)
        self.assertNotIn("bfs_", source)

    def test_partition_is_inherited_by_synthetic_and_non_arn_nodes(self):
        role = resource(
            "IAMRole",
            "gov-role",
            arn=f"arn:aws-us-gov:iam::{ACCOUNT}:role/gov-role",
        )
        subnet = resource("Subnet", "subnet-gov")
        graph = GraphBuilder().build(snapshot([role, subnet]), capabilities=[])
        self.assertEqual({item.partition for item in graph.nodes}, {"aws-us-gov"})

    def test_combined_fixture_builds_all_edge_classes_without_more_api_calls(self):
        session = FixtureSession(combined_fixture("misconfigured"))
        pipeline = CollectionRulePipeline(session, context())
        run = pipeline.evaluate()
        calls_after_pipeline = list(session.call_log)
        builder = GraphBuilder()
        graph = builder.build(run.snapshot, run.findings)

        self.assertEqual(session.call_log, calls_after_pipeline)
        self.assertTrue({
            "STRUCTURAL", "NETWORK", "PERMISSION", "ANNOTATION"
        }.issubset({item.edge_class.value for item in graph.edges}))
        self.assertIn("REACHABLE_FROM_INTERNET", edge_types(graph))
        self.assertIn("CAN_READ", edge_types(graph))
        self.assertIn("HAS_DETECTION_GAP", edge_types(graph))
        self.assertTrue({
            "Internet", "EC2Instance", "NetworkInterface", "SecurityGroup", "Subnet",
            "RouteTable", "IAMRole", "S3Bucket", "Finding",
        }.issubset({item.node_type for item in graph.nodes}))
        self.assertEqual(
            [item for item in graph.edges if item.edge_class.value == "ANNOTATION" and item.traversal_allowed],
            [],
        )

        normal_session = FixtureSession(combined_fixture("normal"))
        normal_run = CollectionRulePipeline(normal_session, context()).evaluate()
        normal_calls = list(normal_session.call_log)
        normal_graph = GraphBuilder().build(normal_run.snapshot, normal_run.findings)
        self.assertEqual(normal_session.call_log, normal_calls)
        self.assertIn("IAMInstanceProfile", {item.node_type for item in normal_graph.nodes})
        self.assertIn("HAS_ROLE", edge_types(normal_graph))


if __name__ == "__main__":
    unittest.main()
