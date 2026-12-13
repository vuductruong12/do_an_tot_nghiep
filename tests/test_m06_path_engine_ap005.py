import copy
import json
import unittest
from pathlib import Path

from core.graph_merger import GraphMerger
from core.path_engine import PathEngine
from core.path_schema import AttackPathResult, load_path_templates
from tests.test_m05_graph_merger import build_case


PROJECT_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "m06"
CATALOG = PROJECT_ROOT / "rules" / "attack_path_rules.json"


def load_json(path):
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def ap005_template():
    return next(
        item for item in load_path_templates(CATALOG) if item.path_rule_id == "AP-005"
    )


def build_ap005_case(base, override=None):
    values = copy.deepcopy(base)
    values.update(copy.deepcopy(override or {}))
    _, principal, target_role, _, bucket, assume, s3, source, target = build_case(values)
    bucket_tags = values.get("bucket_tags", {"Sensitive": "true"})
    for node in target.nodes:
        if node.node_type == "S3Bucket" and node.resource_arn == bucket.resource_arn:
            node.tags = dict(bucket_tags)
    documents = [] if values.get("include_source_graph", True) is False else [source]
    documents.append(target)
    capabilities = [s3]
    if values.get("include_assume_capability", True):
        capabilities.append(assume)
    graph = GraphMerger().merge(documents, capabilities)
    return graph, principal, target_role, bucket, assume, s3


class M06PathEngineAP005Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.positive = load_json(FIXTURES / "ap005_positive.json")
        cls.negative = load_json(FIXTURES / "ap005_negative.json")["cases"]
        cls.template = ap005_template()

    def test_complete_cross_account_chain_produces_ap005(self):
        graph, _, _, _, _, _ = build_ap005_case(self.positive)
        paths = PathEngine().find_paths(graph, self.template)
        self.assertEqual(len(paths), 1)
        path = paths[0]
        nodes = {item.id: item for item in graph.nodes}
        edges = {item.id: item for item in graph.edges}
        self.assertEqual(path.path_rule_id, "AP-005")
        self.assertEqual(
            [nodes[item].node_type for item in path.path_node_ids],
            ["IAMRole", "IAMRole", "S3Bucket"],
        )
        self.assertEqual(
            [edges[item].edge_type for item in path.path_edge_ids],
            ["CAN_ASSUME_CROSS_ACCOUNT", "CAN_READ"],
        )

    def test_path_preserves_account_boundary_and_status(self):
        graph, _, _, _, _, _ = build_ap005_case(self.positive)
        path = PathEngine().find_paths(graph, self.template)[0]
        self.assertEqual(path.status.value, "CONFIRMED")
        self.assertEqual(path.confidence.value, "MEDIUM")
        self.assertTrue(path.cross_account)
        self.assertEqual(
            path.account_ids,
            sorted([self.positive["account_a"], self.positive["account_b"]]),
        )

    def test_exact_arn_trust_and_capability_provenance_are_retained(self):
        graph, _, _, _, assume, s3 = build_ap005_case(self.positive)
        path = PathEngine().find_paths(graph, self.template)[0]
        assume_step, s3_step = path.evidence["steps"]
        self.assertEqual(assume_step["evidence"]["trust"]["principal_match"], "EXACT_ARN")
        self.assertEqual(
            assume_step["evidence"]["trust"]["records"][0]["action"],
            "sts:AssumeRole",
        )
        self.assertIn(assume.id, assume_step["capability_ids"])
        self.assertIn(s3.id, s3_step["capability_ids"])
        self.assertIn("identity policy scope is collected", path.assumptions)

    def test_all_negative_fixtures_produce_no_ap005(self):
        engine = PathEngine()
        for name, override in self.negative.items():
            with self.subTest(name=name):
                graph, _, _, _, _, _ = build_ap005_case(self.positive, override)
                self.assertEqual(
                    len(engine.find_paths(graph, self.template)),
                    override["expected_path_count"],
                )

    def test_wrong_bucket_keeps_assume_edge_but_not_path(self):
        graph, _, _, _, _, _ = build_ap005_case(
            self.positive, self.negative["wrong_bucket"]
        )
        self.assertIn("CAN_ASSUME_CROSS_ACCOUNT", {item.edge_type for item in graph.edges})
        self.assertNotIn("CAN_READ", {item.edge_type for item in graph.edges})
        self.assertEqual(PathEngine().find_paths(graph, self.template), [])

    def test_non_sensitive_bucket_keeps_read_edge_but_not_path(self):
        graph, _, _, _, _, _ = build_ap005_case(
            self.positive, self.negative["target_bucket_not_sensitive"]
        )
        self.assertIn("CAN_READ", {item.edge_type for item in graph.edges})
        self.assertEqual(PathEngine().find_paths(graph, self.template), [])

    def test_same_role_name_across_accounts_does_not_bypass_exact_arn(self):
        graph, _, _, _, _, _ = build_ap005_case(
            self.positive, self.negative["same_role_name_but_wrong_principal_arn"]
        )
        roles = [item for item in graph.nodes if item.node_type == "IAMRole"]
        self.assertGreaterEqual(len(roles), 2)
        self.assertEqual(len({item.id for item in roles}), len(roles))
        self.assertNotIn("CAN_ASSUME_CROSS_ACCOUNT", {item.edge_type for item in graph.edges})
        self.assertEqual(PathEngine().find_paths(graph, self.template), [])

    def test_conditional_trust_is_potential_and_retains_condition(self):
        condition = {"StringEquals": {"sts:ExternalId": "expected"}}
        graph, _, _, _, _, _ = build_ap005_case(
            self.positive, {"trust_condition": condition}
        )
        path = PathEngine().find_paths(graph, self.template)[0]
        self.assertEqual(path.status.value, "POTENTIAL")
        self.assertTrue(any("condition" in item.lower() for item in path.assumptions))
        self.assertEqual(
            path.evidence["steps"][0]["evidence"]["trust"]["records"][0]["condition"],
            condition,
        )

    def test_conditional_identity_permission_is_potential(self):
        condition = {"IpAddress": {"aws:SourceIp": "203.0.113.10/32"}}
        graph, _, _, _, _, _ = build_ap005_case(
            self.positive, {"assume_conditions": condition}
        )
        path = PathEngine().find_paths(graph, self.template)[0]
        self.assertEqual(path.status.value, "POTENTIAL")
        capability = next(iter(
            path.evidence["steps"][0]["evidence"]["identity_capabilities"].values()
        ))
        self.assertEqual(capability["conditions"], condition)

    def test_iam_user_can_be_cross_account_source_principal(self):
        override = {
            "principal_type": "IAMUser",
            "principal_name": "source-user",
            "principal_arn": "arn:aws:iam::111111111111:user/source-user",
            "trusted_principal_arn": "arn:aws:iam::111111111111:user/source-user",
        }
        graph, _, _, _, _, _ = build_ap005_case(self.positive, override)
        path = PathEngine().find_paths(graph, self.template)[0]
        nodes = {item.id: item for item in graph.nodes}
        self.assertEqual(nodes[path.path_node_ids[0]].node_type, "IAMUser")
        self.assertEqual(path.status.value, "CONFIRMED")

    def test_path_is_order_independent_deterministic_and_round_trips(self):
        values, _, _, _, _, assume, s3, source, target = build_case(self.positive)
        first_graph = GraphMerger().merge([source, target], [assume, s3])
        second_graph = GraphMerger().merge([target, source], [s3, assume])
        first = PathEngine().find_paths(first_graph, self.template)[0]
        second = PathEngine().find_paths(second_graph, self.template)[0]
        self.assertEqual(values["account_a"], self.positive["account_a"])
        self.assertEqual(first_graph.graph_id, second_graph.graph_id)
        self.assertEqual(first.id, second.id)
        self.assertEqual(AttackPathResult.from_dict(first.to_dict()).to_dict(), first.to_dict())

    def test_path_engine_does_not_traverse_trust_or_resolution_edges(self):
        graph, _, _, _, _, _ = build_ap005_case(
            self.positive, self.negative["missing_identity_permission"]
        )
        edge_types = {item.edge_type for item in graph.edges}
        self.assertIn("TRUSTS_PRINCIPAL", edge_types)
        self.assertIn("RESOLVES_TO", edge_types)
        self.assertNotIn("CAN_ASSUME_CROSS_ACCOUNT", edge_types)
        self.assertEqual(PathEngine().find_paths(graph, self.template), [])


if __name__ == "__main__":
    unittest.main()
