import copy
import inspect
import json
import unittest
from pathlib import Path

from core.graph_schema import GraphDocument
from core.path_engine import PathEngine
from core.path_schema import PathTarget, PathTemplate, PathTransition, load_path_templates
from core.pipeline import CollectionRulePipeline
from core.runtime import ScanContext
from core.schemas import SchemaValidationError
from tests.fixture_aws import FixtureSession
from tests.m06_graph_fixture import build_graph, load_json


PROJECT_ROOT = Path(__file__).resolve().parents[1]
M03_FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "m03"
M06_FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "m06"
CATALOG = PROJECT_ROOT / "rules" / "attack_path_rules.json"


def ap001_template():
    return next(item for item in load_path_templates(CATALOG) if item.path_rule_id == "AP-001")


def combined_fixture(scenario):
    services = {}
    for filename in (
        f"ec2_sg_{scenario}.json",
        f"iam_{scenario}.json",
        f"s3_{scenario}.json",
        f"detection_{scenario}.json",
    ):
        with (M03_FIXTURES / filename).open("r", encoding="utf-8") as handle:
            services.update(json.load(handle)["services"])
    return {"scenario": f"combined_{scenario}", "services": services}


def scan_context():
    context = ScanContext.offline("ap-southeast-1")
    context.account_id = "123456789012"
    context.session_id = "snapshot-m06-ap001-integration"
    return context


class M06PathEngineAP001Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.positive_payload = load_json(M06_FIXTURES / "ap001_positive.json")
        cls.negative_payload = load_json(M06_FIXTURES / "ap001_negative.json")
        cls.template = ap001_template()

    def test_positive_fixture_produces_confirmed_ap001(self):
        graph = build_graph(self.positive_payload)
        paths = PathEngine().find_paths(graph, self.template)
        self.assertEqual(len(paths), 1)
        path = paths[0]
        self.assertEqual(path.path_rule_id, "AP-001")
        self.assertEqual(path.status.value, "CONFIRMED")
        self.assertFalse(path.cross_account)
        self.assertEqual(len(path.path_node_ids), 2)
        self.assertEqual(len(path.path_edge_ids), 1)

    def test_positive_path_preserves_finding_evidence_and_confidence(self):
        path = PathEngine().find_paths(build_graph(self.positive_payload), self.template)[0]
        self.assertEqual(path.contributing_findings, ["finding-ap001-network"])
        self.assertEqual(path.confidence.value, "HIGH")
        step = path.evidence["steps"][0]
        self.assertTrue(step["evidence"]["route_to_internet_gateway"])
        self.assertEqual(step["evidence"]["port"], 443)
        self.assertEqual(step["edge_type"], "REACHABLE_FROM_INTERNET")

    def test_all_required_negative_fixtures_produce_no_ap001(self):
        engine = PathEngine()
        for name, payload in self.negative_payload["cases"].items():
            with self.subTest(name=name):
                self.assertEqual(
                    len(engine.find_paths(build_graph(payload), self.template)),
                    payload["expected_path_count"],
                )

    def test_wrong_edge_class_is_not_traversed(self):
        payload = copy.deepcopy(self.positive_payload)
        payload["edges"][0]["edge_class"] = "PERMISSION"
        self.assertEqual(PathEngine().find_paths(build_graph(payload), self.template), [])

    def test_wrong_target_node_type_is_not_traversed(self):
        payload = copy.deepcopy(self.positive_payload)
        payload["nodes"][1]["node_type"] = "IAMRole"
        self.assertEqual(PathEngine().find_paths(build_graph(payload), self.template), [])

    def test_results_are_deterministic_and_schema_round_trips(self):
        graph = build_graph(self.positive_payload)
        first = PathEngine().find_paths(graph, self.template)[0]
        second = PathEngine().find_paths(graph, self.template)[0]
        self.assertEqual(first.id, second.id)
        self.assertEqual(first.path_node_ids, second.path_node_ids)
        self.assertEqual(first.path_edge_ids, second.path_edge_ids)
        self.assertEqual(type(first).from_dict(first.to_dict()).to_dict(), first.to_dict())

    def test_max_paths_is_enforced_with_deterministic_selection(self):
        payload = copy.deepcopy(self.positive_payload)
        second_node = copy.deepcopy(payload["nodes"][1])
        second_node["key"] = "instance-two"
        second_node["resource_id"] = "i-ap001-second"
        second_edge = copy.deepcopy(payload["edges"][0])
        second_edge["target"] = "instance-two"
        second_edge["finding_ids"] = ["finding-second"]
        payload["nodes"].append(second_node)
        payload["edges"].append(second_edge)
        graph = build_graph(payload)
        first = PathEngine().find_paths(graph, self.template, max_paths=1)
        second = PathEngine().find_paths(graph, self.template, max_paths=1)
        self.assertEqual(len(first), 1)
        self.assertEqual(first[0].id, second[0].id)

    def test_depth_limit_stops_longer_template(self):
        payload = {
            "nodes": [
                {"key": "internet", "node_type": "Internet", "resource_id": "internet", "account_id": None, "region": "global"},
                {"key": "middle", "node_type": "EC2Instance", "resource_id": "i-middle", "account_id": "123456789012", "region": "ap-southeast-1"},
                {"key": "target", "node_type": "S3Bucket", "resource_id": "target", "resource_arn": "arn:aws:s3:::target", "account_id": "123456789012", "region": "ap-southeast-1"},
            ],
            "edges": [
                {"source": "internet", "target": "middle", "edge_type": "STEP_ONE", "edge_class": "NETWORK", "traversal_allowed": True},
                {"source": "middle", "target": "target", "edge_type": "STEP_TWO", "edge_class": "PERMISSION", "traversal_allowed": True},
            ],
        }
        template = PathTemplate(
            path_rule_id="AP-098", version="1.0.0", name="Depth fixture",
            description="Two-step fixture", severity="HIGH", default_status="CONFIRMED",
            transitions=[
                PathTransition(["Internet"], ["STEP_ONE"], ["EC2Instance"], ["NETWORK"]),
                PathTransition(["EC2Instance"], ["STEP_TWO"], ["S3Bucket"], ["PERMISSION"]),
            ],
            target=PathTarget(["S3Bucket"]), max_depth=2, max_paths=10,
        )
        engine = PathEngine()
        self.assertEqual(engine.find_paths(build_graph(payload), template, max_depth=1), [])
        self.assertEqual(len(engine.find_paths(build_graph(payload), template)), 1)

    def test_cycle_guard_prevents_revisiting_nodes(self):
        payload = {
            "nodes": [
                {"key": "internet", "node_type": "Internet", "resource_id": "internet", "account_id": None, "region": "global"},
                {"key": "instance", "node_type": "EC2Instance", "resource_id": "i-cycle", "account_id": "123456789012", "region": "ap-southeast-1"},
            ],
            "edges": [
                {"source": "internet", "target": "instance", "edge_type": "FORWARD", "edge_class": "NETWORK", "traversal_allowed": True},
                {"source": "instance", "target": "internet", "edge_type": "BACK", "edge_class": "NETWORK", "traversal_allowed": True},
            ],
        }
        template = PathTemplate(
            path_rule_id="AP-097", version="1.0.0", name="Cycle fixture",
            description="Cycle must be rejected", severity="HIGH", default_status="CONFIRMED",
            transitions=[
                PathTransition(["Internet"], ["FORWARD"], ["EC2Instance"], ["NETWORK"]),
                PathTransition(["EC2Instance"], ["BACK"], ["Internet"], ["NETWORK"]),
            ],
            target=PathTarget(["Internet"]), max_depth=2, max_paths=10,
        )
        self.assertEqual(PathEngine().find_paths(build_graph(payload), template), [])

    def test_target_tag_filter_is_enforced(self):
        payload = copy.deepcopy(self.positive_payload)
        tagged_template = PathTemplate(
            path_rule_id="AP-096", version="1.0.0", name="Tagged EC2",
            description="Target must be critical", severity="HIGH", default_status="CONFIRMED",
            transitions=self.template.transitions,
            target=PathTarget(["EC2Instance"], tags={"Critical": "true"}),
            max_depth=1, max_paths=10,
        )
        self.assertEqual(PathEngine().find_paths(build_graph(payload), tagged_template), [])
        payload["nodes"][1]["tags"] = {"Critical": "true"}
        self.assertEqual(len(PathEngine().find_paths(build_graph(payload), tagged_template)), 1)

    def test_invalid_runtime_limits_are_rejected(self):
        graph = build_graph(self.positive_payload)
        with self.assertRaisesRegex(SchemaValidationError, "max_depth"):
            PathEngine().find_paths(graph, self.template, max_depth=0)
        with self.assertRaisesRegex(SchemaValidationError, "max_paths"):
            PathEngine().find_paths(graph, self.template, max_paths=True)

    def test_invalid_engine_inputs_are_rejected(self):
        graph = build_graph(self.positive_payload)
        with self.assertRaisesRegex(SchemaValidationError, "GraphDocument"):
            PathEngine().find_paths({}, self.template)
        with self.assertRaisesRegex(SchemaValidationError, "PathTemplate"):
            PathEngine().find_paths(graph, {})

    def test_end_to_end_m05_graph_produces_ap001_without_new_api_calls(self):
        session = FixtureSession(combined_fixture("misconfigured"))
        run = CollectionRulePipeline(session, scan_context()).evaluate()
        calls_after_graph = list(session.call_log)
        paths = PathEngine().find_paths(run.graph, self.template)
        self.assertEqual(session.call_log, calls_after_graph)
        self.assertEqual(len(paths), 1)
        self.assertEqual(paths[0].path_rule_id, "AP-001")
        self.assertIn("finding-", paths[0].contributing_findings[0])

    def test_engine_does_not_import_aws_sdk_or_use_unconstrained_networkx_search(self):
        source = inspect.getsource(__import__("core.path_engine", fromlist=["PathEngine"])).lower()
        self.assertNotIn("boto3", source)
        self.assertNotIn("botocore", source)
        self.assertNotIn("networkx", source)
        self.assertIn("transition_index", source)


if __name__ == "__main__":
    unittest.main()
