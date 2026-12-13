import json
import tempfile
import unittest
from pathlib import Path

from core.path_schema import (
    AttackPathResult,
    PathTarget,
    PathTemplate,
    PathTransition,
    load_path_templates,
)
from core.schemas import SchemaValidationError


PROJECT_ROOT = Path(__file__).resolve().parents[1]
CATALOG = PROJECT_ROOT / "rules" / "attack_path_rules.json"
NOW = "2026-09-06T06:00:00Z"


def transition(source="Internet", edge="CAN_READ", target="S3Bucket", edge_class="PERMISSION"):
    return PathTransition([source], [edge], [target], [edge_class])


def template(**overrides):
    values = {
        "path_rule_id": "AP-099",
        "version": "1.0.0",
        "name": "Fixture template",
        "description": "Template used by schema tests.",
        "severity": "HIGH",
        "default_status": "CONFIRMED",
        "transitions": [transition()],
        "target": PathTarget(["S3Bucket"]),
        "required_assumptions": [],
        "max_depth": 1,
        "max_paths": 10,
    }
    values.update(overrides)
    return PathTemplate(**values)


def attack_path(**overrides):
    values = {
        "path_rule_id": "AP-002",
        "path_rule_version": "1.0.0",
        "name": "Public S3 exposure",
        "severity": "HIGH",
        "status": "CONFIRMED",
        "account_ids": ["123456789012"],
        "cross_account": False,
        "entry_point": "node-internet",
        "target": "node-bucket",
        "path_node_ids": ["node-internet", "node-bucket"],
        "path_edge_ids": ["edge-public-read"],
        "contributing_findings": ["finding-public-bucket"],
        "detection_context": [],
        "explanation": ["Internet has effective public read access to the bucket."],
        "confidence": "HIGH",
        "assumptions": [],
        "evidence": {"graph_id": "graph-fixture"},
        "generated_at": NOW,
    }
    values.update(overrides)
    return AttackPathResult(**values)


class M06PathSchemaTests(unittest.TestCase):
    def test_catalog_loads_all_five_official_templates(self):
        templates = load_path_templates(CATALOG)
        self.assertEqual(
            [item.path_rule_id for item in templates],
            ["AP-001", "AP-002", "AP-003", "AP-004", "AP-005"],
        )
        self.assertTrue(all(item.version == "1.0.0" for item in templates))

    def test_official_templates_have_expected_transition_sequences(self):
        templates = {item.path_rule_id: item for item in load_path_templates(CATALOG)}
        self.assertEqual(templates["AP-001"].transitions[0].edge_types, ["REACHABLE_FROM_INTERNET"])
        self.assertEqual(templates["AP-002"].transitions[0].to_node_types, ["S3Bucket"])
        self.assertEqual(len(templates["AP-003"].transitions), 3)
        self.assertEqual(templates["AP-004"].transitions[1].edge_types, ["POTENTIAL_CREDENTIAL_ACCESS"])
        self.assertEqual(templates["AP-005"].transitions[0].edge_types, ["CAN_ASSUME_CROSS_ACCOUNT"])

    def test_annotation_edges_are_forbidden_in_templates(self):
        with self.assertRaisesRegex(SchemaValidationError, "ANNOTATION"):
            transition(edge="HAS_DETECTION_GAP", edge_class="ANNOTATION")
        for item in load_path_templates(CATALOG):
            self.assertNotIn(
                "ANNOTATION",
                {edge_class.value for step in item.transitions for edge_class in step.edge_classes},
            )

    def test_template_round_trip_preserves_stable_identity(self):
        original = load_path_templates(CATALOG)[3]
        restored = PathTemplate.from_dict(original.to_dict())
        self.assertEqual(restored.to_dict(), original.to_dict())
        self.assertEqual(restored.id, original.id)

    def test_template_id_ignores_display_text_but_tracks_logic(self):
        first = template(name="First name")
        renamed = template(name="Renamed")
        changed = template(transitions=[transition(edge="CAN_WRITE")])
        self.assertEqual(first.id, renamed.id)
        self.assertNotEqual(first.id, changed.id)

    def test_target_id_is_independent_of_json_key_order(self):
        first = PathTarget(
            ["S3Bucket"],
            tags={"Sensitive": "true", "Critical": "true"},
            properties={"classification": "restricted", "encrypted": True},
        )
        second = PathTarget(
            ["S3Bucket"],
            tags={"Critical": "true", "Sensitive": "true"},
            properties={"encrypted": True, "classification": "restricted"},
        )
        self.assertEqual(first.id, second.id)

    def test_disconnected_transition_sequence_is_rejected(self):
        steps = [
            transition("Internet", "REACHABLE_FROM_INTERNET", "EC2Instance", "NETWORK"),
            transition("IAMRole", "CAN_READ", "S3Bucket", "PERMISSION"),
        ]
        with self.assertRaisesRegex(SchemaValidationError, "cannot continue"):
            template(transitions=steps, max_depth=2)

    def test_final_transition_must_reach_target_type(self):
        with self.assertRaisesRegex(SchemaValidationError, "cannot reach target"):
            template(target=PathTarget(["EC2Instance"]))

    def test_depth_and_path_limits_are_validated(self):
        with self.assertRaisesRegex(SchemaValidationError, "max_depth"):
            template(max_depth=0)
        with self.assertRaisesRegex(SchemaValidationError, "max_paths"):
            template(max_paths=0)

    def test_catalog_rejects_duplicate_rule_ids(self):
        item = template().to_dict()
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "duplicates.json"
            path.write_text(
                json.dumps({"schema_version": "1.0", "templates": [item, item]}),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(SchemaValidationError, "must be unique"):
                load_path_templates(path)

    def test_catalog_rejects_unknown_fields(self):
        item = template().to_dict()
        item["unexpected"] = True
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "unknown.json"
            path.write_text(
                json.dumps({"schema_version": "1.0", "templates": [item]}),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(SchemaValidationError, "unknown fields"):
                load_path_templates(path)

    def test_attack_path_round_trip_and_stable_id(self):
        original = attack_path()
        restored = AttackPathResult.from_dict(original.to_dict())
        later = attack_path(generated_at="2026-09-06T07:00:00Z")
        self.assertEqual(restored.to_dict(), original.to_dict())
        self.assertEqual(original.id, later.id)

    def test_attack_path_preserves_ordered_trace(self):
        original = attack_path(
            target="node-c",
            path_node_ids=["node-b", "node-a", "node-c"],
            entry_point="node-b",
            path_edge_ids=["edge-z", "edge-a"],
            explanation=["step two", "step one"],
        )
        self.assertEqual(original.path_node_ids, ["node-b", "node-a", "node-c"])
        self.assertEqual(original.path_edge_ids, ["edge-z", "edge-a"])
        self.assertEqual(original.explanation, ["step two", "step one"])

    def test_attack_path_rejects_edge_count_and_endpoint_mismatch(self):
        with self.assertRaisesRegex(SchemaValidationError, "path_edge_ids"):
            attack_path(path_edge_ids=[])
        with self.assertRaisesRegex(SchemaValidationError, "entry_point"):
            attack_path(entry_point="node-other")

    def test_attack_path_rejects_cycle(self):
        with self.assertRaisesRegex(SchemaValidationError, "cycles"):
            attack_path(
                target="node-internet",
                path_node_ids=["node-internet", "node-bucket", "node-internet"],
                path_edge_ids=["edge-1", "edge-2"],
            )

    def test_cross_account_flag_must_match_account_ids(self):
        valid = attack_path(account_ids=["111111111111", "222222222222"], cross_account=True)
        self.assertTrue(valid.cross_account)
        with self.assertRaisesRegex(SchemaValidationError, "cross_account"):
            attack_path(account_ids=["111111111111", "222222222222"], cross_account=False)

    def test_detection_context_is_metadata_not_trace(self):
        result = attack_path(detection_context=["finding-guardduty", "finding-cloudtrail"])
        self.assertEqual(len(result.path_edge_ids), 1)
        self.assertNotIn("finding-guardduty", result.path_edge_ids)
        self.assertEqual(result.detection_context, ["finding-cloudtrail", "finding-guardduty"])


if __name__ == "__main__":
    unittest.main()
