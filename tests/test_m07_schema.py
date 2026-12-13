import copy
import unittest

from core.diff_schema import (
    ChangedEntity,
    Comparison,
    EntityDiff,
    GraphDiff,
    PathDiff,
    SnapshotDiff,
)
from core.risk_schema import (
    RISK_COMPONENT_KEYS,
    RemediationProposal,
    RiskAssessment,
    severity_for_score,
)
from core.schemas import SchemaValidationError
from core.simulation_schema import (
    SimulationOperation,
    SimulationOperationType,
    SimulationPatch,
)


NOW = "2026-09-06T10:00:00Z"
LATER = "2026-09-06T11:00:00Z"


def components(**overrides):
    values = {
        "exposure": 80,
        "likelihood": 70,
        "impact": 90,
        "asset_value": 100,
        "detection_gap": 60,
        "confidence": 75,
        "assumption_penalty": 20,
    }
    values.update(overrides)
    return values


def risk(**overrides):
    values = {
        "path_id": "attack-path-001",
        "scoring_model_version": "1.0.0",
        "score": 84,
        "severity": "CRITICAL",
        "components": components(),
        "rationale": ["Internet exposure is present.", "Target data is sensitive."],
        "contributing_finding_ids": ["finding-2", "finding-1"],
        "assumptions": ["Runtime exploitation is not proven."],
        "assessed_at": NOW,
    }
    values.update(overrides)
    return RiskAssessment(**values)


def remediation(**overrides):
    values = {
        "proposal_version": "1.0.0",
        "action_type": "REMOVE_IAM_CAPABILITY",
        "title": "Restrict S3 permission",
        "description": "Remove the permission edge that reaches the sensitive bucket.",
        "path_ids": ["attack-path-001"],
        "target_edge_ids": ["graph-edge-permission"],
        "target_finding_ids": [],
        "breaks_path": True,
        "improves_detection": False,
        "operational_impact": "MEDIUM",
        "priority": 1,
        "verification_steps": ["Run the scan again.", "Verify the path is absent."],
        "assumptions": [],
        "created_at": NOW,
    }
    values.update(overrides)
    return RemediationProposal(**values)


def operation(**overrides):
    values = {
        "operation_type": "REMOVE_EDGE",
        "target_node_ids": [],
        "target_edge_ids": ["graph-edge-permission"],
        "parameters": {"reason": "least privilege"},
        "assumptions": [],
    }
    values.update(overrides)
    return SimulationOperation(**values)


def change():
    return ChangedEntity(
        entity_id="entity-changed",
        changed_fields=["tags"],
        before={"tags": {"Sensitive": "false"}},
        after={"tags": {"Sensitive": "true"}},
    )


def entity_diff():
    return EntityDiff(
        added_ids=["entity-added"],
        removed_ids=["entity-removed"],
        changed=[change()],
        remaining_ids=["entity-stable", "entity-changed"],
    )


def graph_diff():
    return GraphDiff(
        base_graph_id="graph-before",
        target_graph_id="graph-after",
        nodes=entity_diff(),
        edges=EntityDiff(remaining_ids=["edge-stable"]),
        generated_at=NOW,
    )


def path_diff():
    return PathDiff(
        base_graph_id="graph-before",
        target_graph_id="graph-after",
        paths=EntityDiff(
            removed_ids=["attack-path-001"],
            remaining_ids=["attack-path-002"],
        ),
        generated_at=NOW,
    )


def snapshot_diff():
    return SnapshotDiff(
        base_snapshot_ids=["snapshot-before"],
        target_snapshot_ids=["snapshot-after"],
        resources=entity_diff(),
        findings=EntityDiff(removed_ids=["finding-fixed"]),
        generated_at=NOW,
    )


def comparison(**overrides):
    values = {
        "comparison_type": "SIMULATED",
        "base_graph_id": "graph-before",
        "target_graph_id": "graph-after",
        "snapshot_diff": None,
        "graph_diff": graph_diff(),
        "path_diff": path_diff(),
        "risk_before": 84,
        "risk_after": 20,
        "risk_delta": -64,
        "assumptions": ["This is a simulation, not observed AWS state."],
        "generated_at": NOW,
    }
    values.update(overrides)
    return Comparison(**values)


class M07SchemaTests(unittest.TestCase):
    def test_risk_assessment_round_trip_and_stable_identity(self):
        original = risk()
        restored = RiskAssessment.from_dict(original.to_dict())
        later = risk(assessed_at=LATER)
        self.assertEqual(restored.to_dict(), original.to_dict())
        self.assertEqual(original.id, later.id)
        self.assertEqual(original.contributing_finding_ids, ["finding-1", "finding-2"])

    def test_risk_identity_tracks_path_and_model_not_score(self):
        original = risk()
        rescored = risk(score=62, severity="HIGH")
        new_model = risk(scoring_model_version="1.1.0")
        self.assertEqual(original.id, rescored.id)
        self.assertNotEqual(original.id, new_model.id)

    def test_score_bounds_and_boolean_are_rejected(self):
        for value in (-1, 101, True, 1.5):
            with self.subTest(value=value), self.assertRaisesRegex(
                SchemaValidationError, "0 to 100"
            ):
                risk(score=value, severity="INFO")

    def test_score_to_severity_mapping_is_enforced_at_boundaries(self):
        cases = {0: "INFO", 19: "INFO", 20: "LOW", 39: "LOW", 40: "MEDIUM", 59: "MEDIUM", 60: "HIGH", 79: "HIGH", 80: "CRITICAL", 100: "CRITICAL"}
        for score, severity in cases.items():
            with self.subTest(score=score):
                self.assertEqual(severity_for_score(score).value, severity)
                self.assertEqual(risk(score=score, severity=severity).severity.value, severity)
        with self.assertRaisesRegex(SchemaValidationError, "severity must be"):
            risk(score=80, severity="HIGH")

    def test_risk_components_require_exact_normalized_keys(self):
        missing = components()
        missing.pop("impact")
        with self.assertRaisesRegex(SchemaValidationError, "missing keys"):
            risk(components=missing)
        with self.assertRaisesRegex(SchemaValidationError, "unknown keys"):
            risk(components={**components(), "bonus": 1})
        with self.assertRaisesRegex(SchemaValidationError, "component values"):
            risk(components=components(confidence=101))
        self.assertEqual(set(risk().components), RISK_COMPONENT_KEYS)

    def test_risk_unknown_fields_and_bad_id_are_rejected(self):
        payload = risk().to_dict()
        with self.assertRaisesRegex(SchemaValidationError, "unknown fields"):
            RiskAssessment.from_dict({**payload, "extra": True})
        with self.assertRaisesRegex(SchemaValidationError, "stable risk identity"):
            RiskAssessment.from_dict({**payload, "id": "risk-wrong"})

    def test_remediation_round_trip_and_stable_identity(self):
        original = remediation()
        restored = RemediationProposal.from_dict(original.to_dict())
        changed_paths = remediation(path_ids=["attack-path-001", "attack-path-002"])
        self.assertEqual(restored.to_dict(), original.to_dict())
        self.assertEqual(original.id, changed_paths.id)

    def test_detection_remediation_cannot_claim_to_break_path(self):
        valid = remediation(
            action_type="ENABLE_DETECTION_CONTROL",
            target_edge_ids=[],
            target_finding_ids=["finding-guardduty"],
            breaks_path=False,
            improves_detection=True,
            operational_impact="LOW",
        )
        self.assertTrue(valid.improves_detection)
        with self.assertRaisesRegex(SchemaValidationError, "cannot claim"):
            remediation(
                action_type="ENABLE_DETECTION_CONTROL",
                target_edge_ids=[],
                target_finding_ids=["finding-guardduty"],
                breaks_path=True,
                improves_detection=True,
            )

    def test_remediation_requires_path_target_priority_and_verification(self):
        with self.assertRaisesRegex(SchemaValidationError, "path_ids"):
            remediation(path_ids=[])
        with self.assertRaisesRegex(SchemaValidationError, "target edge or finding"):
            remediation(target_edge_ids=[], target_finding_ids=[])
        with self.assertRaisesRegex(SchemaValidationError, "positive integer"):
            remediation(priority=0)
        with self.assertRaisesRegex(SchemaValidationError, "verification_steps"):
            remediation(verification_steps=[])

    def test_simulation_operation_round_trip_and_canonical_id(self):
        first = operation(parameters={"b": 2, "a": 1})
        second = operation(parameters={"a": 1, "b": 2})
        restored = SimulationOperation.from_dict(first.to_dict())
        self.assertEqual(first.id, second.id)
        self.assertEqual(restored.to_dict(), first.to_dict())

    def test_simulation_operation_allow_list_rejects_unknown_type(self):
        with self.assertRaisesRegex(SchemaValidationError, "allow-list"):
            operation(operation_type="RUN_SHELL_COMMAND")
        self.assertEqual(
            {item.value for item in SimulationOperationType},
            {
                "REMOVE_EDGE", "RESTRICT_NETWORK_INGRESS", "REMOVE_IAM_CAPABILITY",
                "ENABLE_S3_PUBLIC_ACCESS_BLOCK", "REQUIRE_IMDSV2",
                "ENABLE_DETECTION_CONTROL",
            },
        )

    def test_simulation_operations_enforce_edge_or_node_targets(self):
        for kind in ("REMOVE_EDGE", "RESTRICT_NETWORK_INGRESS", "REMOVE_IAM_CAPABILITY"):
            with self.subTest(kind=kind), self.assertRaisesRegex(
                SchemaValidationError, "requires target_edge_ids"
            ):
                operation(operation_type=kind, target_edge_ids=[])
        for kind in ("ENABLE_S3_PUBLIC_ACCESS_BLOCK", "REQUIRE_IMDSV2", "ENABLE_DETECTION_CONTROL"):
            with self.subTest(kind=kind), self.assertRaisesRegex(
                SchemaValidationError, "requires target_node_ids"
            ):
                operation(operation_type=kind, target_edge_ids=[], target_node_ids=[])

    def test_simulation_patch_round_trip_is_order_and_time_independent(self):
        first = operation()
        second = operation(
            operation_type="REQUIRE_IMDSV2",
            target_edge_ids=[],
            target_node_ids=["node-ec2"],
            parameters={},
        )
        patch = SimulationPatch(
            base_graph_id="graph-before",
            operations=[first, second],
            assumptions=["Offline prediction only."],
            requested_at=NOW,
        )
        reordered = SimulationPatch(
            base_graph_id="graph-before",
            operations=[second, first],
            assumptions=["Offline prediction only."],
            requested_at=LATER,
        )
        self.assertEqual(patch.id, reordered.id)
        self.assertEqual(SimulationPatch.from_dict(patch.to_dict()).to_dict(), patch.to_dict())

    def test_simulation_patch_rejects_empty_and_duplicate_operations(self):
        with self.assertRaisesRegex(SchemaValidationError, "non-empty"):
            SimulationPatch(base_graph_id="graph", operations=[])
        item = operation()
        with self.assertRaisesRegex(SchemaValidationError, "duplicate"):
            SimulationPatch(base_graph_id="graph", operations=[item, item])

    def test_changed_entity_round_trip_and_validation(self):
        item = change()
        self.assertEqual(ChangedEntity.from_dict(item.to_dict()).to_dict(), item.to_dict())
        with self.assertRaisesRegex(SchemaValidationError, "must differ"):
            ChangedEntity("entity", ["tags"], {"tags": {}}, {"tags": {}})
        with self.assertRaisesRegex(SchemaValidationError, "different values"):
            ChangedEntity("entity", ["name"], {"name": "same", "x": 1}, {"name": "same", "x": 2})

    def test_entity_diff_round_trip_and_stable_identity(self):
        original = entity_diff()
        restored = EntityDiff.from_dict(original.to_dict())
        self.assertEqual(restored.to_dict(), original.to_dict())
        self.assertEqual(original.remaining_ids, ["entity-changed", "entity-stable"])

    def test_entity_diff_sets_are_disjoint_and_changes_are_remaining(self):
        with self.assertRaisesRegex(SchemaValidationError, "disjoint"):
            EntityDiff(added_ids=["same"], remaining_ids=["same"])
        with self.assertRaisesRegex(SchemaValidationError, "also appear"):
            EntityDiff(changed=[change()], remaining_ids=[])

    def test_snapshot_graph_and_path_diff_round_trip(self):
        snapshot = snapshot_diff()
        graph = graph_diff()
        paths = path_diff()
        self.assertEqual(SnapshotDiff.from_dict(snapshot.to_dict()).to_dict(), snapshot.to_dict())
        self.assertEqual(GraphDiff.from_dict(graph.to_dict()).to_dict(), graph.to_dict())
        self.assertEqual(PathDiff.from_dict(paths.to_dict()).to_dict(), paths.to_dict())

    def test_diff_id_is_stable_across_generated_time(self):
        first = graph_diff()
        payload = first.to_dict()
        payload["generated_at"] = LATER
        later = GraphDiff.from_dict(payload)
        self.assertEqual(first.id, later.id)

    def test_simulated_comparison_round_trip_and_label(self):
        value = comparison()
        restored = Comparison.from_dict(value.to_dict())
        self.assertEqual(restored.to_dict(), value.to_dict())
        self.assertEqual(value.comparison_type.value, "SIMULATED")
        self.assertIsNone(value.snapshot_diff)

    def test_observed_comparison_requires_snapshot_diff(self):
        with self.assertRaisesRegex(SchemaValidationError, "requires snapshot_diff"):
            comparison(comparison_type="OBSERVED_BEFORE_AFTER")
        value = comparison(
            comparison_type="OBSERVED_BEFORE_AFTER",
            snapshot_diff=snapshot_diff(),
        )
        self.assertEqual(value.comparison_type.value, "OBSERVED_BEFORE_AFTER")

    def test_comparison_validates_risk_delta_and_graph_references(self):
        with self.assertRaisesRegex(SchemaValidationError, "risk_after - risk_before"):
            comparison(risk_delta=-1)
        wrong_graph = graph_diff()
        wrong_graph.target_graph_id = "other-graph"
        with self.assertRaisesRegex(SchemaValidationError, "graph IDs"):
            comparison(graph_diff=wrong_graph)

    def test_comparison_unknown_fields_and_bad_type_are_rejected(self):
        payload = comparison().to_dict()
        with self.assertRaisesRegex(SchemaValidationError, "unknown fields"):
            Comparison.from_dict({**payload, "aws_applied": True})
        with self.assertRaisesRegex(SchemaValidationError, "SIMULATED"):
            comparison(comparison_type="LIVE_APPLIED")


if __name__ == "__main__":
    unittest.main()
