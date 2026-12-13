from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from collectors.iam import IAMCollector
from core.capability_resolver import CapabilityResolver, capability_matches_resource
from core.inventory import InventorySnapshot
from core.runtime import ScanContext
from rules.engine import RuleEngine
from tests.fixture_aws import FixtureSession


FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "m03"
ACCOUNT = "123456789012"
OBSERVED_AT = "2026-09-06T03:00:00Z"


def save_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def resolve_fixture(filename: str, snapshot_id: str):
    context = ScanContext.offline()
    context.account_id = ACCOUNT
    context.session_id = snapshot_id
    collector = IAMCollector(FixtureSession.from_file(FIXTURES / filename), context).collect()
    snapshot = InventorySnapshot(context, [collector], observed_at=OBSERVED_AT)
    findings = RuleEngine().evaluate(snapshot).findings
    resolution = CapabilityResolver().resolve(snapshot, findings)
    return {
        "fixture": filename,
        "aws_api_calls": 0,
        "collector_status": collector.status.value,
        "collector_issue_count": len(collector.issues),
        "finding_count": len(findings),
        "resolution": resolution.to_dict(),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Export reproducible M05.2 capability artifacts")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    normal = resolve_fixture("iam_normal.json", "snapshot-m05-2-normal")
    wildcard = resolve_fixture("iam_misconfigured.json", "snapshot-m05-2-wildcard")
    access_denied = resolve_fixture("iam_access_denied.json", "snapshot-m05-2-access-denied")

    all_capabilities = {
        item["id"]: item
        for scenario in (normal, wildcard)
        for item in scenario["resolution"]["capabilities"]
    }
    normal_capability = next(
        item
        for item in normal["resolution"]["capabilities"]
        if item["service"] == "s3"
    )
    from core.graph_schema import Capability

    restored = Capability.from_dict(normal_capability)
    arn_matching = {
        "capability_id": restored.id,
        "pattern": restored.resource_patterns,
        "target_bucket": capability_matches_resource(
            restored, "arn:aws:s3:::app-bucket", resource_type="S3Bucket"
        ),
        "target_object": capability_matches_resource(
            restored, "arn:aws:s3:::app-bucket/example.txt"
        ),
        "different_bucket": capability_matches_resource(
            restored, "arn:aws:s3:::other-bucket", resource_type="S3Bucket"
        ),
    }

    save_json(args.output / "capabilities.json", {
        "schema_version": "1.0",
        "capability_count": len(all_capabilities),
        "capabilities": [all_capabilities[key] for key in sorted(all_capabilities)],
    })
    save_json(args.output / "normal_resolution.json", normal)
    save_json(args.output / "wildcard_resolution.json", wildcard)
    save_json(args.output / "access_denied_resolution.json", access_denied)
    save_json(args.output / "arn_matching.json", arn_matching)


if __name__ == "__main__":
    main()
