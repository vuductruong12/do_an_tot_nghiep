from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from collectors.detection import DetectionCollector
from collectors.ec2_sg import EC2SecurityGroupCollector
from collectors.engine import InventoryCollectorEngine
from collectors.iam import IAMCollector
from collectors.s3 import S3Collector
from core.inventory import InventorySnapshot
from core.runtime import ScanContext
from tests.fixture_aws import FixtureSession


COLLECTORS = {
    "detection": DetectionCollector,
    "ec2_sg": EC2SecurityGroupCollector,
    "iam": IAMCollector,
    "s3": S3Collector,
}


def save_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def main() -> None:
    parser = argparse.ArgumentParser(description="Export deterministic M03 offline artifacts")
    parser.add_argument("collector", choices=sorted((*COLLECTORS, "all")))
    parser.add_argument("fixture", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--account-id", default="123456789012")
    parser.add_argument("--region", default="ap-southeast-1")
    args = parser.parse_args()

    context = ScanContext.offline(args.region)
    context.account_id = args.account_id
    source_fixtures = []
    if args.collector == "all":
        fixture_names = (
            "ec2_sg_normal.json",
            "iam_normal.json",
            "s3_normal.json",
            "detection_normal.json",
        )
        services = {}
        for fixture_name in fixture_names:
            fixture_path = args.fixture / fixture_name
            source_fixtures.append(fixture_path)
            with fixture_path.open("r", encoding="utf-8") as handle:
                services.update(json.load(handle)["services"])
        session = FixtureSession({"scenario": "combined_normal", "services": services})
        snapshot = InventoryCollectorEngine(session, context).collect_all()
    else:
        source_fixtures.append(args.fixture)
        session = FixtureSession.from_file(args.fixture)
        result = COLLECTORS[args.collector](session, context).collect()
        snapshot = InventorySnapshot(context=context, collector_results=[result])
    snapshot.validate_references()

    artifacts = args.output / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    for fixture_path in source_fixtures:
        shutil.copyfile(fixture_path, artifacts / fixture_path.name)
    save_json(artifacts / "resources.json", snapshot.resources_as_dicts())
    save_json(artifacts / "relationships.json", snapshot.relationships_as_dicts())
    save_json(artifacts / "scan_issues.json", snapshot.issues_as_dicts())
    save_json(artifacts / "collector_manifest.json", snapshot.manifest())
    save_json(artifacts / "fixture_call_log.json", session.call_log)


if __name__ == "__main__":
    main()
