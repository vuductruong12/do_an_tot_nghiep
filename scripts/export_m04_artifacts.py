from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.pipeline import CollectionRulePipeline
from core.runtime import ScanContext
from tests.fixture_aws import FixtureSession


FIXTURE_NAMES = (
    "ec2_sg_misconfigured.json",
    "iam_misconfigured.json",
    "s3_misconfigured.json",
    "detection_misconfigured.json",
)


def save_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def main() -> None:
    parser = argparse.ArgumentParser(description="Export deterministic M04 offline artifacts")
    parser.add_argument("fixture_directory", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--account-id", default="123456789012")
    parser.add_argument("--region", default="ap-southeast-1")
    args = parser.parse_args()

    services = {}
    artifacts = args.output / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    for name in FIXTURE_NAMES:
        fixture_path = args.fixture_directory / name
        with fixture_path.open("r", encoding="utf-8") as handle:
            services.update(json.load(handle)["services"])
        shutil.copyfile(fixture_path, artifacts / name)

    context = ScanContext.offline(args.region)
    context.account_id = args.account_id
    session = FixtureSession({"scenario": "m04_misconfigured", "services": services})
    run = CollectionRulePipeline(session, context).evaluate()

    save_json(artifacts / "resources.json", run.snapshot.resources_as_dicts())
    save_json(artifacts / "relationships.json", run.snapshot.relationships_as_dicts())
    save_json(artifacts / "findings.json", run.findings)
    save_json(artifacts / "rule_evaluations.json", run.rule_result.evaluations_as_dicts())
    save_json(artifacts / "scan_issues.json", run.issues_as_dicts())
    save_json(artifacts / "scan_manifest.json", run.manifest())
    save_json(artifacts / "fixture_call_log.json", session.call_log)


if __name__ == "__main__":
    main()
