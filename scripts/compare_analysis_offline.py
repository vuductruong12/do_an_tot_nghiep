from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.diff_engine import DiffEngine
from core.graph_pipeline import GraphPipeline
from core.path_pipeline import PathAnalysisPipeline
from core.risk_score import RiskScoringEngine


def save_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def compare_directories(before: Path, after: Path, output: Path):
    graph_pipeline = GraphPipeline()
    base = graph_pipeline.build_from_directory(before)
    target = graph_pipeline.build_from_directory(after)
    path_pipeline = PathAnalysisPipeline()
    base_paths = path_pipeline.analyze(base.graph, base.findings)
    target_paths = path_pipeline.analyze(target.graph, target.findings)
    risk_engine = RiskScoringEngine()
    base_risks = risk_engine.score_paths(base.graph, base_paths.paths, base.findings)
    target_risks = risk_engine.score_paths(target.graph, target_paths.paths, target.findings)
    result = DiffEngine().compare_observed(
        base_snapshot=base.snapshot,
        target_snapshot=target.snapshot,
        base_findings=base.findings,
        target_findings=target.findings,
        base_graph=base.graph,
        target_graph=target.graph,
        base_paths=base_paths,
        target_paths=target_paths,
        base_risks=base_risks,
        target_risks=target_risks,
        assumptions=[
            "Comparison reflects the two supplied exported observations and their recorded coverage."
        ],
    )
    save_json(output / "snapshot_diff.json", result.snapshot_diff.to_dict())
    save_json(output / "graph_diff.json", result.graph_diff.to_dict())
    save_json(output / "path_diff.json", result.path_diff.to_dict())
    save_json(output / "comparison.json", result.comparison.to_dict())
    save_json(output / "comparison_summary.json", result.summary())
    return result


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Compare two exported AWS analysis directories without AWS calls"
    )
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = compare_directories(args.before, args.after, args.output)
    summary = result.summary()
    print(
        f"{summary['comparison_type']}: paths "
        f"+{summary['paths']['added']} -{summary['paths']['removed']} "
        f"changed={summary['paths']['changed']}; risk delta={summary['risk_delta']}"
    )


if __name__ == "__main__":
    main()
