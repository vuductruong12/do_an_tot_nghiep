from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.graph_pipeline import GraphPipeline
from core.path_pipeline import PathAnalysisPipeline
from core.remediation_engine import RemediationEngine
from core.risk_score import RiskScoringEngine
from core.what_if_engine import WhatIfEngine
from core.diff_engine import DiffEngine


def save_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def export_offline_graph(input_dir: Path, output_dir: Path):
    result = GraphPipeline().build_from_directory(input_dir)
    paths = PathAnalysisPipeline().analyze(result.graph, result.findings)
    risks = RiskScoringEngine().score_paths(result.graph, paths.paths, result.findings)
    remediation = RemediationEngine().propose(
        result.graph, paths.paths, result.findings, risks.assessments
    )
    save_json(output_dir / "graph.json", result.graph.to_dict())
    save_json(output_dir / "capabilities.json", result.capability_resolution.to_dict())
    save_json(output_dir / "graph_summary.json", result.summary())
    save_json(output_dir / "attack_paths.json", paths.to_dict())
    save_json(output_dir / "path_summary.json", paths.summary())
    save_json(output_dir / "scored_paths.json", risks.to_dict())
    save_json(output_dir / "risk_summary.json", risks.summary())
    save_json(output_dir / "remediation.json", remediation.to_dict())
    save_json(output_dir / "remediation_summary.json", remediation.summary())
    path_breaking = next((item for item in remediation.proposals if item.breaks_path), None)
    if path_breaking is None:
        save_json(output_dir / "simulation.json", {
            "schema_version": "1.0",
            "result_type": "SIMULATED",
            "status": "NOT_AVAILABLE",
            "reason": "No translatable path-breaking remediation proposal.",
        })
    else:
        what_if = WhatIfEngine()
        patch = what_if.patch_from_proposals(
            result.graph,
            [path_breaking],
            assumptions=["Automatically selected highest-ranked path-breaking proposal for preview."],
        )
        simulation = what_if.simulate(result.graph, result.findings, patch)
        comparison = DiffEngine().compare_simulated(result.graph, simulation)
        save_json(output_dir / "simulation.json", simulation.to_dict())
        save_json(output_dir / "graph_diff.json", comparison.graph_diff.to_dict())
        save_json(output_dir / "path_diff.json", comparison.path_diff.to_dict())
        save_json(output_dir / "comparison.json", comparison.comparison.to_dict())
        save_json(output_dir / "comparison_summary.json", comparison.summary())
    return result


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build an M05 typed graph from exported scan JSON without AWS calls"
    )
    parser.add_argument("input", type=Path, help="Folder containing resources, relationships and findings JSON")
    parser.add_argument("output", type=Path, help="Folder for graph artifacts")
    args = parser.parse_args()
    result = export_offline_graph(args.input, args.output)
    print(
        f"Graph {result.graph.graph_id}: "
        f"{len(result.graph.nodes)} nodes, {len(result.graph.edges)} edges"
    )


if __name__ == "__main__":
    main()
