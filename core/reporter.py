from __future__ import annotations

import json
import os
from collections import Counter
from datetime import datetime
from html import escape
from pathlib import Path
from typing import Any, Iterable

from core.finding import normalize_finding
from core.schemas import utc_now


REPORT_MODEL_VERSION = "1.0.0"


def create_results_folder(run_id=None):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    suffix = f"_{run_id}" if run_id else ""
    folder_name = f"scan_results_{timestamp}{suffix}"
    os.makedirs(folder_name, exist_ok=True)
    return folder_name


def save_json(results, filepath="scan_results.json"):
    output = Path(filepath)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", encoding="utf-8") as handle:
        json.dump(results, handle, indent=4, ensure_ascii=False)


def categorize_findings(results):
    categorized = {key: [] for key in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")}
    for finding in results:
        normalized = normalize_finding(finding)
        severity = normalized.get("severity", "UNKNOWN")
        if severity not in categorized:
            severity = "UNKNOWN"
        categorized[severity].append(normalized)
    return categorized


def get_severity_color(severity):
    return {
        "CRITICAL": "#c62828", "HIGH": "#ef6c00", "MEDIUM": "#9a6700",
        "LOW": "#0277bd", "INFO": "#087f5b", "UNKNOWN": "#5f6368",
    }.get(severity, "#5f6368")


def get_severity_badge_color(severity):
    return str(severity).lower() if severity in {
        "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"
    } else "unknown"


def _count(values: Iterable[dict[str, Any]], key: str) -> dict[str, int]:
    return dict(sorted(Counter(str(item.get(key) or "UNKNOWN") for item in values).items()))


def _diff_counts(entity_diff: dict[str, Any] | None) -> dict[str, int] | None:
    if not isinstance(entity_diff, dict):
        return None
    return {
        "added": len(entity_diff.get("added_ids", [])),
        "removed": len(entity_diff.get("removed_ids", [])),
        "changed": len(entity_diff.get("changed", [])),
        "remaining": len(entity_diff.get("remaining_ids", [])),
    }


def build_report_summary(
    results,
    *,
    region=None,
    scan_type=None,
    scan_manifest=None,
    scan_issues=None,
    attack_paths=None,
    risk_assessments=None,
    remediation_proposals=None,
    what_if_summary=None,
    comparison=None,
    graph_summary=None,
) -> dict[str, Any]:
    findings = [normalize_finding(item) for item in results]
    manifest = scan_manifest or {}
    issues = list(scan_issues or [])
    paths = list(attack_paths or [])
    risks = list(risk_assessments or [])
    proposals = list(remediation_proposals or [])
    simulation = dict(what_if_summary or {})
    comparison_data = dict(comparison or {})
    graph = dict(graph_summary or manifest.get("graph") or {})
    inventory = manifest.get("inventory") if isinstance(manifest.get("inventory"), dict) else {}
    collectors = list(inventory.get("collectors") or [])
    evaluations = list(manifest.get("rule_evaluations") or [])
    context = manifest.get("context") if isinstance(manifest.get("context"), dict) else {}
    account_ids = list(graph.get("account_ids") or [])
    if not account_ids and context.get("account_id"):
        account_ids = [str(context["account_id"])]
    regions = list(graph.get("regions") or context.get("regions") or [])
    if not regions and region:
        regions = [str(region)]
    risk_scores = [int(item["score"]) for item in risks if isinstance(item.get("score"), int)]
    graph_diff = comparison_data.get("graph_diff") or {}
    path_diff = comparison_data.get("path_diff") or {}
    snapshot_diff = comparison_data.get("snapshot_diff") or {}
    summary = {
        "schema_version": "1.0",
        "report_model_version": REPORT_MODEL_VERSION,
        "generated_at": utc_now(),
        "scan": {
            "run_id": manifest.get("run_id"),
            "scan_type": scan_type,
            "status": str(manifest.get("status", "UNKNOWN")),
            "coverage_complete": bool(manifest.get("coverage_complete", False)),
            "account_ids": sorted(set(account_ids)),
            "regions": sorted(set(regions)),
            "requested_rule_ids": list(manifest.get("requested_rule_ids") or []),
        },
        "coverage": {
            "collector_count": len(collectors),
            "collectors_by_status": _count(collectors, "status"),
            "collectors": collectors,
            "rule_evaluation_count": len(evaluations),
            "rules_by_status": _count(evaluations, "status"),
            "issue_count": len(issues),
        },
        "findings": {
            "total": len(findings),
            "by_severity": _count(findings, "severity"),
            "by_service": _count(findings, "service"),
            "by_category": _count(findings, "category"),
        },
        "graph": {
            "graph_id": graph.get("graph_id"),
            "node_count": (graph.get("summary") or {}).get("node_count", 0),
            "edge_count": (graph.get("summary") or {}).get("edge_count", 0),
            "account_count": len(set(account_ids)),
            "region_count": len(set(regions)),
        },
        "attack_paths": {
            "total": len(paths),
            "by_rule_id": _count(paths, "path_rule_id"),
            "by_status": _count(paths, "status"),
            "by_severity": _count(paths, "severity"),
            "cross_account_count": sum(bool(item.get("cross_account")) for item in paths),
        },
        "risk": {
            "assessment_count": len(risks),
            "highest_score": max(risk_scores, default=0),
            "average_score": round(sum(risk_scores) / len(risk_scores), 2) if risk_scores else 0,
        },
        "remediation": {
            "proposal_count": len(proposals),
            "path_breaking_count": sum(bool(item.get("breaks_path")) for item in proposals),
            "detection_improvement_count": sum(bool(item.get("improves_detection")) for item in proposals),
        },
        "what_if": simulation or None,
        "comparison": None,
        "consistency": {
            "finding_count_matches_manifest": manifest.get("finding_count", len(findings)) == len(findings),
            "path_count_matches_manifest": (manifest.get("attack_paths") or {}).get("path_count", len(paths)) == len(paths),
            "risk_count_matches_paths": len(risks) == len(paths),
        },
    }
    if comparison_data:
        summary["comparison"] = {
            "comparison_type": comparison_data.get("comparison_type"),
            "risk_before": comparison_data.get("risk_before", 0),
            "risk_after": comparison_data.get("risk_after", 0),
            "risk_delta": comparison_data.get("risk_delta", 0),
            "resources": _diff_counts(snapshot_diff.get("resources")),
            "findings": _diff_counts(snapshot_diff.get("findings")),
            "nodes": _diff_counts(graph_diff.get("nodes")),
            "edges": _diff_counts(graph_diff.get("edges")),
            "paths": _diff_counts(path_diff.get("paths")),
        }
    return summary


def _e(value: Any) -> str:
    return escape(str(value if value is not None else ""), quote=True)


def _severity_class(value: Any) -> str:
    severity = str(value or "UNKNOWN").upper()
    return severity.lower() if severity in {
        "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"
    } else "unknown"


def _node_label(node_id: Any, node_index: dict[str, dict[str, Any]]) -> str:
    node = node_index.get(str(node_id), {})
    identity = node.get("name") or node.get("resource_id") or node_id
    node_type = node.get("node_type")
    return f"{node_type} {identity}" if node_type else str(identity)


def _path_trace(
    path: dict[str, Any], node_index: dict[str, dict[str, Any]] | None = None
) -> str:
    node_index = node_index or {}
    node_ids = [str(item) for item in path.get("path_node_ids", []) if item]
    if node_ids:
        return " → ".join(_node_label(item, node_index) for item in node_ids)
    endpoints = [path.get("entry_point") or "entry", path.get("target") or "target"]
    return " → ".join(_node_label(item, node_index) for item in endpoints)


def _account_boundary(
    path: dict[str, Any], node_index: dict[str, dict[str, Any]]
) -> str:
    source = node_index.get(str(path.get("entry_point")), {}).get("account_id")
    target = node_index.get(str(path.get("target")), {}).get("account_id")
    if source or target:
        return f"Source account: {source or 'unknown'} → Target account: {target or 'unknown'}"
    return "Accounts involved: " + " → ".join(path.get("account_ids", []))


def _json_block(value: Any) -> str:
    return _e(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True))


def _list_html(values: Iterable[Any], *, empty="Không có") -> str:
    items = list(values or [])
    if not items:
        return f'<p class="muted">{_e(empty)}</p>'
    return "<ul>" + "".join(f"<li>{_e(item)}</li>" for item in items) + "</ul>"


def _metric_cards(items: list[tuple[str, Any, str]]) -> str:
    return '<div class="metric-grid">' + "".join(
        f'<div class="metric-card {_e(kind)}"><strong>{_e(value)}</strong><span>{_e(label)}</span></div>'
        for label, value, kind in items
    ) + "</div>"


def _coverage_rows(items: list[dict[str, Any]], name_key: str) -> str:
    if not items:
        return '<tr><td colspan="4">Không có dữ liệu coverage.</td></tr>'
    rows = []
    for item in items:
        name = item.get(name_key) or item.get("rule_id") or "unknown"
        rows.append(
            "<tr>"
            f'<td>{_e(name)}</td><td><span class="pill">{_e(item.get("status", "UNKNOWN"))}</span></td>'
            f'<td>{_e(item.get("resource_count", item.get("finding_count", "—")))}</td>'
            f'<td>{_e(item.get("reason") or item.get("issue_count") or "—")}</td>'
            "</tr>"
        )
    return "".join(rows)


def _diff_table(summary: dict[str, Any]) -> str:
    comparison = summary.get("comparison") or {}
    rows = []
    for label in ("resources", "findings", "nodes", "edges", "paths"):
        value = comparison.get(label)
        if value is None:
            continue
        rows.append(
            f"<tr><td>{_e(label.title())}</td><td>{value['added']}</td>"
            f"<td>{value['removed']}</td><td>{value['changed']}</td>"
            f"<td>{value['remaining']}</td></tr>"
        )
    return "".join(rows) or '<tr><td colspan="5">Không có diff tương ứng.</td></tr>'


def save_html(
    results,
    filename="scan_report.html",
    region=None,
    scan_type=None,
    scan_manifest=None,
    scan_issues=None,
    attack_paths=None,
    risk_assessments=None,
    remediation_proposals=None,
    what_if_summary=None,
    comparison=None,
    graph_summary=None,
    graph_document=None,
    report_summary=None,
):
    findings = [normalize_finding(item) for item in results]
    manifest = scan_manifest or {}
    issues = list(scan_issues or [])
    paths = list(attack_paths or [])
    risks = list(risk_assessments or [])
    proposals = list(remediation_proposals or [])
    simulation = dict(what_if_summary or {})
    comparison_data = dict(comparison or {})
    summary = report_summary or build_report_summary(
        findings, region=region, scan_type=scan_type, scan_manifest=manifest,
        scan_issues=issues, attack_paths=paths, risk_assessments=risks,
        remediation_proposals=proposals, what_if_summary=simulation,
        comparison=comparison_data, graph_summary=graph_summary,
    )
    scan = summary["scan"]
    coverage = summary["coverage"]
    finding_summary = summary["findings"]
    path_summary = summary["attack_paths"]
    risk_summary = summary["risk"]
    graph = summary["graph"]
    graph_payload = graph_document.to_dict() if hasattr(graph_document, "to_dict") else (graph_document or {})
    node_index = {
        str(item.get("id")): item
        for item in graph_payload.get("nodes", [])
        if isinstance(item, dict) and item.get("id")
    }
    categorized = categorize_findings(findings)
    risk_by_path = {item.get("path_id"): item for item in risks}
    proposals_by_path: dict[str, list[dict[str, Any]]] = {}
    for proposal in proposals:
        for path_id in proposal.get("path_ids", []):
            proposals_by_path.setdefault(path_id, []).append(proposal)
    report_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    status_note = (
        "Coverage đầy đủ cho phạm vi đã yêu cầu; kết quả vẫn không phải chứng nhận toàn bộ account an toàn."
        if scan["coverage_complete"] else
        "Coverage không đầy đủ; không được dùng báo cáo này để kết luận account an toàn."
    )
    headline = (
        f"Phát hiện {finding_summary['total']} finding và {path_summary['total']} Attack Path."
        if finding_summary["total"] or path_summary["total"] else
        "Không phát hiện finding hoặc Attack Path trong phạm vi đã đánh giá."
    )
    if not scan["coverage_complete"]:
        headline = "Scan không đầy đủ — Không thể kết luận từ phần dữ liệu còn thiếu. " + headline
    html_content = f"""<!DOCTYPE html>
<html lang="vi"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AWS Attack Path Analysis Report</title><style>
:root{{--ink:#182230;--muted:#667085;--line:#dfe5ec;--panel:#f7f9fc;--brand:#3347b0;--critical:#c62828;--high:#ef6c00;--medium:#9a6700;--low:#0277bd;--info:#087f5b}}
*{{box-sizing:border-box}}body{{margin:0;background:#eef2f7;color:var(--ink);font:15px/1.55 "Segoe UI",Arial,sans-serif}}.page{{max-width:1240px;margin:24px auto;background:white;box-shadow:0 12px 35px #1c2b4a20}}
header{{padding:36px 42px;background:linear-gradient(125deg,#182b6b,#5367d8);color:white}}header h1{{margin:0 0 8px;font-size:30px}}header p{{margin:4px 0;opacity:.92}}main{{padding:28px 42px 50px}}section{{margin:0 0 34px}}h2{{font-size:21px;border-bottom:2px solid var(--brand);padding-bottom:8px}}h3{{margin-bottom:8px}}
.metric-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:12px;margin:16px 0}}.metric-card{{border:1px solid var(--line);border-left:5px solid var(--brand);border-radius:8px;padding:14px;background:white}}.metric-card strong{{display:block;font-size:25px}}.metric-card span{{color:var(--muted)}}
.critical{{border-left-color:var(--critical)!important}}.high{{border-left-color:var(--high)!important}}.medium{{border-left-color:var(--medium)!important}}.low{{border-left-color:var(--low)!important}}.info{{border-left-color:var(--info)!important}}.banner{{padding:16px 18px;border:2px solid #d7a40d;background:#fff8df;border-radius:8px;margin:16px 0}}.banner.danger{{border-color:var(--critical);background:#fff0f0}}.banner.simulated{{border-color:var(--brand);background:#f0f3ff}}
.card{{border:1px solid var(--line);border-left:5px solid var(--brand);border-radius:8px;padding:16px 18px;margin:12px 0;background:var(--panel)}}.card p{{margin:6px 0}}.pill{{display:inline-block;border-radius:999px;background:#e8ecf8;padding:2px 9px;font-weight:600;font-size:12px}}.severity{{color:white;background:#5f6368}}.severity.CRITICAL{{background:var(--critical)}}.severity.HIGH{{background:var(--high)}}.severity.MEDIUM{{background:var(--medium)}}.severity.LOW{{background:var(--low)}}.severity.INFO{{background:var(--info)}}
table{{width:100%;border-collapse:collapse;margin:12px 0}}th,td{{border:1px solid var(--line);padding:9px 10px;text-align:left;vertical-align:top}}th{{background:#edf1f7}}ul,ol{{margin:7px 0 7px 22px}}.trace{{font-family:Consolas,monospace;background:#172033;color:#eff4ff;padding:12px;border-radius:7px;overflow-wrap:anywhere}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:#172033;color:#eff4ff;padding:12px;border-radius:7px;font-size:12px}}details{{margin-top:10px}}summary{{cursor:pointer;font-weight:600}}.muted{{color:var(--muted)}}.boundary{{border:1px dashed #7c8bd7;padding:10px;border-radius:7px;background:#f4f6ff}}footer{{padding:18px 42px;background:#f1f4f8;color:var(--muted)}}@media print{{body{{background:white}}.page{{box-shadow:none;margin:0;max-width:none}}}}
</style></head><body><div class="page"><header><h1>AWS Attack Path Analysis Report</h1><p>Risk, remediation, What-if và security drift</p><p>Generated: {_e(report_time)} · Report model {_e(REPORT_MODEL_VERSION)}</p></header><main>
<section id="executive-summary"><h2>1. Executive Summary</h2><div class="banner{' danger' if not scan['coverage_complete'] else ''}"><strong>{_e(headline)}</strong><p>{_e(status_note)}</p></div>
{_metric_cards([('Findings',finding_summary['total'],'critical' if finding_summary['by_severity'].get('CRITICAL') else 'info'),('Attack Paths',path_summary['total'],'critical' if path_summary['total'] else 'info'),('Highest Risk',risk_summary['highest_score'],'high'),('Remediations',summary['remediation']['proposal_count'],'info'),('Cross-account',path_summary['cross_account_count'],'medium')])}</section>
<section id="scope"><h2>2. Scan Scope và Coverage</h2><table><tr><th>Scan type</th><td>{_e(scan.get('scan_type'))}</td><th>Status</th><td>{_e(scan['status'])}</td></tr><tr><th>Account(s)</th><td>{_e(', '.join(scan['account_ids']) or 'Không xác định')}</td><th>Region(s)</th><td>{_e(', '.join(scan['regions']) or 'Không xác định')}</td></tr><tr><th>Requested rules</th><td>{_e(len(scan['requested_rule_ids']))}</td><th>Issues</th><td>{coverage['issue_count']}</td></tr></table>
<h3>Collector/plugin coverage</h3><table><tr><th>Thành phần</th><th>Trạng thái</th><th>Resources/Findings</th><th>Issue/Reason</th></tr>{_coverage_rows(coverage['collectors'],'collector')}</table><h3>Rule coverage</h3><table><tr><th>Rule</th><th>Trạng thái</th><th>Findings</th><th>Reason</th></tr>{_coverage_rows((manifest.get('rule_evaluations') or []),'rule_id')}</table>"""
    if issues:
        html_content += "<h3>Scan issues</h3>" + _list_html([
            f"{item.get('stage','unknown')} / {item.get('plugin') or item.get('service') or 'runtime'}: {item.get('message','')}"
            for item in issues
        ])
    html_content += "</section><section id=\"findings\"><h2>3. Findings</h2>"
    html_content += _metric_cards([(severity, finding_summary["by_severity"].get(severity,0), severity.lower()) for severity in ("CRITICAL","HIGH","MEDIUM","LOW","INFO")])
    html_content += f"<p><strong>Theo service:</strong> {_e(finding_summary['by_service'])}</p><p><strong>Theo category:</strong> {_e(finding_summary['by_category'])}</p>"
    for severity in ("CRITICAL","HIGH","MEDIUM","LOW","INFO","UNKNOWN"):
        for finding in categorized.get(severity, []):
            html_content += f"""<article class="card {severity.lower()}"><span class="pill severity {severity}">{_e(severity)}</span><h3>{_e(finding.get('rule_id'))} — {_e(finding.get('title'))}</h3><p>{_e(finding.get('description'))}</p><p class="muted">Service: {_e(finding.get('service'))} · Category: {_e(finding.get('category'))} · Resource: {_e(finding.get('resource_arn') or finding.get('resource_id'))}</p><details><summary>Evidence và assumptions</summary><pre>{_json_block({'evidence':finding.get('evidence',{}),'assumptions':finding.get('assumptions',[])})}</pre></details></article>"""
    if not findings:
        html_content += f'<div class="banner"><strong>Không phát hiện finding trong phạm vi đã đánh giá.</strong><p>Coverage complete: {_e(scan["coverage_complete"])}; issues: {coverage["issue_count"]}.</p></div>'
    html_content += f'</section><section id="paths"><h2>4. Attack Paths ({len(paths)})</h2>'
    for path in paths:
        path_id = path.get("id")
        risk = risk_by_path.get(path_id, {})
        severity = str(path.get("severity", "UNKNOWN")).upper()
        trace = _path_trace(path, node_index)
        boundary = f'<div class="boundary"><strong>Cross-account boundary:</strong> {_e(_account_boundary(path, node_index))}</div>' if path.get("cross_account") else ""
        fixes = proposals_by_path.get(path_id, [])
        remediation_html = "<ol>" + "".join(
            f"<li>#{_e(item.get('priority'))} {_e(item.get('action_type'))}: {_e(item.get('title'))} — target edge {_e(', '.join(item.get('target_edge_ids',[])) or 'context')}</li>"
            for item in sorted(fixes,key=lambda value:value.get("priority",999999))
        ) + "</ol>" if fixes else '<p class="muted">Chưa có proposal tự động.</p>'
        html_content += f"""<article class="card {_severity_class(severity)}"><span class="pill severity {_severity_class(severity).upper()}">{_e(severity)}</span> <span class="pill">{_e(path.get('status'))}</span><h3>{_e(path.get('path_rule_id'))} — {_e(path.get('name'))}</h3><p><strong>Risk:</strong> {_e(risk.get('score','N/A'))}/100 · <strong>Confidence:</strong> {_e(path.get('confidence'))}</p>{boundary}<div class="trace">{_e(trace)}</div><h4>Path explanation</h4>{_list_html(path.get('explanation',[]))}<h4>Assumptions</h4>{_list_html(path.get('assumptions',[]))}<h4>Contributing findings</h4>{_list_html(path.get('contributing_findings',[]))}<h4>Detection Context</h4>{_list_html(path.get('detection_context',[]))}<h4>Recommended cut points</h4>{remediation_html}<details><summary>Evidence đầy đủ</summary><pre>{_json_block(path.get('evidence',{}))}</pre></details></article>"""
    if not paths:
        html_content += '<p class="muted">Không phát hiện Attack Path theo năm template đã đánh giá.</p>'
    html_content += f"""</section><section id="graph"><h2>5. Graph Summary</h2>{_metric_cards([('Nodes',graph['node_count'],'info'),('Edges',graph['edge_count'],'info'),('Accounts',graph['account_count'],'medium'),('Regions',graph['region_count'],'low')])}<p class="muted">Graph ID: {_e(graph.get('graph_id'))}</p></section>
<section id="risk"><h2>6. Risk Scoring ({len(risks)})</h2>{_metric_cards([('Highest score',risk_summary['highest_score'],'high'),('Average score',risk_summary['average_score'],'medium'),('Assessments',risk_summary['assessment_count'],'info')])}</section>
<section id="remediation"><h2>7. Remediation Priority ({len(proposals)})</h2>"""
    for proposal in sorted(proposals,key=lambda item:(item.get("priority",999999),str(item.get("id","")))):
        effect = "Cắt path" if proposal.get("breaks_path") else "Không cắt path"
        if proposal.get("improves_detection"):
            effect += "; cải thiện detection"
        targets = list(proposal.get("target_edge_ids",[])) + list(proposal.get("target_finding_ids",[]))
        html_content += f"""<article class="card"><span class="pill">Priority #{_e(proposal.get('priority'))}</span><h3>{_e(proposal.get('action_type'))} — {_e(proposal.get('title'))}</h3><p>{_e(proposal.get('description'))}</p><p><strong>Tác động:</strong> {_e(effect)} · <strong>Operational impact:</strong> {_e(proposal.get('operational_impact'))}</p><p><strong>Path:</strong> {_e(', '.join(proposal.get('path_ids',[])))}</p><p><strong>Target edges/findings:</strong> {_e(', '.join(targets))}</p><h4>Verification</h4>{_list_html(proposal.get('verification_steps',[]))}</article>"""
    if not proposals:
        html_content += '<p class="muted">Không có remediation proposal gắn với Attack Path hiện tại.</p>'
    html_content += '</section><section id="comparison"><h2>8. Before/After Comparison</h2>'
    if summary.get("comparison"):
        comp = summary["comparison"]
        html_content += f"""<p><span class="pill">{_e(comp.get('comparison_type'))}</span> Risk {_e(comp.get('risk_before'))} → {_e(comp.get('risk_after'))} (delta {_e(comp.get('risk_delta'))})</p><table><tr><th>Entity</th><th>Added</th><th>Removed</th><th>Changed</th><th>Remaining</th></tr>{_diff_table(summary)}</table>"""
        if comp.get("comparison_type") == "SIMULATED":
            html_content += '<div class="banner simulated">Đây là comparison mô phỏng, không phải trạng thái AWS đã quan sát hoặc before/after thực tế.</div>'
    else:
        html_content += '<p class="muted">Chưa có hai observation để tạo before/after comparison.</p>'
    what_if_label = simulation.get("result_type", "SIMULATED") if simulation else "SIMULATED"
    html_content += f'</section><section id="what-if"><h2>9. What-if Impact — {_e(what_if_label)}</h2>'
    if simulation:
        result_type = simulation.get("result_type", "SIMULATED")
        selected_actions = simulation.get("selected_proposal_actions", [])
        operation_types = simulation.get("operation_types", [])
        selected_operation = ", ".join(selected_actions or operation_types) or "không xác định"
        impact = simulation.get("reason", simulation.get("status")) if simulation.get("status") else (
            f"Path {simulation.get('base_path_count',0)} → {simulation.get('simulated_path_count',0)}; max risk {simulation.get('risk_before',0)} → {simulation.get('risk_after',0)}; aggregate delta {simulation.get('aggregate_risk_delta',0)}."
        )
        html_content += f'<div class="banner simulated"><strong>{_e(result_type)}</strong><p><strong>Phương án được chọn:</strong> {_e(selected_operation)}</p><p>{_e(impact)}</p><p>Kết quả chỉ là dự đoán trên graph clone; AWS chưa được thay đổi.</p></div>'
    else:
        html_content += '<p class="muted">Không có What-if preview.</p>'
    cross_paths = [item for item in paths if item.get("cross_account")]
    html_content += f'</section><section id="cross-account"><h2>10. Cross-account Paths ({len(cross_paths)})</h2>'
    if cross_paths:
        for path in cross_paths:
            html_content += f'<div class="boundary"><strong>{_e(path.get("path_rule_id"))}</strong>: {_e(_account_boundary(path, node_index))} · target {_e(_node_label(path.get("target"), node_index))}</div>'
    else:
        html_content += '<p class="muted">Không có cross-account path trong kết quả hiện tại.</p>'
    html_content += f"""</section><section id="appendix"><h2>11. Appendix: Raw Findings</h2><details><summary>Xem JSON đã escape</summary><pre>{_json_block(findings)}</pre></details></section></main><footer>Report model {_e(REPORT_MODEL_VERSION)} · Status {_e(scan['status'])} · Coverage complete {_e(scan['coverage_complete'])}</footer></div></body></html>"""
    output_path = Path(filename)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as handle:
        handle.write(html_content)
    return filename


__all__ = ["REPORT_MODEL_VERSION", "build_report_summary", "categorize_findings", "create_results_folder", "get_severity_badge_color", "get_severity_color", "save_html", "save_json"]
