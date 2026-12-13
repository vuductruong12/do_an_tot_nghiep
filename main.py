from pathlib import Path
import webbrowser

from core.config import ask_session_config, create_boto3_session, create_scan_context
from core.diff_engine import DiffEngine
from core.pipeline import CollectionRulePipeline
from core.reporter import build_report_summary, create_results_folder, save_html, save_json
from rules.detection import DETECTION_RULES
from rules.iam import IAM_RULES
from rules.network import NETWORK_RULES
from rules.s3 import S3_RULES


RULE_GROUPS = (
    ("Network / Entry", NETWORK_RULES),
    ("IAM / Privilege", IAM_RULES),
    ("Data Exposure (S3)", S3_RULES),
    ("Detection Gap", DETECTION_RULES),
)
ALL_RULES = tuple(rule for _, rules in RULE_GROUPS for rule in rules)


def display_menu():
    print("\n" + "=" * 56)
    print("  CHỌN NHÓM RULE MUỐN ĐÁNH GIÁ")
    print("=" * 56)
    for index, (name, rules) in enumerate(RULE_GROUPS, 1):
        print(f"  {index}. {name} ({len(rules)} rule)")
    print(f"  {len(RULE_GROUPS) + 1}. Full scan ({len(ALL_RULES)} rule)")
    print(f"  {len(RULE_GROUPS) + 2}. Thu thập lại dữ liệu AWS")
    print(f"  {len(RULE_GROUPS) + 3}. Thoát")
    print("=" * 56)
    return len(RULE_GROUPS) + 3


def get_user_choice(max_choice):
    while True:
        try:
            choice = int(input(f"\nNhập lựa chọn (1-{max_choice}): ").strip())
            if 1 <= choice <= max_choice:
                return choice
            print(f"[!] Vui lòng nhập số từ 1 đến {max_choice}")
        except ValueError:
            print("[!] Vui lòng nhập một số hợp lệ")
        except KeyboardInterrupt:
            print("\n[!] Đã hủy")
            raise SystemExit(0)


def selected_rules(choice):
    if choice == len(RULE_GROUPS) + 1:
        return "Full scan", ALL_RULES
    return RULE_GROUPS[choice - 1]


def print_findings(findings):
    print("\n===== SCAN RESULTS =====")
    for finding in findings:
        print(
            f"[{finding.get('severity', 'UNKNOWN')}] "
            f"{finding.get('rule_id', '')} - {finding.get('title', '')}"
        )
        if finding.get("resource_id"):
            print(f"    Resource: {finding['resource_id']}")
        if finding.get("description"):
            print(f"    Description: {finding['description']}")


def print_attack_paths(paths):
    print("\n===== ATTACK PATHS =====")
    if not paths:
        print("Không phát hiện Attack Path trong graph hiện tại.")
        return
    for path in paths:
        boundary = "cross-account" if path.get("cross_account") else "single-account"
        print(
            f"[{path.get('severity', 'UNKNOWN')}/{path.get('status', 'UNKNOWN')}] "
            f"{path.get('path_rule_id', '')} - {path.get('name', '')} ({boundary})"
        )
        for step in path.get("explanation", []):
            print(f"    {step}")
        if path.get("detection_context"):
            print(f"    Detection context: {len(path['detection_context'])} finding")


def choose_what_if_proposal(run):
    proposals = list(run.simulatable_remediations)
    if not proposals:
        print("\n[!] Không có phương án nào đủ thông tin để mô phỏng What-if.")
        return None

    path_labels = {
        item.id: item.path_rule_id for item in run.path_result.paths
    }
    default = next((item for item in proposals if item.breaks_path), proposals[0])
    default_number = proposals.index(default) + 1

    print("\n===== CHỌN PHƯƠNG ÁN WHAT-IF =====")
    for index, proposal in enumerate(proposals, 1):
        affected = [path_labels.get(item, item) for item in proposal.path_ids]
        effect = "cắt path" if proposal.breaks_path else "giảm rủi ro giám sát"
        default_label = " [mặc định]" if proposal.id == default.id else ""
        print(
            f"  {index}. {proposal.action_type.value} - {effect}; "
            f"tác động: {', '.join(affected) or 'không có path'}{default_label}"
        )
    print("  0. Bỏ qua What-if")

    while True:
        raw = input(
            f"Chọn phương án (Enter = {default_number}, 0-{len(proposals)}): "
        ).strip()
        if raw == "":
            return default
        try:
            choice = int(raw)
        except ValueError:
            print("[!] Vui lòng nhập một số hợp lệ.")
            continue
        if choice == 0:
            return None
        if 1 <= choice <= len(proposals):
            return proposals[choice - 1]
        print(f"[!] Vui lòng nhập số từ 0 đến {len(proposals)}.")


def print_what_if_result(result):
    if result is None:
        print("[+] Đã bỏ qua bước mô phỏng What-if.")
        return
    summary = result.summary()
    print(
        "[+] What-if (SIMULATED): "
        f"path {summary['base_path_count']} -> {summary['simulated_path_count']}; "
        f"max risk {summary['risk_before']} -> {summary['risk_after']}; "
        f"aggregate delta {summary['aggregate_risk_delta']}."
    )


def export_run(run, scan_type, region, output_dir=None):
    output = Path(output_dir) if output_dir is not None else Path(create_results_folder(run.run_id))
    output.mkdir(parents=True, exist_ok=True)
    manifest = run.manifest()
    issues = run.issues_as_dicts()

    save_json(run.findings, filepath=output / "findings.json")
    save_json(run.findings, filepath=output / "scan_results.json")
    save_json(run.snapshot.resources_as_dicts(), filepath=output / "resources.json")
    save_json(run.snapshot.relationships_as_dicts(), filepath=output / "relationships.json")
    save_json(run.rule_result.evaluations_as_dicts(), filepath=output / "rule_evaluations.json")
    save_json(run.graph.to_dict(), filepath=output / "graph.json")
    save_json(
        run.graph_result.capability_resolution.to_dict(),
        filepath=output / "capabilities.json",
    )
    save_json(run.graph_result.summary(), filepath=output / "graph_summary.json")
    save_json(run.path_result.to_dict(), filepath=output / "attack_paths.json")
    save_json(run.path_result.summary(), filepath=output / "path_summary.json")
    save_json(run.risk_result.to_dict(), filepath=output / "scored_paths.json")
    save_json(run.risk_result.summary(), filepath=output / "risk_summary.json")
    save_json(run.remediation_result.to_dict(), filepath=output / "remediation.json")
    save_json(run.remediation_result.summary(), filepath=output / "remediation_summary.json")
    simulation_payload = (
        run.what_if_result.to_dict()
        if run.what_if_result is not None
        else manifest["what_if"]
    )
    save_json(simulation_payload, filepath=output / "simulation.json")
    comparison_payload = None
    if run.what_if_result is not None:
        diff_result = DiffEngine().compare_simulated(run.graph, run.what_if_result)
        comparison_payload = diff_result.comparison.to_dict()
        save_json(diff_result.graph_diff.to_dict(), filepath=output / "graph_diff.json")
        save_json(diff_result.path_diff.to_dict(), filepath=output / "path_diff.json")
        save_json(comparison_payload, filepath=output / "comparison.json")
        save_json(diff_result.summary(), filepath=output / "comparison_summary.json")
    else:
        save_json({
            "schema_version": "1.0",
            "comparison_type": None,
            "status": "NOT_AVAILABLE",
            "reason": "No What-if result is available for this run.",
        }, filepath=output / "comparison.json")
    report_summary = build_report_summary(
        run.findings,
        region=region,
        scan_type=scan_type,
        scan_manifest=manifest,
        scan_issues=issues,
        attack_paths=run.attack_paths,
        risk_assessments=run.risks,
        remediation_proposals=run.remediations,
        what_if_summary=(run.what_if_result.summary() if run.what_if_result else manifest["what_if"]),
        comparison=comparison_payload,
        graph_summary=run.graph_result.summary(),
    )
    save_json(report_summary, filepath=output / "summary.json")
    save_json(issues, filepath=output / "scan_issues.json")
    save_json(manifest, filepath=output / "scan_manifest.json")

    html_path = output / "scan_report.html"
    save_html(
        run.findings,
        filename=html_path,
        region=region,
        scan_type=scan_type,
        scan_manifest=manifest,
        scan_issues=issues,
        attack_paths=run.attack_paths,
        risk_assessments=run.risks,
        remediation_proposals=run.remediations,
        what_if_summary=(run.what_if_result.summary() if run.what_if_result else manifest["what_if"]),
        comparison=comparison_payload,
        graph_summary=run.graph_result.summary(),
        graph_document=run.graph,
        report_summary=report_summary,
    )
    return output, html_path


def run_scan(pipeline, choice, region):
    scan_type, rules = selected_rules(choice)
    print(f"\n[+] Đánh giá {scan_type} trên inventory đã thu thập...")
    run = pipeline.evaluate(rules, auto_what_if=False)
    print_findings(run.findings)
    print_attack_paths(run.attack_paths)

    if not run.findings:
        if run.coverage_complete:
            print("Không phát hiện finding trong phạm vi đã đánh giá.")
        else:
            print("[!] Không thể kết luận an toàn vì quá trình thu thập không đầy đủ.")

    print(f"\nScan status: {run.status.value}")
    for evaluation in run.rule_result.evaluations:
        detail = f" - {evaluation.reason}" if evaluation.reason else ""
        print(
            f"  - {evaluation.rule_id}: {evaluation.status} "
            f"({evaluation.finding_count} finding){detail}"
        )
    for issue in run.issues:
        source = f" [{issue.plugin}]" if issue.plugin else ""
        print(f"[!] {issue.stage}{source}: {issue.message}")

    selected_proposal = choose_what_if_proposal(run)
    if selected_proposal is not None:
        result = run.simulate_what_if(
            selected_proposal.id,
            selected_by_user=True,
        )
    else:
        result = None
    print_what_if_result(result)

    output, html_path = export_run(run, scan_type, region)
    print(f"[+] Đã lưu đầy đủ inventory, findings, coverage và issues tại: {output}")
    try:
        webbrowser.open(html_path.resolve().as_uri())
    except Exception as exc:
        print(f"[!] Không thể mở trình duyệt: {exc}")
        print(f"[!] Vui lòng mở thủ công: {html_path.resolve()}")


def main():
    while True:
        config = ask_session_config()
        session = create_boto3_session(config)
        print("\n[+] Đang kiểm tra danh tính AWS qua STS...")
        context, startup_issues = create_scan_context(session, config)
        if context.account_id:
            print(f"[+] Xác thực AWS thành công. Account: {context.account_id}")
            break
        print("[!] Chưa xác định được tài khoản AWS; chưa chạy collector.")
        for issue in startup_issues:
            message = issue.message
            for secret in (config.access_key, config.secret_key, config.session_token):
                if secret:
                    message = message.replace(secret, "[REDACTED]")
            print(f"[!] {issue.service}/{issue.operation}: {issue.error_code} - {message}")
        if config.credential_mode != "manual":
            return
        if input("Nhấn Enter để nhập lại thông tin xác thực, hoặc q để thoát: ").strip().lower() == "q":
            return
    pipeline = CollectionRulePipeline(
        session,
        context,
        startup_issues=startup_issues,
    )

    print("\n[+] Đang thu thập inventory AWS một lần cho phiên làm việc...")
    snapshot = pipeline.collect()
    print(
        f"[+] Thu thập xong: {len(snapshot.resources)} resource, "
        f"{len(snapshot.relationships)} relationship, trạng thái {snapshot.status.value}."
    )

    while True:
        choice = get_user_choice(display_menu())
        if choice == len(RULE_GROUPS) + 3:
            print("\n[+] Cảm ơn bạn đã sử dụng tool!")
            break
        if choice == len(RULE_GROUPS) + 2:
            print("\n[+] Đang làm mới inventory AWS...")
            snapshot = pipeline.collect(refresh=True)
            print(
                f"[+] Thu thập xong: {len(snapshot.resources)} resource, "
                f"{len(snapshot.relationships)} relationship, trạng thái {snapshot.status.value}."
            )
            continue
        run_scan(pipeline, choice, config.region)


if __name__ == "__main__":
    main()
