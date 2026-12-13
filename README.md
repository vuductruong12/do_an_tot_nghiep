# AWS Misconfiguration Scanner

Công cụ Python dùng để phát hiện một số cấu hình bảo mật sai trên AWS và xuất kết quả dưới dạng JSON và HTML.

Đây là phiên bản `0.8.0-m08` của đồ án phát hiện Attack Path. Tool có collector cho EC2/VPC, IAM, S3, CloudTrail và GuardDuty, Rule Engine gồm 19 rule, Capability Resolver, typed Attack Graph, constrained Attack Path Engine, Risk Scoring, Remediation, What-if, Diff Engine và Reporter theo coverage. M08 đã hoàn thiện báo cáo JSON/HTML cho complete, partial, zero finding, cross-account và before/after.

## 1. Yêu cầu

- Python 3.10 trở lên.
- Boto3 theo phiên bản khai báo trong `requirements.txt`.
- AWS credential có các quyền đọc cần thiết cho dịch vụ được quét.
- Chỉ sử dụng trong AWS account hoặc môi trường lab được phép kiểm tra.

## 2. Cài đặt

Nên sử dụng virtual environment:

```bash
python -m venv .venv
```

Kích hoạt môi trường trên Windows:

```powershell
.venv\Scripts\Activate.ps1
```

Kích hoạt môi trường trên Linux hoặc macOS:

```bash
source .venv/bin/activate
```

Cài dependency:

```bash
python -m pip install -r requirements.txt
```

## 3. Cách chạy phiên bản hiện tại

```bash
python main.py
```

Chương trình cho phép chọn một trong ba nguồn credential:

1. Boto3 default credential provider chain, phù hợp khi máy đã chạy `aws configure` hoặc tool chạy với IAM Role.
2. AWS profile trong file cấu hình dùng chung.
3. Nhập thủ công Access Key, Secret Access Key và session token tùy chọn. Secret và token được che khi nhập.

Tool gọi STS `GetCallerIdentity` khi khởi động để ghi lại account và principal thực hiện scan. Lần gọi này chỉ đọc thông tin định danh, không tạo tài nguyên AWS.

Tool thu thập inventory một lần khi khởi động. Người dùng có thể chạy một nhóm rule, chạy toàn bộ 19 rule hoặc chủ động làm mới inventory. Việc đổi nhóm rule không gọi lại AWS. Mỗi lần đánh giá tạo thư mục:

```text
scan_results_YYYYMMDD_HHMMSS_microseconds_scan-id/
├── scan_results.json
├── findings.json
├── resources.json
├── relationships.json
├── rule_evaluations.json
├── scan_manifest.json
├── scan_issues.json
├── capabilities.json
├── graph.json
├── graph_summary.json
├── attack_paths.json
├── path_summary.json
├── scored_paths.json
├── risk_summary.json
├── remediation.json
├── remediation_summary.json
├── simulation.json
├── graph_diff.json              # khi có simulation được chọn hoặc mặc định
├── path_diff.json               # khi có simulation được chọn hoặc mặc định
├── comparison.json              # nhãn SIMULATED
├── comparison_summary.json
├── summary.json                 # Executive/coverage/finding/path/risk/diff dạng machine-readable
└── scan_report.html
```

`scan_manifest.json` ghi trạng thái `SUCCESS`, `PARTIAL` hoặc `FAILED`, coverage của collector và kết quả từng rule. `summary.json` cung cấp số liệu tổng hợp có cấu trúc để hệ thống khác đối chiếu. `scan_issues.json` lưu lỗi khởi tạo, thu thập hoặc đánh giá; vì vậy danh sách finding rỗng không bị tự động hiểu là tài khoản an toàn.

## 4. Định dạng finding

Rule Engine trả về finding theo schema `1.0`. ID được tạo ổn định từ rule, phiên bản rule, account, Region và tài nguyên; thời gian quan sát không tham gia tạo ID.

```json
{
  "id": "finding-8d95...",
  "schema_version": "1.0",
  "rule_id": "SG_OPEN_SSH_WORLD",
  "rule_version": "1.0.0",
  "title": "Security Group allows SSH from the Internet",
  "service": "EC2",
  "resource_type": "SecurityGroup",
  "resource_id": "sg-1234567890",
  "resource_arn": null,
  "resource_name": "web-sg",
  "account_id": "123456789012",
  "region": "ap-southeast-1",
  "severity": "CRITICAL",
  "category": "NETWORK_EXPOSURE",
  "confidence": "HIGH",
  "tags": ["entry"],
  "related_resources": [],
  "assumptions": [],
  "attack_effect": "internet_to_ec2",
  "description": "SSH port is open to 0.0.0.0/0",
  "evidence": {
    "cidr": "0.0.0.0/0",
    "port": 22,
    "protocol": "tcp"
  },
  "remediation": {
    "id": "remediation-5cb0...",
    "schema_version": "1.0",
    "title": "Remediation for SG_OPEN_SSH_WORLD",
    "description": "Restrict SSH to trusted IP ranges.",
    "priority": "CRITICAL",
    "actions": ["Restrict SSH to trusted IP ranges."],
    "references": [],
    "automated": false,
    "observed_at": "2026-09-05T13:00:00Z"
  },
  "references": ["compliance:CIS-AWS"],
  "observed_at": "2026-09-05T13:00:00Z"
}
```

Các schema `Finding`, `Resource`, `Relationship`, `ScanIssue`, `AttackPath` và `Remediation` được mô tả trong `DATA_SCHEMA.md`. Dữ liệu sai enum, thiếu trường, có trường lạ, sai ID hoặc timestamp không phải UTC sẽ bị từ chối.

## 5. Collector và Rule Engine

`InventoryCollectorEngine` hợp nhất dữ liệu từ bốn collector thành một `InventorySnapshot`. `RuleEngine` chỉ đọc snapshot, không import Boto3 và không thay đổi AWS. Danh sách, ý nghĩa và giới hạn của 19 rule nằm trong [RULES.md](RULES.md).

Thư mục `plugins/` là baseline cũ được giữ lại để hồi quy M01–M02; luồng `main.py` hiện tại không sử dụng plugin để phát hiện M04.

Có thể tái tạo inventory ngoại tuyến mà không cần AWS:

```bash
python scripts/export_m03_artifacts.py all tests/fixtures/m03 output/m03_inventory
```

Có thể dựng lại graph từ một thư mục kết quả đã có `resources.json`, `relationships.json` và `findings.json`, không cần credential hoặc kết nối AWS:

```bash
python scripts/build_graph_offline.py scan_results_... output/offline_graph
```

Thư mục output gồm graph, path, risk, remediation và What-if/Diff giả lập. Input được kiểm tra schema và chỉ nhận một account cho mỗi lần dựng; nhiều graph một account được ghép bằng `GraphMerger`.

Có thể so sánh hai thư mục kết quả đã xuất mà không gọi AWS:

```bash
python scripts/compare_analysis_offline.py before_dir after_dir output_diff
```

Lệnh này xuất `snapshot_diff.json`, `graph_diff.json`, `path_diff.json`, `comparison.json` và `comparison_summary.json` với nhãn `OBSERVED_BEFORE_AFTER`.

## 6. Giới hạn hiện tại

- Chưa tính effective IAM permission đầy đủ với SCP, RCP, session policy, explicit deny, resource policy, permission boundary và mọi condition.
- EC2 reachability chưa xét Network ACL, firewall, load balancer, proxy hoặc kiểm thử kết nối runtime.
- Chưa có multi-account và multi-region orchestration hoàn chỉnh.
- Đã tích hợp Attack Graph, AP-001–AP-005, Risk Scoring, Remediation, What-if và simulated Diff vào output JSON/HTML chính. Observed before/after chạy qua lệnh offline riêng, không tự thu thập lần quét thứ hai.
- Unit test M01–M04 dùng dữ liệu giả lập và không gọi AWS. Live validation được thực hiện ở M09 sau khi chốt lab và chi phí.
- Reporter chỉ kết luận trong scope và coverage đã quan sát; không phải chứng nhận toàn bộ AWS account an toàn. HTML hiện dùng bố cục tĩnh, chưa có graph tương tác.

## 7. Kiến trúc từ M05

```text
Inventory Snapshot(s)
        ↓
Capability Resolver + Graph Builder
        ↓
Graph Merger (một hoặc nhiều account)
        ↓
Typed MultiDiGraph
        ↓
Constrained BFS / Path Templates
        ↓
Risk + Remediation + What-if
        ↓
Snapshot/Graph/Path Diff
```

- M05 đã dựng graph, ghép fixture nhiều account và tích hợp output/offline rebuild; không chạy BFS.
- M06 dùng constrained BFS có transition theo node/edge type, depth/path limit và cycle guard.
- AP-005 chỉ đi qua `CAN_ASSUME_CROSS_ACCOUNT` sau khi identity permission, target Role ARN, exact trusted principal ARN và trust action cùng khớp. Condition runtime được giữ và làm path mang trạng thái `POTENTIAL`.
- `PathAnalysisPipeline` chạy đủ năm template, de-duplicate path và gắn CloudTrail gap theo account, GuardDuty gap theo account + Region. Detection Context không đi vào trace và không tự tạo path.
- M07.2 tính score theo exposure, likelihood, impact, asset value, Detection Gap, confidence và assumption penalty. Cùng nguyên nhân CloudTrail/GuardDuty chỉ được cộng một lần; kết quả có rationale và stable risk ID.
- M07.3 tạo proposal theo từng edge hoặc Detection Context, gộp edge dùng chung và ưu tiên control cắt nhiều path với operational impact thấp. Detection remediation chỉ cải thiện visibility, không được ghi là đã cắt traversal path.
- M07.4 dùng `WhatIfEngine` clone graph/findings bất biến, áp đúng sáu operation allow-list, chạy lại constrained Path Engine và Risk Scoring. Kết quả có path removed/remaining/added, max risk và aggregate risk delta; mọi output đều mang nhãn `SIMULATED` và không sửa AWS.
- M07.5 dùng stable ID để phân loại resource/node/edge/finding/path thành added, removed, changed và remaining. Timestamp, source snapshot ID và graph provenance không tạo drift giả; nested property/evidence vẫn được phát hiện. Comparison bắt buộc phân biệt `SIMULATED` và `OBSERVED_BEFORE_AFTER`.
- M08 thêm `summary.json` model `1.0.0` và HTML 11 phần. Reporter escape toàn bộ field động, cảnh báo scan incomplete, trình bày zero finding theo scope, nêu confidence/assumptions/evidence/cut point, đánh dấu rõ `SIMULATED`, hiển thị account boundary và các diff count.
- CLI liệt kê các proposal có thể mô phỏng và cho phép người dùng chọn một phương án. Nếu nhấn Enter, tool dùng proposal cắt path có priority cao nhất làm mặc định. What-if chỉ chạy trên graph clone, không tự áp dụng remediation lên AWS.
- Multi-account bắt buộc ở schema, graph merge và fixture cross-account; live AWS Organizations không thuộc phạm vi bắt buộc.
- Detection Gap là annotation/risk context, không phải traversal edge.

Blueprint kiến trúc đầy đủ nằm tại [aws_attack_path_blueprint.md](../aws_attack_path_blueprint.md).
Hướng dẫn M05 đã hoàn tất nằm tại [M05_IMPLEMENTATION_GUIDE.md](M05_IMPLEMENTATION_GUIDE.md). Attack Path Engine nằm tại [M06_IMPLEMENTATION_GUIDE.md](M06_IMPLEMENTATION_GUIDE.md). Risk/Remediation/What-if/Diff nằm tại [M07_IMPLEMENTATION_GUIDE.md](M07_IMPLEMENTATION_GUIDE.md). Reporter nằm tại [M08_IMPLEMENTATION_GUIDE.md](M08_IMPLEMENTATION_GUIDE.md).

## 8. Kế hoạch phát triển và báo cáo tiến độ

Kế hoạch triển khai nằm trong `KE_HOACH_SUA_VA_HOAN_THIEN.md`.

Mọi milestone phải lưu báo cáo nghiệm thu, kết quả kiểm thử và artifact trong `project_reports/`. Một bước chỉ được coi là hoàn thành khi có trạng thái `PASS` và báo cáo đã được cập nhật vào `project_reports/INDEX.md`.
