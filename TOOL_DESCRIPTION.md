# AWS Security Misconfiguration Scanner - Mô tả tool

## 1. Mục tiêu và phạm vi hiện tại

AWS Security Misconfiguration Scanner là công cụ Python thu thập cấu hình AWS bằng API đọc, áp dụng các rule phát hiện misconfiguration và xuất báo cáo JSON/HTML. Phiên bản `0.8.0-m08` hỗ trợ EC2/VPC, IAM, S3, CloudTrail và GuardDuty, typed graph nhiều account, GraphMerger, chuẩn hóa IAM capability, tái dựng ngoại tuyến, constrained Path Engine cho AP-001–AP-005, Risk Scoring, Remediation, What-if, Diff Engine và Reporter theo coverage.

M01–M06 đã hoàn thiện pipeline tới Attack Paths và Detection Context. M07 hoàn thiện risk, remediation, What-if và Snapshot/Graph/Path Diff. M08 hoàn thiện `summary.json` cùng HTML 11 phần cho complete, partial, zero finding, simulated/observed comparison và cross-account.

## 2. Kiến trúc

```text
Người dùng
   │ chọn credential, Region và phạm vi scan
   ▼
boto3.Session dùng chung
   │
   ├── STS GetCallerIdentity ──► ScanContext / startup issue
   │
   ▼
InventoryCollectorEngine
   │
   ├── EC2/VPC collector
   ├── IAM collector
   ├── S3 collector
   └── Detection collector
   │
   ▼
InventorySnapshot
   ├── resources
   ├── relationships
   └── collection issues
   │
   ▼
RuleEngine (không gọi AWS)
   ├── 19 rule / 4 nhóm
   ├── findings
   └── rule evaluations
   │
   ▼
Capability Resolver + Typed Attack Graph
   ▼
PathAnalysisPipeline (AP-001–AP-005)
   ├── constrained BFS
   ├── stable-ID de-duplicate
   └── Detection Context hậu traversal
   ▼
JSON manifest / graph / paths / findings / issues / HTML report
```

Các file chính:

```text
scan_misconfig_cloud-main/
├── main.py
├── core/
│   ├── aws_client.py       # Cấu hình retry chung cho API đọc
│   ├── config.py           # Nguồn credential và boto3.Session
│   ├── runtime.py          # ScanContext, ScanIssue và trạng thái scan
│   ├── inventory.py        # Snapshot resource/relationship
│   ├── pipeline.py         # Nối collector với Rule Engine
│   ├── path_pipeline.py    # Chạy catalog và gắn Detection Context
│   ├── path_engine.py      # Constrained BFS theo template
│   ├── finding.py          # Tạo và chuẩn hóa finding
│   └── reporter.py         # Xuất JSON và HTML
├── collectors/             # Thu thập dữ liệu AWS, không tạo finding
├── rules/                  # Logic phát hiện chỉ đọc snapshot
├── plugins/                # Baseline cũ, giữ để hồi quy
├── tests/
└── project_reports/
```

## 3. Phiên AWS và credential

Tool chỉ tạo một `boto3.Session` cho một phiên chạy và truyền Session này vào mọi collector. Người dùng có thể chọn:

- Boto3 default credential provider chain;
- một AWS profile đã cấu hình;
- nhập thủ công Access Key, Secret Access Key và session token tùy chọn.

Secret Access Key và session token được nhập bằng `getpass`, không hiện trên terminal. Tool gọi STS `GetCallerIdentity` một lần để ghi `account_id`, ARN và user ID của principal vào `ScanContext`. Nếu STS lỗi, lỗi được lưu thành startup issue và coverage không được coi là đầy đủ.

Client dịch vụ dùng retry mode `standard`, tối đa 5 lần thử cho lỗi có thể thử lại.

## 4. Hợp đồng collector và rule

Collector nhận Session và ScanContext, sau đó trả `CollectorResult`:

```python
CollectorResult(resources, relationships, issues, attempted_operations, successful_operations)
```

Rule nhận `RuleContext` tạo từ snapshot và trả `RuleOutcome`. Rule không nhận Session/client AWS. Lỗi một collector hoặc rule được cô lập, không xóa kết quả thành công của thành phần khác.

## 5. Trạng thái quét và coverage

Trạng thái collector gồm:

- `SUCCESS`: collector đã hoàn tất phạm vi được yêu cầu;
- `PARTIAL`: collector có dữ liệu nhưng một phần API không thu thập được;
- `FAILED`: collector không hoàn tất.

Full scan có collector hoặc rule lỗi sẽ mang trạng thái `PARTIAL` nếu phần khác vẫn thành công. Nếu toàn bộ collector đều lỗi, scan là `FAILED`. Chỉ `SUCCESS` mới có `coverage_complete=true`.

Danh sách finding rỗng chỉ có nghĩa là không phát hiện finding trong phần đã quét. Báo cáo không khẳng định tài khoản an toàn. Khi coverage không đầy đủ, HTML hiển thị cảnh báo và chi tiết issue.

## 6. Đầu ra mỗi lần quét

```text
scan_results_<timestamp>_<scan-id>/
├── findings.json           # Finding đã chuẩn hóa
├── scan_results.json       # Bản tương thích của findings.json
├── resources.json          # Inventory resource
├── relationships.json      # Inventory relationship
├── rule_evaluations.json   # Trạng thái từng rule
├── scan_manifest.json      # Context, coverage collector/rule
├── scan_issues.json        # Lỗi khởi tạo, collector hoặc rule
├── capabilities.json       # Capability IAM đã chuẩn hóa
├── graph.json              # Typed graph
├── graph_summary.json      # Thống kê graph
├── attack_paths.json       # AP-001–AP-005 đã phát hiện
├── path_summary.json       # Coverage/count theo path rule
├── summary.json            # Executive/coverage/finding/path/risk/diff summary
└── scan_report.html        # Báo cáo đọc trực tiếp
```

Thông báo lỗi được lọc dạng Access Key phổ biến trước khi ghi file. Credential không được lưu trong artifact.

## 7. Rule hiện có

M04 có 19 rule: 5 Network/Entry, 4 IAM/Privilege, 5 Data Exposure và 5 Detection Gap. Rule có version, evidence, positive/negative test và logic tránh duplicate cause. Chi tiết nằm trong [RULES.md](RULES.md).

## 8. Hợp đồng dữ liệu M02

`core/schemas.py` định nghĩa sáu model có version và validation: `Finding`, `Resource`, `Relationship`, `ScanIssue`, `AttackPath`, `Remediation`. Tất cả hỗ trợ `to_dict()` và `from_dict()`. Enum được viết hoa, timestamp dùng UTC ISO 8601 và ID không phụ thuộc thời gian scan.

Finding cũ không có `schema_version` đi qua bộ chuyển đổi có cảnh báo. Dữ liệu thiếu danh tính thật của tài nguyên/account hoặc không thể kiểm tra sẽ bị từ chối, không được âm thầm thay bằng giá trị giả. Chi tiết nằm trong `DATA_SCHEMA.md`.

## 9. Resource và Relationship Inventory M03

Bốn collector trong `collectors/` lấy snapshot EC2/VPC, IAM, S3 và Detection. `InventoryCollectorEngine` dùng cùng Session, cô lập lỗi collector, gộp resource trùng stable ID và từ chối relationship mồ côi. Collector chỉ lưu dữ liệu cấu hình, không gán severity.

Mỗi collector có fixture bình thường, sai cấu hình và AccessDenied. Artifact có thể tái tạo bằng `scripts/export_m03_artifacts.py` mà không gọi AWS.

## 10. Kiểm thử M01-M04

```bash
python -m unittest discover -s tests -v
```

Bộ test dùng session và dữ liệu giả lập, không gọi AWS. M04 bổ sung positive/negative test cho 19 rule, kiểm tra AccessDenied, duplicate cause, schema/evidence, lỗi rule hiển thị rõ và xác nhận nhiều lượt đánh giá không gọi lại AWS. Mốc nghiệm thu đạt `79/79 PASS`.

## 11. Giới hạn

- Chưa có multi-account và multi-region scan hoàn chỉnh.
- Chưa tính effective IAM permission.
- Đã tích hợp Attack Graph, năm Attack Path chính thức, Detection Context, Risk Scoring, Remediation, What-if và simulated Diff vào CLI/JSON/HTML. Observed before/after được chạy ngoại tuyến từ hai thư mục export.
- Live validation trên AWS account thật được giữ cho M09; M04 chỉ dùng fixture ngoại tuyến.
- Kết quả không phải chứng nhận toàn bộ AWS account an toàn.

## 12. Kiến trúc mở rộng M05–M08

M05 thêm typed `MultiDiGraph`, `CapabilityResolver` và `GraphMerger`. Node có danh tính toàn cục theo provider/account/Region/resource; graph có thể ghép snapshot của hai account fixture mà không nhập nhằng resource trùng tên. Wildcard IAM được chuẩn hóa thành capability để tạo permission edge đúng.

M06 dùng constrained BFS theo path template có version. Graph Builder không chạy BFS; `HAS_ROLE` không tự chứng minh credential access; Detection Gap không được traversal. Danh mục chính thức gồm AP-001 Internet–EC2, AP-002 public S3, AP-003 compromised workload–Role–S3, AP-004 IMDSv1 potential path và AP-005 cross-account AssumeRole–S3.

AP-005 chỉ xuất hiện sau khi `GraphMerger` tạo `CAN_ASSUME_CROSS_ACCOUNT` từ cả hai phía IAM. Engine tiếp tục yêu cầu Role đích có capability khớp chính xác bucket `Sensitive=true`. Resource trùng tên ở hai account không được dùng để nối graph; danh tính toàn cục và exact ARN là căn cứ. Condition như `sts:ExternalId` được giữ trong evidence/assumptions và hạ trạng thái path xuống `POTENTIAL` cho tới khi có runtime proof.

M06.7 thêm `PathAnalysisPipeline` sau Graph Pipeline. Năm template được chạy theo thứ tự cố định, kết quả trùng được loại bằng stable path ID. CloudTrail gap được gắn theo account; GuardDuty gap được gắn theo account và Region. Context không thay đổi path identity, không nằm trong `path_edge_ids`, không tạo path khi traversal không tìm thấy đường chính. Main output, HTML và offline rebuild đều xuất cùng hợp đồng path.

M07.1 thêm `RiskAssessment`, `RemediationProposal`, `SimulationOperation/Patch`, `SnapshotDiff`, `GraphDiff`, `PathDiff` và `Comparison`. Dữ liệu từ chối operation ngoài allow-list và buộc phân biệt `SIMULATED` với `OBSERVED_BEFORE_AFTER`. Detection remediation không được khai báo là đã cắt traversal path.

M07.2 thêm `RiskScoringEngine` model `1.0.0`. Công thức dùng exposure 20%, likelihood 20%, impact 25%, asset value 20%, Detection Gap 10%, confidence 5% và trừ assumption penalty 15%. CloudTrail và GuardDuty được nhóm theo nguyên nhân dịch vụ để tránh cộng trùng; score, thành phần, rationale và finding provenance được lưu trong `RiskAssessment` riêng mà không sửa Attack Path.

M07.3 thêm `RemediationEngine` proposal version `1.0.0`. Engine gộp các path dùng chung edge/action, gộp Detection Gap theo service/scope và xếp hạng theo số path cắt được, operational impact, entry control, khả năng xác minh và aggregate risk. Public S3 dùng hành động xử lý effective policy/ACL thay vì tuyên bố bật BPA luôn cắt access đã tồn tại. Mọi proposal chỉ là khuyến nghị; engine không sửa graph hoặc AWS.

M07.4 thêm `WhatIfEngine` model `1.0.0`. Engine clone graph/findings, áp sáu operation trong allow-list, chạy lại `PathAnalysisPipeline` và `RiskScoringEngine`, rồi xuất path removed/remaining/added cùng max/aggregate risk delta. CLI liệt kê các proposal có thể mô phỏng, cho phép người dùng chọn một proposal và giữ proposal cắt path có priority cao nhất làm lựa chọn mặc định. Proposal M07.3 được chuyển sang patch có kiểm tra; `MANUAL_REVIEW` bị từ chối. Detection control chỉ xóa đúng Detection Gap liên kết và giảm risk, không xóa traversal edge. Kết quả luôn mang nhãn `SIMULATED`; engine không import Boto3, không gọi hoặc sửa AWS.

M07.5 thêm `DiffEngine` model `1.0.0`. Engine đối chiếu entity theo stable ID, bỏ metadata thời gian/provenance khỏi phép so sánh nội dung, giữ thay đổi nested property/evidence trong `changed` và không ghép tài nguyên cross-account theo tên. `SIMULATED` không có SnapshotDiff; `OBSERVED_BEFORE_AFTER` bắt buộc có SnapshotDiff. Pipeline và offline rebuild xuất risk, remediation, simulation, graph/path diff và comparison; HTML hiển thị điểm, ưu tiên và cảnh báo simulation không phải trạng thái AWS thật.

M08 thêm Reporter model `1.0.0`. `summary.json` tổng hợp scope, collector/rule coverage, finding theo severity/service/category, graph, path, risk, remediation, What-if và diff. HTML có 11 phần, escape mọi dữ liệu động, không chạy JavaScript, cảnh báo nổi bật khi scan incomplete và không diễn giải zero finding thành account an toàn. `SIMULATED` và `OBSERVED_BEFORE_AFTER` được trình bày khác nhau; AP-005 hiển thị rõ ranh giới source/target account.

Lệnh `scripts/compare_analysis_offline.py` so sánh hai export trước/sau và không gọi AWS. Multi-account live qua AWS Organizations là hướng phát triển, không phải điều kiện hoàn thành đồ án.
