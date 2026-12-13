# Hướng dẫn triển khai M07 — Risk, Remediation, What-if và Diff

## 1. Mục tiêu và ranh giới

M07 đọc graph/path artifact của M06 để ưu tiên rủi ro, đề xuất điểm cắt, mô phỏng thay đổi trên bản sao và so sánh trước/sau. M07 không chứa AWS client, không gọi API thay đổi cấu hình và không tự áp dụng remediation.

Pipeline mục tiêu:

```text
Graph + Attack Paths + Detection Context
        ↓
Risk Scoring
        ↓
Remediation Ranking
        ↓
What-if trên graph clone
        ↓
Snapshot / Graph / Path Diff + Comparison
```

## 2. Thứ tự triển khai

| Tiểu bước | Trạng thái | Nội dung |
|---|---|---|
| M07.1 Schema và contract | PASS | [Báo cáo schema](project_reports/M07_risk_and_remediation/20260906_171939_schema/REPORT.md), 23/23 test riêng và 266/266 hồi quy |
| M07.2 Risk Scoring | PASS | [Báo cáo Risk Scoring](project_reports/M07_risk_and_remediation/20260906_173318_risk_scoring/REPORT.md), model 1.0.0, 14/14 test riêng và 280/280 hồi quy |
| M07.3 Remediation Engine | PASS | [Báo cáo Remediation](project_reports/M07_risk_and_remediation/20260906_182825_remediation/REPORT.md), 17/17 test riêng và 297/297 hồi quy |
| M07.4 What-if Engine | PASS | [Báo cáo What-if](project_reports/M07_risk_and_remediation/20260906_190855_what_if/REPORT.md), model 1.0.0, 19/19 test riêng và 316/316 hồi quy |
| M07.5 Diff và tích hợp | PASS | [Báo cáo Diff/Integration](project_reports/M07_risk_and_remediation/20260906_213933_diff_integration/REPORT.md), model 1.0.0, 19/19 test riêng và 335/335 hồi quy |

## 3. Hợp đồng M07.1

### 3.1 RiskAssessment

Score là số nguyên 0–100. Bảy thành phần được lưu riêng dưới dạng giá trị chuẩn hóa 0–100: `exposure`, `likelihood`, `impact`, `asset_value`, `detection_gap`, `confidence`, `assumption_penalty`. M07.2 chịu trách nhiệm tính các giá trị này từ evidence.

Mapping severity cố định:

| Score | Severity |
|---:|---|
| 0–19 | INFO |
| 20–39 | LOW |
| 40–59 | MEDIUM |
| 60–79 | HIGH |
| 80–100 | CRITICAL |

Risk ID dựa trên `path_id` và `scoring_model_version`, không phụ thuộc thời gian hoặc score. Khi cùng path được chấm lại bằng cùng model, Diff nhận đó là entity thay đổi thay vì entity mới.

### 3.2 RemediationProposal

Proposal bắt buộc chỉ rõ path bị tác động, edge/finding mục tiêu, operational impact, priority và bước xác minh. `breaks_path` và `improves_detection` là hai thuộc tính độc lập. `ENABLE_DETECTION_CONTROL` bắt buộc `breaks_path=false`, `improves_detection=true`.

### 3.3 SimulationPatch

Operation allow-list phiên bản 1.0:

- `REMOVE_EDGE`
- `RESTRICT_NETWORK_INGRESS`
- `REMOVE_IAM_CAPABILITY`
- `ENABLE_S3_PUBLIC_ACCESS_BLOCK`
- `REQUIRE_IMDSV2`
- `ENABLE_DETECTION_CONTROL`

Ba operation đầu yêu cầu edge target; ba operation sau yêu cầu node target. Patch ID không phụ thuộc `requested_at`, nhưng phụ thuộc base graph, operations và assumptions.

### 3.4 Diff và Comparison

`EntityDiff` tách `added_ids`, `removed_ids`, `changed` và `remaining_ids`; các tập ID không được chồng lấn. Changed entity phải nằm trong remaining và lưu cả before/after cùng trường thay đổi.

`SnapshotDiff`, `GraphDiff`, `PathDiff` có stable ID. `Comparison` chỉ nhận `SIMULATED` hoặc `OBSERVED_BEFORE_AFTER`; observed comparison bắt buộc có SnapshotDiff. `risk_delta` phải bằng `risk_after - risk_before`.

## 4. Điều kiện chuyển bước

### 4.1 Công thức M07.2

Mỗi thành phần được chuẩn hóa về 0–100 trước khi nhân trọng số:

```text
score = round((exposure × 20
             + likelihood × 20
             + impact × 25
             + asset_value × 20
             + detection_gap × 10
             + confidence × 5
             - assumption_penalty × 15) / 100)
```

Kết quả được chặn trong 0–100. `impact` lấy từ severity của Attack Path. `likelihood` phản ánh trạng thái `CONFIRMED` hoặc `POTENTIAL`. `asset_value` ưu tiên tag `Sensitive`, `Critical`, `AssetValue`; nếu không có thì dùng mặc định thận trọng theo loại target. `assumption_penalty` tăng 20 điểm cho mỗi giả định duy nhất, tối đa 100.

Detection Gap được nhóm theo nguyên nhân dịch vụ. Nhiều finding CloudTrail chỉ đóng góp một lần với giá trị 60; nhiều finding GuardDuty chỉ đóng góp một lần với giá trị 40. Hai nguyên nhân khác nhau có thể cộng tới 100. Finding được giữ đầy đủ trong provenance dù không được cộng điểm lặp.

Risk Assessment là output riêng, không sửa severity/status, trace, evidence hoặc stable ID của Attack Path. Cùng path và model version tạo cùng risk ID; `assessed_at` là metadata thời gian duy nhất có thể thay đổi.

### 4.2 Mẫu nghiệm thu M07.2

| Kịch bản | Score | Severity | Ghi chú |
|---|---:|---|---|
| AP-001 | 84 | CRITICAL | Internet → EC2, có CloudTrail + GuardDuty gap |
| AP-002 | 86 | CRITICAL | Public S3, có CloudTrail + GuardDuty gap |
| AP-003 | 68 | HIGH | Workload compromise và IAM assumption |
| AP-004 | 71 | HIGH | Internet + IMDSv1, còn runtime assumptions |
| AP-005 | 80 | CRITICAL | Cross-account confirmed, sensitive S3 |
| AP-005 conditional trust | 71 | HIGH | Hạ likelihood và tăng assumption penalty |

## 5. Quy tắc M07.3

### 5.1 Ánh xạ edge và Detection Context

| Edge/context | Action chính | Cắt path |
|---|---|---|
| `REACHABLE_FROM_INTERNET` | `RESTRICT_NETWORK_INGRESS` | Có |
| Internet → S3 `CAN_READ/CAN_WRITE` | `REMOVE_PUBLIC_RESOURCE_ACCESS` | Có |
| IAM → resource `CAN_READ/CAN_WRITE/CAN_ACCESS` | `REMOVE_IAM_CAPABILITY` | Có |
| `CAN_ASSUME_CROSS_ACCOUNT` | `REMOVE_IAM_CAPABILITY` | Có |
| `USES_INSTANCE_PROFILE`, `HAS_ROLE` | `DETACH_WORKLOAD_IDENTITY` | Có |
| `POTENTIAL_CREDENTIAL_ACCESS` | `REQUIRE_IMDSV2` | Có |
| CloudTrail/GuardDuty gap | `ENABLE_DETECTION_CONTROL` | Không; chỉ cải thiện detection |
| Context thiếu chi tiết hoặc edge chưa hỗ trợ | `MANUAL_REVIEW` | Không tự nhận đã cắt path |

Public S3 dùng `REMOVE_PUBLIC_RESOURCE_ACCESS` làm hành động chính vì bật Block Public Access không luôn vô hiệu hóa bucket policy công khai đã tồn tại. `ENABLE_S3_PUBLIC_ACCESS_BLOCK` vẫn là defense in depth và operation mô phỏng được phép, không thay thế việc xử lý nguyên nhân effective access.

### 5.2 Gộp và xếp hạng

Các path dùng chung một edge/action được gộp thành một proposal. Detection finding cùng service và scope được gộp nhưng giữ toàn bộ finding ID. Thứ tự ranking:

1. Số path ước tính bị cắt, giảm dần.
2. Operational impact: `LOW`, `MEDIUM`, `HIGH`, `UNKNOWN`.
3. Control tác động trực tiếp entry edge.
4. Mức dễ xác minh.
5. Tổng risk score của các path bị tác động.
6. Action và stable target ID làm tie-break deterministic.

Mỗi proposal có priority liên tục từ 1, stable ID, assumptions và ít nhất hai bước xác minh. Remediation Engine không sửa graph/path/finding/risk đầu vào, không tạo AWS client và không áp dụng thay đổi thật.

## 6. Quy tắc M07.4

`WhatIfEngine` nhận graph, findings và `SimulationPatch`; clone toàn bộ input trong bộ nhớ trước khi áp patch. Engine không import Boto3, không tạo AWS client và không có chức năng apply thay đổi thật. Sau mô phỏng, cùng `PathAnalysisPipeline` và `RiskScoringEngine` được chạy lại trên graph/findings giả lập.

| Operation | Tác động mô phỏng |
|---|---|
| `REMOVE_EDGE` | Xóa đúng edge được chọn; không tự suy đoán finding đã được xử lý |
| `RESTRICT_NETWORK_INGRESS` | Xóa public network edge và finding/annotation liên kết trực tiếp |
| `REMOVE_IAM_CAPABILITY` | Xóa IAM permission edge phù hợp; từ chối edge sai loại |
| `ENABLE_S3_PUBLIC_ACCESS_BLOCK` | Đặt đủ bốn BPA control và xóa effective public S3 edge/finding liên quan |
| `REQUIRE_IMDSV2` | Đặt `HttpTokens=required`, xóa IMDSv1 condition edge/finding liên quan |
| `ENABLE_DETECTION_CONTROL` | Xóa đúng Detection Gap liên kết; không xóa traversal edge |

Proposal M07.3 được chuyển thành patch có kiểm tra. `REMOVE_PUBLIC_RESOURCE_ACCESS` và `DETACH_WORKLOAD_IDENTITY` ánh xạ sang `REMOVE_EDGE`; các action cùng tên dùng operation tương ứng. `MANUAL_REVIEW` bị từ chối vì không đủ thông tin để mô phỏng an toàn.

Kết quả `WhatIfResult` luôn có `result_type=SIMULATED`, giữ patch, graph/path/risk trước và sau, findings giả lập, effect của từng operation và assumptions. Summary phân biệt path `removed`, `remaining`, `added`; lưu cả max risk và aggregate risk. Max risk có thể không đổi khi một path khác vẫn giữ điểm cao, nên aggregate risk delta được dùng để thể hiện tổng mức giảm.

Detection-only patch phải giữ nguyên path traversal. Nó chỉ làm giảm thành phần `detection_gap` và risk tương ứng. Cùng graph và patch tạo stable simulation ID; timestamp không tham gia identity. Graph và findings đầu vào phải giữ nguyên.

M07.4 đã khóa phần mô phỏng ngoại tuyến và chuyển đầu ra cho Diff Engine ở M07.5.

## 7. Quy tắc M07.5

`DiffEngine` model `1.0.0` tạo `SnapshotDiff`, `GraphDiff`, `PathDiff` và `Comparison` từ artifact đã có. Entity được đối chiếu bằng stable ID, không dùng tên resource. Mỗi nhóm được phân loại thành `added_ids`, `removed_ids`, `changed` và `remaining_ids`.

Metadata quan sát gồm `observed_at`, `generated_at`, `assessed_at`, `created_at`, `requested_at`, `source_snapshot_ids` và graph provenance ID không tham gia xác định thay đổi nội dung. Việc này tránh báo drift giả giữa hai lần quét. Thay đổi trong nested `properties`, `tags`, `evidence`, confidence hoặc assumptions vẫn được ghi vào `ChangedEntity` với before/after.

Hai workflow bắt buộc tách nhãn:

| Loại | Input | SnapshotDiff | Ý nghĩa |
|---|---|---|---|
| `SIMULATED` | Graph gốc và `WhatIfResult` | Không | Dự đoán trên graph clone, không phải AWS state thật |
| `OBSERVED_BEFORE_AFTER` | Hai export quan sát trước/sau | Bắt buộc | So sánh hai trạng thái đã thu thập |

Pipeline chính chạy Risk Scoring và Remediation sau Path Engine. CLI liệt kê các proposal có thể chuyển thành patch và cho phép người dùng chọn một phương án; proposal cắt path có priority cao nhất là lựa chọn mặc định. Sau đó tool mới chạy What-if và xuất simulated Graph/Path Diff cùng Comparison. Nếu bỏ qua hoặc không có proposal phù hợp, `simulation.json` ghi `NOT_AVAILABLE`; hệ thống không tạo kết quả mô phỏng giả.

`scripts/build_graph_offline.py` tái tạo cùng output M07 không cần credential. `scripts/compare_analysis_offline.py before_dir after_dir output_dir` tạo observed Snapshot/Graph/Path Diff từ hai thư mục export. HTML chính hiển thị risk, remediation priority và What-if Impact kèm cảnh báo simulation không phải trạng thái AWS đã quan sát.

M07.1–M07.5 đã hoàn thành và M07 đạt `PASS`. Bước tiếp theo là M08 Reporter nâng cấp. Mọi milestone tiếp tục phải có test, artifact timestamp, `known-issues.md`, báo cáo và cập nhật chỉ mục.
