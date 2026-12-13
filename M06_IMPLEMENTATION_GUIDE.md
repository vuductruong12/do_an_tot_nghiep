# Hướng dẫn triển khai M06 — Constrained Attack Path Engine

## 1. Mục tiêu và ranh giới

M06 đọc `GraphDocument` đã được M05 xác thực và phát hiện đúng năm Attack Path được định nghĩa trước. Engine dùng constrained BFS theo transition của từng template, không duyệt tự do toàn graph. M06 không chấm risk, không đề xuất remediation và không thay đổi AWS.

Input:

```text
GraphDocument
PathTemplate 1.0
```

Output:

```text
attack_paths.json
path_summary.json
```

## 2. Thứ tự triển khai

| Tiểu bước | Trạng thái | Nội dung |
|---|---|---|
| M06.1 Path schema và template contract | PASS | [Báo cáo nghiệm thu](project_reports/M06_attack_path_engine/20260906_110407_path_schema/REPORT.md), 17/17 test riêng và 170/170 hồi quy |
| M06.2 Constrained BFS + AP-001 | PASS | [Báo cáo AP-001](project_reports/M06_attack_path_engine/20260906_114916_AP-001/REPORT.md), 14/14 test riêng và 184/184 hồi quy |
| M06.3 AP-002 | PASS | [Báo cáo AP-002](project_reports/M06_attack_path_engine/20260906_154655_AP-002/REPORT.md), 11/11 test riêng và 196/196 hồi quy |
| M06.4 AP-003 | PASS | [Báo cáo AP-003](project_reports/M06_attack_path_engine/20260906_155852_AP-003/REPORT.md), 11/11 test riêng và 207/207 hồi quy |
| M06.5 AP-004 | PASS | [Báo cáo AP-004](project_reports/M06_attack_path_engine/20260906_161506_AP-004/REPORT.md), 11/11 test riêng và 218/218 hồi quy |
| M06.6 AP-005 | PASS | [Báo cáo AP-005](project_reports/M06_attack_path_engine/20260906_163046_AP-005/REPORT.md), 12/12 test riêng và 230/230 hồi quy |
| M06.7 Tích hợp và Detection Context | PASS | [Báo cáo tích hợp](project_reports/M06_attack_path_engine/20260906_170637_integration/REPORT.md), 13/13 test riêng và 243/243 hồi quy; M06 hoàn tất |

## 3. Hợp đồng M06.1

`PathTransition` khai báo `from_node_types`, `edge_types`, `to_node_types` và `edge_classes`. `ANNOTATION` bị từ chối ngay khi parse template. Chuỗi transition phải liên tục và transition cuối phải tới được loại target.

`PathTemplate` có `path_rule_id`, semantic version, trạng thái mặc định, target filter, assumption bắt buộc, `max_depth` và `max_paths`. Template ID dựa trên rule/version cùng chuỗi transition/target, không phụ thuộc tên hiển thị.

`AttackPathResult` giữ path rule/version, chuỗi node/edge có thứ tự, account boundary, finding đóng góp, Detection Context, explanation, confidence, assumptions và evidence. Path ID dựa trên rule/version cùng chuỗi node/edge, không phụ thuộc thời gian.

## 4. Danh mục path chính thức

| Mã | Chuỗi logic | Trạng thái mặc định |
|---|---|---|
| `AP-001` | Internet → `REACHABLE_FROM_INTERNET` → EC2 | `CONFIRMED` |
| `AP-002` | Internet → `CAN_READ/CAN_WRITE` → S3 | `CONFIRMED` |
| `AP-003` | EC2 compromised → Instance Profile → Role → sensitive S3 | `POTENTIAL` nếu compromise là giả định |
| `AP-004` | Internet → EC2 → `POTENTIAL_CREDENTIAL_ACCESS` → Role → sensitive S3 | `POTENTIAL` nếu chưa có runtime proof |
| `AP-005` | Principal A → `CAN_ASSUME_CROSS_ACCOUNT` → Role B → sensitive S3 | Theo trust và permission evidence |

AP-005 chỉ được `CONFIRMED` khi edge hợp nhất có exact principal ARN, identity permission `sts:AssumeRole`, target Role ARN và trust action phù hợp. Trust hoặc identity policy còn condition runtime vẫn tạo path để không bỏ sót, nhưng trạng thái được hạ xuống `POTENTIAL` và condition được giữ trong evidence/assumptions.

`CTX-DETECTION-001` không phải template. Detection Gap chỉ được gắn vào path đã tồn tại tại M06.7.

M06.7 chạy toàn bộ catalog theo thứ tự `AP-001`–`AP-005`, de-duplicate theo stable path ID rồi mới gắn Detection Context. CloudTrail gap áp dụng theo account; GuardDuty gap áp dụng theo account và Region. Context chỉ nằm trong `detection_context`/evidence, không thay đổi path ID hoặc trace. Nếu không có path chính, Detection Gap không tạo path hay context mồ côi.

## 5. Quy tắc constrained BFS

- Queue state gồm node hiện tại, transition index, visited node IDs, path edge IDs và assumptions.
- Chỉ edge khớp đồng thời `edge_type`, `edge_class`, source node type và target node type của transition hiện tại được mở rộng.
- Edge ngoài lớp `STRUCTURAL` phải có `traversal_allowed=true`. Structural edge mặc định inert và chỉ được dùng khi template gọi đúng edge type/class.
- Không traversal `ANNOTATION`, `RESOLVES_TO`, `TRUSTS` hoặc edge ngoài template.
- Dừng khi đạt target, quá `max_depth`, đủ `max_paths` hoặc gặp cycle.
- Kết quả tương đương được de-duplicate bằng stable path ID.
- Evidence, capability ID, finding ID, confidence và assumption của từng edge phải được giữ trong kết quả.

## 6. Báo cáo và điều kiện chuyển bước

Mỗi AP có report timestamp riêng theo kế hoạch tổng. M06.1 có report nền riêng. Một tiểu bước chỉ PASS khi có positive test, negative test, artifact, full regression và `project_reports/INDEX.md` đã cập nhật.

M06.1–M06.7 đã đạt PASS; milestone M06 hoàn tất. `main.py`, HTML reporter và offline rebuild đều xuất `attack_paths.json` cùng `path_summary.json`. Bước tiếp theo là M07 Risk, Remediation, What-if và Diff. M09 mới thực hiện live validation.
