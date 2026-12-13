# Hợp đồng dữ liệu phiên bản 1.0

## 1. Nguyên tắc chung

- Mọi object có `schema_version: "1.0"`.
- ID dùng SHA-256 rút gọn từ danh tính logic, không dùng `observed_at`.
- `observed_at` phải là ISO 8601 UTC, ví dụ `2026-09-05T13:00:00Z`.
- Enum được ghi bằng chữ hoa.
- `to_dict()` dùng để serialize; `from_dict()` kiểm tra rồi deserialize.
- Thiếu trường, trường lạ, enum sai, timestamp sai hoặc ID không khớp đều sinh `SchemaValidationError`.
- Object legacy chỉ được chuyển đổi khi có cảnh báo `LegacyFindingWarning`; dữ liệu định danh không được tự bịa.

## 2. Finding

Các trường bắt buộc phải xuất hiện trong JSON:

```text
id, schema_version, rule_id, rule_version, title, service,
resource_type, resource_id, resource_arn, resource_name,
account_id, region, severity, category, confidence, description,
evidence, related_resources, assumptions, remediation, references,
tags, attack_effect, observed_at
```

Ít nhất một trong `resource_id`, `resource_arn`, `account_id` phải có giá trị. ID dựa trên rule, phiên bản rule, service, loại tài nguyên, account, Region và định danh tài nguyên.

Severity: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`, `UNKNOWN`.

Category: `IDENTITY_ACCESS`, `NETWORK_EXPOSURE`, `DATA_EXPOSURE`, `LOGGING_MONITORING`, `THREAT_DETECTION`, `RESILIENCE`, `TOOLING`, `UNKNOWN`.

Confidence: `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN`.

## 3. Resource

Resource chứa loại tài nguyên, ID/ARN AWS, account, Region, tên, properties và tags. Ít nhất `resource_id` hoặc `resource_arn` phải có giá trị. ID ổn định theo account, Region, loại tài nguyên và ARN/ID AWS.

## 4. Relationship

Relationship chứa `source_id`, `target_id`, loại quan hệ, account, Region, confidence, evidence, assumptions và finding liên quan. Source và target không được giống nhau.

Loại quan hệ gồm `ATTACHED_TO`, `HAS_NETWORK_INTERFACE`, `SECURED_BY`, `IN_SUBNET`, `USES_ROUTE_TABLE`, `USES_INSTANCE_PROFILE`, `HAS_ROLE`, `ATTACHED_POLICY`, `INLINE_POLICY`, `ASSUMES`, `CAN_ASSUME`, `CAN_ACCESS`, `ALLOWS_NETWORK_ACCESS`, `ROUTES_TO`, `MEMBER_OF`, `HAS_POLICY`, `TRUSTS`, `EXPOSES`, `RELATED_TO`.

## 5. ScanIssue

ScanIssue tách lỗi thu thập khỏi finding bảo mật. Các trường chính gồm level, stage, plugin, service, operation, error code, message và retryable. Level: `ERROR`, `WARNING`, `INFO`.

## 6. AttackPath

AttackPath chứa account, Region, entry, target, danh sách node theo thứ tự, danh sách relationship, finding, confidence, assumptions, evidence và references. Số relationship phải bằng số node trừ một; node đầu/cuối phải khớp entry/target.

Trạng thái path: `POTENTIAL` hoặc `CONFIRMED`.

## 7. Remediation

Remediation chứa tiêu đề, mô tả, mức ưu tiên, danh sách hành động, references và cờ `automated`. Remediation dạng chuỗi từ plugin hiện tại được builder chuyển thành object có schema ngay lúc tạo finding.

## 8. Vị trí triển khai

- Model, enum, stable ID và validation: `core/schemas.py`.
- Builder và chuyển đổi finding legacy: `core/finding.py`.
- Chuyển cảnh báo migration thành scan issue: `core/scanner.py`.
- Test: `tests/test_m02_schemas.py`.

## 9. Hợp đồng dự kiến cho M05–M07

Các model M02 hiện tại tiếp tục dùng schema `1.0` và không bị sửa ngầm. Model mới có version độc lập. Nếu `AttackPath` cần thêm trường cho multi-account, phải phát hành phiên bản mới và có backward reader thay vì thay đổi ý nghĩa schema `1.0`.

### 9.1. Capability M05

Trường tối thiểu:

```text
id, schema_version, principal_id, service, actions, access,
resource_patterns, source_policy_ids, source_finding_ids, confidence, assumptions,
conditions, source_snapshot_ids, observed_at
```

Capability chuẩn hóa quyền phục vụ graph. Nó không phải finding và không có severity. `source_policy_ids` giữ provenance trực tiếp tới policy gốc, nên semantics không phụ thuộc finding đã de-duplicate. `s3:GetObject`, `s3:PutObject`, `s3:*` và `*` phải ánh xạ được sang `READ`/`WRITE` phù hợp.

Trong schema M05.1, `service`, `actions` và `edge_type` được canonicalize về chữ thường/chữ hoa phù hợp trước khi tính stable ID. Resource pattern không đổi chữ vì ARN/resource name có thể phân biệt hoa thường.

### 9.2. GraphNode M05

```text
id, schema_version, provider, partition, node_type,
resource_id, resource_arn, account_id, region, name,
properties, tags, source_snapshot_ids, observed_at
```

ID logic gồm provider, partition, account, Region, node type và ARN/ID. Hai resource cùng tên ở hai account luôn là hai node khác nhau.

M05.3 dùng thêm node tổng hợp `Internet` và node `Finding`. Node `Finding` cho phép biểu diễn `HAS_FINDING`/`HAS_DETECTION_GAP` bằng annotation edge có source/target rõ ràng. Finding node không phải tài nguyên AWS và không được dùng làm bước traversal.

### 9.3. GraphEdge M05

```text
id, schema_version, source_id, target_id, edge_type, edge_class,
source_account_id, target_account_id, cross_account, traversal_allowed,
finding_ids, capability_ids, evidence, assumptions, confidence,
source_snapshot_ids, observed_at
```

`edge_class`: `STRUCTURAL`, `NETWORK`, `PERMISSION`, `CONDITION`, `ANNOTATION`. Edge annotation như `HAS_DETECTION_GAP` luôn có `traversal_allowed=false`.

### 9.4. GraphDocument M05

```text
schema_version, graph_id, generated_at, source_snapshot_ids,
account_ids, regions, nodes, edges, coverage, summary
```

`graph_id` dựa trên danh sách stable node/edge ID đã sắp xếp, không dựa trên `generated_at`. Serialize → deserialize → serialize phải không mất dữ liệu và giữ deterministic identity.

Từ M05.5, `CollectionRulePipeline.evaluate()` trả kèm `GraphBuildResult`, gồm snapshot, finding đã parse, capability resolution và `GraphDocument`. Output chính lưu `capabilities.json`, `graph.json` và `graph_summary.json`.

API ngoại tuyến nhận đúng ba JSON array `resources.json`, `relationships.json`, `findings.json`. Mỗi lần dựng nhận một account; snapshot ID được tạo ổn định từ resource/relationship ID. Input thiếu file, sai kiểu JSON, sai schema, dangling relationship hoặc trộn account bị từ chối trước khi dựng graph.

### 9.5. AttackPath multi-account M06

M06.1 bổ sung `PathTransition`, `PathTarget`, `PathTemplate` và `AttackPathResult` với schema `1.0`. Template được lưu tại `rules/attack_path_rules.json`.

`PathTransition`:

```text
id, from_node_types, edge_types, to_node_types, edge_classes
```

`PathTemplate`:

```text
id, schema_version, path_rule_id, version, name, description,
severity, default_status, transitions, target, required_assumptions,
max_depth, max_paths
```

`AttackPathResult`:

```text
id, schema_version, path_rule_id, path_rule_version, name, severity,
status, account_ids, cross_account, entry_point, target,
path_node_ids, path_edge_ids, contributing_findings, detection_context,
explanation, confidence, assumptions, evidence, generated_at
```

Path ID dựa trên path rule/version và chuỗi node/edge có thứ tự. Detection finding nằm trong `detection_context`, không được thêm vào `path_edge_ids`. Template từ chối edge class `ANNOTATION`, transition đứt quãng, target không thể đạt, giới hạn depth/path không hợp lệ và ID không ổn định.

M06.2 dùng constrained BFS với queue state gồm `current_node_id`, `transition_index`, `visited_node_ids`, `path_edge_ids`, `assumptions`. Edge chỉ được mở rộng khi khớp source/target node type, edge type và edge class của transition hiện tại. `ANNOTATION` luôn bị loại; structural edge chỉ dùng khi template chỉ định rõ. Mỗi bước trong output giữ evidence, finding ID, capability ID, confidence và assumptions của graph edge nguồn.

M06.3 dùng AP-002 với đúng một transition `Internet --CAN_READ/CAN_WRITE(PERMISSION)→ S3Bucket`. Edge chỉ được Graph Builder tạo từ finding effective `public_s3_read`/`public_s3_write`; finding chỉ phản ánh public policy configuration nằm trên annotation edge và không tạo AP-002.

M06.4 dùng AP-003 với chuỗi `EC2Instance --USES_INSTANCE_PROFILE→ IAMInstanceProfile --HAS_ROLE→ IAMRole --CAN_READ/CAN_WRITE/CAN_ACCESS→ S3Bucket`. Target phải có `Sensitive=true`. Kết quả mặc định `POTENTIAL`, giữ assumption `workload_compromised`; permission edge giữ capability/policy provenance. `HAS_ROLE` đứng riêng hoặc capability không khớp ARN target không tạo path.

M06.5 dùng AP-004 với chuỗi `Internet --REACHABLE_FROM_INTERNET→ EC2Instance --POTENTIAL_CREDENTIAL_ACCESS→ IAMRole --CAN_READ/CAN_WRITE/CAN_ACCESS→ S3Bucket`. Condition edge chỉ được Graph Builder tạo khi finding IMDSv1 nằm trên EC2 có đủ Instance Profile/Role chain. Khi `credential_exposure_confirmed=false`, path giữ `POTENTIAL` và runtime assumption; IMDSv2 required hoặc metadata endpoint disabled không tạo condition edge.

M06.6 dùng AP-005 với chuỗi `IAMRole/IAMUser Account A --CAN_ASSUME_CROSS_ACCOUNT→ IAMRole Account B --CAN_READ/CAN_WRITE/CAN_ACCESS→ S3Bucket`. Target phải có `Sensitive=true`. Edge AssumeRole chỉ tồn tại khi principal được resolve bằng exact ARN, identity capability khớp target Role ARN và trust action cho phép `sts:AssumeRole`; tên resource không tham gia nối hai account. Kết quả giữ hai `account_ids`, `cross_account=true`, capability/policy provenance và trust records. Nếu trust hoặc identity capability còn condition runtime, path được hạ từ `CONFIRMED` xuống `POTENTIAL`.

M06.7 bổ sung wrapper output `PathAnalysisResult`. `attack_paths.json` chứa `schema_version`, `graph_id`, danh sách `template_ids`, `path_count` và `paths`; `path_summary.json` chứa coverage năm rule, số path theo rule/status/severity, số path cross-account và số liên kết Detection Context. Pipeline de-duplicate bằng `AttackPathResult.id` trước khi gắn context. CloudTrail finding khớp theo account; GuardDuty finding khớp theo account + Region. `detection_context` và evidence có thể thay đổi mà không đổi path ID vì chúng không thuộc traversal identity.

### 9.6. Simulation và Diff M07

M07.1 bổ sung `RiskAssessment` và `RemediationProposal` schema `1.0`.

`RiskAssessment`:

```text
id, schema_version, path_id, scoring_model_version, score, severity,
components, rationale, contributing_finding_ids, assumptions, assessed_at
```

`components` bắt buộc có đúng `exposure`, `likelihood`, `impact`, `asset_value`, `detection_gap`, `confidence`, `assumption_penalty`; mỗi giá trị là số nguyên 0–100. `score` là số nguyên 0–100 và severity phải khớp ngưỡng INFO 0–19, LOW 20–39, MEDIUM 40–59, HIGH 60–79, CRITICAL 80–100.

M07.2 dùng scoring model `1.0.0`:

```text
round((exposure*20 + likelihood*20 + impact*25 + asset_value*20
     + detection_gap*10 + confidence*5 - assumption_penalty*15) / 100)
```

Score được chặn trong 0–100. Mỗi assumption duy nhất đóng góp 20 vào `assumption_penalty`, tối đa 100. Detection Context được de-duplicate theo dịch vụ/nguyên nhân: CloudTrail 60 và GuardDuty 40; nhiều finding cùng nguyên nhân không tăng điểm lần nữa. `RiskAssessment` không thay đổi `AttackPathResult`; stable risk ID phụ thuộc path ID và scoring model version.

`RemediationProposal`:

```text
id, schema_version, proposal_version, action_type, title, description,
path_ids, target_edge_ids, target_finding_ids, breaks_path,
improves_detection, operational_impact, priority, verification_steps,
assumptions, created_at
```

Detection remediation bắt buộc `breaks_path=false` và `improves_detection=true`.

M07.3 tạo `RemediationResult` gồm `graph_id`, `proposal_version`, `proposal_count`, `proposals` và `ranking`. Ranking entry lưu `affected_path_count`, `estimated_paths_broken`, `aggregate_risk_score`, `operational_impact`, `direct_entry_control` và `verification_ease`.

Các action bổ sung cho proposal là `REMOVE_PUBLIC_RESOURCE_ACCESS` và `DETACH_WORKLOAD_IDENTITY`. Chúng mô tả chính xác việc xử lý effective public S3 access và quan hệ workload identity; M07.4 có thể chuyển thành operation `REMOVE_EDGE` trên bản sao graph. Đây không phải operation mới trong simulation allow-list.

Proposal cùng action/edge được de-duplicate và gộp `path_ids`. CloudTrail được gộp theo account; GuardDuty theo account + Region. Detection proposal luôn `breaks_path=false`, `improves_detection=true`. Target thiếu chi tiết tạo `MANUAL_REVIEW`, không tự nhận đã giảm rủi ro. Priority liên tục từ 1 và không tham gia stable proposal ID.

`SimulationPatch`:

```text
id, schema_version, base_graph_id, operations, assumptions, requested_at
```

Mỗi operation có `operation_type`, node/edge target, parameters và assumptions. Allow-list gồm `REMOVE_EDGE`, `RESTRICT_NETWORK_INGRESS`, `REMOVE_IAM_CAPABILITY`, `ENABLE_S3_PUBLIC_ACCESS_BLOCK`, `REQUIRE_IMDSV2`, `ENABLE_DETECTION_CONTROL`.

M07.4 bổ sung `WhatIfResult` model `1.0.0`:

```text
schema_version, result_type, what_if_model_version, id, generated_at,
patch, base_graph_id, simulated_graph,
base_paths, simulated_paths, base_risks, simulated_risks,
simulated_findings, operation_effects, assumptions, summary
```

`result_type` luôn là `SIMULATED`. `operation_effects` lưu node được đổi, node/edge/finding bị xóa và assumptions theo từng operation. `summary` lưu path `removed`, `remaining`, `added`; `risk_before/after/delta` là điểm lớn nhất trong các path và `aggregate_risk_before/after/delta` là tổng điểm. Simulation ID phụ thuộc model, patch, graph/path/risk giả lập nhưng không phụ thuộc timestamp.

Semantics operation được giới hạn: network operation chỉ nhận public network edge; IAM operation chỉ nhận permission edge; BPA chỉ nhận S3 bucket; IMDSv2 chỉ nhận EC2; detection chỉ nhận CloudTrail/GuardDuty control. Detection operation không xóa traversal edge. `REMOVE_EDGE` chỉ đổi topology, không tự xóa finding. Input thiếu target, sai loại, trùng operation, sai `base_graph_id` hoặc không tạo được tác động hợp lệ đều bị từ chối.

`WhatIfEngine.patch_from_proposals()` chuyển action M07.3 thành operation. `REMOVE_PUBLIC_RESOURCE_ACCESS` và `DETACH_WORKLOAD_IDENTITY` dùng `REMOVE_EDGE`; `MANUAL_REVIEW` không được tự động mô phỏng.

Diff dùng `ChangedEntity` và `EntityDiff` để tách `added_ids`, `removed_ids`, `changed`, `remaining_ids`. `SnapshotDiff` chứa resource/finding diff; `GraphDiff` chứa node/edge diff; `PathDiff` chứa path diff.

M07.5 triển khai `DiffEngine` model `1.0.0`. Entity được ghép bằng stable ID. `ChangedEntity.changed_fields` chứa tên trường cấp cao có nội dung thay đổi; `before` và `after` giữ payload semantic sau khi bỏ metadata quan sát. Các trường `observed_at`, `generated_at`, `assessed_at`, `created_at`, `requested_at`, `source_snapshot_ids` và graph provenance ID không tạo change. Nested `properties`, `tags`, `evidence`, confidence và assumptions vẫn tham gia so sánh.

### 9.7. Report Summary M08

M08 bổ sung output `summary.json` với `schema_version=1.0` và `report_model_version=1.0.0`. Đây là projection machine-readable, không thay thế các file nguồn. Các nhóm trường gồm:

```text
scan, coverage, findings, graph, attack_paths,
risk, remediation, what_if, comparison, consistency
```

`scan` giữ status, coverage, account, Region và rule được yêu cầu. `coverage` giữ danh sách collector/rule cùng trạng thái và số issue. `findings` nhóm theo severity/service/category. `comparison` chỉ xuất khi có diff và lưu count `added`, `removed`, `changed`, `remaining` cho resource/finding/node/edge/path. `consistency` đối chiếu finding/path/risk count với manifest và output nguồn. HTML chỉ render từ dữ liệu đã escape; report summary không chứa HTML.

`DiffAnalysisResult` đóng gói comparison và các diff tương ứng:

```text
schema_version, diff_model_version, comparison,
snapshot_diff, graph_diff, path_diff, summary
```

Summary lưu số lượng `added`, `removed`, `changed`, `remaining` cho resource/finding/node/edge/path và max-risk delta. `SIMULATED` có `snapshot_diff=null`. `OBSERVED_BEFORE_AFTER` bắt buộc chứa SnapshotDiff từ hai inventory export.

`Comparison` nhúng GraphDiff/PathDiff và SnapshotDiff tùy loại:

```text
id, schema_version, comparison_type, base_graph_id, target_graph_id,
snapshot_diff, graph_diff, path_diff,
risk_before, risk_after, risk_delta, assumptions, generated_at
```

`comparison_type` phải là `SIMULATED` hoặc `OBSERVED_BEFORE_AFTER`; loại observed bắt buộc có SnapshotDiff. `risk_delta` phải bằng `risk_after - risk_before`. Kết quả simulated không được trình bày như dữ liệu đã quan sát từ AWS.

## 10. Nguyên tắc provenance đa account

- Mọi node/edge giữ `source_snapshot_ids`.
- Mọi cross-account edge giữ cả source và target account.
- External principal chưa resolve vẫn là node thật có evidence; không tự đoán account/resource.
- GraphMerger chỉ resolve khi ARN/principal identity khớp chính xác.
- ExternalPrincipal được giữ như node provenance; khi resolve, `RESOLVES_TO` và `TRUSTS_PRINCIPAL` liên kết placeholder/trust observation với principal thật. `CAN_ASSUME_CROSS_ACCOUNT` chỉ được tạo khi STS capability, target role ARN và trust action cùng khớp.
- Coverage được giữ theo từng account, Region, service và operation; không gộp thành một cờ `complete` duy nhất rồi làm mất chi tiết.
