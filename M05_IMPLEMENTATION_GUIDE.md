# Hướng dẫn triển khai M05 — Typed Attack Graph và Multi-account Graph Merge

## 1. Mục tiêu và ranh giới

M05 chuyển output M03–M04 thành typed graph deterministic. M05 hỗ trợ graph một hoặc nhiều account bằng fixture, nhưng chưa tìm Attack Path và không chạy BFS.

Input:

```text
InventorySnapshot(s)
├── resources
├── relationships
├── findings
└── coverage/issues
```

Output:

```text
capabilities.json
graph.json
cross_account_graph.json
graph_summary.json
```

## 2. Thứ tự triển khai bắt buộc

| Tiểu bước | Trạng thái | Bằng chứng |
|---|---|---|
| M05.1 Graph schema | PASS | [Báo cáo nghiệm thu](project_reports/M05_attack_graph/20260906_093533_graph_schema/REPORT.md), 13/13 test riêng và 92/92 hồi quy |
| M05.2 Capability Resolver | PASS | [Báo cáo nghiệm thu](project_reports/M05_attack_graph/20260906_094741_capability_resolver/REPORT.md), 16/16 test riêng và 108/108 hồi quy |
| M05.3 Graph Builder một account | PASS | [Báo cáo nghiệm thu](project_reports/M05_attack_graph/20260906_100449_graph_builder/REPORT.md), 18/18 test riêng và 126/126 hồi quy |
| M05.4 Graph Merger và cross-account | PASS | [Báo cáo nghiệm thu](project_reports/M05_attack_graph/20260906_101613_graph_merger/REPORT.md), 16/16 test riêng và 142/142 hồi quy |
| M05.5 Tích hợp và artifact | PASS | [Báo cáo nghiệm thu](project_reports/M05_attack_graph/20260906_103305_integration/REPORT.md), 11/11 test riêng và 153/153 hồi quy |

### M05.1 Graph schema

Tạo:

```text
core/graph_schema.py
tests/test_m05_graph_schema.py
```

Model tối thiểu: `Capability`, `GraphNode`, `GraphEdge`, `GraphDocument`. Model có version, stable ID, UTC timestamp, strict validation và JSON round-trip.

Quy tắc identity:

```text
provider + partition + account_id + region + node_type + ARN-or-resource-id
```

Không dùng tên hiển thị để merge node.

Nghiệm thu M05.1:

- Hai resource cùng tên nhưng khác account có ID khác nhau.
- Cùng logical input qua hai lần chạy có ID giống nhau.
- Edge mồ côi, self-loop không hợp lệ hoặc enum sai bị từ chối.
- Serialize/deserialize không mất dữ liệu.
- Lưu report riêng trước khi sang M05.2.

### M05.2 Capability Resolver

Tạo:

```text
core/capability_resolver.py
tests/test_m05_capability_resolver.py
```

Resolver chỉ đọc inventory/finding, không gọi AWS. Phiên bản đầu xử lý:

| Action | Capability |
|---|---|
| `s3:GetObject` | `READ` trên object pattern |
| `s3:PutObject` | `WRITE` trên object pattern |
| `s3:*` | `READ`, `WRITE` trong service S3 |
| `*` | quyền rộng, gồm S3 `READ`/`WRITE` trong phạm vi Resource khớp |
| `sts:AssumeRole` | candidate `CAN_ASSUME`, còn phải khớp trust policy |

Resolver giữ `resource_patterns`, condition, source policy, finding IDs, confidence và assumptions. Permission boundary/SCP/RCP/deny chưa giải đầy đủ phải làm giảm confidence hoặc được ghi trong assumptions.

Nghiệm thu M05.2:

- String/list Action và Resource đều hoạt động.
- Wildcard không mất khả năng tạo edge chỉ vì finding đã de-duplicate.
- ARN bucket/object khớp đúng; bucket khác không được nối.
- AccessDenied/coverage thiếu không được hiểu là quyền không tồn tại hoặc misconfiguration.

### M05.3 Graph Builder một account

Tạo:

```text
core/graph_builder.py
core/graph_adapters.py
tests/test_m05_graph_builder.py
```

Builder thực hiện:

1. Thêm synthetic node `Internet`.
2. Thêm resource nodes.
3. Chuyển collector relationships thành `STRUCTURAL` edges.
4. Dùng adapter registry chuyển `attack_effect` thành `NETWORK`/`CONDITION` edge.
5. Resolve capability thành `PERMISSION` edge tới resource khớp.
6. Gắn finding và Detection Gap thành `ANNOTATION`.
7. Validate toàn graph và xuất theo stable ID order.

Adapter registry chỉ cố định semantics:

```text
internet_to_ec2              → REACHABLE_FROM_INTERNET
potential_metadata_credential_access → POTENTIAL_CREDENTIAL_ACCESS condition
iam_to_s3                    → capability-based permission edge
reduced_audit_visibility     → HAS_DETECTION_GAP annotation
public_s3_read               → Internet → S3 CAN_READ
public_s3_write              → Internet → S3 CAN_WRITE
```

Không được viết điều kiện theo ARN, EC2 ID, bucket name hoặc finding ID cụ thể.

### M05.4 Graph Merger và cross-account

Tạo:

```text
core/graph_merger.py
tests/fixtures/m05/cross_account/
tests/test_m05_graph_merger.py
```

Fixture tối thiểu:

```text
Account A: IAM principal + sts:AssumeRole permission
Account B: Role trust Account A principal + S3 capability + Sensitive bucket
```

Merger thực hiện:

- ghép node bằng global stable ID;
- giữ `source_snapshot_ids`;
- resolve `ExternalPrincipal` khi ARN khớp principal đã nạp;
- chỉ tạo `CAN_ASSUME_CROSS_ACCOUNT` khi cả identity permission và trust cùng đúng;
- đánh dấu `source_account_id`, `target_account_id`, `cross_account=true`;
- giữ external placeholder nếu account liên quan chưa được nạp.

Negative fixture bắt buộc:

- trust sai principal;
- có trust nhưng thiếu `sts:AssumeRole` permission;
- target bucket ARN không khớp;
- hai resource trùng tên nhưng khác account;
- chỉ nạp một phía của cross-account relationship.

### M05.5 Tích hợp và artifact

Tích hợp Graph Builder sau Rule Engine trong pipeline, nhưng giữ API cho phép dựng graph trực tiếp từ file JSON ngoại tuyến. Không yêu cầu AWS account thật.

Kết quả nghiệm thu: `CollectionRulePipeline.evaluate()` trả graph/capability cùng kết quả rule; `main.py` lưu ba artifact graph trong mỗi lần scan. `GraphPipeline.build_from_directory()` và `scripts/build_graph_offline.py` tái dựng cùng graph ID/node ID/edge ID từ JSON đã xuất. M05.5 đạt 11/11 test riêng, 153/153 hồi quy và không gọi AWS thật. M05 hoàn tất; bước tiếp theo là M06 constrained BFS.

Một lần nghiệm thu phải lưu:

```text
project_reports/M05_attack_graph/<timestamp>/
├── REPORT.md
├── known-issues.md
└── artifacts/
    ├── capabilities.json
    ├── graph.json
    ├── cross_account_graph.json
    ├── graph_summary.json
    ├── positive_fixture.json
    ├── negative_fixture.json
    └── test-results.txt
```

## 3. Edge classes

| Class | Ví dụ | Traversal mặc định |
|---|---|---|
| `STRUCTURAL` | `HAS_NETWORK_INTERFACE`, `IN_SUBNET`, `HAS_ROLE` | Không; do template M06 quyết định |
| `NETWORK` | `REACHABLE_FROM_INTERNET` | Chỉ khi template cho phép |
| `PERMISSION` | `CAN_READ`, `CAN_WRITE`, `CAN_ASSUME` | Chỉ khi template cho phép |
| `CONDITION` | `POTENTIAL_CREDENTIAL_ACCESS` | Chỉ khi template cho phép và giữ assumption |
| `ANNOTATION` | `HAS_FINDING`, `HAS_DETECTION_GAP` | Không bao giờ |

## 4. Quy tắc không được vi phạm

- Graph Builder không import Boto3/Botocore.
- Graph Builder không chạy BFS.
- `HAS_ROLE` không đồng nghĩa attacker có credential.
- Detection Gap không tạo traversal edge.
- Không fix cứng resource/finding instance.
- Không merge node theo tên.
- Không bỏ provenance/coverage khi ghép graph.
- Không yêu cầu account AWS thứ hai để nghiệm thu M05.

## 5. Chuẩn bị cho M06–M07

Graph output phải đủ dữ liệu để M06 chạy constrained BFS và M07 clone graph cho What-if. Graph ID/node ID/edge ID deterministic là điều kiện bắt buộc để Snapshot/Graph/Path Diff hoạt động chính xác.
