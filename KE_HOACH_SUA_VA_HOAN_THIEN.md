# Kế hoạch sửa và hoàn thiện hệ thống phát hiện Attack Path trên AWS

## 1. Mục tiêu hoàn thành

Nâng cấp công cụ hiện tại từ một chương trình liệt kê misconfiguration thành hệ thống có thể:

1. Thu thập tài nguyên AWS và quan hệ giữa chúng.
2. Phát hiện misconfiguration bằng tập rule có kết quả ổn định.
3. Xây dựng Attack Graph từ resource, relationship và finding.
4. Phát hiện một số Attack Path tiềm ẩn trong phạm vi lab.
5. Chấm mức độ ưu tiên của từng path.
6. Đề xuất biện pháp cắt path.
7. Mô phỏng tác động remediation bằng What-if mà không sửa AWS.
8. So sánh snapshot, graph và path trước/sau hardening.
9. Hỗ trợ graph đa account và ít nhất một cross-account path bằng fixture.
10. Lưu đầy đủ báo cáo của từng bước để theo dõi tiến độ và kiểm chứng lại.

Sản phẩm cuối không được tuyên bố phát hiện mọi Attack Path trên AWS. Phạm vi là các Attack Path được định nghĩa trước, hình thành từ những misconfiguration thuộc IAM, S3, EC2, Security Group, CloudTrail và GuardDuty trong môi trường AWS lab có kiểm soát.

## 2. Phạm vi triển khai

### 2.1. Phạm vi bắt buộc

- Một AWS account thử nghiệm cho live validation; không bắt buộc account thật thứ hai.
- Một hoặc nhiều account trong schema, graph merge và fixture ngoại tuyến.
- Một hoặc nhiều Region được người dùng chọn khi quét.
- IAM và S3 được xử lý theo đặc điểm global của dịch vụ.
- EC2, Security Group, CloudTrail và GuardDuty được thu thập theo Region.
- Chỉ gọi các API đọc cấu hình trong quá trình scan.
- Không tự động thay đổi hoặc xóa tài nguyên AWS.
- Không khai thác tài nguyên ngoài lab.

### 2.2. Attack Path bắt buộc

| Mã | Tên | Kết quả cần chứng minh |
|---|---|---|
| `AP-001` | Internet to EC2 service exposure | EC2 có đường mạng public tới một port xác định |
| `AP-002` | Public S3 exposure | Internet có thể truy cập S3 do policy hoặc ACL public có hiệu lực |
| `AP-003` | Compromised EC2 to sensitive S3 through IAM Role | Workload đã bị kiểm soát có thể sử dụng Role để truy cập bucket nhạy cảm |
| `AP-004` | Potential IMDS credential path | Workload reachable, IMDSv1 được cho phép, instance có Role và Role có quyền tới target |
| `AP-005` | Cross-account AssumeRole to sensitive S3 | Principal Account A có thể assume Role Account B và Role đó có quyền tới bucket nhạy cảm |

`AP-003` phải ghi rõ giả định `workload_compromised` nếu lab chưa chứng minh bước chiếm quyền workload. `AP-004` chỉ được đánh dấu `CONFIRMED` khi có điều kiện runtime phù hợp trong lab; nếu không phải dùng trạng thái `POTENTIAL`.

Detection Gap dùng context ID `CTX-DETECTION-001`, chỉ làm tăng risk/priority của path đã tồn tại và không được tính là Attack Path độc lập.

### 2.3. Nội dung chưa làm trong phiên bản đồ án

- Full AWS Organizations discovery, onboarding và live orchestration.
- Worker phân tán quy mô doanh nghiệp.
- IAM policy simulator hoàn chỉnh.
- Phân tích toàn bộ SCP, RCP, permission boundary và session policy.
- Neo4j hoặc Amazon Neptune.
- Dashboard web phức tạp.
- AI tự động sửa cấu hình.
- Tự động khai thác lỗ hổng.

Multi-account trong phiên bản đồ án chỉ gồm global identity, GraphMerger, external principal resolution và fixture cross-account. Live scan nhiều account là phần mở rộng tùy chọn.

## 3. Quy định bắt buộc về báo cáo tiến độ

### 3.1. Nguyên tắc

Không đánh dấu một bước là hoàn thành nếu chưa có báo cáo được lưu trên đĩa.

Mỗi bước phải có đủ:

- thay đổi đã thực hiện;
- file đã thêm hoặc sửa;
- phạm vi đã kiểm thử;
- lệnh hoặc quy trình kiểm thử;
- kết quả thực tế;
- artifact đầu ra;
- lỗi còn tồn tại;
- giới hạn và giả định;
- kết luận `PASS`, `PARTIAL` hoặc `FAIL`;
- quyết định có được chuyển sang bước tiếp theo hay không.

Không ghi `PASS` nếu kiểm thử chưa chạy, scan bị thiếu quyền, API lỗi hoặc chỉ kiểm tra bằng mắt.

### 3.2. Cấu trúc lưu báo cáo

Khi bắt đầu triển khai, tạo cấu trúc:

```text
project_reports/
├── INDEX.md
├── architecture_revisions/
├── M00_baseline/
├── M01_runtime_and_error_model/
├── M02_data_schema/
├── M03_collectors/
├── M04_detection_rules/
├── M05_attack_graph/
├── M06_attack_path_engine/
├── M07_risk_and_remediation/
├── M08_reporter/
├── M09_aws_lab/
└── M10_final_validation/
```

Trong mỗi thư mục milestone, mỗi lần nghiệm thu tạo một thư mục mới, không ghi đè báo cáo cũ:

```text
YYYYMMDD_HHMMSS/
├── REPORT.md
├── test-results.txt
├── known-issues.md
└── artifacts/
```

`project_reports/INDEX.md` phải được cập nhật sau mỗi lần nghiệm thu, gồm:

| Milestone | Trạng thái | Thời gian | Báo cáo | Artifact chính | Bước tiếp theo |
|---|---|---|---|---|---|

### 3.3. Mẫu REPORT.md

```markdown
# Báo cáo nghiệm thu Mxx

## Thông tin
- Thời gian:
- Phiên bản hoặc commit:
- Người thực hiện:
- Trạng thái: PASS | PARTIAL | FAIL

## Mục tiêu

## Thay đổi đã thực hiện

## File đã thêm hoặc sửa

## Kiểm thử đã chạy
| Test ID | Điều kiện | Kết quả mong đợi | Kết quả thực tế | Trạng thái |
|---|---|---|---|---|

## Artifact đã lưu

## Lỗi và giới hạn còn lại

## Kết luận

## Điều kiện chuyển bước
```

### 3.4. Quy tắc đặt trạng thái

- `PASS`: toàn bộ tiêu chí nghiệm thu của bước đạt và artifact đã được lưu.
- `PARTIAL`: đã có kết quả nhưng còn tiêu chí bắt buộc chưa đạt.
- `FAIL`: kết quả sai, không chạy được hoặc không đủ bằng chứng.
- Chỉ milestone có trạng thái `PASS` mới được coi là hoàn thành.
- Nếu sửa lại milestone cũ, phải tạo báo cáo nghiệm thu mới và giữ báo cáo trước đó.

## 4. M00 Thiết lập baseline và cơ chế kiểm soát

### Mục tiêu

Ghi lại trạng thái ban đầu và tạo nền kiểm thử trước khi thay đổi kiến trúc.

### Công việc

- [ ] Tạo `project_reports/INDEX.md` và các thư mục milestone.
- [ ] Ghi phiên bản Python, Boto3 và hệ điều hành.
- [ ] Ghi danh sách file và plugin hiện có.
- [ ] Kiểm tra cú pháp toàn bộ file Python.
- [ ] Kiểm tra load đủ năm plugin hiện tại.
- [ ] Tạo một finding giả và kiểm tra normalize, JSON, HTML.
- [ ] Ghi rõ chưa có EC2 collector, resource inventory, graph và path engine.
- [ ] Sửa tài liệu yêu cầu Python tối thiểu thành phiên bản còn được Boto3 hỗ trợ.
- [ ] Loại bỏ phần README bị lặp và cập nhật mô tả finding object.

### Tiêu chí nghiệm thu

- Baseline chạy được mà không gọi AWS thật.
- Có danh sách đầy đủ chức năng đã có và chưa có.
- Không có lỗi cú pháp.
- Tài liệu không còn mô tả finding dạng string.

### Báo cáo bắt buộc

```text
project_reports/M00_baseline/<timestamp>/REPORT.md
project_reports/M00_baseline/<timestamp>/test-results.txt
project_reports/M00_baseline/<timestamp>/artifacts/sample_finding.json
project_reports/M00_baseline/<timestamp>/artifacts/sample_report.html
```

## 5. M01 Chuẩn hóa nền chạy, credential và xử lý lỗi

### Mục tiêu

Đảm bảo một lần scan có thể phân biệt rõ kết quả sạch với kết quả không đầy đủ do lỗi.

### Công việc

- [x] Tạo một `boto3.Session` dùng chung thay vì truyền Access Key và Secret Key cho từng plugin.
- [x] Hỗ trợ Boto3 credential provider chain và AWS profile.
- [x] Nếu còn nhập secret thủ công, dùng `getpass` và hỗ trợ session token.
- [x] Gọi STS `GetCallerIdentity` để ghi `account_id` và ARN của principal quét.
- [x] Thêm cấu hình Region rõ ràng.
- [x] Tạo `ScanContext` chứa account, Region, thời gian, phiên bản và scope.
- [x] Tạo `ScanIssue` cho `AccessDenied`, throttling, timeout, invalid region và lỗi không xác định.
- [x] Mỗi plugin trả trạng thái `SUCCESS`, `PARTIAL`, `FAILED` hoặc `NOT_RUN`.
- [x] Không chuyển lỗi plugin thành danh sách finding rỗng.
- [x] Reporter không được kết luận hệ thống an toàn khi scan incomplete.
- [x] Thêm retry configuration phù hợp cho API đọc.

### Tiêu chí nghiệm thu

- AccessDenied được hiển thị là scan issue.
- Một plugin lỗi không làm mất kết quả của plugin khác.
- Báo cáo ghi rõ coverage và trạng thái từng plugin.
- Không hiển thị Secret Access Key trên terminal.

### Báo cáo bắt buộc

```text
project_reports/M01_runtime_and_error_model/<timestamp>/REPORT.md
project_reports/M01_runtime_and_error_model/<timestamp>/artifacts/scan_manifest.json
project_reports/M01_runtime_and_error_model/<timestamp>/artifacts/partial_scan_example.json
```

## 6. M02 Hoàn thiện data schema

### Mục tiêu

Tạo hợp đồng dữ liệu ổn định cho toàn bộ pipeline.

### Công việc

- [x] Tạo schema cho `Finding`.
- [x] Tạo schema cho `Resource`.
- [x] Tạo schema cho `Relationship`.
- [x] Tạo schema cho `ScanIssue`.
- [x] Tạo schema cho `AttackPath`.
- [x] Tạo schema cho `Remediation`.
- [x] Thêm `schema_version`.
- [x] Dùng ID ổn định, không phụ thuộc thời gian chạy.
- [x] Chuẩn hóa category bằng enum viết hoa.
- [x] Chuẩn hóa timestamp theo UTC ISO 8601.
- [x] Thêm `account_id`, `region`, resource ARN hoặc resource ID.
- [x] Thêm `confidence`, `assumptions`, `evidence` và `references`.
- [x] Viết validation cho trường bắt buộc và giá trị enum.
- [x] Hỗ trợ serialize và deserialize JSON.

### Trường tối thiểu của Finding

```text
id
schema_version
rule_id
rule_version
title
service
resource_type
resource_id
resource_arn
account_id
region
severity
category
confidence
description
evidence
related_resources
assumptions
remediation
references
observed_at
```

### Tiêu chí nghiệm thu

- Schema sai bị từ chối với thông báo rõ ràng.
- Cùng một finding trên cùng tài nguyên tạo cùng ID qua nhiều lần scan.
- JSON có thể đọc lại mà không mất dữ liệu.
- Legacy finding được chuyển đổi có cảnh báo, không âm thầm gán dữ liệu giả.

### Báo cáo bắt buộc

```text
project_reports/M02_data_schema/<timestamp>/REPORT.md
project_reports/M02_data_schema/<timestamp>/artifacts/schema_examples.json
project_reports/M02_data_schema/<timestamp>/artifacts/schema_validation_results.txt
```

## 7. M03 Xây dựng resource và relationship collectors

### Mục tiêu

Thu thập snapshot AWS một lần, sau đó để Rule Engine và Graph Builder cùng sử dụng.

### Nguyên tắc

- Collector chỉ thu thập và chuẩn hóa dữ liệu.
- Collector không tự gán severity.
- Rule không tự gọi lại AWS API.
- Mọi API dạng danh sách phải xử lý pagination.
- Lỗi trên một tài nguyên không được làm mất kết quả của toàn service.

### M03.1 EC2 và Security Group

- [x] Thu thập instance, ENI, public/private IP, state, VPC và subnet.
- [x] Thu thập Security Group và toàn bộ ingress/egress rule.
- [x] Xử lý IPv4, IPv6, all protocol và khoảng port.
- [x] Thu thập route table và Internet Gateway cho mô hình reachability rút gọn.
- [x] Thu thập Instance Profile và Metadata Options.
- [x] Sinh quan hệ EC2–ENI, ENI–SG, EC2–Subnet, Subnet–RouteTable và EC2–InstanceProfile.

### M03.2 IAM

- [x] Thu thập user, group, role và instance profile.
- [x] Thu thập managed policy và inline policy.
- [x] Thu thập policy version có hiệu lực.
- [x] Thu thập trust policy.
- [x] Ghi permission boundary nếu tồn tại.
- [x] Sinh quan hệ principal–policy, instance profile–role và trust relationship.

### M03.3 S3

- [x] Thu thập bucket và Region thực tế.
- [x] Thu thập bucket policy, ACL và bucket ownership controls.
- [x] Thu thập Block Public Access ở bucket và account nếu thuộc scope.
- [x] Thu thập versioning, encryption và tag.
- [x] Phân biệt `NoSuchConfiguration` với `AccessDenied`.

### M03.4 CloudTrail và GuardDuty

- [x] Thu thập trail, home Region, multi-Region, logging status và event selector.
- [x] Thu thập log file validation nếu dùng làm rule.
- [x] Thu thập GuardDuty detector theo Region.
- [x] Gọi `GetDetector` để lấy status và feature configuration.

### Tiêu chí nghiệm thu

- Mỗi collector có fixture ít nhất cho trạng thái bình thường, cấu hình sai và AccessDenied.
- Pagination được kiểm thử.
- Resource ID không trùng giữa account và Region.
- Quan hệ tham chiếu tới node có thật.
- Sinh được `resources.json` và `relationships.json` từ fixture mà không cần AWS thật.

### Báo cáo bắt buộc

Mỗi collector phải có báo cáo riêng; không chờ hoàn thành toàn M03 mới báo cáo:

```text
project_reports/M03_collectors/<timestamp>_ec2_sg/REPORT.md
project_reports/M03_collectors/<timestamp>_iam/REPORT.md
project_reports/M03_collectors/<timestamp>_s3/REPORT.md
project_reports/M03_collectors/<timestamp>_detection/REPORT.md
```

Mỗi báo cáo phải lưu kèm fixture đầu vào, `resources.json`, `relationships.json` và kết quả test.

## 8. M04 Hoàn thiện Rule Engine và các rule phát hiện

### Mục tiêu

Tách logic phát hiện khỏi AWS API và giảm false positive, false negative.

### Rule Network và EC2

- [x] `SG_OPEN_SSH_WORLD`.
- [x] `SG_OPEN_RDP_WORLD`.
- [x] `SG_OPEN_ALL_WORLD`.
- [x] Phân biệt HTTP/HTTPS public có chủ đích với port quản trị.
- [x] Xử lý `0.0.0.0/0` và `::/0`.
- [x] Xử lý port đơn, port range và all protocol.
- [x] `EC2_PUBLIC_NETWORK_PATH` chỉ được tạo khi đủ điều kiện reachability đã chọn.
- [x] `EC2_IMDSV1_ALLOWED` không tự động đồng nghĩa credential bị lộ.

### Rule IAM

- [x] Xử lý `Action` và `Resource` ở cả dạng string và list.
- [x] Phát hiện wildcard toàn phần và wildcard theo service.
- [x] Xác định policy đang gắn với principal nào.
- [x] Phân tích subset `s3:GetObject`, `s3:PutObject`, `s3:*` và `*`.
- [x] Phân tích subset trust policy cần cho Role của EC2.
- [x] Ghi rõ giới hạn khi chưa xử lý SCP, RCP hoặc permission boundary.
- [x] Không coi user không MFA là privilege-escalation path nếu chưa có đường sử dụng identity.

### Rule S3

- [x] Public read và public write.
- [x] Bucket policy public.
- [x] ACL public.
- [x] Block Public Access không đầy đủ.
- [x] Đánh giá public access có hiệu lực, không chỉ nhìn một cấu hình riêng lẻ.
- [x] Tag `Sensitive=true` hoặc `AssetValue` để xác định target trong lab.

### Rule Detection Gap

- [x] `CLOUDTRAIL_NO_ACTIVE_TRAIL`.
- [x] `CLOUDTRAIL_NO_COMPLIANT_MULTI_REGION_TRAIL`.
- [x] `CLOUDTRAIL_MANAGEMENT_EVENTS_INCOMPLETE`.
- [x] `GUARDDUTY_NO_DETECTOR`.
- [x] `GUARDDUTY_DETECTOR_DISABLED`.
- [x] Detection Gap không tạo traversal edge trong path chính.

### Tiêu chí nghiệm thu

- Mỗi rule có positive test và negative test.
- Cùng một nguyên nhân không sinh finding trùng.
- Finding có evidence đủ để người đọc kiểm tra lại.
- AccessDenied không bị chuyển thành finding misconfiguration.
- Rule chỉ sử dụng dữ liệu collector, không gọi AWS.

### Báo cáo bắt buộc

```text
project_reports/M04_detection_rules/<timestamp>/REPORT.md
project_reports/M04_detection_rules/<timestamp>/artifacts/rule_coverage.md
project_reports/M04_detection_rules/<timestamp>/artifacts/findings.json
project_reports/M04_detection_rules/<timestamp>/artifacts/test-results.txt
```

## 9. M05 Xây dựng Attack Graph

### Mục tiêu

Biểu diễn tài nguyên và quan hệ bằng typed graph có evidence/provenance rõ ràng, có thể ghép snapshot của nhiều account. M05 không chạy BFS và không sinh Attack Path.

### Công việc

- [x] Dùng `networkx.MultiDiGraph` làm runtime graph và `GraphDocument` làm storage contract. (M05.3)
- [x] Tạo `Capability`, `GraphDocument`, `GraphNode`, `GraphEdge` có `schema_version` và stable ID. (M05.1)
- [x] Node identity chứa provider, partition, account, Region, resource type và ARN/ID. (M05.1)
- [x] Thêm node Internet, resource inventory gồm EC2, ENI, Security Group, Subnet, Route Table, Instance Profile, IAM Role, S3 Bucket và node Finding. (M05.3)
- [x] Phân biệt edge cấu trúc, network, permission và condition. (M05.3)
- [x] Thêm lớp edge `ANNOTATION` dành cho finding/Detection Gap không traversal. (M05.3)
- [x] Không coi `HAS_ROLE` là bằng chứng attacker đã có credential. (M05.3)
- [x] Tạo `CapabilityResolver` chuẩn hóa `s3:GetObject`, `s3:PutObject`, `s3:*`, `*` và `sts:AssumeRole` thành capability có resource pattern/provenance. (M05.2)
- [x] Dùng semantic adapter registry theo `attack_effect`/capability; không fix cứng resource ID, ARN hoặc finding instance. (M05.3)
- [x] Gắn `finding_ids`, evidence, confidence và assumptions vào edge. (M05.3)
- [x] Tạo `GraphMerger` nhận danh sách graph/capability và giữ provenance từng nguồn. (M05.4)
- [x] Resolve `ExternalPrincipal` bằng exact ARN khi principal thật có trong input; giữ placeholder và resolution evidence. (M05.4)
- [x] Đánh dấu edge xuyên account bằng `cross_account=true` và source/target account. (M05.4)
- [x] Kiểm tra dangling edge, duplicate node/edge và account boundary. (M05.1)
- [x] Serialize/deserialize deterministic và sắp xếp output theo stable ID. (M05.1)
- [x] Xuất graph JSON một account theo schema ổn định. (M05.3)
- [x] Tích hợp Rule Engine → Capability Resolver → Graph Builder vào pipeline/output chính. (M05.5)
- [x] Hỗ trợ dựng lại graph từ `resources.json`, `relationships.json`, `findings.json` mà không gọi AWS. (M05.5)
- [x] Xuất bộ artifact nghiệm thu cuối M05 gồm graph một account, cross-account graph, capability và summary. (M05.5)

### Nhóm edge tối thiểu

```text
ATTACHED_TO
IN_SUBNET
USES_ROUTE_TABLE
ROUTES_TO_INTERNET_GATEWAY
ALLOWS_INGRESS
REACHABLE_FROM_INTERNET
HAS_INSTANCE_PROFILE
HAS_ROLE
CAN_READ
CAN_WRITE
CAN_ACCESS
CAN_ASSUME
CAN_ASSUME_CROSS_ACCOUNT
CAN_ACCESS_CROSS_ACCOUNT
HAS_FINDING
HAS_DETECTION_GAP
```

`HAS_FINDING` và `HAS_DETECTION_GAP` thuộc `ANNOTATION`, không được Path Engine traversal. `HAS_ROLE` thuộc `STRUCTURAL`, chỉ chứng minh attachment.

### Tiêu chí nghiệm thu

- Graph dựng lại được từ `resources.json`, `relationships.json` và `findings.json`.
- Cùng input sinh cùng node ID và edge ID.
- Graph một account và graph hợp nhất nhiều account dùng cùng schema.
- Hai resource trùng tên nhưng khác account không bị merge.
- `s3:*` và `*` vẫn tạo capability/permission edge tới bucket khớp mà không cần finding trùng.
- Cross-account edge chỉ được tạo khi trust, permission và target identity khớp.
- SG không gắn vào resource không tạo path tới EC2.
- EC2 thiếu đường Internet không tạo network exposure path.
- Detection Gap không xuất hiện trong tập traversal edge.
- Graph có thể serialize và deserialize không mất thuộc tính.

### Báo cáo bắt buộc

```text
project_reports/M05_attack_graph/<timestamp>/REPORT.md
project_reports/M05_attack_graph/<timestamp>/artifacts/graph.json
project_reports/M05_attack_graph/<timestamp>/artifacts/cross_account_graph.json
project_reports/M05_attack_graph/<timestamp>/artifacts/graph_summary.json
project_reports/M05_attack_graph/<timestamp>/artifacts/capabilities.json
project_reports/M05_attack_graph/<timestamp>/artifacts/test-results.txt
```

## 10. M06 Xây dựng Attack Path Engine

### Mục tiêu

Phát hiện năm path chính thức bằng constrained BFS theo template có version, không sinh đường đi vô nghĩa do BFS thuần túy.

### Công việc

- [x] Định nghĩa path rule bằng JSON có version. (M06.1)
- [x] Mỗi transition quy định source/target node type, edge type và edge class hợp lệ. (M06.1)
- [x] Dùng constrained BFS; queue state gồm node hiện tại, transition index, visited nodes, path edges và assumptions. (M06.2)
- [x] Giới hạn độ sâu, số path và chống cycle. (M06.2)
- [x] Không traversal edge class `ANNOTATION` hoặc edge không nằm trong transition hiện tại. (M06.2)
- [x] Phân biệt `CONFIRMED` và `POTENTIAL` trong observed path; dành `BLOCKED` cho kết quả What-if/Diff của M07, không tạo blocked path giả trong observed graph. (M06.2–M06.7)
- [x] Ghi assumptions từ template và edge vào từng path. (M06.2; tiếp tục kiểm chứng theo từng AP)
- [x] De-duplicate các path tương đương bằng stable path ID. (M06.2)
- [x] Gắn contributing findings và evidence vào từng bước. (M06.2)
- [x] Detection Gap chỉ được gắn sau khi path chính đã tồn tại. (M06.7)
- [x] Hỗ trợ path chứa nhiều `account_id` và đánh dấu `cross_account`. (M06.6)

### Path template bắt buộc

| Mã | Chuỗi logic |
|---|---|
| `AP-001` | Internet → `REACHABLE_FROM_INTERNET` → EC2 |
| `AP-002` | Internet → effective public access → S3 |
| `AP-003` | Workload compromise condition → EC2 → Role → sensitive S3 |
| `AP-004` | Internet/reachable workload → IMDSv1 condition → Role → S3 |
| `AP-005` | Principal Account A → `CAN_ASSUME_CROSS_ACCOUNT` → Role Account B → sensitive S3 |

`CTX-DETECTION-001` không phải path template. Nó là context được gắn vào kết quả AP sau traversal.

### Negative test bắt buộc

- [x] SG mở nhưng không gắn EC2 không tạo `AP-001`. (M06.2)
- [x] EC2 public nhưng route không qua Internet Gateway không tạo `AP-001`. (M06.2)
- [x] Bucket policy/ACL public nhưng bị Public Access Block hoặc Object Ownership vô hiệu không tạo `AP-002`. (M06.3)
- [x] Role có S3 Allow nhưng target ARN không khớp không tạo `AP-003`. (M06.4)
- [x] EC2 có Role nhưng không có trạng thái workload compromise chỉ sinh potential path. (M06.4)
- [x] IMDSv2 required không sinh `AP-004` theo điều kiện IMDSv1. (M06.5)
- [x] Cross-account trust không khớp principal hoặc thiếu identity permission không tạo `AP-005`. (M06.6)
- [x] Resource trùng tên ở hai account không tạo cross-account path giả. (M06.6)
- [x] CloudTrail disabled nhưng không có path chính không sinh path độc lập/context orphan. (M06.7)

### Tiêu chí nghiệm thu

- Phát hiện đúng năm path trong tập fixture tương ứng, gồm ít nhất một path xuyên account.
- Không phát hiện path trong các negative fixture.
- Mỗi path giải thích được vì sao từng bước tồn tại.
- Kết quả có confidence và assumptions rõ ràng.
- Cùng graph và path template sinh stable path ID giống nhau.

### Báo cáo bắt buộc

Mỗi Attack Path phải được nghiệm thu và báo cáo riêng:

```text
project_reports/M06_attack_path_engine/<timestamp>_AP-001/REPORT.md
project_reports/M06_attack_path_engine/<timestamp>_AP-002/REPORT.md
project_reports/M06_attack_path_engine/<timestamp>_AP-003/REPORT.md
project_reports/M06_attack_path_engine/<timestamp>_AP-004/REPORT.md
project_reports/M06_attack_path_engine/<timestamp>_AP-005/REPORT.md
```

Mỗi báo cáo phải kèm `attack_paths.json`, fixture dương, fixture âm và kết quả test.

## 11. M07 Risk, Remediation, What-if và Diff

### Mục tiêu

Ưu tiên path theo exposure, impact, giá trị target, detection gap và độ tin cậy; đề xuất điểm cắt, mô phỏng tác động mà không sửa AWS và so sánh trạng thái trước/sau.

### Công việc

- [x] Chuẩn hóa score trong khoảng 0–100. (M07.2)
- [x] Không cộng trùng nhiều finding cùng một nguyên nhân. (M07.2)
- [x] Khóa schema tách `exposure`, `likelihood`, `impact`, `asset_value`, `detection_gap`, `confidence`, `assumption_penalty`; tính điểm thuộc M07.2. (M07.1)
- [x] Giảm điểm khi path phụ thuộc giả định chưa chứng minh. (M07.2)
- [x] Lưu chi tiết thành phần tạo điểm và rationale. (M07.2)
- [x] Ánh xạ score sang severity và validation theo ngưỡng cố định. (M07.1)
- [x] Ánh xạ mỗi edge sang remediation có thể cắt hoặc giảm rủi ro. (M07.3)
- [x] Phân biệt `breaks_path` với `improves_detection` trong schema; Detection remediation không được claim cắt path. (M07.1)
- [x] Xếp ưu tiên remediation theo số path bị cắt, ảnh hưởng vận hành, entry control, verification và aggregate risk. (M07.3)
- [x] Thêm bước xác minh sau remediation. (M07.3)
- [x] Định nghĩa `SimulationPatch` có version và allow-list loại thay đổi. (M07.1)
- [x] What-if Engine clone graph bất biến, không sửa graph gốc và không có AWS client. (M07.4)
- [x] Hỗ trợ mô phỏng xóa edge, thu hẹp network ingress, IAM capability, bật S3 BPA, yêu cầu IMDSv2 và cải thiện Detection control. (M07.4)
- [x] Chạy lại Path Engine và Risk Scoring trên simulated graph/findings. (M07.4)
- [x] Định nghĩa `SnapshotDiff`, `GraphDiff` và `PathDiff` dựa trên stable ID. (M07.1)
- [x] Xuất resource/edge/finding/path `added`, `removed`, `changed`, `remaining` và risk delta. (M07.5)
- [x] Phân biệt rõ `SIMULATED` với `OBSERVED_BEFORE_AFTER` trong output/report. (M07.5)

### Tiêu chí nghiệm thu

- Score luôn nằm trong khoảng 0–100.
- Cùng input cho cùng score.
- Detection Gap không được mô tả là đã cắt path.
- Mỗi remediation chỉ rõ edge hoặc yếu tố rủi ro bị tác động.
- Có test chứng minh sửa một edge làm path biến mất.
- Graph gốc không thay đổi sau What-if.
- Cùng graph và patch sinh kết quả deterministic.
- Bật Detection control chỉ giảm risk, không xóa path traversal.
- Diff phát hiện đúng path cross-account mới/xóa và không ghép nhầm resource khác account.

### Báo cáo bắt buộc

```text
project_reports/M07_risk_and_remediation/<timestamp>/REPORT.md
project_reports/M07_risk_and_remediation/<timestamp>/artifacts/scored_paths.json
project_reports/M07_risk_and_remediation/<timestamp>/artifacts/remediation.json
project_reports/M07_risk_and_remediation/<timestamp>/artifacts/simulation.json
project_reports/M07_risk_and_remediation/<timestamp>/artifacts/snapshot_diff.json
project_reports/M07_risk_and_remediation/<timestamp>/artifacts/graph_diff.json
project_reports/M07_risk_and_remediation/<timestamp>/artifacts/path_diff.json
project_reports/M07_risk_and_remediation/<timestamp>/artifacts/comparison.json
project_reports/M07_risk_and_remediation/<timestamp>/artifacts/test-results.txt
```

## 12. M08 Nâng cấp JSON và HTML Reporter

### Mục tiêu

Tạo báo cáo phản ánh đúng scope, coverage, finding, path và remediation.

### Công việc

- [x] Escape toàn bộ dữ liệu động trước khi chèn vào HTML. (M08)
- [x] Thêm Executive Summary. (M08)
- [x] Thêm Scan Scope và Scan Coverage. (M08)
- [x] Hiển thị plugin thành công, lỗi và không chạy. (M08; status lấy từ manifest)
- [x] Hiển thị finding theo service, category và severity. (M08)
- [x] Hiển thị path dạng text dễ đọc. (M08)
- [x] Hiển thị assumptions, confidence và trạng thái potential/confirmed. (M08)
- [x] Hiển thị contributing findings và evidence. (M08)
- [x] Hiển thị remediation theo điểm cắt path. (M08)
- [x] Hiển thị What-if impact và nhãn `SIMULATED`. (M08)
- [x] Hiển thị path xuyên account, source account và target account. (M08)
- [x] Hiển thị path/resource/edge added, removed, changed và remaining. (M08)
- [x] Không dùng câu “hệ thống đang an toàn”. (M08)
- [x] Nếu không có finding, ghi rõ phạm vi đã kiểm tra và lỗi còn tồn tại. (M08)
- [x] Hỗ trợ output machine-readable phục vụ so sánh. (M08, `summary.json`)

### Bộ output của một lần scan

```text
scan_results_<timestamp>/
├── scan_manifest.json
├── scan_issues.json
├── resources.json
├── relationships.json
├── findings.json
├── graph.json
├── attack_paths.json
├── remediation.json
├── simulation.json
├── comparison.json
├── summary.json
└── scan_report.html
```

### Tiêu chí nghiệm thu

- HTML mở được và không thực thi nội dung HTML/JavaScript từ field dữ liệu.
- Số lượng finding/path trên summary khớp file JSON.
- Scan incomplete được cảnh báo nổi bật.
- Có report cho trường hợp zero finding, partial scan và critical path.
- Số liệu What-if/before-after khớp JSON và không trình bày simulation như AWS state thật.
- Cross-account path hiển thị rõ ranh giới account.

### Báo cáo bắt buộc

```text
project_reports/M08_reporter/<timestamp>/REPORT.md
project_reports/M08_reporter/<timestamp>/artifacts/complete_report/
project_reports/M08_reporter/<timestamp>/artifacts/partial_report/
project_reports/M08_reporter/<timestamp>/artifacts/zero_finding_report/
```

## 13. M09 Triển khai AWS lab và đánh giá trước sau hardening

### Mục tiêu

Chứng minh hệ thống hoạt động trên môi trường AWS thử nghiệm có kiểm soát.

### Nguyên tắc lab

- Mỗi tài nguyên phải có tag nhận diện lab và owner.
- Ghi account, Region, thời gian tạo và thời gian dự kiến xóa.
- Không sử dụng dữ liệu thật.
- Không public credential hoặc secret.
- Không tự động remediation nếu chưa có xác nhận.
- Có checklist cleanup sau mỗi kịch bản.
- Chỉ yêu cầu một AWS account thật; cross-account bắt buộc được chứng minh bằng fixture.
- Không tạo account hoặc bật dịch vụ trả phí chỉ để đáp ứng demo multi-account.

### Kịch bản bắt buộc

#### Lab 1 Network exposure

- EC2 test có public network path.
- Security Group mở port quản trị trong thời gian kiểm thử.
- Kết quả mong đợi: `AP-001`.
- Sau hardening: đóng ingress hoặc bỏ public path; `AP-001` biến mất.

#### Lab 2 Public S3

- Bucket chỉ chứa dữ liệu giả.
- Tạo trạng thái public phù hợp với chính sách lab.
- Kết quả mong đợi: `AP-002`.
- Sau hardening: bật Block Public Access và sửa policy/ACL; path biến mất.

#### Lab 3 EC2 Role to sensitive S3

- EC2 dùng Instance Profile.
- Role có quyền tới bucket được tag `Sensitive=true`.
- Kết quả mong đợi: `AP-003` với trạng thái phù hợp bằng chứng.
- Sau hardening: thu hẹp policy; path biến mất.

#### Lab 4 IMDS và Detection Gap

- So sánh `HttpTokens=optional` với `HttpTokens=required`.
- So sánh CloudTrail/GuardDuty trước và sau cấu hình.
- Xác nhận Detection Gap chỉ thay đổi score/priority của path.

#### Fixture 5 Cross-account

- Account A có principal và identity permission `sts:AssumeRole`.
- Account B có Role trust đúng principal và quyền tới bucket `Sensitive=true`.
- Kết quả mong đợi: `AP-005` trên unified graph.
- Negative variants: trust sai, thiếu identity permission, ARN bucket không khớp và resource trùng tên khác account.
- Đây là fixture ngoại tuyến bắt buộc. Live hai account chỉ thực hiện nếu có sẵn môi trường được ủy quyền và không phát sinh chi phí ngoài dự kiến.

### Tiêu chí nghiệm thu

- Mỗi lab có kết quả trước và sau hardening.
- Kết quả thực tế khớp expected result hoặc có giải thích sai lệch.
- Không còn tài nguyên public ngoài thời gian kiểm thử.
- Hoàn thành cleanup và lưu bằng chứng cleanup.
- What-if prediction được đối chiếu với ít nhất hai kết quả before/after quan sát thật.
- Fixture cross-account tạo đúng AP-005 và toàn bộ negative variants không tạo path.

### Báo cáo bắt buộc

Mỗi lab có thư mục riêng:

```text
project_reports/M09_aws_lab/<timestamp>_lab_01/
├── REPORT.md
├── before/
├── after/
├── comparison.json
└── cleanup-evidence.md
```

Cấu trúc trên áp dụng tương tự cho Lab 2, Lab 3 và Lab 4.

## 14. M10 Kiểm thử tổng thể và đóng gói sản phẩm

### Mục tiêu

Xác nhận sản phẩm có thể cài đặt, chạy lại và tạo kết quả nhất quán để phục vụ báo cáo và bảo vệ đồ án.

### Công việc

- [ ] Chạy toàn bộ unit test.
- [ ] Chạy integration test bằng fixture.
- [ ] Chạy fixture multi-account/cross-account.
- [ ] Chạy lại các lab đã chọn.
- [ ] Kiểm tra deterministic ID và path.
- [ ] Kiểm tra báo cáo trên Windows.
- [ ] Kiểm tra dependency và phiên bản Python hỗ trợ.
- [ ] Cập nhật README, mô tả kiến trúc, hướng dẫn lab và giới hạn hệ thống.
- [ ] Viết hướng dẫn cài đặt bằng virtual environment.
- [ ] Viết IAM read-only policy đúng với API thực tế của phiên bản cuối.
- [ ] Xóa `__pycache__` khỏi gói phát hành và giữ trong `.gitignore`.
- [ ] Chuẩn bị dữ liệu demo không chứa account ID hoặc thông tin nhạy cảm thật.
- [ ] Đóng gói source, report mẫu và tài liệu hướng dẫn.

### Tiêu chí nghiệm thu cuối

- Cài đặt được trên môi trường sạch.
- Full scan tạo đủ bộ output quy định.
- Partial scan không bị báo thành clean scan.
- Các Attack Path bắt buộc có positive và negative test.
- AP-005 cross-account hoạt động bằng fixture mà không yêu cầu account thật thứ hai.
- Có ít nhất hai kịch bản before/after hardening thành công.
- Có ít nhất hai What-if prediction khớp với observed before/after.
- Snapshot/Graph/Path Diff phân biệt added, removed, changed và remaining.
- Báo cáo mô tả đúng potential và confirmed path.
- Không chứa credential hoặc dữ liệu nhạy cảm trong source và artifact.
- Tài liệu khớp với hành vi thực tế của code.

### Báo cáo bắt buộc

```text
project_reports/M10_final_validation/<timestamp>/REPORT.md
project_reports/M10_final_validation/<timestamp>/test-results.txt
project_reports/M10_final_validation/<timestamp>/release-manifest.json
project_reports/M10_final_validation/<timestamp>/artifacts/final_demo_report/
```

## 15. Thứ tự thực hiện bắt buộc

```text
M00 Baseline
  ↓
M01 Nền chạy, credential và xử lý lỗi
  ↓
M02 Data schema
  ↓
M03 Collectors
  ↓
M04 Detection rules
  ↓
M05 Attack Graph
  ↓
M06 Attack Path Engine
  ↓
M07 Risk + Remediation + What-if + Diff
  ↓
M08 Reporter
  ↓
M09 AWS Lab
  ↓
M10 Final Validation
```

Không chuyển thẳng sang Graph hoặc BFS khi `resources.json` và `relationships.json` chưa vượt qua nghiệm thu. Không triển khai giao diện phức tạp trước khi các path rule có positive và negative test.

## 16. Bảng kiểm soát tiến độ

| Milestone | Trạng thái ban đầu | Điều kiện để chuyển bước |
|---|---|---|
| M00 Baseline | Chưa thực hiện | Baseline và report được lưu |
| M01 Nền chạy, credential và xử lý lỗi | Hoàn thành | Phân biệt được clean, partial và failed scan |
| M02 Data schema | Hoàn thành | Tất cả schema và validation đạt test |
| M03 Collectors | Hoàn thành | Có resource và relationship inventory đầy đủ trong scope |
| M04 Detection rules | Hoàn thành | 19 rule có positive/negative test, không gọi AWS và không nuốt lỗi |
| M05 Attack Graph | Hoàn thành — PASS | Typed graph, capability, graph merge cross-account, output chính và offline rebuild đã đạt 153/153 hồi quy |
| M06 Attack Path Engine | Hoàn thành — PASS | AP-001–AP-005, catalog integration, stable de-duplicate, Detection Context và JSON/HTML/offline output đạt 243/243 hồi quy |
| M07 Risk, Remediation, What-if và Diff | Hoàn thành — PASS | Risk/remediation/What-if/Diff đã tích hợp JSON/HTML và offline workflow; 335/335 hồi quy |
| M08 Reporter | Hoàn thành — PASS | Reporter model 1.0.0, `summary.json`, HTML 11 phần; complete/partial/zero/cross-account/diff đạt 351/351 hồi quy |
| M09 AWS Lab | Chưa thực hiện | Có before/after, đối chiếu What-if và bằng chứng cleanup |
| M10 Final Validation | Chưa thực hiện | Đạt toàn bộ tiêu chí nghiệm thu cuối |

## 17. Definition of Done chung

Một công việc chỉ được đánh dấu hoàn thành khi đáp ứng toàn bộ điều kiện sau:

- [ ] Code đã được lưu.
- [ ] Có test tương ứng.
- [ ] Test đã được chạy thực tế.
- [ ] Kết quả test đã được lưu.
- [ ] Artifact đầu ra đã được lưu.
- [ ] Tài liệu liên quan đã được cập nhật.
- [ ] `REPORT.md` đã được tạo.
- [ ] `project_reports/INDEX.md` đã được cập nhật.
- [ ] Lỗi còn lại đã được ghi vào `known-issues.md`.
- [ ] Tiêu chí chuyển bước được xác nhận.

Nếu thiếu một mục trong danh sách này, trạng thái tối đa của công việc là `PARTIAL`.

## 18. Bước thực hiện ngay tiếp theo

M00–M08 đã `PASS`. Bước tiếp theo là M09 AWS Lab. Từ M09 cần một AWS account thật để thu bằng chứng trước/sau; cross-account live vẫn không bắt buộc vì đã có fixture AP-005.
