# Rule Catalog — M04

Rule Engine phiên bản `0.5.0-m04` chỉ đọc `InventorySnapshot`. Mỗi finding dùng schema `1.0`, stable ID, rule version, evidence, assumptions và remediation khi phù hợp.

## Network / Entry

| Rule ID | Mức độ | Điều kiện chính |
|---|---|---|
| `SG_OPEN_ALL_WORLD` | CRITICAL | Ingress all-port/all-protocol từ `0.0.0.0/0` hoặc `::/0` |
| `SG_OPEN_SSH_WORLD` | CRITICAL | TCP range chứa port 22 từ Internet; không lặp khi all-port đã khớp |
| `SG_OPEN_RDP_WORLD` | CRITICAL | TCP range chứa port 3389 từ Internet; không lặp khi all-port đã khớp |
| `EC2_PUBLIC_NETWORK_PATH` | HIGH/MEDIUM | Public IP + ENI/SG world-open + default route + IGW gắn đúng VPC |
| `EC2_IMDSV1_ALLOWED` | MEDIUM | Metadata endpoint bật nhưng không yêu cầu IMDSv2 token |

`EC2_IMDSV1_ALLOWED` chỉ mô tả điều kiện tiềm năng. Finding không khẳng định credential đã bị lộ.

## IAM / Privilege

| Rule ID | Mức độ | Điều kiện chính |
|---|---|---|
| `IAM_POLICY_ALLOW_ALL` | CRITICAL | Identity policy đã gắn cho principal cho phép `Action=*`, `Resource=*` |
| `IAM_POLICY_SERVICE_WILDCARD` | HIGH | Identity policy cho phép dạng `service:*` |
| `IAM_PRINCIPAL_S3_ACCESS` | MEDIUM/HIGH | Principal được cấp rõ `s3:GetObject` hoặc `s3:PutObject` |
| `IAM_ROLE_TRUSTS_EC2` | INFO | Trust policy cho phép EC2 gọi `sts:AssumeRole` |

Đánh giá IAM chưa phải effective-permission solver hoàn chỉnh. SCP, RCP, session policy, resource policy, explicit deny, permission boundary và condition có thể thay đổi quyền thực tế; giới hạn này được đưa vào `assumptions` của finding.

Ở M05.2, các policy match được chuẩn hóa thành capability độc lập với finding hiển thị. `s3:GetObject`, `s3:PutObject`, `s3:*`, `*` và `sts:AssumeRole` được ánh xạ thành S3/STS capability có resource pattern, condition, policy/finding provenance, confidence và assumptions. Cơ chế này giữ đủ dữ liệu cho graph nhưng không tạo nhiều finding cùng một nguyên nhân. `AccessDenied` tạo trạng thái resolution `PARTIAL`, không được hiểu là quyền không tồn tại.

## Data Exposure / S3

| Rule ID | Mức độ | Điều kiện chính |
|---|---|---|
| `S3_PUBLIC_READ` | CRITICAL | Public read qua policy/ACL vẫn có hiệu lực sau khi kết hợp BPA |
| `S3_PUBLIC_WRITE` | CRITICAL | Public write qua policy/ACL vẫn có hiệu lực sau khi kết hợp BPA |
| `S3_BUCKET_POLICY_PUBLIC` | MEDIUM | Policy có public principal nhưng chưa xác lập effective anonymous read/write |
| `S3_BLOCK_PUBLIC_ACCESS_INCOMPLETE` | HIGH | Một hoặc nhiều cờ BPA không được bật ở cả account và bucket |
| `S3_SENSITIVE_BUCKET` | INFO | Bucket có `Sensitive=true` hoặc tag `AssetValue` |

Từ M06.3, public ACL chỉ được coi là effective khi `IgnorePublicAcls=false` và Object Ownership không phải `BucketOwnerEnforced`. Public bucket policy hiện hữu chỉ bị vô hiệu hóa theo mô hình khi `RestrictPublicBuckets=true`; `BlockPublicPolicy` ngăn policy public mới nhưng không tự xóa hiệu lực policy đã tồn tại. Chỉ finding `S3_PUBLIC_READ`/`S3_PUBLIC_WRITE` tạo edge public cho AP-002; `S3_BUCKET_POLICY_PUBLIC` là annotation cấu hình và không được traversal.

## Detection Gap

| Rule ID | Mức độ | Điều kiện chính |
|---|---|---|
| `CLOUDTRAIL_NO_ACTIVE_TRAIL` | CRITICAL | Không có trail được xác nhận `IsLogging=true` |
| `CLOUDTRAIL_NO_COMPLIANT_MULTI_REGION_TRAIL` | HIGH | Không có active trail vừa multi-Region vừa ghi global service events |
| `CLOUDTRAIL_MANAGEMENT_EVENTS_INCOMPLETE` | HIGH | Không xác nhận được cả read/write management events |
| `GUARDDUTY_NO_DETECTOR` | HIGH | Không có detector trong Region đã đánh giá |
| `GUARDDUTY_DETECTOR_DISABLED` | HIGH | Detector tồn tại nhưng status là `DISABLED` |

Detection Gap là ngữ cảnh quan sát/rủi ro. Các rule này không tạo relationship hoặc traversal edge cho Attack Path.

## Coverage và lỗi thu thập

AccessDenied hoặc dữ liệu không thu thập được tạo `ScanIssue` và có thể khiến rule `SKIPPED`; chúng không được đổi thành finding misconfiguration. Báo cáo chỉ có `coverage_complete=true` khi toàn bộ collector/rule cần thiết hoàn tất mà không có lỗi.
