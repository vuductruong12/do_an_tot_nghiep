# M09 — Checklist cấu hình AWS Lab

Tài liệu này là bước chuẩn bị, chưa phải nghiệm thu M09. Chỉ sử dụng một AWS account và một Region `ap-southeast-1`. AP-005 cross-account tiếp tục dùng fixture ngoại tuyến.

## 1. Cấu hình ngay sau khi tạo account

- Bật MFA cho root, không tạo access key cho root, không dùng root để chạy scanner.
- Chọn Free account plan nếu phù hợp; kiểm tra credit và ngày hết hạn trong Billing.
- Bật Free Tier usage alerts và tạo `Zero spend budget` gửi email.
- Chỉ dùng `ap-southeast-1`; không tạo NAT Gateway, Load Balancer, RDS, EKS, Elastic IP rỗi hoặc CloudTrail Lake.
- Tạo identity quản trị lab dùng credential tạm thời và MFA.
- Tạo identity/role riêng `M09ScannerReadOnly` cho scanner.
- Tạo AWS CLI profile `m09-scanner`; không lưu credential trong source, `.env` hoặc report.

## 2. Policy read-only đúng với collector hiện tại

Gắn policy sau cho `M09ScannerReadOnly`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "Identity",
      "Effect": "Allow",
      "Action": "sts:GetCallerIdentity",
      "Resource": "*"
    },
    {
      "Sid": "EC2Inventory",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeInstances",
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeSubnets",
        "ec2:DescribeRouteTables",
        "ec2:DescribeInternetGateways"
      ],
      "Resource": "*"
    },
    {
      "Sid": "IAMInventory",
      "Effect": "Allow",
      "Action": [
        "iam:ListUsers",
        "iam:ListGroups",
        "iam:ListRoles",
        "iam:ListInstanceProfiles",
        "iam:ListPolicies",
        "iam:GetPolicyVersion",
        "iam:ListGroupsForUser",
        "iam:ListAttachedUserPolicies",
        "iam:ListUserPolicies",
        "iam:GetUserPolicy",
        "iam:ListAttachedGroupPolicies",
        "iam:ListGroupPolicies",
        "iam:GetGroupPolicy",
        "iam:ListAttachedRolePolicies",
        "iam:ListRolePolicies",
        "iam:GetRolePolicy"
      ],
      "Resource": "*"
    },
    {
      "Sid": "S3Inventory",
      "Effect": "Allow",
      "Action": [
        "s3:ListAllMyBuckets",
        "s3:GetAccountPublicAccessBlock",
        "s3:GetBucketLocation",
        "s3:GetBucketPolicy",
        "s3:GetBucketAcl",
        "s3:GetBucketOwnershipControls",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketVersioning",
        "s3:GetEncryptionConfiguration",
        "s3:GetBucketTagging"
      ],
      "Resource": "*"
    },
    {
      "Sid": "DetectionInventory",
      "Effect": "Allow",
      "Action": [
        "cloudtrail:ListTrails",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "cloudtrail:GetEventSelectors",
        "guardduty:ListDetectors",
        "guardduty:GetDetector"
      ],
      "Resource": "*"
    }
  ]
}
```

## 3. Tag và quy tắc đặt tên

Mọi tài nguyên lab dùng prefix `m09-aplab-` và các tag:

```text
Project=AWSAttackPath
Environment=Lab
Owner=<tên hoặc mã sinh viên>
Lab=M09-L01|M09-L02|M09-L03|M09-L04
ExpiresAt=<thời điểm dự kiến xóa>
DataClassification=Fake
```

Bucket đích của AP-003/AP-004 phải có tag chính xác `Sensitive=true`; có thể thêm `AssetValue=HIGH`.

## 4. Inventory tối thiểu

### Network và EC2

- Một VPC riêng.
- Một public subnet.
- Một Internet Gateway gắn vào VPC.
- Một route table có `0.0.0.0/0 → Internet Gateway` và gắn với subnet.
- Một Security Group lab.
- Một EC2 Linux nhỏ, không chứa dữ liệu thật, không cần key pair, có public IPv4 trong thời gian scan.
- Không tạo NAT Gateway hoặc Load Balancer.

### IAM workload

- Role `m09-aplab-workload-role` có trust principal `ec2.amazonaws.com`.
- Instance Profile chứa role trên và gắn vào EC2.
- Policy lab chỉ cấp `s3:GetObject` trên `arn:aws:s3:::<sensitive-bucket>/*`.

### S3

- Bucket `m09-aplab-sensitive-<unique>` trong `ap-southeast-1`, tag `Sensitive=true`, chỉ chứa `fake-data.txt`.
- Bucket `m09-aplab-public-<unique>` cho AP-002, chỉ chứa dữ liệu giả.
- Bucket log CloudTrail riêng, Block Public Access bật đủ bốn cờ và lifecycle xóa log sau 7 ngày.

## 5. Trạng thái từng lab

### Lab 1 — AP-001

Before:

- EC2 đang chạy, có public IPv4.
- Subnet có default route tới Internet Gateway.
- Security Group mở TCP `3389` từ `0.0.0.0/0` trong thời gian ngắn. Dùng EC2 Linux không chạy RDP để tránh mở dịch vụ quản trị thật.

After:

- Xóa rule world-open; sau khi đủ bằng chứng có thể bỏ public IP hoặc terminate instance.
- Kỳ vọng `AP-001` biến mất.

### Lab 2 — AP-002

Before:

- Chỉ ngay trước lúc scan, tắt các cờ account/bucket S3 Block Public Access cần thiết để policy public có hiệu lực.
- Gắn bucket policy `Allow`, `Principal: "*"`, action `s3:GetObject`, resource `arn:aws:s3:::<public-bucket>/*`.
- Không cấp public write.

After:

- Xóa public statement/policy.
- Bật lại đủ bốn cờ Block Public Access ở bucket và account.
- Kỳ vọng `AP-002` biến mất.

### Lab 3 — AP-003

Before:

- EC2 dùng Instance Profile.
- Workload role có `s3:GetObject` đúng ARN object của bucket `Sensitive=true`.
- Kỳ vọng `AP-003` ở trạng thái `POTENTIAL` vì “workload compromised” là giả định, không phải khai thác thật.

After:

- Xóa quyền tới bucket nhạy cảm hoặc đổi policy sang bucket không nhạy cảm.
- Kỳ vọng `AP-003` biến mất.

### Lab 4 — AP-004 và Detection Gap

Dùng ba snapshot để tách nguyên nhân:

1. `before_detection`: giữ một traversal path, EC2 có `HttpTokens=optional`, chưa có active CloudTrail trail và chưa bật GuardDuty.
2. `after_detection`: giữ nguyên traversal path, bật CloudTrail và GuardDuty; path không đổi nhưng risk/priority giảm.
3. `after_imdsv2`: đặt `HttpTokens=required`; `AP-004` biến mất.

CloudTrail sau hardening:

- Trail đang logging.
- Multi-Region trail.
- Include global service events.
- Ghi cả read và write management events.
- Log file validation bật.
- Không bật data events, CloudTrail Lake, CloudWatch Logs hoặc SNS cho lab tối thiểu.

GuardDuty sau hardening:

- Chỉ bật trong `ap-southeast-1`.
- Detector ở trạng thái enabled.
- Không cần Runtime Monitoring, on-demand malware scan hoặc protection plan ngoài phạm vi.
- Tắt GuardDuty sau khi lưu bằng chứng nếu không tiếp tục dùng.

## 6. Thứ tự an toàn

1. Cấu hình root MFA, billing alerts và scanner profile.
2. Tạo VPC, subnet, route, SG an toàn, EC2, role và các bucket private.
3. Chạy một scan baseline để xác nhận credential/coverage.
4. Dựng từng misconfiguration ngay trước lúc scan; không dựng đồng thời nếu không cần.
5. Lưu `before`, chạy What-if, harden, lưu `after`, tạo observed comparison.
6. Khôi phục ngay S3 account Block Public Access sau Lab 2.
7. Cleanup toàn bộ và chụp/lưu bằng chứng không còn public resource.

## 7. Cleanup bắt buộc

- Terminate EC2; kiểm tra không còn public IPv4 hoặc Elastic IP.
- Xóa rule Security Group world-open.
- Xóa public S3 policy, bật lại account/bucket Block Public Access, xóa object và bucket lab.
- Xóa inline policy, Instance Profile và workload role.
- Stop/delete CloudTrail trail, xóa object log và log bucket nếu không giữ làm bằng chứng.
- Disable GuardDuty trong Region nếu không tiếp tục sử dụng.
- Xóa route table, subnet, Internet Gateway và VPC lab.
- Kiểm tra Billing, Cost Explorer/Free Tier và ghi thời gian cleanup vào report.

Không xóa `M09ScannerReadOnly` cho tới khi chạy scan cleanup cuối cùng. Sau khi xác nhận cleanup xong mới xóa profile/role này nếu không còn dùng.
