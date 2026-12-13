# MÔI TRƯỜNG TRIỂN KHAI

## 1. YÊU CẦU HỆ THỐNG

### 1.1. Hệ điều hành
- **Hệ điều hành hỗ trợ**: 
  - Windows 10/11 hoặc Windows Server 2016 trở lên
  - Linux (Ubuntu 18.04+, CentOS 7+, Debian 10+)
  - macOS 10.14+
- **Kiến trúc**: x86_64 (64-bit)

### 1.2. Phần mềm cần thiết
- **Python**: Phiên bản 3.10 trở lên
- **pip**: Package manager cho Python (thường đi kèm với Python)

### 1.3. Kết nối mạng
- Kết nối Internet ổn định để:
  - Tải các thư viện Python từ PyPI
  - Kết nối đến AWS API endpoints
- Không yêu cầu firewall rules đặc biệt (chỉ cần HTTPS outbound)

## 2. THƯ VIỆN VÀ DEPENDENCIES

### 2.1. Thư viện Python chính
- **boto3** (>= 1.26.0): AWS SDK cho Python
  - Dùng để tương tác với các dịch vụ AWS (IAM, S3, EC2, CloudTrail, GuardDuty)
  - Tự động cài đặt các dependencies: botocore, s3transfer, jmespath, python-dateutil
- **networkx** (>= 3.2, < 4.0): dependency runtime dùng để lưu `MultiDiGraph`; đã được khai báo trong `requirements.txt` và kiểm thử ở M05.

### 2.2. Thư viện Python chuẩn (built-in)
Tool sử dụng các thư viện có sẵn trong Python:
- `os`: Quản lý file và thư mục
- `json`: Xử lý dữ liệu JSON
- `datetime`: Xử lý thời gian
- `re`: Xử lý regular expressions
- `importlib`: Load động các module/plugin
- `webbrowser`: Tự động mở trình duyệt

### 2.3. File requirements.txt
```txt
boto3>=1.26.0,<2.0.0
# networkx sẽ được thêm khi M05 bắt đầu triển khai
```

## 3. CÀI ĐẶT

### 3.1. Kiểm tra Python
```bash
python --version
# Hoặc
python3 --version
```
Kết quả mong đợi: Python 3.10.x trở lên

### 3.2. Cài đặt dependencies
```bash
# Cài đặt boto3
pip install boto3

# Hoặc sử dụng requirements.txt (nếu có)
pip install -r requirements.txt
```

### 3.3. Kiểm tra cài đặt
```bash
python -c "import boto3; print(boto3.__version__)"
```

## 4. CẤU HÌNH AWS

### 4.1. AWS Credentials
Tool yêu cầu AWS credentials với quyền đọc các dịch vụ sau:

**Các quyền IAM tối thiểu cần thiết**:
```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "iam:ListUsers",
                "iam:ListGroups",
                "iam:ListRoles",
                "iam:ListInstanceProfiles",
                "iam:ListMFADevices",
                "iam:ListPolicies",
                "iam:ListAttachedUserPolicies",
                "iam:ListAttachedGroupPolicies",
                "iam:ListAttachedRolePolicies",
                "iam:ListUserPolicies",
                "iam:ListGroupPolicies",
                "iam:ListRolePolicies",
                "iam:ListGroupsForUser",
                "iam:GetUserPolicy",
                "iam:GetGroupPolicy",
                "iam:GetRolePolicy",
                "iam:GetPolicy",
                "iam:GetPolicyVersion",
                "s3:ListAllMyBuckets",
                "s3:GetBucketLocation",
                "s3:GetBucketPolicy",
                "s3:GetBucketPolicyStatus",
                "s3:GetBucketAcl",
                "s3:GetBucketOwnershipControls",
                "s3:GetBucketPublicAccessBlock",
                "s3:GetAccountPublicAccessBlock",
                "s3:GetBucketVersioning",
                "s3:GetEncryptionConfiguration",
                "s3:GetBucketTagging",
                "ec2:DescribeInstances",
                "ec2:DescribeNetworkInterfaces",
                "ec2:DescribeSecurityGroups",
                "ec2:DescribeSubnets",
                "ec2:DescribeRouteTables",
                "ec2:DescribeInternetGateways",
                "cloudtrail:ListTrails",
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

### 4.2. Cách cung cấp credentials
Tool hỗ trợ ba chế độ:

- **Default chain**: dùng cấu hình đã có từ AWS CLI, biến môi trường, container credential hoặc IAM Role.
- **AWS profile**: chọn profile đã lưu trong file cấu hình AWS dùng chung.
- **Manual**: nhập Access Key, Secret Access Key và session token tùy chọn. Secret và token không hiển thị trên terminal.

Region mặc định là `ap-southeast-1`. Tool tạo một `boto3.Session` dùng chung cho toàn bộ collector và cấu hình retry chuẩn cho các API đọc.

**Lưu ý bảo mật**:
- Không lưu credentials trong code
- Sử dụng IAM roles nếu chạy trên EC2
- Xoay credentials định kỳ
- Sử dụng least privilege principle

### 4.3. Regions hỗ trợ
Tool có thể quét bất kỳ AWS region nào, bao gồm:
- ap-southeast-1 (Singapore) - mặc định
- us-east-1 (N. Virginia)
- us-west-2 (Oregon)
- eu-west-1 (Ireland)
- Và tất cả các regions khác của AWS

### 4.4. Multi-account dự kiến

Phạm vi bắt buộc của đồ án không yêu cầu nhiều AWS account thật. M05–M06 kiểm thử graph merge và cross-account path bằng fixture có account ID giả lập.

Live multi-account trong tương lai dùng profile hoặc `sts:AssumeRole`:

```text
Scanner principal
   ├── AssumeRole → Account A read-only role
   └── AssumeRole → Account B read-only role
```

- Không lưu Access Key/Secret Key trong scan scope hoặc artifact.
- Mỗi account/Region có coverage và issue riêng.
- Full AWS Organizations discovery, onboarding role và worker phân tán không thuộc bản đồ án bắt buộc.
- Chỉ bật live multi-account khi người dùng có quyền rõ ràng trên các account mục tiêu.

## 5. CẤU TRÚC THƯ MỤC

### 5.1. Cấu trúc project
```
scan_misconfig_cloud-main/
├── main.py                 # Entry point
├── core/                   # Core modules
│   ├── inventory.py       # InventorySnapshot
│   ├── pipeline.py        # Collector → Rule Engine → Capability → Graph
│   ├── graph_pipeline.py  # API graph in-memory và JSON ngoại tuyến
│   ├── graph_builder.py   # Typed graph một account
│   ├── graph_merger.py    # Ghép graph và resolve cross-account
│   ├── path_schema.py     # Path template và AttackPathResult M06
│   ├── path_engine.py     # Constrained BFS, triển khai dần AP-001–AP-005
│   ├── what_if.py         # Dự kiến M07
│   ├── snapshot_diff.py   # Dự kiến M07
│   ├── reporter.py        # Báo cáo HTML/JSON
│   └── config.py          # Xử lý credentials
├── collectors/            # Thu thập AWS read-only
├── rules/                 # Detection rule, không gọi AWS
├── plugins/               # Baseline cũ để hồi quy
├── tests/fixtures/        # Single-account và cross-account fixture
└── scan_results_*/        # Kết quả (tự động tạo)
    ├── resources.json
    ├── relationships.json
    ├── findings.json
    ├── capabilities.json  # từ M05
    ├── graph.json          # từ M05
    ├── graph_summary.json  # từ M05
    ├── attack_paths.json   # từ M06
    ├── comparison.json     # từ M07
    └── scan_report.html
```

### 5.2. Quyền truy cập file
- Tool cần quyền đọc source, rules và fixture được chọn
- Tool cần quyền ghi để tạo thư mục `scan_results_*/`
- Không cần quyền đặc biệt khác

## 6. CHẠY TOOL

### 6.1. Khởi chạy
```bash
python main.py
```

### 6.2. Quy trình sử dụng
1. Chọn nguồn credential và Region
2. Tool thu thập inventory một lần
3. Chọn nhóm rule hoặc full scan
4. Xem kết quả trên console
5. Báo cáo HTML tự động mở trong trình duyệt
6. Kết quả được lưu trong folder riêng, gồm inventory, findings, coverage, issues và báo cáo HTML

Mỗi lượt đánh giá từ M05.5 còn lưu `capabilities.json`, `graph.json` và `graph_summary.json`. Có thể dựng lại ba artifact này mà không gọi AWS:

```bash
python scripts/build_graph_offline.py <thu-muc-scan-cu> <thu-muc-output>
```

M05–M07 chạy được hoàn toàn bằng fixture, không yêu cầu credential AWS:

```text
fixtures → GraphBuilder/GraphMerger → PathEngine → What-if/Diff
```

### 6.3. Trình duyệt
- Tool tự động mở báo cáo HTML trong trình duyệt mặc định
- Hỗ trợ: Chrome, Firefox, Edge, Safari
- Không yêu cầu extension đặc biệt

## 7. YÊU CẦU BỔ SUNG

### 7.1. Dung lượng ổ cứng
- Tối thiểu: 50 MB (cho code và dependencies)
- Khuyến nghị: 100 MB+ (cho kết quả quét)

### 7.2. Bộ nhớ RAM
- Tối thiểu: 256 MB
- Khuyến nghị: 512 MB+

### 7.3. CPU
- Không yêu cầu đặc biệt cho phạm vi đồ án.
- Runtime hiện tại chạy tuần tự. Kiến trúc tương lai có thể chia job theo `account × Region × service` với concurrency limit, retry và checkpoint.

## 8. TÍNH TƯƠNG THÍCH

### 8.1. Python versions
- **Python 3.10+**: Phiên bản mục tiêu của dự án
- **Python 3.7, 3.8, 3.9**: Không còn nằm trong phạm vi hỗ trợ của phiên bản dự án hiện tại
- **Python 2.x**: Không hỗ trợ

### 8.2. AWS SDK
- **boto3 1.26.0+**: Hỗ trợ đầy đủ
- Tương thích với tất cả các dịch vụ AWS được quét

## 9. TROUBLESHOOTING

### 9.1. Lỗi thường gặp

**Lỗi: ModuleNotFoundError: No module named 'boto3'**
- Giải pháp: `pip install boto3`

**Lỗi: Unable to locate credentials**
- Giải pháp: Kiểm tra lại AWS credentials đã nhập đúng chưa

**Lỗi: AccessDenied**
- Giải pháp: Kiểm tra IAM permissions, đảm bảo có đủ quyền đọc các dịch vụ

**Lỗi: Region not found**
- Giải pháp: Kiểm tra tên region đã nhập đúng chưa

### 9.2. Log và debugging
- Tool hiển thị thông tin trên console
- Không có file log riêng (có thể thêm nếu cần)

## 10. BẢO MẬT

### 10.1. Xử lý credentials
- Credential được Boto3 lấy từ nguồn đã chọn, không lưu vào kết quả quét
- Secret nhập thủ công được che bằng `getpass`
- Credentials chỉ tồn tại trong memory khi tool chạy
- Không gửi credentials ra ngoài

### 10.2. Kết quả quét
- Kết quả được lưu local, không gửi đi đâu
- Người dùng tự quản lý bảo mật file kết quả

### 10.3. Kết nối mạng
- Chỉ kết nối đến AWS API endpoints
- Sử dụng HTTPS (TLS 1.2+)
- Không mở port nào trên máy local

## 11. TÓM TẮT

**Môi trường triển khai tối thiểu**:
- Hệ điều hành: Windows/Linux/macOS
- Python: 3.10+
- Thư viện: boto3
- AWS credentials: Có quyền đọc các dịch vụ
- Kết nối: Internet để truy cập AWS API

**Không yêu cầu**:
- Database
- Web server
- Docker/Container
- AWS Organizations hoặc account AWS thứ hai cho fixture cross-account
- Cấu hình phức tạp

Tool được thiết kế để chạy độc lập, không cần cấu hình phức tạp, phù hợp cho cả môi trường development và production.
