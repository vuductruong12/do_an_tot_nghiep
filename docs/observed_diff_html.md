# So sánh hai lần quét đã lưu

Chạy từ thư mục gốc của công cụ. Không cần nhập key, không gọi AWS và không sửa tài nguyên. Hai thư mục đầu vào phải là kết quả quét live có cùng account, Region và tập quy tắc. Thư mục đầu ra phải chưa tồn tại để tránh ghi đè kết quả cũ.

Ví dụ dùng hai lần quét sau khi bật giám sát và sau khi bắt buộc IMDSv2:

```powershell
Set-Location "E:\Đồ án tốt nghiệp\scan_misconfig_cloud-main"
python scripts/compare_saved_runs.py `
  --before "scan_results_20260928_095220_246297_scan-05687495c80641349c34862624d9ca83" `
  --after "scan_results_20260928_110626_200102_scan-82d823a48a584dfbb804fff69516d789" `
  --output "output/observed_diff_review_new"
Start-Process "output/observed_diff_review_new/comparison_report.html"
```

Nếu chạy lần nữa, đổi tên thư mục output. Có thể mở ngay kết quả đã xuất tại `output/observed_diff_html_20261025/comparison_report.html`.

## Cách đọc

- `OBSERVED_BEFORE_AFTER`: so sánh hai bộ dữ liệu đã thu thập, không phải mô phỏng What-if.
- Bảng Attack Path: đường nào vẫn còn, mới xuất hiện, không còn phát hiện hoặc có thông tin thay đổi. Điểm “—” là không có đường ở bên tương ứng, không phải điểm 0.
- Bảng finding: những phát hiện bị loại, mới thêm hoặc thay đổi bằng chứng.
- Bảng cấu hình: giá trị thuộc tính trước–sau của các tài nguyên còn tồn tại. Các tài nguyên mới/mất và dữ liệu đầy đủ nằm trong Diff JSON và phần mở rộng cuối trang.
- Thời gian lấy nguyên từ dữ liệu, hiển thị UTC; cộng 7 giờ để đối chiếu giờ Việt Nam.
- “Thay đổi” là một phần của “Còn lại”; không cộng hai cột này.

Nguồn và SHA-256 của sáu tệp đầu vào mỗi lượt quét được lưu tại `source_manifest.json`. JSON Diff được xuất cùng HTML để kiểm lại. Chỉ số không được điền cứng theo AP hoặc lab cụ thể.

So sánh không chứng minh mọi thay đổi đều do thao tác khắc phục gây ra. Trạng thái thu thập và coverage của từng lần quét được giữ trên HTML; không còn phát hiện chưa đồng nghĩa đã chứng minh tài nguyên an toàn.

Lệnh này là công cụ so sánh offline riêng, chưa phải lựa chọn mới trong menu `main.py`. Các lượt Full scan vẫn giữ phần What-if như trước.
