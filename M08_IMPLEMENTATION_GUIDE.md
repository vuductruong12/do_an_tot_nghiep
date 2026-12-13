# M08 Implementation Guide — JSON/HTML Reporter

## Trạng thái

M08 hoàn thành ở phiên bản `0.8.0-m08`. Reporter chạy sau pipeline phân tích, không gọi AWS và không thay đổi graph, finding hoặc remediation.

## Luồng dữ liệu

```text
AnalysisRunResult + optional Comparison
        ↓
build_report_summary()
        ↓
summary.json (machine-readable)
        ↓
save_html()
        ↓
scan_report.html (11 phần, HTML tĩnh)
```

`main.export_run()` ghi toàn bộ JSON nguồn trước, tạo summary, rồi render HTML từ cùng dữ liệu. Có thể truyền `output_dir` để tái tạo bundle tại vị trí kiểm thử hoặc nghiệm thu cố định.

## Hợp đồng báo cáo

HTML gồm Executive Summary, Scope/Coverage, Findings, Attack Paths và explanation, Graph, Risk, Remediation, Before/After, What-if, Cross-account và Raw Findings. Mọi field động đi qua HTML escaping. Severity chỉ ánh xạ vào class theo allow-list cố định. Báo cáo không chứa JavaScript.

Scan `PARTIAL`/`FAILED` phải có cảnh báo nổi bật. Zero finding chỉ ghi “không phát hiện trong phạm vi đã đánh giá”. What-if luôn ghi `SIMULATED` và nói rõ AWS chưa thay đổi. Comparison observed dùng nhãn `OBSERVED_BEFORE_AFTER`. Cross-account path hiển thị các account ID và boundary.

## Tái tạo artifact M08

```powershell
python scripts/export_m08_reporter_artifacts.py --output-dir output/m08
```

Lệnh tạo `complete_report`, `partial_report`, `zero_finding_report`, `observed_comparison`, `cross_account_report` và `ARTIFACT_SUMMARY.json` từ fixture offline. Không cần credential hoặc AWS account.

## Kiểm thử

```powershell
python -m unittest tests.test_m08_reporter -v
python -m unittest discover -s tests -q
```

Bộ M08 kiểm tra count, grouping, JSON serialization, 11 section, path evidence, remediation cut point, nhãn simulation/observed, warning incomplete, zero finding wording, XSS escaping, HTML không JavaScript, cross-account boundary và ba bundle bắt buộc.

## Giới hạn và bước tiếp theo

HTML là báo cáo tĩnh, chưa có graph UI tương tác. Browser skill của môi trường phát triển chặn URL `file://`; cấu trúc HTML vẫn được kiểm tra bằng parser và assertion tự động. M09 mới dùng một AWS account thật để thu before/after và đối chiếu với dự đoán What-if; multi-account live không bắt buộc.
