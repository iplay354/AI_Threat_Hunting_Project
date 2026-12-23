# Framework AI hỗ trợ Threat Hunting

Dự án dùng XGBoost với 25 đặc trưng luồng mạng để ưu tiên điều tra. Dashboard hiển thị điểm mô hình, đóng góp của từng đặc trưng và bằng chứng từ lưu lượng mạng, Suricata và Wazuh.

## Chạy Dashboard trên Windows

Dùng Python 3.12. Trong PowerShell, chạy các lệnh sau từ thư mục dự án.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
.\.venv\Scripts\python.exe main.py serve
```

Mở [Dashboard](http://127.0.0.1:8767). Dashboard khởi tạo kho dữ liệu cục bộ và hiển thị hàng đợi trống cho đến khi có dữ liệu phân tích. Bản công khai gồm mã phòng thủ, mô hình, kết quả đánh giá tổng hợp và kiểm thử. Địa chỉ trong cấu hình mẫu dùng cho tài liệu. Dữ liệu đo tại lab, cấu hình riêng của máy, khóa truy cập và bộ chạy kịch bản mô phỏng được giữ trong bản nội bộ.

## Dữ liệu và huấn luyện

```powershell
.\.venv\Scripts\python.exe main.py download
.\.venv\Scripts\python.exe main.py prepare
.\.venv\Scripts\python.exe main.py train
.\.venv\Scripts\python.exe -m unittest discover -s tests
```

Pipeline dùng CICIDS2017. Mô hình chuẩn để suy luận nằm trong `models/sampled_stratified/`. Lệnh `train` ghi kết quả vào một thư mục mới dưới `experiments/`. Xem kết quả của hai cách chia tập trong `reports/`.

Trong 48 lượt kiểm tra độc lập tại lab, ngưỡng vận hành 0,71 bỏ sót cả 24 lượt mô phỏng. Chính sách ưu tiên điều tra ghi nhận 8 lượt phát hiện, 1 cảnh báo sai, 16 lượt bỏ sót và 23 lượt bình thường được phân loại đúng.
