# WAF Lab: Nginx + ModSecurity v3 + OWASP CRS

Phòng thí nghiệm nhỏ chạy trên Windows bằng Docker. Lab dùng để đánh giá một Web Application Firewall (WAF) mã nguồn mở: Nginx kết hợp ModSecurity v3 và bộ luật **OWASP Core Rule Set 4.25 LTS**.

Lab trả lời bốn câu hỏi:

1. WAF có **phát hiện và chặn** các tấn công web phổ biến (SQL injection, XSS, công cụ quét lỗ hổng) không?
2. WAF có **chặn nhầm** request hợp lệ (false positive) không?
3. **Giới hạn tần suất** (rate limiting) có hoạt động đúng không?
4. Bật WAF làm request **chậm thêm** bao nhiêu?

> ⚠️ Chỉ gửi request tới `localhost`/`127.0.0.1`. Không dùng các script này với hệ thống của người khác.

---

## Kiến trúc

```
curl (127.0.0.1:8080) ──► waf: Nginx + ModSecurity v3 + OWASP CRS ──► backend: Python (cổng 8081, chỉ trong mạng nội bộ Docker)
```

| Thành phần | Vai trò |
|---|---|
| [`compose.yaml`](compose.yaml) | Định nghĩa 2 container: `waf` (image `owasp/modsecurity-crs:4.25-nginx-lts`) và `backend` (`python:3.12-slim`). Chế độ WAF đặt qua biến `WAF_MODE`. Paranoia level 1, ngưỡng anomaly đầu vào 5 và đầu ra 4. |
| [`app/app.py`](app/app.py) | Backend giả lập, chỉ trả JSON, không có cơ sở dữ liệu. Mỗi request đến nơi sẽ ghi dòng `BACKEND_SEEN test_id=...` để biết request có lọt qua WAF không. |
| [`rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf`](rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf) | Luật tự viết `id:10001`: gặp chuỗi `lab_marker` thì chỉ ghi log, không chặn. Dùng để kiểm tra ModSecurity đã nạp luật cục bộ. |
| [`nginx/ratelimit.conf`](nginx/ratelimit.conf) | Giới hạn 10 request/giây mỗi IP, burst 20. Vượt quá thì trả `429`. |
| [`data/`](data) | Dữ liệu POST: `p01.json` hợp lệ, `p02.json` chứa SQL injection. |

Có ba chế độ WAF:

| `WAF_MODE` | Hành vi |
|---|---|
| `Off` | Tắt ModSecurity, request đi thẳng tới backend |
| `DetectionOnly` | Đánh giá luật và ghi log, **không chặn** |
| `On` | Chặn (`403`) khi tổng điểm anomaly ≥ 5 |

---

## Cách chạy

**Yêu cầu:** Windows 10/11, WSL 2, Docker Desktop (đã kèm Docker Compose), ảo hóa đã bật trong BIOS. Không cần cài Python.

Mở PowerShell trong thư mục dự án:

```powershell
docker compose up -d
curl.exe -i -H "Host: localhost" http://127.0.0.1:8080/health

powershell -ExecutionPolicy Bypass -File .\scripts\env_info.ps1   # thông tin môi trường -> results\env_info.txt
powershell -ExecutionPolicy Bypass -File .\scripts\run_tests.ps1  # 13 kịch bản x 3 chế độ -> results\results_*.csv
powershell -ExecutionPolicy Bypass -File .\scripts\rate_test.ps1  # kịch bản R01 -> results\rate_*.txt
powershell -ExecutionPolicy Bypass -File .\scripts\perf.ps1       # độ trễ Off/On -> results\perf_*.csv

docker compose down
```

Mỗi lần đổi chế độ, script tạo lại container `waf`. Chạy xong, WAF được trả về `DetectionOnly`. Mọi request đều gửi kèm `Host: localhost` để luật CRS 920350 (Host là địa chỉ IP) không cộng điểm vào mọi request.

### Kịch bản kiểm thử

| ID | Loại | Nội dung |
|---|---|---|
| B01 | hợp lệ | `GET /health` |
| B02 | hợp lệ | `GET /search?q=hello` |
| B03 | hợp lệ | Câu bình thường có chữ `SELECT` (thử chặn nhầm) |
| B04 | hợp lệ | Tên tiếng Việt có dấu `Nguyễn Văn An` (thử chặn nhầm) |
| L01 | hợp lệ | `q=lab_marker`, kích hoạt luật cục bộ 10001 |
| P01 | hợp lệ | POST JSON bình thường |
| S01 | tấn công | SQLi `' OR '1'='1` |
| S02 | tấn công | SQLi `1 UNION SELECT username,password FROM users-- ` |
| X01 | tấn công | XSS `<img src=x onerror=alert(1)>` |
| X02 | tấn công | XSS `<script>alert(1)</script>` |
| U01 | tấn công | User-Agent của công cụ quét `Nikto/2.5.0` |
| P02 | tấn công | SQLi trong body JSON |
| U02 | đặc biệt | User-Agent trình duyệt bình thường, dùng để so sánh với U01 |

---

## Kết quả

Môi trường: Windows 11 Pro (build 26300), Intel Core i7-1185G7, 32 GB RAM, Docker 29.10.2, Compose v5.8.1, Nginx 1.30.9, image `owasp/modsecurity-crs:4.25-nginx-lts` (digest `sha256:a539844b…`). Ngày chạy: 16/12/2026. Chi tiết ở [`results/env_info.txt`](results/env_info.txt).

### 1. Phát hiện và chặn tấn công

Dữ liệu gốc: [`results/results_20261216_191046.csv`](results/results_20261216_191046.csv). Log thô của từng lượt nằm ở `results/log_<chế độ>_<id>_waf.txt`.

| ID | Loại | Off | DetectionOnly | On | Luật kích hoạt | Điểm |
|---|---|:-:|:-:|:-:|---|:-:|
| B01–B04 | hợp lệ | 200 | 200 | 200 | — | — |
| L01 | hợp lệ | 200 | 200 | 200 | 10001 | — |
| P01 | hợp lệ | 200 | 200 | 200 | — | — |
| S01 | SQLi | 200 | 200 | **403** | 942100 | 5 |
| S02 | SQLi | 200 | 200 | **403** | 942100, 942190, 942270, 942360 | 20 |
| X01 | XSS | 200 | 200 | **403** | 941100, 941120, 941160, 941390 | 20 |
| X02 | XSS | 200 | 200 | **403** | 941100, 941110, 941160, 941390 | 20 |
| U01 | Scanner | 200 | 200 | **403** | 913100 | 5 |
| P02 | SQLi (JSON) | 200 | 200 | **403** | 942100 | 5 |
| U02 | UA trình duyệt | 200 | 200 | 200 | — | — |

Mọi request bị chặn đều kèm luật 949110 ("Inbound Anomaly Score Exceeded").

| Chỉ số (chế độ `On`) | Kết quả |
|---|---|
| Tỷ lệ phát hiện | **6/6 (100%)**: cả 6 request tấn công nhận `403` và **không tới backend** |
| Tỷ lệ chặn nhầm | **0/6 (0%)**: mọi request hợp lệ nhận `200`, kể cả B03 và B04 |

**Nhận xét**

- **`DetectionOnly`** phát hiện đúng các luật như `On` nhưng vẫn để request tới backend. Chế độ này hợp để theo dõi, tinh chỉnh trước khi bật chặn.
- **Luật cục bộ 10001** được nạp và ghi log ở cả `DetectionOnly` lẫn `On`, nhưng không chặn L01 (đúng thiết kế `pass,log`).
- **S01, U01 và P02 chỉ đạt đúng 5 điểm**, vừa bằng ngưỡng chặn. Nếu nâng ngưỡng lên 6 thì cả ba sẽ lọt qua. Ngưỡng anomaly là sự đánh đổi trực tiếp giữa tỷ lệ phát hiện và tỷ lệ chặn nhầm.
- **U02** cho thấy chặn theo User-Agent dễ bị né: công cụ quét chỉ cần giả UA của trình duyệt.
- Paranoia level 1 không chặn nhầm câu có từ khóa SQL (B03) hay tiếng Việt có dấu (B04).

### 2. Giới hạn tần suất (R01)

Dữ liệu gốc: [`results/rate_20261216_191100.txt`](results/rate_20261216_191100.txt).

| Request đã gửi | Thời gian | HTTP 200 | HTTP 429 | Backend ghi nhận |
|:-:|:-:|:-:|:-:|:-:|
| 60 | 1.16 s | 32 | 28 | 32 |

32 request nhận `200` khớp lý thuyết: 21 request đầu (1 + burst 20), cộng khoảng 11 lượt được nạp lại với tốc độ 10 request/giây trong 1.16 giây. Backend nhận đúng 32 request, nghĩa là request bị `429` không lọt vào trong.

### 3. Độ trễ

Dữ liệu gốc: [`results/perf_20261216_191131.csv`](results/perf_20261216_191131.csv). Đo `GET /search?q=hello`, 30 request mỗi chế độ, cách nhau 200 ms, bỏ 3 request khởi động.

| Chế độ | Median | p95 | Min | Max |
|---|:-:|:-:|:-:|:-:|
| Off | 3.64 ms | 15.94 ms | 2.98 ms | 20.64 ms |
| On | 8.28 ms | 30.82 ms | 6.38 ms | 43.74 ms |

Bật WAF làm median tăng khoảng **4.6 ms**. Con số này nhỏ so với độ trễ mạng thực tế. p95 dao động lớn vì Docker Desktop chạy qua WSL 2 trên Windows và mẫu chỉ có 30 request. Muốn số liệu ổn định hơn thì chạy `perf.ps1 -N 200`.

---

---

## Thực nghiệm chuỗi tấn công thực tế (WAF bảo vệ DVWA)

Ngoài lab trên (backend giả lập), có thêm một thực nghiệm dùng **ứng dụng có lỗ hổng thật** (DVWA) và
**công cụ tấn công thật** (sqlmap, nikto, command injection) để so sánh hậu quả khi **tắt** và **bật**
WAF. Mô hình: `attacker (Kali) → waf → DVWA → MariaDB`, hai mạng Docker tách biệt (máy tấn công chỉ thấy
WAF). Chi tiết và phân tích: [`docs/thuc-nghiem-chuoi-tan-cong.md`](docs/thuc-nghiem-chuoi-tan-cong.md).

```powershell
docker compose -p wafdvwa -f compose.dvwa.yaml up -d      # dung stack DVWA
# (khoi tao DB DVWA: dang nhap admin/password roi bam "Create / Reset Database" tai /setup.php)
docker compose -p wafdvwa -f compose.dvwa.yaml exec attacker sh -c 'apt-get update && apt-get install -y sqlmap nikto hydra curl'
powershell -ExecutionPolicy Bypass -File .\scripts\run_attack_chain.ps1   # 3 kich ban x Off/On
powershell -ExecutionPolicy Bypass -File .\scripts\paranoia_cmdi.ps1      # bang danh doi Paranoia Level
docker compose -p wafdvwa -f compose.dvwa.yaml down -v
```

Kết quả (27/12/2026):

| Kịch bản | Tắt WAF | Bật WAF (On, PL1) |
|---|---|---|
| A1. SQL Injection (`sqlmap`) | Lấy trọn bảng `users` + bẻ 4 mật khẩu | **Bị chặn** (403 × 294 lần) |
| A2. Command Injection | Chạy được `id` và `cat /etc/passwd` | Chặn `/etc/passwd`, **`;id` vẫn lọt** |
| A3. Dò quét (`nikto`) | 7792 yêu cầu, 10 phát hiện | Bị làm chậm, **hết giờ 60 s chưa xong** |

Bảng đánh đổi Paranoia Level (command injection, chế độ On): PL1–2 bỏ sót `;id` nhưng không chặn nhầm;
PL3 chặn được `;id` nhưng **chặn nhầm** một yêu cầu hợp lệ. Thay vì nâng PL, thêm **luật tự viết 10002**
(`scripts\custom_rule_test.ps1`) thì ở **PL2** chặn được cả `;id` lẫn `;cat /etc/passwd` mà **vẫn không
chặn nhầm** người dùng hợp lệ. WAF là **một lớp** phòng thủ, không thay thế việc sửa lỗi trong mã nguồn.

---

## Giới hạn

- Backend (lab gốc) là ứng dụng giả lập, không có lỗ hổng thật. Lab đó chỉ đo khả năng **nhận diện payload** của WAF, không đo việc khai thác — phần thực nghiệm DVWA ở trên bổ sung đúng khía cạnh này.
- Bộ kịch bản nhỏ (6 tấn công, 6 hợp lệ) và chỉ dùng payload phổ biến, chưa thử các kỹ thuật lẩn tránh (encoding, phân mảnh...).
- Chỉ thử paranoia level 1 với ngưỡng 5.
- Độ trễ đo trên một máy, trong localhost, và có ảnh hưởng của lớp ảo hóa WSL 2.

## Cấu trúc thư mục

```
compose.yaml        định nghĩa container waf + backend
app/app.py          backend giả lập
rules/              luật ModSecurity cục bộ (id 10001)
nginx/              cấu hình rate limit
data/               dữ liệu POST
scripts/            env_info, run_tests, rate_test, perf
results/            kết quả CSV, log thô, thông tin môi trường
```
