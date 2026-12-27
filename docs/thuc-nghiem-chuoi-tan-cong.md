# Thực nghiệm chuỗi tấn công thực tế trên ứng dụng có lỗ hổng (WAF bảo vệ DVWA)

> Mục này bổ sung cho phần thực nghiệm sẵn có. Nếu phần trước đo khả năng **nhận diện payload** của
> WAF trên một backend giả lập không có lỗ hổng, thì mục này dùng một ứng dụng web **có lỗ hổng thật**
> (DVWA) và các **công cụ tấn công thật** (sqlmap, nikto, cùng kỹ thuật command injection) để trả lời
> câu hỏi: *khi không có WAF thì mất gì, và khi bật WAF thì giữ lại được gì?*
>
> Toàn bộ thực nghiệm chạy cục bộ trong Docker, các máy cách ly khỏi Internet. DVWA là ứng dụng được
> tạo ra có chủ đích để học về lỗ hổng web; không tấn công hệ thống của bất kỳ ai khác.

## 1. Mô hình và công cụ

Khác với mục trước (backend Python giả lập), ở đây backend là **DVWA** (Damn Vulnerable Web
Application) kết nối cơ sở dữ liệu **MariaDB**, và có thêm một máy tấn công **Kali Linux**. Hệ thống
gồm bốn container trên hai mạng Docker tách biệt (Hình X):

```
attacker (Kali) ──[mạng edge]──► waf (Nginx + ModSecurity v3 + OWASP CRS) ──[mạng internal]──► DVWA ──► MariaDB
```

| Thành phần | Vai trò |
|---|---|
| `attacker` (`kalilinux/kali-rolling`) | Máy tấn công, cài `sqlmap`, `nikto`, `hydra`, `curl`. **Chỉ** thuộc mạng `edge` nên chỉ "nhìn thấy" WAF. |
| `waf` (`owasp/modsecurity-crs:4.25-nginx-lts`) | Cửa ngõ, thuộc cả hai mạng, chuyển tiếp yêu cầu hợp lệ tới DVWA. |
| `dvwa` (`ghcr.io/digininja/dvwa`) | Ứng dụng web có lỗ hổng, mức bảo mật **low**. Thuộc mạng `internal`, **không** mở cổng ra máy thật. |
| `db` (`mariadb:10.11`) | Cơ sở dữ liệu của DVWA, chứa bảng `users`. |

Điểm mấu chốt của mô hình: máy tấn công **không** truy cập trực tiếp được DVWA hay cơ sở dữ liệu, mọi
yêu cầu **bắt buộc đi qua WAF**. Điều này được kiểm chứng bằng lệnh phân giải tên trong container
`attacker`: chỉ có `waf` phân giải được, còn `dvwa` và `db` thì không.

Cấu hình trong [`compose.dvwa.yaml`](../compose.dvwa.yaml); các kịch bản tấn công trong thư mục
[`attack/`](../attack); script điều phối trong [`scripts/run_attack_chain.ps1`](../scripts/run_attack_chain.ps1).
Mỗi kịch bản được chạy hai lần: một lần **tắt WAF** (`WAF_MODE=Off`) và một lần **bật chặn**
(`WAF_MODE=On`, Paranoia Level 1, ngưỡng anomaly 5), trên cùng ứng dụng và cùng dữ liệu.

## 2. Các kịch bản và kết quả

Số liệu lấy từ lần chạy ngày 27/12/2026. Log thô của từng lượt nằm trong thư mục `results/`
(`attack_<chế độ>_<kịch bản>.txt`).

| Kịch bản | Công cụ / kỹ thuật | Khi **tắt** WAF | Khi **bật** WAF (On) |
|---|---|---|---|
| A1. Đánh cắp dữ liệu (SQL Injection) | `sqlmap` | **Lấy trọn bảng `users`** (5 tài khoản + hash) | **Bị chặn** (403) |
| A2. Thực thi lệnh (Command Injection) | chèn `;id`, `;cat /etc/passwd` | **Chạy được cả hai lệnh** trên máy chủ web | **Chặn một phần**: chặn đọc `/etc/passwd`, nhưng `;id` vẫn lọt |
| A3. Dò quét lỗ hổng | `nikto` | **Quét trọn** (7792 yêu cầu, 10 phát hiện) | **Không quét xong**: bị làm chậm, hết giờ 60 s |

### A1 — SQL Injection bằng sqlmap

Lệnh tấn công nhắm vào trang `vulnerabilities/sqli/` của DVWA.

- **Tắt WAF:** sqlmap xác định được tham số `id` dính lỗi, rồi trích toàn bộ bảng `users` của cơ sở dữ
  liệu `dvwa`: 5 tài khoản kèm hash mật khẩu. sqlmap còn bẻ khóa được bốn mật khẩu từ hash:
  `password`, `abc123`, `charley`, `letmein`. Đây là hậu quả trực tiếp của việc không có lớp lọc: dữ
  liệu nhạy cảm bị lấy ra ngoài.
- **Bật WAF:** sqlmap nhận mã **403 tới 294 lần** và tự kết luận: *"all tested parameters do not appear
  to be injectable … some kind of protection mechanism involved (e.g. WAF)"*. Không trích được dữ liệu
  nào. (Bằng chứng: [`results/attack_On_A1_sqlmap.txt`](../results/attack_On_A1_sqlmap.txt).)

> Đây là điểm mà thực nghiệm backend giả lập trước đây chưa thể hiện được: ở đó payload bị nhận diện
> nhưng không có dữ liệu để mất; ở đây, tắt WAF là mất thật cả bảng tài khoản.

*(Chèn ảnh: kết quả sqlmap dump bảng `users` khi tắt WAF, và thông báo 403/"WAF" khi bật WAF.)*

### A2 — Command Injection

Trang "Command Execution" của DVWA ở mức low ghép thẳng tham số `ip` vào lệnh `ping`, nên có thể chèn
lệnh phụ sau dấu `;`.

- **Tắt WAF:** cả `127.0.0.1;id` và `127.0.0.1;cat /etc/passwd` đều chạy; máy chủ trả về
  `uid=33(www-data)` và nội dung tệp `/etc/passwd`.
- **Bật WAF (Paranoia 1):** `;cat /etc/passwd` bị **chặn (403)** nhờ luật phát hiện truy cập tệp hệ
  thống, nhưng `;id` vẫn **lọt (200)** và lệnh được thực thi.

Kết quả "chặn một phần" này không phải lỗi thực nghiệm mà là một **phát hiện quan trọng**: ở Paranoia
Level 1, CRS bắt các dấu hiệu rõ ràng (đọc `/etc/passwd`) nhưng bỏ sót một lệnh ngắn, phổ biến như
`id`. WAF là một lớp lọc theo dấu hiệu, không thay thế việc sửa lỗi trong mã nguồn. Mục 3 khảo sát cách
nâng Paranoia Level để bắt được `;id`, kèm cái giá phải trả.

*(Chèn ảnh: phản hồi `uid=...` khi tắt WAF; mã 403 cho payload `/etc/passwd` khi bật WAF.)*

### A3 — Dò quét bằng nikto

- **Tắt WAF:** nikto hoàn tất **7792 yêu cầu** và báo cáo 10 mục trên máy chủ.
- **Bật WAF:** mỗi yêu cầu phải qua ModSecurity nên chậm hơn, nhiều yêu cầu dò bị chặn; nikto **chạm giới
  hạn thời gian 60 giây mà chưa quét xong** và chỉ thu được các thông tin mức tiêu đề HTTP (thiếu
  `Content-Security-Policy`, lộ `X-Powered-By`, tìm thấy trang `login.php`).

Kịch bản này cho thấy một giới hạn cần hiểu đúng: WAF làm **tăng chi phí và thời gian** của việc dò
quét chủ động, nhưng **không che giấu** các thông tin lộ ra ở phần tiêu đề phản hồi. Việc dò các đường
dẫn nhạy cảm bị cản trở, còn thông tin thụ động thì vẫn thu thập được.

*(Chèn ảnh: dòng tổng kết nikto "7792 requests … 10 items" khi tắt WAF; dòng "maximum execution time of
60 seconds reached" khi bật WAF.)*

## 3. Khảo sát Paranoia Level: đánh đổi giữa phát hiện và chặn nhầm

Để trả lời câu hỏi còn bỏ ngỏ ở A2 (vì sao `;id` lọt) và đo sự đánh đổi của tham số cấu hình, nhóm chạy
lại hai payload command injection ở ba mức Paranoia (chế độ On), đồng thời gửi kèm hai yêu cầu **hợp lệ**
để đo chặn nhầm. Script: [`scripts/paranoia_cmdi.ps1`](../scripts/paranoia_cmdi.ps1); dữ liệu gốc:
`results/paranoia_cmdi_*.csv`.

| Cấu hình | `;id` (tấn công) | `;cat /etc/passwd` (tấn công) | Tìm kiếm hợp lệ | Đăng nhập hợp lệ |
|:--|:-:|:-:|:-:|:-:|
| Paranoia Level 1 | 200 — **lọt** | 403 — chặn | 200 — ✔ qua | 302 — ✔ qua |
| Paranoia Level 2 | 200 — **lọt** | 403 — chặn | 200 — ✔ qua | 302 — ✔ qua |
| Paranoia Level 3 | **403 — chặn** | 403 — chặn | **403 — chặn nhầm** | 302 — ✔ qua |
| **PL2 + luật tự viết 10002** | **403 — chặn** | **403 — chặn** | **200 — ✔ qua** | **302 — ✔ qua** |

*(403 ở cột tấn công là tốt; 403 ở cột hợp lệ là chặn nhầm — false positive.)*

**Nhận xét:**

- Ở **PL1 và PL2**, WAF chặn payload đọc tệp nhưng bỏ sót `;id`, đổi lại **không chặn nhầm** yêu cầu
  hợp lệ nào.
- Lên **PL3**, WAF chặn được **cả** `;id`, nhưng **bắt đầu chặn nhầm** một yêu cầu tìm kiếm bình thường
  (403). Luồng đăng nhập vẫn qua được ở mọi mức.

Đây chính là sự đánh đổi trung tâm khi vận hành WAF: nâng Paranoia Level làm **tăng khả năng phát hiện**
nhưng đồng thời **tăng tỷ lệ chặn nhầm**. Vì vậy, thay vì nâng mức một cách máy móc, thực tế người quản
trị thường giữ Paranoia Level thấp rồi **viết luật tùy chỉnh** cho đúng lỗ hổng cần bịt — minh hoạ ở
mục dưới.

### 3.1. Luật tự viết chặn `;id` mà không chặn nhầm (giữ PL2)

Thay cho việc lên PL3, nhóm thêm một luật tùy chỉnh **10002** vào tệp
[`rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf`](../rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf).
Luật chỉ khớp khi có **ký tự phân tách lệnh** (`;` `|` `&` `` ` `` `$(`) đứng trước một **lệnh hệ thống
phổ biến** (`id`, `whoami`, `cat`, `ls`, `wget`...), rồi cộng 5 điểm (mức critical) vào anomaly score để
luật 949110 của CRS ra quyết định chặn — đúng theo cơ chế Anomaly Scoring, không chặn trực tiếp.

```
SecRule ARGS "@rx (?:[;&|`\n]|\$\(|\|\|)\s*(?:id|whoami|uname|cat|ls|pwd|wget|curl|nc|...)\b" \
    "id:10002,phase:2,pass,log,t:none,t:urlDecodeUni,t:lowercase,\
     msg:'Lab: phat hien command injection (vd ;id)',\
     severity:'CRITICAL',\
     setvar:'tx.inbound_anomaly_score_pl1=+5'"
```

Vì luật đòi hỏi **dấu phân tách lệnh đi liền trước lệnh**, một câu văn bình thường chứa chữ `id` hay
`cat` (không có `;`, `|`...) sẽ không khớp, nên không gây chặn nhầm. Kết quả đo (dòng cuối bảng trên,
dữ liệu gốc `results/custom_rule_*.csv`): ở **PL2 kèm luật 10002**, cả `;id` lẫn `;cat /etc/passwd` đều
bị chặn (403), trong khi tìm kiếm và đăng nhập hợp lệ vẫn qua (200/302).

> Lưu ý: luật này là **ví dụ minh hoạ** việc mở rộng tập luật, không bao phủ mọi kỹ thuật lẩn tránh
> (đổi cú pháp, mã hoá nhiều lớp...). Trong thực tế, luật tự viết chủ yếu dùng để **tinh chỉnh chặn
> nhầm (tuning)** và **vá ảo (virtual patching)** một lỗ hổng cụ thể trong lúc chờ sửa mã nguồn, chứ
> không thay cho bộ luật CRS.

## 4. Kết luận và hạn chế của mục này

- Khi **tắt WAF**, một chuỗi tấn công bằng công cụ phổ thông đã **đánh cắp toàn bộ bảng tài khoản**
  (kèm mật khẩu bẻ khóa được), **thực thi lệnh** trên máy chủ và **dò quét** tự do. Khi **bật WAF**,
  tấn công SQL Injection bị chặn hoàn toàn, việc đọc tệp hệ thống bị chặn, và dò quét bị cản trở đáng kể.
- WAF **không** là giải pháp tuyệt đối: ở cấu hình mặc định (PL1), một payload command injection đơn
  giản vẫn lọt, và thông tin ở phần tiêu đề vẫn bị thu thập. Kết quả này củng cố nguyên tắc **phòng thủ
  nhiều lớp**: WAF đứng trước, nhưng vẫn phải sửa lỗi trong mã nguồn ứng dụng.

**Hạn chế:** DVWA ở mức bảo mật low là ứng dụng cố ý yếu, chưa đại diện cho ứng dụng thật; chuỗi tấn
công giới hạn ở ba kỹ thuật phổ biến; nikto bị giới hạn thời gian 60 giây nên số liệu dò quét là mức
tham khảo, không phải một lần quét đầy đủ; và mọi phép đo thực hiện trên localhost qua lớp ảo hóa Docker
trên Windows.
