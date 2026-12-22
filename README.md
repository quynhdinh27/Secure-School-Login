# Secure-School-Login — Flask Web Authentication với OpenLDAP & TLS

Ứng dụng web đăng nhập và phân quyền xây dựng bằng **Flask**, xác thực người dùng trực tiếp với máy chủ **OpenLDAP** thông qua thư viện **`ldap3`**, hỗ trợ phân quyền **RBAC (Admin / User)** và bảo mật đường truyền bằng **TLS (`STARTTLS` / `LDAPS`)** kèm kiểm chứng chứng chỉ CA tự ký bằng **OpenSSL**.

```text
+-------------------+       HTTP / HTTPS       +-------------------------+      LDAP (389) / STARTTLS (389) / LDAPS (636)      +---------------------------+
|    Trình duyệt    | <----------------------> |   Flask Web App (ldap3) | <--------------------------------------------------> |   OpenLDAP (Docker + TLS) |
| (Login/Dashboard) |   Session Cookie (Lax)   |   http://127.0.0.1:5000 |    2-Step Bind + Xác thực CA (ldap.crt / ca.crt)     |   dc=demo,dc=local        |
+-------------------+                          +-------------------------+                                                      +---------------------------+
```

---

## 1. Tính năng chính

- **Xác thực LDAP theo mô hình 2-step bind:**
  1. *Bước 1 (Search):* Bind bằng `LDAP_BIND_DN` (hoặc anonymous nếu server cho phép) để tìm chính xác `Distinguished Name (DN)` của người dùng trong `ou=users,dc=demo,dc=local`.
  2. *Bước 2 (Re-bind):* Dùng chính DN vừa tìm được cùng mật khẩu người dùng nhập để bind lại vào OpenLDAP nhằm xác thực, sau đó kiểm tra nhóm để suy ra vai trò (`admin` / `user`).
- **Phân quyền RBAC:** Tách biệt rõ giao diện quản trị (`/admin`), giao diện người dùng (`/user`) và trang chặn truy cập trái phép (`403 Forbidden`).
- **Hỗ trợ 3 chế độ kết nối LDAP TLS (`NONE`, `STARTTLS`, `LDAPS`):** Dễ dàng chuyển đổi qua `.env` và hiển thị trực tiếp badge trạng thái (`TLS: NONE` / `TLS: STARTTLS` / `TLS: LDAPS`) trên thanh điều hướng để tiện đối chiếu khi chụp ảnh demo Wireshark.
- **Chế độ `AUTH_MODE=mock`:** Cho phép chạy thử giao diện và kiểm tra phân quyền mà không cần bật OpenLDAP server.
- **Các biện pháp bảo mật đã áp dụng trong mã nguồn:**
  - Chặn `username` hoặc `password` rỗng ngay từ đầu để tránh *unauthenticated bind*.
  - Escape ký tự đặc biệt bằng `ldap3.utils.conv.escape_filter_chars` trước khi ghép filter để chống **LDAP Injection**.
  - Trả về thông báo lỗi chung (`"Sai tài khoản hoặc mật khẩu."`) trên giao diện để chống dò tài khoản (*user enumeration*), chỉ ghi chi tiết lỗi ra console server.
  - Làm mới session sau khi đăng nhập (`session.clear()`) để chống *Session Fixation*, chặn *Open Redirect* ở tham số `next`, bật sẵn `SESSION_COOKIE_HTTPONLY=True` và `SESSION_COOKIE_SAMESITE="Lax"`.
  - Ép nâng cấp TLS **trước** khi gửi thông tin đăng nhập (`AUTO_BIND_TLS_BEFORE_BIND`) với `STARTTLS`, sử dụng `ssl.PROTOCOL_TLS_CLIENT` và mặc định bắt buộc xác thực chứng chỉ CA (`LDAP_TLS_VALIDATE=true`).
  - Tự động in cảnh báo bảo mật ra console khi khởi động nếu `AUTH_MODE=mock`, `LDAP_TLS_VALIDATE=false`, hoặc `LDAP_TLS_MODE=NONE`.

---

## 2. Công nghệ sử dụng

| Thành phần | Công nghệ / Phiên bản | Vai trò |
| :--- | :--- | :--- |
| **Backend Web** | Python 3.x, Flask `3.1.0` | Xử lý route, session, RBAC decorator và giao diện web |
| **LDAP Client** | `ldap3` `2.9.1` | Kết nối OpenLDAP (Plain, STARTTLS, LDAPS), tìm kiếm & bind |
| **Cấu hình** | `python-dotenv` `1.0.1` | Nạp biến môi trường từ file `.env` |
| **Directory Server** | Docker, `osixia/openldap:1.5.0` | Máy chủ thư mục OpenLDAP hỗ trợ cổng `389` và `636` |
| **PKI / TLS** | OpenSSL | Tạo Root CA (`ca.crt`) và ký chứng chỉ máy chủ (`ldap.crt`) có SAN |
| **Frontend** | HTML/Jinja2, Bootstrap 5.3 | Giao diện đăng nhập, User/Admin Dashboard, trang 403 |
| **Kiểm thử mạng** | Wireshark *(tùy chọn)* | Bắt và so sánh gói tin plaintext vs. mã hóa TLS |

---

## 3. Cấu trúc thư mục

```text
Secure-School-Login/
├── app.py                     # Khởi tạo Flask app, định nghĩa route (/login, /logout, /admin, /user, 403)
├── config.py                  # Đọc cấu hình từ .env (Flask, OpenLDAP, TLS)
├── decorators.py              # Decorator @login_required và @role_required (RBAC)
├── ldap_auth.py               # Xử lý xác thực 2-step bind, cấu hình ldap3.Tls, phân loại lỗi TLS, mock auth
├── requirements.txt           # Danh sách thư viện Python (Flask, ldap3, python-dotenv)
├── .env.example               # Mẫu biến môi trường (copy thành .env để chạy)
├── .env                       # [Bị .gitignore chặn] Cấu hình chạy thực tế trên máy cục bộ
├── .gitignore                 # Chặn commit .env, .venv/, và toàn bộ chứng chỉ/khóa (*.crt, *.key)
├── sample_data.ldif           # File LDIF mẫu tham khảo ở thư mục gốc
├── certs/                     # Thư mục chứng chỉ tùy chọn cho Flask (chỉ giữ .gitkeep trên Git)
├── static/
│   └── style.css              # CSS tùy chỉnh cho giao diện
├── templates/
│   ├── base.html              # Layout chung + badge MODE và TLS trên navbar
│   ├── login.html             # Trang đăng nhập
│   ├── admin_dashboard.html   # Trang quản trị (danh sách Users, Groups & thông số LDAP/TLS)
│   ├── user_dashboard.html    # Trang hồ sơ người dùng & kiểm tra RBAC
│   └── 403.html               # Trang báo lỗi 403 Forbidden
└── ldap-tls/                  # Phần OpenLDAP Docker + OpenSSL TLS của nhóm
    ├── docker-compose.yml     # Chạy container openldap-tls (port 389 & 636, bật TLS)
    ├── sample_data.ldif       # Dữ liệu mẫu users/groups tự động mount vào container
    ├── openssl-san.cnf        # Cấu hình SAN cho chứng chỉ (ldap.demo.local, openldap, localhost, 127.0.0.1)
    ├── generate_certs.ps1     # Script tạo Root CA & chứng chỉ LDAP trên Windows PowerShell
    ├── generate_certs.sh      # Script tạo Root CA & chứng chỉ LDAP trên Linux/macOS/Git Bash
    ├── test_ldap_tls.py       # Script kiểm thử nhanh 3 chế độ LDAP/StartTLS/LDAPS
    ├── README_TLS.md          # Tài liệu chi tiết phần OpenSSL, TLS & hướng dẫn Wireshark
    └── certs/                 # [Bị .gitignore chặn] Nơi lưu ca.crt, ca.key, ldap.crt, ldap.key sau khi sinh
```

---

## 4. Yêu cầu môi trường

- **Python 3.10+** (đã cài sẵn `pip` và `venv`).
- **Docker Desktop** (đang chạy ở chế độ Linux containers).
- **OpenSSL** (có sẵn trong **Git for Windows** tại `C:\Program Files\Git\usr\bin\openssl.exe` hoặc cài riêng trong `PATH`) để chạy `generate_certs.ps1`.
- **Windows PowerShell** hoặc **Command Prompt (CMD)**.
- **Wireshark** *(tùy chọn)* kèm Npcap (có chọn *loopback capture*) để demo bắt gói tin.

---

## 5. Hướng dẫn cài đặt & chạy từ đầu

### Bước 1: Clone repository

```powershell
git clone <URL_REPO_CUA_NHOM>
cd Secure-School-Login
```

> **Lưu ý:** File `.env` và toàn bộ chứng chỉ (`.crt`, `.key`) không được đẩy lên GitHub theo `.gitignore`. Bạn sẽ tự tạo chúng ở các bước ngay dưới đây.

### Bước 2: Tạo chứng chỉ TLS bằng OpenSSL *(bắt buộc làm trước khi bật Docker)*

Container OpenLDAP trong `ldap-tls/docker-compose.yml` bật sẵn `LDAP_TLS: "true"` nên cần có sẵn `ca.crt`, `ldap.crt`, `ldap.key` trong `ldap-tls/certs/` trước khi khởi chạy.

Mở PowerShell, **di chuyển vào thư mục `ldap-tls`** và chạy:

```powershell
cd ldap-tls
.\generate_certs.ps1
```

Nếu Windows chặn chạy script do ExecutionPolicy, dùng lệnh sau:

```powershell
powershell -ExecutionPolicy Bypass -File .\generate_certs.ps1
```

Thành công khi thấy dòng `ldap.crt: OK` và các file `ca.crt`, `ca.key`, `ldap.crt`, `ldap.key` xuất hiện trong `ldap-tls/certs/`. *(Xem chi tiết cơ chế tạo CA & SAN tại [ldap-tls/README_TLS.md](ldap-tls/README_TLS.md).)*

### Bước 3: Khởi động OpenLDAP bằng Docker

Vẫn ở trong thư mục `ldap-tls/`, chạy:

```powershell
docker compose up -d
```

**Quan trọng:** Lần chạy đầu tiên container cần khoảng **1–2 phút** để khởi tạo cơ sở dữ liệu, sinh tham số DH và nạp cấu hình TLS. Kiểm tra log đến khi thấy thông báo khởi động xong (`First start is done` / `slapd starting`):

```powershell
docker logs -f openldap-tls
```

*(Nhấn `Ctrl + C` để thoát chế độ xem log; container vẫn chạy nền. Kiểm tra trạng thái bằng `docker ps`.)*

### Bước 4: Kiểm tra (và nạp thủ công nếu cần) dữ liệu mẫu `sample_data.ldif`

Trong `ldap-tls/docker-compose.yml`, file `sample_data.ldif` đã được cấu hình tự động mount vào `/container/service/slapd/assets/config/bootstrap/ldif/custom/50-sample.ldif` ở lần khởi tạo đầu tiên.

Bạn có thể kiểm tra xem dữ liệu (`ou=users`, `ou=groups`, `uid=admin`, `uid=user`) đã có trong OpenLDAP chưa:

```powershell
docker exec openldap-tls ldapsearch -x -H ldap://localhost:389 -D "cn=admin,dc=demo,dc=local" -w admin123 -b "dc=demo,dc=local" "(uid=*)"
```

Nếu kết quả chưa có `uid=admin` và `uid=user` (ví dụ do container từng được khởi tạo trước đó), nạp thủ công bằng 2 lệnh sau (từ thư mục `ldap-tls/`):

```powershell
docker cp .\sample_data.ldif openldap-tls:/tmp/sample_data.ldif
docker exec openldap-tls ldapadd -x -H ldap://localhost:389 -D "cn=admin,dc=demo,dc=local" -w admin123 -f /tmp/sample_data.ldif
```

### Bước 5: Tạo virtual environment và cài đặt thư viện Python

Quay về **thư mục gốc** của dự án (`Secure-School-Login/`):

```powershell
cd ..
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Bước 6: Tạo file `.env` từ `.env.example`

```powershell
Copy-Item .env.example .env
```

Mở file `.env` và chỉnh lại các thông số cho khớp với OpenLDAP + TLS của nhóm (dùng `LDAP_HOST=localhost`, trỏ `LDAP_TLS_CA_CERT` tới `ldap-tls/certs/ca.crt` và điền `LDAP_BIND_DN` / `LDAP_BIND_PASSWORD` để tránh lỗi Anonymous Search trả về rỗng):

```env
# Flask session & security
SECRET_KEY=replace-with-a-long-random-secret-key
SESSION_COOKIE_SECURE=false

# Chế độ xác thực: "ldap" (OpenLDAP thật) hoặc "mock" (giả lập)
AUTH_MODE=ldap

# Cấu hình OpenLDAP (dùng "localhost" để khớp DNS SAN trong ldap3 v2.9.1)
LDAP_HOST=localhost
LDAP_PORT=389

# Cấu hình TLS: NONE | STARTTLS | LDAPS
LDAP_TLS_MODE=NONE
LDAP_TLS_CA_CERT=ldap-tls/certs/ca.crt
LDAP_TLS_VALIDATE=true

# Cấu trúc cây thư mục LDAP
LDAP_BASE_DN=dc=demo,dc=local
LDAP_USER_OU=ou=users,dc=demo,dc=local
LDAP_GROUP_OU=ou=groups,dc=demo,dc=local
LDAP_LOGIN_ATTR=uid

# Phân quyền Admin theo nhóm LDAP
LDAP_ADMIN_GROUP_DN=cn=admins,ou=groups,dc=demo,dc=local
LDAP_GROUP_TYPE=groupOfNames

# Tài khoản bind dùng cho Bước 1 tìm user & Admin đọc danh sách
# (Khớp với LDAP_ADMIN_PASSWORD trong ldap-tls/docker-compose.yml)
LDAP_BIND_DN=cn=admin,dc=demo,dc=local
LDAP_BIND_PASSWORD=<mat-khau-admin-openldap>
```

> **Lưu ý:** Trong môi trường lab mặc định của `ldap-tls/docker-compose.yml`, mật khẩu `LDAP_ADMIN_PASSWORD` cho `cn=admin,dc=demo,dc=local` là `admin123`. Không commit file `.env` thật lên Git.

### Bước 7 *(Tùy chọn)*: Kiểm tra nhanh kết nối nền bằng `test_ldap_tls.py`

```powershell
python ldap-tls\test_ldap_tls.py
```

> **Lưu ý:** Nếu trong `ldap-tls/test_ldap_tls.py` biến `LDAP_HOST` vẫn đang để `"127.0.0.1"`, mục StartTLS/LDAPS có thể báo lỗi `hostname mismatch` do đặc thù của `ldap3` v2.9.1 (xem mục [Lỗi thường gặp](#9-lỗi-thường-gặp--cách-xử-lý-troubleshooting)). Đổi `LDAP_HOST = "localhost"` trong script đó nếu muốn chạy pass cả 3 bài test nền.

### Bước 8: Chạy ứng dụng Flask

Đảm bảo đang đứng ở **thư mục gốc** (`Secure-School-Login/`) và đã kích hoạt `.venv`:

```powershell
python app.py
```

Mở trình duyệt và truy cập: **`http://127.0.0.1:5000`**

---

## 6. Tài khoản mẫu & Phân quyền (RBAC)

Dữ liệu người dùng mẫu trong `ldap-tls/sample_data.ldif` (và đồng bộ với chế độ `AUTH_MODE=mock`):

| Username | Password | Role | DN trong OpenLDAP | Route được truy cập | Route bị chặn |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `admin` | `admin123` | `admin` | `uid=admin,ou=users,dc=demo,dc=local` *(thuộc `cn=admins,ou=groups,dc=demo,dc=local`)* | `/login`, `/logout`, `/admin`, `/user` | Không |
| `user` | `user123` | `user` | `uid=user,ou=users,dc=demo,dc=local` | `/login`, `/logout`, `/user` | `/admin` → trả về **`403 Forbidden`** |

---

## 7. Chuyển đổi 3 chế độ TLS (`NONE` / `STARTTLS` / `LDAPS`)

| Chế độ (`LDAP_TLS_MODE`) | Port (`LDAP_PORT`) | Cơ chế mã hóa | Mục đích sử dụng |
| :--- | :---: | :--- | :--- |
| **`NONE`** | `389` | Không mã hóa (plaintext) | Demo lộ mật khẩu khi bắt gói tin Wireshark |
| **`STARTTLS`** | `389` | Kết nối thường → nâng cấp TLS **trước** khi bind (`AUTO_BIND_TLS_BEFORE_BIND`) | Mã hóa toàn bộ bước đăng nhập & truy vấn trên cổng chuẩn 389 |
| **`LDAPS`** | `636` | Bọc SSL/TLS ngay từ lúc mở socket (`use_ssl=True`) | Mã hóa toàn bộ kết nối ngay từ đầu trên cổng 636 |

### Các dòng cần đổi trong `.env` cho từng chế độ

- **1. Chế độ `NONE` (Plain LDAP):**
  ```env
  LDAP_PORT=389
  LDAP_TLS_MODE=NONE
  ```
- **2. Chế độ `STARTTLS`:**
  ```env
  LDAP_PORT=389
  LDAP_TLS_MODE=STARTTLS
  LDAP_TLS_CA_CERT=ldap-tls/certs/ca.crt
  LDAP_TLS_VALIDATE=true
  ```
- **3. Chế độ `LDAPS`:**
  ```env
  LDAP_PORT=636
  LDAP_TLS_MODE=LDAPS
  LDAP_TLS_CA_CERT=ldap-tls/certs/ca.crt
  LDAP_TLS_VALIDATE=true
  ```

> **Nhắc nhở:** Sau mỗi lần sửa `.env`, phải **tắt Flask (`Ctrl + C`) và chạy lại `python app.py`** để ứng dụng nạp cấu hình mới. Quan sát badge trên thanh điều hướng (`TLS: NONE` / `TLS: STARTTLS` / `TLS: LDAPS`) để xác nhận.

### Chế độ `AUTH_MODE=mock` & Tùy chọn HTTPS cho chặng Trình duyệt → Flask
- **Chạy Mock không cần OpenLDAP:** Đặt `AUTH_MODE=mock` trong `.env` rồi chạy `python app.py` (dùng tài khoản `admin/admin123` hoặc `user/user123`).
- **Demo mã hóa cả chặng Trình duyệt → Flask bằng HTTPS:**
  1. Đặt `SESSION_COOKIE_SECURE=true` trong `.env`.
  2. Cài `pip install pyopenssl` và chạy Flask với chứng chỉ tạm:
     ```powershell
     flask --app app run --host=127.0.0.1 --port=5000 --cert=adhoc
     ```
  3. Truy cập bằng **`https://127.0.0.1:5000`**.

---

## 8. Demo so sánh gói tin bằng Wireshark (tóm tắt)

1. Mở **Wireshark**, chọn card **`Adapter for loopback traffic capture`** (khi chạy local trên Windows) và đặt Display Filter:
   ```text
   tcp.port == 389 or tcp.port == 636
   ```
2. **Test 1 — `LDAP_TLS_MODE=NONE` (`LDAP_PORT=389`):** Đăng nhập trên Flask (`http://127.0.0.1:5000`) → lọc `ldap` trên Wireshark → mở gói `bindRequest` sẽ thấy rõ DN và mật khẩu dạng chữ rõ (`simple: admin123`).
3. **Test 2 — `LDAP_TLS_MODE=STARTTLS` (`389`) hoặc `LDAPS` (`636`):** Đổi `.env`, khởi động lại Flask và đăng nhập lại → trên Wireshark chỉ còn thấy quá trình bắt tay `TLS Handshake` và **`Encrypted Application Data`**, không còn đọc được DN hay mật khẩu.

Xem hướng dẫn chi tiết cách chụp & phân tích gói tin tại [ldap-tls/README_TLS.md](ldap-tls/README_TLS.md).

<!-- [Tùy chọn] Bạn có thể chèn ảnh chụp màn hình giao diện Login/Dashboard và Wireshark tại đây -->

---

## 9. Lỗi thường gặp & Cách xử lý (Troubleshooting)

| Triệu chứng / Lỗi | Nguyên nhân | Cách khắc phục |
| :--- | :--- | :--- |
| Không tìm thấy `.\generate_certs.ps1` hoặc bị chặn *running scripts is disabled* | Chạy sai thư mục hoặc Windows ExecutionPolicy chặn script PowerShell | `cd ldap-tls` trước, sau đó chạy `powershell -ExecutionPolicy Bypass -File .\generate_certs.ps1`. |
| `startTLS failed - protocolError` ngay sau khi `docker compose up -d` | Test quá sớm khi container OpenLDAP lần đầu chưa khởi tạo xong cấu hình TLS | Chờ 1–2 phút, kiểm tra `docker logs openldap-tls` đến khi thấy `First start is done` / `slapd starting` rồi test lại. |
| `LDAPCertificateError` / `hostname mismatch` khi dùng `LDAP_HOST=127.0.0.1` | `ldap3` v2.9.1 chỉ so khớp trường `DNS` trong SAN và bỏ qua trường `IP Address` dù chứng chỉ có `IP:127.0.0.1` | Đổi `LDAP_HOST=localhost` trong `.env` (khớp với `DNS: localhost` trong chứng chỉ). |
| `FileNotFoundError: Không tìm thấy file CA certificate` | Chạy `python app.py` từ sai thư mục (vd: đang đứng trong `ldap-tls/`) làm lệch đường dẫn tương đối | Luôn chạy `python app.py` từ thư mục gốc `Secure-School-Login/` và kiểm tra `LDAP_TLS_CA_CERT=ldap-tls/certs/ca.crt`. |
| Kết quả search rỗng / không đăng nhập được dù đúng mật khẩu | Chưa nạp `sample_data.ldif` hoặc OpenLDAP hạn chế Anonymous Search khi để trống `LDAP_BIND_DN` | Kiểm tra lại Bước 4 (`ldapsearch`/`ldapadd`), điền đầy đủ `LDAP_BIND_DN=cn=admin,dc=demo,dc=local` và `LDAP_BIND_PASSWORD` trong `.env`, và xem log chi tiết trong terminal chạy Flask. |
| Đăng nhập báo thành công nhưng lập tức quay về trang `/login` | Bật `SESSION_COOKIE_SECURE=true` nhưng đang truy cập bằng `http://` | Đặt `SESSION_COOKIE_SECURE=false` khi test HTTP, hoặc chạy Flask bằng HTTPS (`https://127.0.0.1:5000`). |

---

## 10. Lưu ý bảo mật

- **Không bao giờ** commit file `.env`, khóa bí mật (`*.key`) hoặc chứng chỉ cục bộ (`*.crt`) lên GitHub.
- Khi demo chính thức hoặc nộp bài, đảm bảo trong `.env` đang bật **`AUTH_MODE=ldap`** và **`LDAP_TLS_VALIDATE=true`** (chỉ đặt `false` khi cần debug tạm, không dùng trong môi trường thật).
- Trong môi trường triển khai thực tế, thay đổi `SECRET_KEY` sang chuỗi ngẫu nhiên mạnh, bật `LDAP_TLS_ENFORCE: "true"` trên OpenLDAP và dùng HTTPS kèm `SESSION_COOKIE_SECURE=true`.
