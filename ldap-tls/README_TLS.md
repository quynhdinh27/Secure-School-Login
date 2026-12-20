# Hướng dẫn cấu hình OpenLDAP + TLS và bắt gói tin Wireshark

Thư mục này triển khai phần nhiệm vụ **CA / Chứng chỉ TLS cho OpenLDAP và kiểm thử bằng Wireshark** (nhánh `feat/openldap-tls`).

---

## 1. Ý nghĩa các file trong thư mục
- `openssl-san.cnf`: File cấu hình thông tin chứng chỉ cho LDAP Server (gồm SAN: `ldap.demo.local`, `openldap`, `localhost`, `127.0.0.1`).
- `generate_certs.ps1` / `generate_certs.sh`: Script dùng **OpenSSL** tạo Root CA (`ca.crt`, `ca.key`) rồi ký cấp chứng chỉ cho OpenLDAP (`ldap.crt`, `ldap.key`) lưu vào `certs/`.
- `docker-compose.yml`: Chạy máy chủ **OpenLDAP** hỗ trợ TLS trên cổng `389` (LDAP thường + StartTLS) và `636` (LDAPS).
- `sample_data.ldif`: Dữ liệu tài khoản mẫu (`dc=demo,dc=local`, `admin/admin123`, `user/user123`) khớp với ứng dụng Flask.
- `test_ldap_tls.py`: Script Python kiểm tra 3 chế độ kết nối: **LDAP thường (389)**, **StartTLS (389)** và **LDAPS (636)**.

---

## 2. Các bước chạy thực tế

### Bước 1: Tạo CA và cấp chứng chỉ bằng OpenSSL
Mở PowerShell tại thư mục `ldap-tls/` và chạy:
```powershell
.\generate_certs.ps1
```
Kết quả trong `certs/` sẽ có: `ca.crt`, `ca.key`, `ldap.crt`, `ldap.key` và dòng xác nhận `ldap.crt: OK`.

### Bước 2: Khởi động OpenLDAP có hỗ trợ TLS bằng Docker
*(Đảm bảo đã mở Docker Desktop trước)*
```powershell
docker compose up -d
```
Kiểm tra container đang chạy:
```powershell
docker ps
```

### Bước 3: Chạy script test kết nối
```powershell
pip install ldap3
python test_ldap_tls.py
```
Cả 3 chế độ `[1] LDAP thường`, `[2] StartTLS`, và `[3] LDAPS` đều phải báo **THANH CONG**.

---

## 3. Cách bắt gói tin bằng Wireshark để so sánh
1. Mở **Wireshark**, chọn card mạng **`Adapter for loopback traffic capture`** *(nếu test trên `127.0.0.1` trên Windows)* hoặc card mạng LAN *(nếu test giữa 2 máy)*.
2. Nhập bộ lọc hiển thị (Display Filter):
   ```text
   tcp.port == 389 or tcp.port == 636
   ```
3. Chạy lại lệnh `python test_ldap_tls.py` rồi bấm **Stop** trên Wireshark để xem kết quả:
   - **Trường hợp 1 – Không dùng TLS (cổng 389):**
     - Lọc `ldap` → bấm vào gói tin `bindRequest(1) "uid=admin,ou=users,dc=demo,dc=local" simple`.
     - Ở khung chi tiết thấy lộ rõ mật khẩu: `simple: admin123`.
   - **Trường hợp 2 – Có dùng StartTLS (cổng 389) hoặc LDAPS (cổng 636):**
     - Thấy quá trình bắt tay `TLSv1.2 / TLSv1.3 Handshake` (`Client Hello`, `Server Hello`, `Certificate`).
     - Sau đó toàn bộ gói tin đăng nhập hiển thị là **`Encrypted Application Data`** → **không còn đọc được DN hay mật khẩu**.

---

## 4. Ghi chú bảo mật khi tích hợp với Flask (cho bạn làm Web)
- Copy file `certs/ca.crt` sang thư mục `certs/` của ứng dụng Flask để Flask xác minh chứng chỉ của OpenLDAP.
- Trong `docker-compose.yml`, đang để `LDAP_TLS_ENFORCE: "false"` để nhóm dễ demo so sánh có TLS và không TLS trên Wireshark. Khi triển khai thực tế muốn ép bắt buộc 100% dùng TLS thì đổi thành `"true"`.
