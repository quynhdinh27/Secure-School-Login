# Script tạo Root CA và cấp chứng chỉ TLS cho OpenLDAP bằng OpenSSL (Windows PowerShell)
# Cách chạy: .\generate_certs.ps1

$ErrorActionPreference = "Stop"

# Tìm file openssl.exe (ưu tiên trong PATH, nếu không có thì lấy bản có sẵn của Git)
$openssl = (Get-Command openssl -ErrorAction SilentlyContinue).Source
if (-not $openssl) {
    $gitOpenssl = "C:\Program Files\Git\usr\bin\openssl.exe"
    if (Test-Path $gitOpenssl) {
        $openssl = $gitOpenssl
    } else {
        throw "Khong tim thay openssl.exe. Hay cai Git for Windows hoac OpenSSL."
    }
}

$certDir = Join-Path $PSScriptRoot "certs"
New-Item -ItemType Directory -Force -Path $certDir | Out-Null

Write-Host "=== Buoc 1: Tao khoa bi mat cho Root CA (ca.key) ==="
& $openssl genrsa -out "$certDir\ca.key" 4096

Write-Host "=== Buoc 2: Tao chung chi goc tu ky cho Root CA (ca.crt) ==="
& $openssl req -x509 -new -nodes `
    -key "$certDir\ca.key" `
    -sha256 -days 365 `
    -subj "/C=VN/ST=Hanoi/L=Hanoi/O=Demo School/OU=IT Security/CN=Demo School Root CA" `
    -out "$certDir\ca.crt"

Write-Host "=== Buoc 3: Tao khoa bi mat cho LDAP Server (ldap.key) ==="
& $openssl genrsa -out "$certDir\ldap.key" 2048

Write-Host "=== Buoc 4: Tao yeu cau cap chung chi CSR cho LDAP Server (ldap.csr) ==="
& $openssl req -new `
    -key "$certDir\ldap.key" `
    -config "$PSScriptRoot\openssl-san.cnf" `
    -out "$certDir\ldap.csr"

Write-Host "=== Buoc 5: Dung Root CA ky va cap chung chi cho LDAP Server (ldap.crt) ==="
& $openssl x509 -req `
    -in "$certDir\ldap.csr" `
    -CA "$certDir\ca.crt" `
    -CAkey "$certDir\ca.key" `
    -CAcreateserial `
    -out "$certDir\ldap.crt" `
    -days 365 -sha256 `
    -extensions v3_req `
    -extfile "$PSScriptRoot\openssl-san.cnf"

Write-Host "=== Buoc 6: Kiem tra lai chung chi vừa tao ==="
& $openssl verify -CAfile "$certDir\ca.crt" "$certDir\ldap.crt"

Write-Host "`nHoan thanh! Cac file chung chi da duoc luu trong thu muc: $certDir"
