"""Đọc cấu hình ứng dụng từ file .env và biến môi trường."""

import os
from dotenv import load_dotenv

# Nạp biến môi trường từ file .env nếu tồn tại
load_dotenv()


def _parse_bool(value: str | None, default: bool = False) -> bool:
    """Chuyển chuỗi biến môi trường sang kiểu bool."""
    if value is None:
        return default
    return value.strip().lower() in ("true", "1", "yes", "on")


def _parse_int(value: str | None, default: int) -> int:
    """Chuyển chuỗi biến môi trường sang kiểu int an toàn."""
    if value is None or not value.strip():
        return default
    try:
        return int(value.strip())
    except ValueError:
        return default


class Config:
    """Cấu hình trung tâm cho Flask và OpenLDAP (Giai đoạn 2 - hỗ trợ TLS)."""

    # Flask & Session
    SECRET_KEY: str = os.getenv("SECRET_KEY") or "dev-unsafe-secret-key-change-me"
    SESSION_COOKIE_SECURE: bool = _parse_bool(
        os.getenv("SESSION_COOKIE_SECURE"), default=False
    )
    SESSION_COOKIE_HTTPONLY: bool = True
    SESSION_COOKIE_SAMESITE: str = "Lax"

    # Chế độ xác thực: mặc định "ldap" nếu thiếu biến môi trường
    AUTH_MODE: str = (os.getenv("AUTH_MODE") or "ldap").strip().lower()

    # Cấu hình kết nối OpenLDAP
    LDAP_HOST: str = os.getenv("LDAP_HOST", "127.0.0.1").strip()
    LDAP_PORT: int = _parse_int(os.getenv("LDAP_PORT"), default=389)
    LDAP_CONNECT_TIMEOUT: int = _parse_int(
        os.getenv("LDAP_CONNECT_TIMEOUT"), default=5
    )

    # Cấu hình TLS cho kết nối LDAP: NONE | STARTTLS | LDAPS
    VALID_TLS_MODES: tuple[str, ...] = ("NONE", "STARTTLS", "LDAPS")
    LDAP_TLS_MODE: str = (os.getenv("LDAP_TLS_MODE") or "NONE").strip().upper()
    LDAP_TLS_CA_CERT: str = os.getenv("LDAP_TLS_CA_CERT", "certs/ca.crt").strip()
    LDAP_TLS_VALIDATE: bool = _parse_bool(
        os.getenv("LDAP_TLS_VALIDATE"), default=True
    )

    # Cấu trúc cây thư mục LDAP
    LDAP_BASE_DN: str = os.getenv("LDAP_BASE_DN", "dc=demo,dc=local").strip()
    LDAP_USER_OU: str = os.getenv(
        "LDAP_USER_OU", "ou=users,dc=demo,dc=local"
    ).strip()
    LDAP_GROUP_OU: str = os.getenv(
        "LDAP_GROUP_OU", "ou=groups,dc=demo,dc=local"
    ).strip()
    LDAP_LOGIN_ATTR: str = os.getenv("LDAP_LOGIN_ATTR", "uid").strip()

    # Cấu hình nhóm phân quyền Admin
    LDAP_ADMIN_GROUP_DN: str = os.getenv(
        "LDAP_ADMIN_GROUP_DN", "cn=admins,ou=groups,dc=demo,dc=local"
    ).strip()
    LDAP_GROUP_TYPE: str = os.getenv(
        "LDAP_GROUP_TYPE", "groupOfNames"
    ).strip()

    # Service account chỉ đọc (để trống = anonymous search)
    LDAP_BIND_DN: str = os.getenv("LDAP_BIND_DN", "").strip()
    LDAP_BIND_PASSWORD: str = os.getenv("LDAP_BIND_PASSWORD", "")
