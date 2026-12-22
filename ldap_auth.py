"""Xử lý xác thực người dùng (chế độ mock & OpenLDAP thật bằng ldap3) và lấy role."""

from __future__ import annotations

import hmac
import logging
import os
import ssl
from typing import Any

from ldap3 import (
    ANONYMOUS,
    AUTO_BIND_NO_TLS,
    AUTO_BIND_TLS_BEFORE_BIND,
    BASE,
    NONE,
    SIMPLE,
    SUBTREE,
    Connection,
    Server,
    Tls,
)
from ldap3.core.exceptions import (
    LDAPBindError,
    LDAPCertificateError,
    LDAPException,
    LDAPSocketOpenError,
    LDAPSSLConfigurationError,
    LDAPStartTLSError,
)
from ldap3.utils.conv import escape_filter_chars
from ldap3.utils.dn import parse_dn

from config import Config

logger = logging.getLogger(__name__)

# Thông báo lỗi chung trả ra UI để không lộ tài khoản có tồn tại hay không
GENERIC_AUTH_ERROR = "Sai tài khoản hoặc mật khẩu."
LDAP_CONN_ERROR = "Không thể kết nối đến máy chủ LDAP. Vui lòng thử lại sau."
LDAP_TLS_ERROR = (
    "Lỗi kết nối bảo mật TLS tới máy chủ LDAP. Vui lòng kiểm tra cấu hình TLS/chứng chỉ."
)

# Dữ liệu giả lập cho chế độ AUTH_MODE=mock
_MOCK_USERS: dict[str, dict[str, Any]] = {
    "admin": {
        "password": "admin123",
        "username": "admin",
        "dn": "uid=admin,ou=users,dc=demo,dc=local",
        "display_name": "System Administrator",
        "email": "admin@demo.local",
        "role": "admin",
        "groups": ["cn=admins,ou=groups,dc=demo,dc=local"],
    },
    "user": {
        "password": "user123",
        "username": "user",
        "dn": "uid=user,ou=users,dc=demo,dc=local",
        "display_name": "Regular User",
        "email": "user@demo.local",
        "role": "user",
        "groups": ["cn=users,ou=groups,dc=demo,dc=local"],
    },
}

_MOCK_GROUPS: list[dict[str, Any]] = [
    {
        "cn": "admins",
        "dn": "cn=admins,ou=groups,dc=demo,dc=local",
        "type": "groupOfNames",
        "members": ["uid=admin,ou=users,dc=demo,dc=local"],
    },
    {
        "cn": "users",
        "dn": "cn=users,ou=groups,dc=demo,dc=local",
        "type": "groupOfNames",
        "members": [
            "uid=admin,ou=users,dc=demo,dc=local",
            "uid=user,ou=users,dc=demo,dc=local",
        ],
    },
]


def _normalize_dn(dn: str) -> str:
    """Chuẩn hóa DN (bỏ khoảng trắng thừa, chữ thường) để so sánh chính xác."""
    try:
        parts = parse_dn(dn)
        return ",".join(
            f"{attr.strip().lower()}={val.strip().lower()}"
            for attr, val, _ in parts
        )
    except Exception:
        return dn.strip().lower()


def _first_attr(entry: Any, attr_name: str, default: str = "") -> str:
    """Lấy giá trị đầu tiên của một attribute trong ldap3 Entry."""
    if not hasattr(entry, attr_name):
        return default
    raw = getattr(entry, attr_name).value
    if raw is None:
        return default
    if isinstance(raw, list):
        return str(raw[0]) if raw else default
    return str(raw)


def _get_tls_mode() -> str:
    """Lấy và kiểm tra tính hợp lệ của LDAP_TLS_MODE (NONE | STARTTLS | LDAPS)."""
    mode = (Config.LDAP_TLS_MODE or "NONE").strip().upper()
    if mode not in Config.VALID_TLS_MODES:
        raise LDAPSSLConfigurationError(
            f"Giá trị LDAP_TLS_MODE='{mode}' không hợp lệ. "
            f"Chỉ hỗ trợ: {', '.join(Config.VALID_TLS_MODES)}."
        )
    return mode


def _build_tls_config() -> Tls:
    """
    Khởi tạo cấu hình ldap3.Tls dùng ssl.PROTOCOL_TLS_CLIENT.
    - LDAP_TLS_VALIDATE=true: bắt buộc xác thực chứng chỉ (CERT_REQUIRED) bằng file CA.
    - LDAP_TLS_VALIDATE=false: bỏ qua xác thực chứng chỉ (CERT_NONE, chỉ dùng debug tạm).
    """
    ca_cert_path = Config.LDAP_TLS_CA_CERT
    if Config.LDAP_TLS_VALIDATE:
        if not ca_cert_path or not os.path.isfile(ca_cert_path):
            raise FileNotFoundError(
                f"Không tìm thấy file CA certificate tại '{ca_cert_path}'."
            )
        return Tls(
            validate=ssl.CERT_REQUIRED,
            version=ssl.PROTOCOL_TLS_CLIENT,
            ca_certs_file=ca_cert_path,
        )

    # Chế độ debug tạm (LDAP_TLS_VALIDATE=false): không chặn nếu file CA chưa tồn tại
    effective_ca = ca_cert_path if (ca_cert_path and os.path.isfile(ca_cert_path)) else None
    return Tls(
        validate=ssl.CERT_NONE,
        version=ssl.PROTOCOL_TLS_CLIENT,
        ca_certs_file=effective_ca,
    )


def _create_ldap_server() -> Server:
    """
    Khởi tạo đối tượng LDAP Server theo LDAP_TLS_MODE:
      - NONE:     port 389 (LDAP_PORT), không mã hóa.
      - STARTTLS: port 389 (LDAP_PORT), nâng cấp TLS trước khi bind.
      - LDAPS:    port 636 (LDAP_PORT), bọc SSL/TLS ngay khi mở socket.
    """
    tls_mode = _get_tls_mode()

    if tls_mode == "NONE":
        return Server(
            host=Config.LDAP_HOST,
            port=Config.LDAP_PORT,
            use_ssl=False,
            get_info=NONE,
            connect_timeout=Config.LDAP_CONNECT_TIMEOUT,
        )

    tls_config = _build_tls_config()

    if tls_mode == "LDAPS":
        return Server(
            host=Config.LDAP_HOST,
            port=Config.LDAP_PORT,
            use_ssl=True,
            tls=tls_config,
            get_info=NONE,
            connect_timeout=Config.LDAP_CONNECT_TIMEOUT,
        )

    # STARTTLS: mở kết nối thường trên LDAP_PORT rồi nâng cấp TLS trước khi bind
    return Server(
        host=Config.LDAP_HOST,
        port=Config.LDAP_PORT,
        use_ssl=False,
        tls=tls_config,
        get_info=NONE,
        connect_timeout=Config.LDAP_CONNECT_TIMEOUT,
    )


def _get_auto_bind_mode() -> str:
    """
    Trả về chế độ auto_bind tương ứng với LDAP_TLS_MODE.
    Với STARTTLS: bắt buộc AUTO_BIND_TLS_BEFORE_BIND để nâng cấp TLS trước khi gửi thông tin bind.
    """
    if _get_tls_mode() == "STARTTLS":
        return AUTO_BIND_TLS_BEFORE_BIND
    return AUTO_BIND_NO_TLS


def _open_ldap_connection(server: Server, **kwargs: Any) -> Connection:
    """Mở kết nối LDAP nhất quán theo chế độ TLS hiện tại."""
    return Connection(
        server,
        auto_bind=_get_auto_bind_mode(),
        raise_exceptions=True,
        **kwargs,
    )


def _extract_error_chain_text(exc: BaseException) -> str:
    """Gom thông điệp từ exception và nguyên nhân gốc (__cause__/__context__) để phân loại lỗi."""
    parts: list[str] = []
    cur: BaseException | None = exc
    seen: set[int] = set()
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        parts.append(f"{type(cur).__name__}: {cur}")
        cur = cur.__cause__ or cur.__context__
    return " | ".join(parts)


def _log_tls_or_connection_error(exc: Exception, stage: str) -> str:
    """
    Phân loại và ghi log rõ ràng lỗi TLS/kết nối ra console để phân biệt:
      1. Sai / thiếu file CA hoặc chứng chỉ không được CA tin cậy
      2. Sai hostname / thiếu SAN (hostname mismatch)
      3. Sai port hoặc server chưa bật TLS/STARTTLS
    Trả về thông báo lỗi an toàn để hiển thị trên UI.
    """
    tls_mode = (Config.LDAP_TLS_MODE or "NONE").strip().upper()
    detail = _extract_error_chain_text(exc)
    detail_lower = detail.lower()

    # 1. Sai hostname / thiếu SAN (hostname mismatch)
    if (
        isinstance(exc, (LDAPCertificateError, ssl.CertificateError))
        or "hostname mismatch" in detail_lower
        or "ip address mismatch" in detail_lower
        or "doesn't match" in detail_lower
        or "does not match" in detail_lower
        or "hostname '" in detail_lower
    ):
        logger.error(
            "[LDAP TLS][%s] Lỗi xác thực hostname (hostname mismatch / thiếu SAN): "
            "LDAP_HOST='%s' không khớp với CN/SAN trong chứng chỉ server (TLS=%s, port=%s). "
            "Chi tiết: %s",
            stage,
            Config.LDAP_HOST,
            tls_mode,
            Config.LDAP_PORT,
            detail,
        )
        return LDAP_TLS_ERROR

    # 2. Sai / thiếu file CA hoặc lỗi xác thực chuỗi chứng chỉ
    if (
        isinstance(exc, (FileNotFoundError, LDAPSSLConfigurationError, ssl.SSLCertVerificationError))
        or "certificate_verify_failed" in detail_lower
        or "certificate verify failed" in detail_lower
        or "unable to get local issuer certificate" in detail_lower
        or "self-signed certificate" in detail_lower
        or "self signed certificate" in detail_lower
        or "no such file" in detail_lower
        or "ca_certs" in detail_lower
    ):
        logger.error(
            "[LDAP TLS][%s] Lỗi file CA hoặc xác thực chứng chỉ: "
            "Kiểm tra đường dẫn LDAP_TLS_CA_CERT='%s' và đảm bảo chứng chỉ server được ký bởi CA này "
            "(TLS=%s, host=%s:%s). Chi tiết: %s",
            stage,
            Config.LDAP_TLS_CA_CERT,
            tls_mode,
            Config.LDAP_HOST,
            Config.LDAP_PORT,
            detail,
        )
        return LDAP_TLS_ERROR

    # 3. Sai port / server chưa bật TLS / lỗi bắt tay STARTTLS hoặc SSL
    if (
        isinstance(exc, (LDAPStartTLSError, ssl.SSLError))
        or "wrong version number" in detail_lower
        or "unknown protocol" in detail_lower
        or "ssl wrapping error" in detail_lower
        or "starttls" in detail_lower
        or "eof occurred in violation of protocol" in detail_lower
    ):
        logger.error(
            "[LDAP TLS][%s] Lỗi bắt tay TLS (sai port hoặc server chưa bật %s): "
            "Không thể thiết lập %s tới %s:%s (kiểm tra LDAP_PORT: 389 cho STARTTLS, 636 cho LDAPS). "
            "Chi tiết: %s",
            stage,
            tls_mode,
            tls_mode,
            Config.LDAP_HOST,
            Config.LDAP_PORT,
            detail,
        )
        return LDAP_TLS_ERROR

    # 4. Lỗi mở socket nói chung (sai host/port, server chưa chạy, firewall)
    logger.error(
        "[LDAP][%s] Không thể kết nối tới %s:%s (TLS=%s) — kiểm tra server đã chạy và đúng port chưa. "
        "Chi tiết: %s",
        stage,
        Config.LDAP_HOST,
        Config.LDAP_PORT,
        tls_mode,
        detail,
    )
    return LDAP_CONN_ERROR


def _service_connection_kwargs() -> dict[str, Any]:
    """Tham số bind cho bước tìm kiếm: dùng service account nếu có, ngược lại anonymous."""
    if Config.LDAP_BIND_DN:
        return {
            "user": Config.LDAP_BIND_DN,
            "password": Config.LDAP_BIND_PASSWORD,
            "authentication": SIMPLE,
        }
    return {
        "authentication": ANONYMOUS,
    }


def _authenticate_mock(username: str, password: str) -> dict[str, Any]:
    """Xác thực ở chế độ giả lập (AUTH_MODE=mock)."""
    record = _MOCK_USERS.get(username)
    if record is None or not hmac.compare_digest(record["password"], password):
        logger.info("[MOCK AUTH] Đăng nhập thất bại cho username='%s'", username)
        return {"success": False, "user": None, "error": GENERIC_AUTH_ERROR}

    user_info = {
        "username": record["username"],
        "dn": record["dn"],
        "display_name": record["display_name"],
        "email": record["email"],
        "role": record["role"],
        "groups": list(record["groups"]),
    }
    logger.info(
        "[MOCK AUTH] Đăng nhập thành công: username='%s', role='%s'",
        user_info["username"],
        user_info["role"],
    )
    return {"success": True, "user": user_info, "error": None}


def _get_user_role_and_groups(
    conn: Connection, user_dn: str, username: str
) -> tuple[str, list[str]]:
    """
    Xác định role ('admin' hoặc 'user') và danh sách nhóm của user trên OpenLDAP.
    Hỗ trợ 2 kiểu nhóm theo LDAP_GROUP_TYPE:
      - groupOfNames: kiểm tra member=<user_dn>
      - posixGroup:   kiểm tra memberUid=<username>
    """
    group_type = Config.LDAP_GROUP_TYPE.strip().lower()
    if group_type == "posixgroup":
        safe_val = escape_filter_chars(username)
        member_filter = f"(memberUid={safe_val})"
        group_filter = f"(&(objectClass=posixGroup){member_filter})"
    else:
        # Mặc định dùng groupOfNames
        safe_val = escape_filter_chars(user_dn)
        member_filter = f"(member={safe_val})"
        group_filter = f"(&(objectClass=groupOfNames){member_filter})"

    groups: list[str] = []
    is_admin = False

    # 1. Kiểm tra trực tiếp nhóm Admin (scope BASE trên LDAP_ADMIN_GROUP_DN)
    if Config.LDAP_ADMIN_GROUP_DN:
        try:
            found_admin = conn.search(
                search_base=Config.LDAP_ADMIN_GROUP_DN,
                search_filter=member_filter,
                search_scope=BASE,
                attributes=["cn"],
            )
            if found_admin and len(conn.entries) > 0:
                is_admin = True
        except LDAPException as exc:
            logger.warning(
                "[LDAP] Không thể kiểm tra trực tiếp nhóm admin '%s': %s",
                Config.LDAP_ADMIN_GROUP_DN,
                exc,
            )

    # 2. Liệt kê tất cả nhóm mà user là thành viên trong LDAP_GROUP_OU
    if Config.LDAP_GROUP_OU:
        try:
            conn.search(
                search_base=Config.LDAP_GROUP_OU,
                search_filter=group_filter,
                search_scope=SUBTREE,
                attributes=["cn"],
            )
            admin_dn_norm = _normalize_dn(Config.LDAP_ADMIN_GROUP_DN)
            for entry in conn.entries:
                entry_dn = entry.entry_dn
                groups.append(entry_dn)
                if _normalize_dn(entry_dn) == admin_dn_norm:
                    is_admin = True
        except LDAPException as exc:
            logger.warning(
                "[LDAP] Lỗi khi liệt kê nhóm trong '%s': %s",
                Config.LDAP_GROUP_OU,
                exc,
            )

    if is_admin and Config.LDAP_ADMIN_GROUP_DN:
        # Đảm bảo DN nhóm admin có trong danh sách hiển thị nếu bước 2 không trả về
        if not any(
            _normalize_dn(g) == _normalize_dn(Config.LDAP_ADMIN_GROUP_DN)
            for g in groups
        ):
            groups.insert(0, Config.LDAP_ADMIN_GROUP_DN)

    role = "admin" if is_admin else "user"
    return role, groups


def _authenticate_ldap(username: str, password: str) -> dict[str, Any]:
    """
    Xác thực người dùng với OpenLDAP thật theo cơ chế 2-step bind:
      Bước 1: Bind bằng service account (hoặc anonymous) để tìm DN đầy đủ của user.
      Bước 2: Re-bind bằng chính DN vừa tìm được và mật khẩu người dùng nhập.
    """
    # Escape input trước khi ghép vào search filter để chống LDAP Injection
    safe_username = escape_filter_chars(username)
    search_filter = f"({Config.LDAP_LOGIN_ATTR}={safe_username})"

    user_dn: str | None = None
    display_name: str = username
    email: str = ""

    # --- BƯỚC 1: Tìm DN đầy đủ của user trong LDAP_USER_OU ---
    try:
        server = _create_ldap_server()
        bind_kwargs = _service_connection_kwargs()
        with _open_ldap_connection(server, **bind_kwargs) as search_conn:
            search_conn.search(
                search_base=Config.LDAP_USER_OU,
                search_filter=search_filter,
                search_scope=SUBTREE,
                attributes=["cn", "displayName", "mail", Config.LDAP_LOGIN_ATTR],
            )

            if len(search_conn.entries) == 0:
                logger.warning(
                    "[LDAP] Không tìm thấy user '%s' trong '%s' (filter=%s)",
                    username,
                    Config.LDAP_USER_OU,
                    search_filter,
                )
                return {"success": False, "user": None, "error": GENERIC_AUTH_ERROR}

            if len(search_conn.entries) > 1:
                logger.error(
                    "[LDAP] Tìm thấy nhiều hơn 1 entry khớp với '%s' (count=%d)",
                    username,
                    len(search_conn.entries),
                )
                return {"success": False, "user": None, "error": GENERIC_AUTH_ERROR}

            entry = search_conn.entries[0]
            user_dn = entry.entry_dn
            display_name = (
                _first_attr(entry, "displayName")
                or _first_attr(entry, "cn")
                or username
            )
            email = _first_attr(entry, "mail", "")

    except (
        FileNotFoundError,
        LDAPStartTLSError,
        LDAPCertificateError,
        LDAPSSLConfigurationError,
        LDAPSocketOpenError,
        ssl.SSLCertVerificationError,
        ssl.CertificateError,
        ssl.SSLError,
    ) as exc:
        err_msg = _log_tls_or_connection_error(exc, stage="Bước 1 - Search User")
        return {"success": False, "user": None, "error": err_msg}
    except LDAPBindError as exc:
        logger.error(
            "[LDAP] Lỗi bind bước 1 (service account / anonymous): %s", exc
        )
        return {"success": False, "user": None, "error": LDAP_CONN_ERROR}
    except LDAPException as exc:
        logger.error("[LDAP] Lỗi LDAP ở bước tìm kiếm user: %s", exc)
        return {"success": False, "user": None, "error": LDAP_CONN_ERROR}

    # --- BƯỚC 2: Re-bind bằng DN của user + mật khẩu người dùng nhập ---
    try:
        with _open_ldap_connection(
            server,
            user=user_dn,
            password=password,
            authentication=SIMPLE,
        ) as user_conn:
            # Nếu có service account riêng thì dùng để tra nhóm, ngược lại dùng chính kết nối user vừa bind
            if Config.LDAP_BIND_DN:
                with _open_ldap_connection(
                    server,
                    user=Config.LDAP_BIND_DN,
                    password=Config.LDAP_BIND_PASSWORD,
                    authentication=SIMPLE,
                ) as group_conn:
                    role, groups = _get_user_role_and_groups(
                        group_conn, user_dn, username
                    )
            else:
                role, groups = _get_user_role_and_groups(
                    user_conn, user_dn, username
                )

    except LDAPBindError as exc:
        logger.warning(
            "[LDAP] Sai mật khẩu khi re-bind cho DN='%s': %s", user_dn, exc
        )
        return {"success": False, "user": None, "error": GENERIC_AUTH_ERROR}
    except (
        FileNotFoundError,
        LDAPStartTLSError,
        LDAPCertificateError,
        LDAPSSLConfigurationError,
        LDAPSocketOpenError,
        ssl.SSLCertVerificationError,
        ssl.CertificateError,
        ssl.SSLError,
    ) as exc:
        err_msg = _log_tls_or_connection_error(exc, stage="Bước 2 - User Re-bind")
        return {"success": False, "user": None, "error": err_msg}
    except LDAPException as exc:
        logger.error("[LDAP] Lỗi LDAP trong bước xác thực/lấy role: %s", exc)
        return {"success": False, "user": None, "error": GENERIC_AUTH_ERROR}

    user_info = {
        "username": username,
        "dn": user_dn,
        "display_name": display_name,
        "email": email,
        "role": role,
        "groups": groups,
    }
    logger.info(
        "[LDAP] Đăng nhập thành công: username='%s', dn='%s', role='%s'",
        username,
        user_dn,
        role,
    )
    return {"success": True, "user": user_info, "error": None}


def authenticate_user(username: str, password: str) -> dict[str, Any]:
    """
    Hàm xác thực chính, tự động điều hướng theo Config.AUTH_MODE ('mock' hoặc 'ldap').
    Luôn chặn username hoặc password rỗng ngay từ đầu để tránh unauthenticated bind.
    """
    clean_username = (username or "").strip()
    if not clean_username or not password:
        logger.warning("[AUTH] Từ chối đăng nhập do username hoặc password rỗng.")
        return {"success": False, "user": None, "error": GENERIC_AUTH_ERROR}

    if Config.AUTH_MODE == "mock":
        return _authenticate_mock(clean_username, password)
    return _authenticate_ldap(clean_username, password)


def get_directory_overview() -> dict[str, Any]:
    """
    Lấy danh sách user và group để hiển thị trên trang Admin Dashboard.
    - AUTH_MODE=mock: trả về dữ liệu giả lập.
    - AUTH_MODE=ldap: truy vấn trực tiếp LDAP_USER_OU và LDAP_GROUP_OU.
    """
    if Config.AUTH_MODE == "mock":
        users = [
            {
                "username": u["username"],
                "display_name": u["display_name"],
                "email": u["email"],
                "dn": u["dn"],
                "role": u["role"],
            }
            for u in _MOCK_USERS.values()
        ]
        return {"users": users, "groups": _MOCK_GROUPS, "error": None}

    # Nhánh LDAP thật
    users_list: list[dict[str, Any]] = []
    groups_list: list[dict[str, Any]] = []

    try:
        server = _create_ldap_server()
        bind_kwargs = _service_connection_kwargs()
        with _open_ldap_connection(server, **bind_kwargs) as conn:
            # Lấy danh sách group trước để suy ra admin members
            admin_members: set[str] = set()
            group_type = Config.LDAP_GROUP_TYPE.strip().lower()
            member_attr = "memberUid" if group_type == "posixgroup" else "member"

            conn.search(
                search_base=Config.LDAP_GROUP_OU,
                search_filter="(|(objectClass=groupOfNames)(objectClass=posixGroup))",
                search_scope=SUBTREE,
                attributes=["cn", "member", "memberUid", "objectClass"],
            )
            admin_dn_norm = _normalize_dn(Config.LDAP_ADMIN_GROUP_DN)

            for entry in conn.entries:
                cn = _first_attr(entry, "cn", entry.entry_dn)
                raw_members = (
                    getattr(entry, member_attr).values
                    if hasattr(entry, member_attr)
                    else []
                )
                members = [str(m) for m in raw_members]
                groups_list.append(
                    {
                        "cn": cn,
                        "dn": entry.entry_dn,
                        "type": Config.LDAP_GROUP_TYPE,
                        "members": members,
                    }
                )
                if _normalize_dn(entry.entry_dn) == admin_dn_norm:
                    if group_type == "posixgroup":
                        admin_members.update(m.strip().lower() for m in members)
                    else:
                        admin_members.update(_normalize_dn(m) for m in members)

            # Lấy danh sách user
            conn.search(
                search_base=Config.LDAP_USER_OU,
                search_filter=f"({Config.LDAP_LOGIN_ATTR}=*)",
                search_scope=SUBTREE,
                attributes=[Config.LDAP_LOGIN_ATTR, "cn", "displayName", "mail"],
            )
            for entry in conn.entries:
                uname = _first_attr(entry, Config.LDAP_LOGIN_ATTR, "")
                dname = (
                    _first_attr(entry, "displayName")
                    or _first_attr(entry, "cn")
                    or uname
                )
                mail = _first_attr(entry, "mail", "")
                if group_type == "posixgroup":
                    is_admin = uname.strip().lower() in admin_members
                else:
                    is_admin = _normalize_dn(entry.entry_dn) in admin_members

                users_list.append(
                    {
                        "username": uname,
                        "display_name": dname,
                        "email": mail,
                        "dn": entry.entry_dn,
                        "role": "admin" if is_admin else "user",
                    }
                )

        return {"users": users_list, "groups": groups_list, "error": None}

    except (
        FileNotFoundError,
        LDAPStartTLSError,
        LDAPCertificateError,
        LDAPSSLConfigurationError,
        LDAPSocketOpenError,
        ssl.SSLCertVerificationError,
        ssl.CertificateError,
        ssl.SSLError,
    ) as exc:
        err_msg = _log_tls_or_connection_error(exc, stage="Admin Directory Overview")
        return {"users": [], "groups": [], "error": err_msg}
    except LDAPException as exc:
        logger.warning("[LDAP] Không thể liệt kê user/group từ LDAP: %s", exc)
        return {
            "users": [],
            "groups": [],
            "error": "Không thể tải danh sách từ LDAP (kiểm tra quyền đọc hoặc LDAP_BIND_DN).",
        }
