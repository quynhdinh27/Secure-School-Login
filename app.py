"""Ứng dụng web Flask xác thực người dùng qua OpenLDAP (Giai đoạn 2 - hỗ trợ TLS)."""

from __future__ import annotations

import logging
from urllib.parse import urlparse

from flask import (
    Flask,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from config import Config
from decorators import login_required, role_required
from ldap_auth import authenticate_user, get_directory_overview

# Cấu hình log ra console để dễ debug quá trình xác thực LDAP
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)


def _is_safe_next_url(target: str | None) -> bool:
    """Chặn Open Redirect: chỉ cho phép chuyển hướng tới đường dẫn nội bộ."""
    if not target:
        return False
    parsed = urlparse(target)
    return not parsed.scheme and not parsed.netloc and target.startswith("/")


def _dashboard_url_for_role(role: str) -> str:
    """Trả về URL dashboard tương ứng với vai trò người dùng."""
    if role == "admin":
        return url_for("admin_dashboard")
    return url_for("user_dashboard")


def _log_startup_warnings() -> None:
    """In cảnh báo bảo mật rõ ràng ra console khi cấu hình không an toàn đang bật."""
    if Config.AUTH_MODE == "mock":
        logger.warning(
            "[CẢNH BÁO BẢO MẬT] AUTH_MODE=mock đang bật! "
            "Ứng dụng đang dùng tài khoản giả lập, KHÔNG xác thực với OpenLDAP thật."
        )

    if not Config.LDAP_TLS_VALIDATE:
        logger.warning(
            "[CẢNH BÁO BẢO MẬT] LDAP_TLS_VALIDATE=false đang bật! "
            "Bỏ qua xác thực chứng chỉ TLS — chỉ dùng để debug tạm, KHÔNG dùng trong thực tế."
        )

    if Config.LDAP_TLS_MODE not in Config.VALID_TLS_MODES:
        logger.warning(
            "[CẢNH BÁO CẤU HÌNH] LDAP_TLS_MODE='%s' không hợp lệ! Chỉ hỗ trợ: %s.",
            Config.LDAP_TLS_MODE,
            ", ".join(Config.VALID_TLS_MODES),
        )
    elif Config.AUTH_MODE != "mock" and Config.LDAP_TLS_MODE == "NONE":
        logger.warning(
            "[CẢNH BÁO BẢO MẬT] LDAP_TLS_MODE=NONE: Kết nối tới OpenLDAP hiện KHÔNG mã hóa (plaintext)."
        )


def create_app() -> Flask:
    """Khởi tạo và cấu hình Flask application."""
    app = Flask(__name__)
    app.config.from_object(Config)
    _log_startup_warnings()

    @app.context_processor
    def inject_globals():
        """Đưa thông tin phiên đăng nhập, AUTH_MODE và trạng thái TLS vào tất cả template."""
        return {
            "current_user": session.get("user"),
            "auth_mode": Config.AUTH_MODE,
            "ldap_tls_mode": Config.LDAP_TLS_MODE,
            "ldap_tls_validate": Config.LDAP_TLS_VALIDATE,
        }

    @app.route("/")
    def index():
        user = session.get("user")
        if not user:
            return redirect(url_for("login"))
        return redirect(_dashboard_url_for_role(user.get("role", "user")))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        existing_user = session.get("user")
        if existing_user:
            return redirect(_dashboard_url_for_role(existing_user.get("role", "user")))

        username = ""
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")

            result = authenticate_user(username, password)
            if result["success"]:
                user_info = result["user"]
                # Làm mới session sau khi xác thực thành công để tránh session fixation
                session.clear()
                session["user"] = user_info

                flash(
                    f"Đăng nhập thành công! Xin chào {user_info['display_name']}.",
                    "success",
                )

                next_url = request.args.get("next") or request.form.get("next")
                if _is_safe_next_url(next_url):
                    return redirect(next_url)
                return redirect(_dashboard_url_for_role(user_info["role"]))

            flash(result["error"] or "Đăng nhập thất bại.", "danger")

        return render_template(
            "login.html",
            username=username,
            next_url=request.args.get("next", ""),
        )

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        username = session.get("user", {}).get("username", "unknown")
        session.clear()
        logger.info("[AUTH] Người dùng '%s' đã đăng xuất.", username)
        flash("Bạn đã đăng xuất khỏi hệ thống.", "info")
        return redirect(url_for("login"))

    @app.route("/admin")
    @login_required
    @role_required("admin")
    def admin_dashboard():
        directory = get_directory_overview()
        ldap_summary = {
            "auth_mode": Config.AUTH_MODE,
            "host": Config.LDAP_HOST,
            "port": Config.LDAP_PORT,
            "base_dn": Config.LDAP_BASE_DN,
            "user_ou": Config.LDAP_USER_OU,
            "group_ou": Config.LDAP_GROUP_OU,
            "login_attr": Config.LDAP_LOGIN_ATTR,
            "admin_group_dn": Config.LDAP_ADMIN_GROUP_DN,
            "group_type": Config.LDAP_GROUP_TYPE,
            "bind_mode": "Service Account" if Config.LDAP_BIND_DN else "Anonymous Search",
            "tls_mode": Config.LDAP_TLS_MODE,
            "tls_ca_cert": Config.LDAP_TLS_CA_CERT,
            "tls_validate": Config.LDAP_TLS_VALIDATE,
        }
        return render_template(
            "admin_dashboard.html",
            user=session["user"],
            users=directory["users"],
            groups=directory["groups"],
            directory_error=directory["error"],
            ldap_summary=ldap_summary,
        )

    @app.route("/user")
    @login_required
    @role_required("user", "admin")
    def user_dashboard():
        return render_template("user_dashboard.html", user=session["user"])

    @app.errorhandler(403)
    def forbidden_error(_error):
        return render_template("403.html"), 403

    return app


app = create_app()


if __name__ == "__main__":
    logger.info(
        "Khởi động Flask LDAP Portal | AUTH_MODE=%s | LDAP=%s:%s | TLS=%s (validate=%s)",
        Config.AUTH_MODE,
        Config.LDAP_HOST,
        Config.LDAP_PORT,
        Config.LDAP_TLS_MODE,
        Config.LDAP_TLS_VALIDATE,
    )
    app.run(host="127.0.0.1", port=5000, debug=True)
