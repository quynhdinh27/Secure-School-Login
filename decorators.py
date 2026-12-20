"""Các decorator bảo vệ route theo trạng thái đăng nhập và phân quyền (RBAC)."""

from __future__ import annotations

from functools import wraps
from typing import Callable

from flask import abort, flash, redirect, request, session, url_for


def login_required(view_func: Callable) -> Callable:
    """Yêu cầu người dùng phải đăng nhập trước khi truy cập route."""

    @wraps(view_func)
    def wrapped_view(*args, **kwargs):
        if "user" not in session:
            flash("Vui lòng đăng nhập để tiếp tục.", "warning")
            return redirect(url_for("login", next=request.full_path))
        return view_func(*args, **kwargs)

    return wrapped_view


def role_required(*allowed_roles: str) -> Callable:
    """
    Yêu cầu người dùng đã đăng nhập và có role nằm trong allowed_roles.
    Trả về lỗi HTTP 403 Forbidden nếu không đủ quyền.
    """

    def decorator(view_func: Callable) -> Callable:
        @wraps(view_func)
        def wrapped_view(*args, **kwargs):
            user = session.get("user")
            if not user:
                flash("Vui lòng đăng nhập để tiếp tục.", "warning")
                return redirect(url_for("login", next=request.full_path))

            if user.get("role") not in allowed_roles:
                abort(403)

            return view_func(*args, **kwargs)

        return wrapped_view

    return decorator
