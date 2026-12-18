import json
import socket
from datetime import datetime, timezone
from flask import request, has_request_context
# utils.py
import base64
import hashlib
from functools import wraps
from flask import current_app, flash, redirect, url_for
from flask_login import current_user
from cryptography.fernet import Fernet, InvalidToken

from extensions import db
from models import AuditLog, AppSetting

def _fernet():
    # 使用 current_app 获取密钥，完美解耦
    raw = hashlib.sha256(current_app.config["DATA_KEY"].encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(raw))

def encrypt_secret(value):
    value = (value or "").strip()
    return _fernet().encrypt(value.encode("utf-8")).decode("utf-8") if value else ""

def decrypt_secret(value):
    if not value:
        return ""
    try:
        return _fernet().decrypt(value.encode("utf-8")).decode("utf-8")
    except (InvalidToken, ValueError):
        raise ValueError("凭据解密失败，请核对数据密钥") from None

def admin_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role != "admin":
            flash("需要管理员权限", "danger")
            return redirect(url_for("system.index"))
        return fn(*args, **kwargs)
    return wrapped

def send_syslog(host, port, event):
    timestamp = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    body = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
    message = f"<134>1 {timestamp} {socket.gethostname()} ipam - audit - {body}"
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(1)
        sock.sendto(message.encode("utf-8"), (host, port))


def log(action, detail=""):
    operator = current_user.username if current_user and current_user.is_authenticated else "system"
    detail = str(detail)[:500]
    db.session.add(AuditLog(username=operator, action=action, detail=detail))
    db.session.commit()
    return forward_audit(operator, action, detail)


def forward_audit(operator, action, detail):
    host = setting("syslog_host", "")
    if not host:
        return False
    source = request.environ.get("ipam.ip",request.remote_addr) if has_request_context() else "scheduler"
    try:
        send_syslog(host, int(setting("syslog_port", "514")), dict(
            user=operator, action=action, detail=detail, source=source))
        return True
    except (OSError, ValueError, OverflowError):
        current_app.logger.warning("Syslog delivery failed", exc_info=True)
        return False


def setting(key, default=""):
    row = AppSetting.query.filter_by(key=key).first()
    return row.value if row and row.value else default

def set_setting(key, value):
    row = AppSetting.query.filter_by(key=key).first()
    if not row:
        db.session.add(AppSetting(key=key, value=value))
    else:
        row.value = value
    db.session.commit()
