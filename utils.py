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
    raw = hashlib.sha256(current_app.config["SECRET_KEY"].encode("utf-8")).digest()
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
        return value

def admin_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role != "admin":
            flash("需要管理员权限", "danger")
            return redirect(url_for("index"))  # 注意：稍后蓝图重构后可能需要修改跳转目标
        return fn(*args, **kwargs)
    return wrapped

def log(action, detail=""):
    # 智能判断是用户操作还是系统后台任务
    operator = current_user.username if (current_user and current_user.is_authenticated) else "system"
    db.session.add(AuditLog(username=operator, action=action, detail=detail))
    db.session.commit()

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
