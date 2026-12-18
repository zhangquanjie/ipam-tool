"""Shared access checks. Sessions and lockouts are persisted across restarts."""
from datetime import datetime, timedelta
from hashlib import sha256
from ipaddress import ip_address, ip_network
import os
import secrets
import threading

from flask import abort, request, session, redirect, url_for, flash, g
from flask_login import current_user, login_user, logout_user
from werkzeug.security import generate_password_hash

from extensions import db
from models import AccessRule, LoginEvent, LoginFactor, WebSession
from utils import log

ROLE_NAMES = {"admin":"管理员", "user":"操作员", "viewer":"只读用户"}


def mfa_status(user, factor):
    if factor and factor.secret and not factor.activation:
        return "已绑定"
    if factor and factor.activation:
        return "待激活"
    if factor or user.role=="admin":
        return "需重新签发激活码"
    return "未启用"


AUTH_LOCK = threading.Lock()
IDLE = timedelta(minutes=30)
LIFETIME = timedelta(hours=8)


def password_ok(value):
    return 12 <= len(value) <= 128 and sum(any(check(c) for c in value)
        for check in (str.islower,str.isupper,str.isdigit,lambda c:not c.isalnum() and not c.isspace())) >= 3


def issue_activation(user, code):
    if len(code)<20:
        raise ValueError("激活码长度不足")
    db.session.merge(LoginFactor(user_id=user.id,activation=generate_password_hash(code),secret=None,setup_nonce=None,counter=-1))
    revoke(user.id)


def revoke(uid):
    WebSession.query.filter_by(user_id=uid).delete(synchronize_session=False)


def client_ip():
    peer = ip_address(request.remote_addr or "127.0.0.1")
    for block in os.getenv("IPAM_TRUSTED_PROXIES","").split(","):
        if block and peer in ip_network(block.strip()):
            # Only the header overwritten by the immediate trusted reverse proxy.
            value = request.headers.get("X-Real-IP")
            if value:
                try:
                    real = ip_address(value)
                    upstream = os.getenv("IPAM_CF_PROXIES","").split(",")
                    cf = request.headers.get("CF-Connecting-IP")
                    if cf and any(cidr and real in ip_network(cidr.strip()) for cidr in upstream):
                        return str(ip_address(cf))
                    return str(real)
                except ValueError:
                    abort(400)
    return str(peer)


def source():
    return request.environ["ipam.ip"]


def allowed(addr, rules):
    ip = ip_address(addr)
    allow = [x for x in rules if x.kind=="allow"]
    denied = any(ip in ip_network(x.value) for x in rules if x.kind in ("deny","ip"))
    return not denied and (not allow or any(ip in ip_network(x.value) for x in allow))


def live_rules():
    return AccessRule.query.filter(db.or_(AccessRule.expires.is_(None),AccessRule.expires>datetime.utcnow())).all()


def attempts(name):
    return LoginEvent.query.filter(LoginEvent.counted.is_(True),
        LoginEvent.stamp>=datetime.utcnow()-timedelta(minutes=5),
        db.or_(LoginEvent.username==name, LoginEvent.ip==source())).all()


def blocked(name):
    return any(x.kind=="account" and x.value==name for x in live_rules())


def failed(name, reason="登录失败"):
    now = datetime.utcnow()
    ip = source()
    db.session.add(LoginEvent(username=name,ip=ip,result=reason,counted=True))
    rows = attempts(name)
    bans = []
    for kind,value,limit,count in (("ip",ip,10,sum(x.ip==ip for x in rows)),
                                   ("account",name,5,sum(x.username==name for x in rows))):
        if not value or count<limit:
            continue
        rule = AccessRule.query.filter_by(kind=kind,value=value).first()
        minutes = 60 if rule and rule.expires and rule.expires>now-timedelta(days=1) else 15
        if not rule:
            rule=AccessRule(kind=kind,value=value)
            db.session.add(rule)
        rule.expires=now+timedelta(minutes=minutes)
        bans.append(f"{kind} {value} 限制 {minutes} 分钟")
    log(reason,f"{name} · {ip}")
    if bans:
        log("触发临时封禁"," · ".join(bans))


def sign_in(user):
    session.clear()
    login_user(user)
    token = secrets.token_urlsafe(32)
    session["sid"]=token
    db.session.add(WebSession(user_id=user.id,token=sha256(token.encode()).hexdigest(),
                              browser=request.user_agent.string[:200],ip=source()))
    LoginEvent.query.filter_by(username=user.username,counted=True).filter_by(ip=source()).update({"counted":False})
    db.session.add(LoginEvent(username=user.username,ip=source(),result="登录成功"))
    log("登录成功",source())


def csrf():
    return session.setdefault("csrf",secrets.token_urlsafe(32))


def guard():
    if request.endpoint=="static":
        return
    ip=client_ip()
    request.environ["ipam.ip"]=ip
    if not allowed(ip,live_rules()) and request.endpoint!="auth.logout":
        abort(403)
    if request.method not in ("GET","HEAD","OPTIONS"):
        given=request.headers.get("X-CSRF-Token") or request.form.get("_csrf","")
        if not session.get("csrf") or not secrets.compare_digest(given.encode(),session["csrf"].encode()):
            abort(400, "请求校验失效，请刷新后重试")
    if not current_user.is_authenticated:
        return
    token=sha256(session.get("sid","").encode()).hexdigest()
    row=WebSession.query.filter_by(token=token,user_id=current_user.id).first()
    now=datetime.utcnow()
    step_up = session.get("password_only") and (
        current_user.role=="admin" or db.session.get(LoginFactor,current_user.id) is not None)
    if not row or step_up or now-row.seen>=IDLE or now-row.started>=LIFETIME:
        if row:
            db.session.delete(row)
            db.session.commit()
        logout_user()
        session.clear()
        return redirect(url_for("auth.login"))
    g.websession=row
    if now-row.seen>=timedelta(seconds=30):
        row.seen=now
        db.session.commit()
    if request.method=="GET" and current_user.role=="viewer" and request.endpoint in ("ips.edit_ip","ips.add_ip","ips.manual_import","ips.pool_import"):
        abort(403)
    if request.method!="POST" or request.endpoint in ("auth.logout","auth.login","security.enroll"):
        return
    if current_user.role not in ("admin","user"):
        abort(403)
    if current_user.role!="admin":
        if request.endpoint not in ("ips.edit_ip","ips.add_ip","auto.auto_add_ledger"):
            abort(403)
        if request.form.get("login_password"):
            abort(403)
    critical = request.endpoint in ("dhcp.edit","dhcp.delete_binding","leases.detail","system.restore_database",
        "security.reveal","security.reset","security.disable_mfa","security.rule","security.remove_rule","nas.index","auth.users",
        "auth.delete_user","security.role","security.revoke_session","backups.download","system.backup_database")
    critical |= request.endpoint=="dhcp.device_action" and request.view_args.get("action") in ("add","enable")
    if critical or request.endpoint=="auth.change_password":
        if blocked(current_user.username):
            abort(429)
        pwd=request.form.get("reauth") or request.form.get("current_password") or request.form.get("admin_password","")
        if not pwd or len(pwd)>256 or not current_user.check_password(pwd):
            failed(current_user.username,"二次验证失败")
            abort(403,"请核对当前管理员密码")


def headers(response):
    h=response.headers
    h["X-Content-Type-Options"]="nosniff"
    h["X-Frame-Options"]="DENY"
    h["Referrer-Policy"]="same-origin"
    h["Permissions-Policy"]="camera=(), microphone=(), geolocation=()"
    h["Content-Security-Policy"]="default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'"
    h["Strict-Transport-Security"]="max-age=31536000"
    if request.endpoint!="static":
        h["Cache-Control"]="no-store"
    return response


def install(app):
    from routes.security import security_bp
    app.register_blueprint(security_bp)
    from markupsafe import Markup
    app.jinja_env.globals.update(csrf=csrf,role_names=ROLE_NAMES,mfa_status=mfa_status)
    app.jinja_env.globals["reauth"]=lambda:Markup('<input name="reauth" type="password" autocomplete="current-password" placeholder="当前管理员密码" aria-label="当前管理员密码" required>')
    app.before_request(guard)
    app.after_request(headers)
