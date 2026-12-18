import base64
from datetime import datetime, timedelta
from ipaddress import ip_network
import io
import secrets
import time

from flask import Blueprint, request, render_template, session, redirect, url_for, flash, abort, g
from flask_login import current_user, login_required
import pyotp
import qrcode
from qrcode.image.svg import SvgPathImage
from werkzeug.security import check_password_hash, generate_password_hash

from extensions import db
from models import LoginEvent, LoginFactor, WebSession, AccessRule, User, IPAddress
from security import (AUTH_LOCK, IDLE, LIFETIME, source, allowed, live_rules, attempts,
                      blocked, failed, sign_in, password_ok, issue_activation, revoke)
from utils import log, admin_required, encrypt_secret, decrypt_secret
from .lists import paginate

security_bp=Blueprint("security",__name__)
DUMMY=generate_password_hash(secrets.token_hex(24))


def verify(factor, value):
    if not factor or not factor.secret or not value.isascii() or not value.isdigit() or len(value)!=6:
        return False
    otp=pyotp.TOTP(decrypt_secret(factor.secret))
    step=int(time.time())//30
    for n in (step,step-1,step+1):
        if n>factor.counter and secrets.compare_digest(otp.at(n*30),value):
            factor.counter=n
            return True
    return False


def login_page():
    name=request.form.get("username","").strip()[:128]
    status=200
    with AUTH_LOCK:
        rows=attempts(name)
        challenge=len(rows)>=3 or "captcha" in session
        if request.method=="POST":
            request.environ["ipam.operator"]=name or "anonymous"
            password=request.form.get("password","")[:256]
            code=request.form.get("otp","").strip()
            answer=decrypt_secret(session.pop("captcha",None))
            if blocked(name):
                flash("暂时限制登录，请稍后重试或联系管理员","danger")
                status=429
            else:
                user=User.query.filter_by(username=name).first()
                valid=not challenge or (answer and request.form.get("captcha","").strip().upper()==answer)
                if valid and check_password_hash(user.password_hash if user else DUMMY,password) and user:
                    factor=db.session.get(LoginFactor,user.id)
                    if factor and factor.activation and check_password_hash(factor.activation,code):
                        session.clear()
                        session["setup"]=[user.id,time.time(),secrets.token_hex(16)]
                        factor.setup_nonce=session["setup"][2]
                        factor.secret=encrypt_secret(pyotp.random_base32())
                        log("开始绑定动态口令",name)
                        return redirect(url_for("security.enroll"))
                    password_only = factor is None and user.role in ("user","viewer")
                    if password_only or (factor and not factor.activation and verify(factor,code)):
                        sign_in(user)
                        session["password_only"]=password_only
                        return redirect(url_for("system.index"))
                failed(name)
                challenge=len(attempts(name))>=3
                flash("登录失败，请核对账号、密码、动态口令或验证码","danger")
                if blocked(name):
                    status=429
        image=None
        if challenge:
            value="".join(secrets.choice("23456789ABCDEFGHJKLMNPQRSTUVWXYZ") for _ in range(5))
            session["captcha"]=encrypt_secret(value)
            letters="".join(f'<text x="{12+i*26}" y="32" transform="rotate({secrets.randbelow(25)-12} {12+i*26} 28)">{c}</text>' for i,c in enumerate(value))
            svg=f'<svg xmlns="http://www.w3.org/2000/svg" width="150" height="46" font-size="28" font-family="monospace"><rect width="150" height="46" fill="#e2edff"/>{letters}</svg>'
            image=base64.b64encode(svg.encode()).decode()
    return render_template("login.html",captcha=image),status


@security_bp.route("/activate",methods=["GET","POST"])
def enroll():
    setup=session.get("setup")
    if not setup or time.time()-setup[1]>600:
        return redirect("/login")
    with AUTH_LOCK:
        user=db.session.get(User,setup[0])
        factor=db.session.get(LoginFactor,setup[0])
        if not user or not factor or not factor.activation or not factor.secret or factor.setup_nonce!=setup[2] or blocked(user.username):
            return redirect("/login")
        if request.method=="POST":
            password=request.form.get("new_password","")
            if not password_ok(password) or password!=request.form.get("confirm_password") or user.check_password(password):
                flash("请使用与原密码不同的强密码，并核对两次输入","danger")
            elif not verify(factor,request.form.get("otp","").strip()):
                failed(user.username,"激活验证失败")
                flash("动态口令无效，请核对手机时间","danger")
            else:
                user.set_password(password)
                factor.activation=None
                factor.setup_nonce=None
                revoke(user.id)
                sign_in(user)
                log("完成动态口令绑定",user.username)
                return redirect("/")
        secret=decrypt_secret(factor.secret)
        uri=pyotp.TOTP(secret).provisioning_uri(name=user.username,issuer_name="IPAM")
        img=qrcode.make(uri,image_factory=SvgPathImage)
        buf=io.BytesIO()
        img.save(buf)
        return render_template("activate.html",qr=base64.b64encode(buf.getvalue()).decode(),secret=secret)


@security_bp.get("/security")
@login_required
@admin_required
def index():
    now=datetime.utcnow()
    sessions=WebSession.query.filter(WebSession.seen>now-IDLE,WebSession.started>now-LIFETIME).all()
    recent=LoginEvent.query.filter(LoginEvent.stamp>now-timedelta(hours=168)).all()
    points=[]
    for i in reversed(range(7)):
        end=now-timedelta(days=i)
        hits=[e for e in recent if end-timedelta(days=1)<e.stamp<=end]
        ok=sum(e.result=="登录成功" for e in hits)
        points.append((end,ok,len(hits)-ok))
    return render_template("security.html",sessions=sessions,rules=live_rules(),points=points,
        factors={f.user_id:f for f in LoginFactor.query.all()},users=User.query.all(),
        ip=source(),pagination=paginate(LoginEvent.query.order_by(LoginEvent.id.desc()),LoginEvent))


@security_bp.post("/security/revoke")
@login_required
@admin_required
def revoke_session():
    key=request.form.get("id","")
    if key=="all":
        WebSession.query.delete(synchronize_session=False)
    else:
        row=db.get_or_404(WebSession,int(key) if key.isdigit() else 0)
        db.session.delete(row)
    log("注销会话",key)
    return redirect("/security")


@security_bp.post("/security/rules")
@login_required
@admin_required
def rule():
    try:
        value=str(ip_network(request.form.get("network","").strip(),strict=False))
    except ValueError:
        abort(400)
    kind=request.form.get("kind")
    if kind not in ("allow","deny"):
        abort(400)
    if not AccessRule.query.filter_by(kind=kind,value=value).first():
        new=AccessRule(kind=kind,value=value)
        if not allowed(source(),live_rules()+[new]):
            flash("该规则会阻断当前访问，请先允许当前来源","danger")
        else:
            db.session.add(new)
            log("添加访问规则",kind+" "+value)
    return redirect("/security")


@security_bp.post("/security/rules/<int:rid>/remove")
@login_required
@admin_required
def remove_rule(rid):
    row=db.get_or_404(AccessRule,rid)
    if not allowed(source(),[r for r in live_rules() if r.id!=rid]):
        flash("删除后会阻断当前访问","danger")
        return redirect("/security")
    if row.kind in ("account","ip"):
        col=LoginEvent.username if row.kind=="account" else LoginEvent.ip
        LoginEvent.query.filter(col==row.value).update({"counted":False})
    db.session.delete(row)
    log("解除访问限制",f"{row.kind} {row.value}")
    return redirect("/security")


@security_bp.post("/security/reveal/<int:iid>")
@login_required
@admin_required
def reveal(iid):
    item=db.get_or_404(IPAddress,iid)
    value=decrypt_secret(item.login_password)
    log("查看台账密码",f"{item.ip} · 网段 #{item.subnet_id}")
    return render_template("credential.html",item=item,value=value)


@security_bp.post("/security/users/<int:uid>/reset")
@login_required
@admin_required
def reset(uid):
    user=db.get_or_404(User,uid)
    if uid==current_user.id:
        abort(400)
    code=secrets.token_urlsafe(24)
    issue_activation(user,code)
    log("重置动态口令",user.username)
    return render_template("issued.html",name=user.username,code=code)


@security_bp.post("/security/users/<int:uid>/role")
@login_required
@admin_required
def role(uid):
    user=User.query.filter_by(id=uid).with_for_update().first_or_404()
    role=request.form.get("role")
    if uid==current_user.id or role not in ("admin","user","viewer"):
        abort(400)
    user.role=role
    revoke(uid)
    factor=db.session.get(LoginFactor,uid)
    if role=="admin" and (not factor or factor.activation or not factor.secret):
        code=secrets.token_urlsafe(24)
        issue_activation(user,code)
        log("修改用户权限",f"{user.username} · 管理员 · 已签发激活码")
        return render_template("issued.html",name=user.username,code=code)
    log("修改用户权限",f"{user.username} · {role}")
    return redirect("/security")


@security_bp.post("/security/users/<int:uid>/disable-mfa")
@login_required
@admin_required
def disable_mfa(uid):
    user=User.query.filter_by(id=uid).with_for_update().first_or_404()
    if user.role not in ("user","viewer") or uid==current_user.id:
        abort(403)
    factor=db.session.get(LoginFactor,uid)
    if factor:
        db.session.delete(factor)
        revoke(uid)
        log("关闭动态口令",user.username)
        flash("已关闭该账号的动态口令并注销已有会话","success")
    return redirect(url_for("auth.users"))
