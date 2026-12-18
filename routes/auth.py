from .lists import paginate
import secrets
from flask import Blueprint, render_template, request, redirect, url_for, flash, session, abort
from flask_login import login_user, logout_user, login_required, current_user
from extensions import db
from models import User, LoginFactor
from security import password_ok, issue_activation, revoke
from utils import log, admin_required

auth_bp = Blueprint('auth', __name__)

@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    from .security import login_page
    return login_page()


@auth_bp.post("/logout")
@login_required
def logout():
    from flask import g
    db.session.delete(g.websession)
    log("退出登录")
    logout_user()
    session.clear()
    return redirect(url_for("auth.login"))

@auth_bp.route("/users", methods=["GET", "POST"])
@login_required
@admin_required
def users():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        if not username or len(username)>64 or not password_ok(password) or request.form.get("role") not in ("admin","viewer","user"):
            flash("请检查用户名、角色及密码强度","danger")
        elif User.query.filter_by(username=username).first():
            flash("用户名已存在", "danger")
        else:
            u = User(username=username, role=request.form.get("role", "user"))
            u.set_password(password)
            db.session.add(u)
            db.session.flush()
            if u.role!="admin" and request.form.get("enable_mfa")!="on":
                log("创建用户", username+" · 密码登录")
                flash("用户已创建，可使用用户名和密码登录","success")
                return redirect(url_for("auth.users"))
            code=secrets.token_urlsafe(24)
            issue_activation(u,code)
            log("创建用户", username)
            return render_template("issued.html",name=username,code=code)
    token = session.setdefault("password_token", secrets.token_hex(32))
    p = paginate(User.query, User)
    factors={f.user_id:f for f in LoginFactor.query.filter(LoginFactor.user_id.in_([u.id for u in p.items]))}
    return render_template("users.html", users=p.items, factors=factors, pagination=p, password_token=token)


@auth_bp.post("/users/<int:uid>/password")
@login_required
@admin_required
def change_password(uid):
    token = session.get("password_token")
    if not token or not secrets.compare_digest(token.encode(), request.form.get("token", "").encode()):
        abort(400)
    user = db.get_or_404(User, uid)
    password = request.form.get("new_password", "")
    if not current_user.check_password(request.form.get("current_password", "")):
        flash("当前管理员密码错误", "danger")
    elif not password_ok(password) or user.check_password(password):
        flash("请使用未重复的强密码，至少 12 位且包含三类字符", "danger")
    elif password != request.form.get("confirm_password"):
        flash("两次输入的新密码不一致", "danger")
    else:
        user.set_password(password)
        revoke(user.id)
        log("修改用户密码", user.username)
        session.pop("password_token", None)
        flash(f"已修改 {user.username} 的密码", "success")
    return redirect(url_for("auth.users"))

@auth_bp.post("/users/<int:uid>/delete")
@login_required
@admin_required
def delete_user(uid):
    u = db.get_or_404(User, uid)
    if u.id == current_user.id:
        flash("不能删除当前登录账号", "danger")
    else:
        name = u.username
        revoke(u.id)
        db.session.delete(u); db.session.commit()
        log("删除用户", name); flash("已删除用户", "success")
    return redirect(url_for("auth.users"))
