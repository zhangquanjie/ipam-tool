from .lists import paginate
import secrets
from flask import Blueprint, render_template, request, redirect, url_for, flash, session, abort
from flask_login import login_user, logout_user, login_required, current_user
from extensions import db
from models import User
from utils import log, admin_required

auth_bp = Blueprint('auth', __name__)

@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = User.query.filter_by(username=request.form.get("username", "").strip()).first()
        if u and u.check_password(request.form.get("password", "")): 
            login_user(u)
            log("登录成功")
            return redirect(url_for("system.index")) # 重构后首页归system蓝图管
        log("登录失败", request.form.get("username", "")[:64])
        flash("用户名或密码错误", "danger")
    return render_template("login.html")

@auth_bp.route("/logout")
@login_required
def logout(): 
    log("退出登录")
    logout_user()
    return redirect(url_for("auth.login"))

@auth_bp.route("/users", methods=["GET", "POST"])
@login_required
@admin_required
def users():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        if User.query.filter_by(username=username).first(): 
            flash("用户名已存在", "danger")
        else:
            u = User(username=username, role=request.form.get("role", "user"))
            u.set_password(password)
            db.session.add(u); db.session.commit()
            log("创建用户", username); flash("用户创建成功", "success")
    token = session.setdefault("password_token", secrets.token_hex(32))
    p = paginate(User.query, User)
    return render_template("users.html", users=p.items, pagination=p, password_token=token)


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
    elif len(password.strip()) < 8:
        flash("新密码至少需要 8 个字符", "danger")
    elif password != request.form.get("confirm_password"):
        flash("两次输入的新密码不一致", "danger")
    else:
        user.set_password(password)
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
        db.session.delete(u); db.session.commit()
        log("删除用户", name); flash("已删除用户", "success")
    return redirect(url_for("auth.users"))
