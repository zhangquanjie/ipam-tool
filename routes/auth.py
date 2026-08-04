from flask import Blueprint, render_template, request, redirect, url_for, flash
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
            return redirect(url_for("system.index")) # 重构后首页归system蓝图管
        flash("用户名或密码错误", "danger")
    return render_template("login.html")

@auth_bp.route("/logout")
@login_required
def logout(): 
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
    return render_template("users.html", users=User.query.order_by(User.id).all())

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
