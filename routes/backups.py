from datetime import datetime, timezone
import re
import secrets

from flask import Blueprint, abort, flash, redirect, render_template, request, send_file, session, url_for
from flask_login import login_required

from backup_service import config, snapshots, run_backup
from models import AuditLog, NasTarget
from extensions import db
from utils import admin_required, log, set_setting
from .lists import size

backups_bp = Blueprint("backups", __name__, url_prefix="/backups")


@backups_bp.route("",methods=["GET","POST"])
@login_required
@admin_required
def index():
    if request.method == "POST":
        if not session.get("backup_token") or request.form.get("token") != session["backup_token"]:
            abort(400)
        action = request.form.get("action")
        if action == "configure":
            clock = request.form.get("clock","")
            keep = request.form.get("keep",0,type=int)
            if not re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d",clock) or not 1 <= keep <= 365:
                abort(400)
            enabled = "on" if request.form.get("enabled")=="on" else "off"
            value = f"{enabled} {clock} {keep}"
            set_setting("backup_schedule", value)
            log("修改定时备份", value)
            flash("备份计划已更新","success")
        elif action == "run":
            try:
                path = run_backup()
                flash(f"已生成 {path.name}","success")
            except RuntimeError:
                flash("备份正在运行或生成失败，请检查日志和剩余空间","danger")
        else:
            abort(400)
        return redirect(url_for("backups.index"))
    enabled, clock, keep = config()
    files = snapshots()
    n = size()
    pages = max(1,(len(files)+n-1)//n)
    page = min(pages,max(1,request.args.get("page",1,type=int)))
    rows = [(p.name, datetime.fromtimestamp(p.stat().st_mtime,timezone.utc), p.stat().st_size)
            for p in files[(page-1)*n:page*n]]
    last = AuditLog.query.filter(AuditLog.action.in_(["自动备份成功","自动备份失败"])).order_by(AuditLog.id.desc()).first()
    return render_template("backups.html", nas=db.session.get(NasTarget,1), enabled=enabled, clock=clock, keep=keep, rows=rows,last=last,
        token=session.setdefault("backup_token",secrets.token_hex(32)),
        pagination=dict(page=page,pages=pages,total=len(files),per_page=n))


@backups_bp.post("/download/<name>")
@login_required
@admin_required
def download(name):
    path = next((p for p in snapshots() if p.name==name),None)
    if not path:
        abort(404)
    log("下载数据库备份",name)
    response = send_file(path, as_attachment=True, download_name=name)
    response.cache_control.no_store = True
    return response
