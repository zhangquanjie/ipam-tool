import os, tempfile, subprocess, shutil
from datetime import datetime, timedelta
from flask import Blueprint, render_template, request, redirect, url_for, flash, send_file
from flask_login import login_required
from sqlalchemy import text  # 必须引入这个来执行原生 SQL
from extensions import db
from models import IPAddress, AutoDiscovery, Subnet, AuditLog
from utils import log, setting, set_setting, admin_required

system_bp = Blueprint('system', __name__)

@system_bp.route("/")
@login_required
def index():
    total = IPAddress.query.count()
    used = IPAddress.query.filter_by(status="used").count()
    free = IPAddress.query.filter_by(status="free").count()
    auto_total = AutoDiscovery.query.count()
    recent = AutoDiscovery.query.filter(AutoDiscovery.last_seen >= datetime.utcnow()-timedelta(hours=24)).count()
    return render_template("index.html", total=total, used=used, free=free, auto_total=auto_total, recent=recent, subnets=Subnet.query.order_by(Subnet.cidr).all())

@system_bp.route("/settings", methods=["GET", "POST"])
@login_required
@admin_required
def settings():
    if request.method == "POST":
        name = request.form.get("system_name", "").strip()
        interval = request.form.get("scan_interval_minutes", "10").strip()
        try:
            if not name: raise ValueError("系统名称不能为空")
            iv = max(1, int(interval))
            set_setting("system_name", name); set_setting("scan_interval_minutes", str(iv))
            log("修改系统设置", f"{name}, scan={iv}m"); flash("系统设置已更新", "success")
        except Exception as e: flash(str(e), "danger")
    return render_template("settings.html", scan_interval=setting("scan_interval_minutes", "10"))

@system_bp.route("/audit")
@login_required
@admin_required
def audit(): 
    return render_template("audit.html", logs=AuditLog.query.order_by(AuditLog.id.desc()).limit(500).all())

@system_bp.route("/backup")
@login_required
@admin_required
def backup_database():
    try:
        tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".sql")
        tmp.close()
        db_url = os.getenv("DATABASE_URL", "")
        if db_url.startswith("postgresql"):
            subprocess.run(["pg_dump", "-c", db_url.replace("postgresql+psycopg://","postgresql://"), "-f", tmp.name], check=True, capture_output=True)
        else:
            shutil.copy("instance/ipam.db", tmp.name)
        
        filename = f"ipam_backup_{datetime.now().strftime('%Y%m%d_%H%M')}.sql"
        return send_file(tmp.name, as_attachment=True, download_name=filename)
    except Exception as e:
        flash("备份失败: " + str(e), "danger"); return redirect(url_for("system.settings"))

@system_bp.route("/restore", methods=["POST"])
@login_required
@admin_required
def restore_database():
    file = request.files.get("backup_file")
    if not file:
        flash("请选择备份文件", "danger"); return redirect(url_for("system.settings"))
        
    tmp_path = ""
    try:
        tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".sql")
        file.save(tmp.name)
        tmp.close()
        tmp_path = tmp.name
        
        db_url = os.getenv("DATABASE_URL", "")
        if db_url.startswith("postgresql"):
            # 1. 【核弹级清场】：强制踢出除当前进程外的所有 PostgreSQL 连接
            try:
                db.session.execute(text("""
                    SELECT pg_terminate_backend(pid) 
                    FROM pg_stat_activity 
                    WHERE datname = current_database() AND pid <> pg_backend_pid();
                """))
                db.session.commit()
            except Exception:
                db.session.rollback()
                
            # 2. 释放当前连接池
            db.engine.dispose()
            
            # 3. 执行导入，并增加 120 秒防卡死超时机制
            result = subprocess.run(
                ["psql", db_url.replace("postgresql+psycopg://","postgresql://"), "-f", tmp_path], 
                capture_output=True, text=True, timeout=120
            )
            if result.returncode != 0:
                raise Exception(result.stderr or "数据库导入异常。")
        else:
            shutil.copy(tmp_path, "instance/ipam.db")
            
        flash("数据库恢复完成！请核对数据是否生效。", "success")
        log("系统维护", "执行了系统数据库还原")
        
    except subprocess.TimeoutExpired:
        flash("导入超时！可能因为后台数据库锁未能完全释放，请重启容器后重试。", "danger")
    except Exception as e:
        flash("恢复失败: " + str(e), "danger")
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try: os.remove(tmp_path)
            except: pass
            
    return redirect(url_for("system.settings"))
