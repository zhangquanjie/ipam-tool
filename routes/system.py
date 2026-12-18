from time_display import zones, local_time
from datetime import timezone
from .monitor import dashboard_counts
from ipaddress import ip_address
import secrets
from flask import session, abort
from .lists import paginate
from .capacity import subnet_capacities
from pool import hosts
import os, tempfile, subprocess, shutil
from datetime import datetime, timedelta
from flask import Blueprint, render_template, request, redirect, url_for, flash, send_file
from flask_login import login_required
from sqlalchemy import text  # 必须引入这个来执行原生 SQL
from extensions import db
from models import IPAddress, AutoDiscovery, Subnet, AuditLog, NetworkEvent
from utils import log, setting, set_setting, admin_required

system_bp = Blueprint('system', __name__)

@system_bp.route("/")
@login_required
def index():
    query = hosts(IPAddress.query, Subnet.query.filter_by(address_mode="pool").all())
    total = query.count()
    p = paginate(Subnet.query, Subnet, "cidr")
    from models import DhcpBinding, DynamicLease, current_leases
    def matches(model):
        return db.and_(model.ip == IPAddress.ip, db.or_(Subnet.device_id.is_(None),
                                                        model.device_id == Subnet.device_id))
    reserved = db.or_(DhcpBinding.query.filter_by(active=True).filter(matches(DhcpBinding)).exists(),
                      current_leases().filter(matches(DynamicLease)).exists())
    joined = query.join(Subnet)
    used = joined.filter(db.or_(IPAddress.status == "used", db.and_(IPAddress.status == "free", reserved))).count()
    free = joined.filter(Subnet.address_mode == "pool", IPAddress.status == "free", ~reserved,
                         ~NetworkEvent.query.filter_by(active=True).filter(matches(NetworkEvent)).exists()).count()
    included = Subnet.query.all()
    caps = subnet_capacities(included)
    # Rank all subnets before slicing. Keep totals independent of both pagers.
    ranked = sorted(included, key=lambda s: (not caps[s.id].total, caps[s.id].percent, s.id))
    limit = 5
    pages = max(1, (len(ranked) + limit - 1) // limit)
    page = min(pages, max(1, request.args.get("chart", 1, type=int)))
    chart = dict(total=len(ranked), page=page, pages=pages,
                 rows=ranked[(page-1)*limit:page*limit])
    capacity = sum(caps[s.id].total for s in included)
    remaining = sum(caps[s.id].free for s in included)
    auto_total = AutoDiscovery.query.count()
    recent = AutoDiscovery.query.filter(AutoDiscovery.last_seen >= datetime.utcnow()-timedelta(hours=24)).count()
    events, idle = dashboard_counts()
    return render_template("index.html", events=events, idle=idle, caps=caps, capacity=capacity, remaining=remaining,
                           chart=chart, total=total, used=used, free=free, auto_total=auto_total, recent=recent, subnets=p.items, pagination=p)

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
    return render_template("settings.html", zones=zones(), utc_now=datetime.now(timezone.utc), scan_interval=setting("scan_interval_minutes", "10"),
                           syslog_host=setting("syslog_host", ""), syslog_port=setting("syslog_port", "514"),
                           token=session.setdefault("syslog_token", secrets.token_hex(32)))


@system_bp.post("/settings/syslog")
@login_required
@admin_required
def configure_syslog():
    if not session.get("syslog_token") or request.form.get("token") != session["syslog_token"]:
        abort(400)
    try:
        host = request.form.get("host", "").strip()
        if host:
            host = str(ip_address(host))
        port = int(request.form.get("port", "514"))
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        flash("请填写有效的 IP 地址和端口", "danger")
        return redirect(url_for("system.settings"))
    if not host:
        log("关闭 Syslog")
    set_setting("syslog_port", str(port))
    set_setting("syslog_host", host)
    if host:
        sent = log("启用并测试 Syslog", f"{host} UDP/{port}")
        flash("已保存并发出 UDP 测试日志，请在接收端核对。" if sent else "已保存，发送失败，请检查网络。",
              "success" if sent else "danger")
    else:
        flash("已关闭 Syslog 转发", "success")
    return redirect(url_for("system.settings"))

@system_bp.route("/audit")
@login_required
@admin_required
def audit(): 
    p = paginate(AuditLog.query.order_by(AuditLog.id.desc()), AuditLog)
    return render_template("audit.html", logs=p.items, pagination=p)

@system_bp.route("/backup")
@login_required
@admin_required
def backup_database():
    from backup_service import dump
    from pathlib import Path
    try:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "ipam.sql"
            dump(path)
            filename = local_time(datetime.now(timezone.utc), "ipam_backup_%Y%m%d_%H%M.sql")
            log("备份数据库")
            stream = tempfile.SpooledTemporaryFile(max_size=1024*1024)
            with path.open("rb") as source:
                shutil.copyfileobj(source, stream)
            stream.seek(0)
            response = send_file(stream, as_attachment=True, download_name=filename)
            response.cache_control.no_store = True
            return response
    except Exception as exc:
        log("下载备份失败",type(exc).__name__)
        flash("备份失败，请检查数据库连接及权限", "danger")
        return redirect(url_for("system.settings"))


@system_bp.route("/restore", methods=["POST"])
@login_required
@admin_required
def restore_database():
    if not session.get("syslog_token") or request.form.get("token") != session["syslog_token"]:
        abort(400)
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
            from backup_service import compatible_header, pg_environment
            compatible_header(tmp_path)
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
            db.session.remove()
            db.engine.dispose()
            
            # 3. 执行导入，并增加 120 秒防卡死超时机制
            result = subprocess.run(
                ["psql", "-X", "-v", "ON_ERROR_STOP=1", "--single-transaction", "-f", tmp_path], env=pg_environment(),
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
        flash("恢复失败，请检查备份文件、数据库版本及权限", "danger")
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try: os.remove(tmp_path)
            except: pass
            
    return redirect(url_for("system.settings"))

@system_bp.post("/settings/timezone")
@login_required
@admin_required
def configure_timezone():
    if not session.get("syslog_token") or request.form.get("token") != session["syslog_token"]:
        abort(400)
    name = request.form.get("timezone", "")
    if name not in zones():
        flash("无效的时区", "danger")
    else:
        old = setting("timezone", "UTC")
        set_setting("timezone", name)
        log("修改系统时区", f"{old} → {name}")
        flash(f"系统显示时区已设为 {name}", "success")
    return redirect(url_for("system.settings"))
