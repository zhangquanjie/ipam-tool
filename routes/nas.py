import secrets

from flask import Blueprint, request, session, flash, redirect, url_for, render_template, abort, make_response
from flask_login import login_required, current_user

from backup_service import snapshots
from extensions import db
from models import NasTarget, NasTransfer
from nas_service import PROTOCOLS, PORTS, configure, enqueue, lock, reveal, NasError
from utils import admin_required, log
from .lists import paginate

nas_bp = Blueprint("nas",__name__)


@nas_bp.route("/backups/nas", methods=["GET","POST"])
@login_required
@admin_required
def index():
    target = db.session.get(NasTarget,1)
    if request.method=="POST":
        if not session.get("backup_token") or session["backup_token"]!=request.form.get("token"):
            abort(400)
        action = request.form.get("action")
        if action=="key" and target:
            if not current_user.check_password(request.form.get("admin_password","")):
                log("领取 NAS 解压密码失败","身份验证失败")
                flash("管理员密码错误","danger")
            else:
                key = reveal(target.archive_key)
                log("领取 NAS 解压密码","已通过管理员密码验证")
                response = make_response("IPAM NAS ZIP password: "+key+"\n")
                response.headers["Content-Disposition"] = "attachment; filename=ipam-nas-key.txt"
                response.headers["Content-Type"] = "text/plain"
                response.cache_control.no_store = True
                return response
        elif not lock.acquire(blocking=False):
            flash("NAS 正在传输，请稍后重试","danger")
        else:
            try:
                if action in ("test","enable"):
                    configure(request.form,action=="enable")
                    if action=="test":
                        log("NAS 连接测试","读写校验通过")
                        if request.headers.get("X-IPAM-Test")=="1":
                            return {"ok":True,"message":"写入、回读、改名和删除成功。尚未保存，请点击验证并启用。"}
                    flash("已启用 NAS 备份，请另存解压密码" if action=="enable" else "测试文件写入、回读、改名和删除成功，未修改设置","success")
                elif action=="disable" and target:
                    target.enabled = False
                    log("暂停 NAS 备份")
                    flash("已暂停 NAS 传输，本地备份不受影响","success")
                elif action=="send":
                    name = request.form.get("filename")
                    file = next((f for f in snapshots() if f.name==name),None)
                    if not file:
                        abort(404)
                    enqueue(file,explicit=True)
                    flash("已提交异地备份，后台每分钟检查一次队列","success")
                else:
                    abort(400)
            except NasError as exc:
                db.session.rollback()
                log("NAS 操作未完成",str(exc))
                if action=="test" and request.headers.get("X-IPAM-Test")=="1":
                    return {"ok":False,"message":str(exc)}
                flash(str(exc),"danger")
            finally:
                lock.release()
        return redirect(url_for("nas.index"))
    p = paginate(NasTransfer.query.order_by(NasTransfer.updated.desc()),NasTransfer)
    return render_template("nas.html",target=target, cfg=target.options if target else {},
        protocols=PROTOCOLS,ports=PORTS,pagination=p,token=session.setdefault("backup_token",secrets.token_hex(32)))
