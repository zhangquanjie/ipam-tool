"""Single NAS destination, persistent upload queue and bounded transfer worker."""
from datetime import datetime, timedelta
import json
import re
import secrets
import subprocess
import sys
import threading
from pathlib import Path

from backup_service import snapshots
from extensions import db
from models import NasTarget, NasTransfer
from utils import _fernet, log

PROTOCOLS = {"smb":"SAMBA / SMB", "sftp":"SFTP", "ftp":"FTP / FTPS", "webdav":"WebDAV", "nfs":"NFS"}
PORTS = dict(smb=445, sftp=22, ftp=21, webdav=443, nfs=2049)
lock = threading.Lock()


class NasError(Exception):
    pass


def reveal(value):
    return _fernet().decrypt(value.encode()).decode()


def seal(value):
    return _fernet().encrypt(value.encode()).decode()


def options(form):
    protocol = form.get("protocol")
    if protocol not in PROTOCOLS:
        raise NasError("请选择协议")
    opts = {"protocol":protocol}
    for key in ("host","share","folder","user","pin"):
        value = form.get(key,"").strip()
        if len(value)>240 or any(ord(c)<32 for c in value):
            raise NasError("输入过长或包含控制字符")
        opts[key] = value
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,252}",opts["host"]):
        raise NasError("请输入主机名或 IPv4 地址，不含协议和路径")
    opts["tls"] = protocol in ("ftp","webdav") and form.get("tls")=="on"
    try:
        opts["port"] = 2049 if protocol=="nfs" else int(form.get("port") or PORTS[protocol])
        if not 1 <= opts["port"] <= 65535:
            raise ValueError()
        if protocol=="nfs":
            opts.update({k:int(form.get(k) or default) for k,default in (("version",3),("uid",65534),("gid",65534))})
            if opts["version"] not in (3,4) or not all(0<=opts[k]<2**31 for k in ("uid","gid")):
                raise ValueError()
    except ValueError:
        raise NasError("端口或 NFS 参数不正确") from None
    if protocol=="sftp" and opts["pin"] and not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}",opts["pin"]):
        raise NasError("SSH 指纹格式不正确")
    if protocol!="nfs" and not opts["user"]:
        raise NasError("请填写账号")
    if protocol in ("smb","nfs") and not opts["share"]:
        raise NasError("请填写共享名或 NFS 导出路径")
    if protocol=="smb" and "/" in opts["share"]:
        raise NasError("SMB 共享名与子目录请分开填")
    for key in ("share","folder"):
        value = opts[key]
        if "\\" in value or ":" in value or any(x in (".","..") for x in value.split("/")):
            raise NasError("路径请使用正斜杠，不能包含父目录")
    opts["folder"] = "/"+opts["folder"].strip("/")
    if protocol=="nfs":
        opts["share"] = "/"+opts["share"].strip("/")
    return opts


def transfer(cfg, path=None, name=None, key=None):
    if "\r" in cfg["password"] or "\n" in cfg["password"]:
        raise NasError("密码不能包含换行")
    payload = dict(config=cfg,path=str(path) if path else None,name=name,key=key)
    try:
        p = subprocess.run([sys.executable,str(Path(__file__).with_name("nas_transport.py"))],
            input=json.dumps(payload).encode(),capture_output=True,timeout=600 if path else 22)
    except subprocess.TimeoutExpired:
        raise NasError("连接或传输超时") from None
    if p.returncode:
        raise NasError(p.stdout.decode("utf8","replace").strip()[:160] or "传输进程异常，请检查协议及服务器状态")


def configure(form, save):
    cfg = options(form)
    current = db.session.get(NasTarget,1)
    password = form.get("password","")
    if cfg["protocol"]=="nfs":
        password = ""
    elif not password and current and cfg==current.options:
        password = reveal(current.credentials)
    elif not password and not (cfg["protocol"]=="sftp" and not cfg["pin"]):
        raise NasError("新增或变更连接时需重新填写密码")
    key = form.get("key","")
    if key and not 12<=len(key)<=128:
        raise NasError("独立解压密码长度应为 12 至 128 位")
    if key and key==password:
        raise NasError("解压密码不能与 NAS 密码相同")
    transfer(dict(cfg,password=password))
    if not save:
        return
    if not current:
        current = NasTarget(id=1)
        db.session.add(current)
    if current.options != cfg or key:
        current.generation = secrets.token_hex(16)
    current.options = cfg
    current.credentials = seal(password)
    if key or not current.archive_key:
        current.archive_key = seal(key or secrets.token_urlsafe(24))
    current.enabled = True
    current.checked_at = datetime.utcnow()
    log("启用 NAS 备份", destination(current))


def destination(target):
    cfg = target.options
    return f'{cfg["protocol"]} · {cfg["host"]}:{cfg["port"]} · {cfg["share"]}{cfg["folder"]}'


def enqueue(path, explicit=False):
    target = db.session.get(NasTarget,1)
    if not target or not target.enabled:
        if explicit:
            raise NasError("请先启用 NAS")
        return
    job = NasTransfer.query.filter_by(generation=target.generation,filename=path.name).first()
    if not job:
        job = NasTransfer(filename=path.name,generation=target.generation,destination=destination(target))
        db.session.add(job)
    elif explicit and job.status not in ("pending","running"):
        job.status,job.message,job.attempts = "pending","",0
    else:
        return
    job.updated = datetime.utcnow()
    log("加入 NAS 备份队列",path.name)


def scheduled_nas(app):
    with app.app_context(),lock:
        target = db.session.get(NasTarget,1)
        if not target or not target.enabled:
            return
        now = datetime.utcnow()
        job = NasTransfer.query.filter_by(generation=target.generation).filter(db.or_(
            NasTransfer.status=="pending",
            db.and_(NasTransfer.status=="retry",NasTransfer.updated<=now-timedelta(minutes=30)),
            db.and_(NasTransfer.status=="running",NasTransfer.updated<=now-timedelta(minutes=15))
        )).order_by(NasTransfer.id).first()
        if not job:
            return
        job.status, job.updated = "running",now
        job.attempts += 1
        job.message = ""
        cfg = target.options
        password, key = target.credentials, target.archive_key
        filename = job.filename
        db.session.commit()
        try:
            path = next((p for p in snapshots() if p.name==filename),None)
            if not path:
                raise NasError("本地文件不存在")
            name = "IPAM_"+filename[:-4]+"_"+secrets.token_hex(4)+".zip"
            transfer(dict(cfg,password=reveal(password)),path,name,reveal(key))
            job.status, job.message = "success",name
        except Exception as exc:
            job.message = str(exc) if isinstance(exc,NasError) else "无法读取凭据或备份文件"
            job.status = "retry" if job.attempts<4 else "failed"
        job.updated = datetime.utcnow()
        log("NAS 备份成功" if job.status=="success" else "NAS 备份失败",f"{filename} · {job.message}")
