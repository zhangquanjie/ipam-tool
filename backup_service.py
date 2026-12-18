"""Local daily snapshots on the persistent data volume."""
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import tempfile
import threading

from flask import current_app
from extensions import db
from time_display import zone
from utils import log, setting

_LOCK = threading.Lock()
_FILE = re.compile(r"(auto|manual)_\d{8}_\d{6}_\d{6}\.sql")
DEFAULT = "on 02:00 14"


def config():
    enabled, clock, keep = setting("backup_schedule", DEFAULT).split()
    return enabled == "on", clock, int(keep)


def directory():
    return Path(current_app.config["BACKUP_DIR"])


def snapshots():
    return sorted((p for p in directory().glob("*.sql") if _FILE.fullmatch(p.name)
                   and not p.is_symlink() and p.is_file()), key=lambda p:p.stat().st_mtime, reverse=True)


def pg_environment():
    url = db.engine.url
    env = os.environ.copy()
    for key,value in dict(PGHOST=url.host, PGPORT=url.port, PGUSER=url.username,
                          PGPASSWORD=url.password, PGDATABASE=url.database).items():
        if value is not None:
            env[key] = str(value)
    return env


def compatible_header(path):
    # pg_dump 17 emits this session setting even for a PostgreSQL 16 source.
    # Comment out only the exact preamble line, never user data in COPY blocks.
    if db.engine.dialect.server_version_info >= (17,):
        return
    with open(path, "r+b") as file:
        header = file.read(2048).split(b"SET client_encoding", 1)[0]
        if b"PostgreSQL database dump" not in header:
            return
        offset = header.find(b"\nSET transaction_timeout = 0;\n")
        if offset >= 0:
            file.seek(offset + 1)
            file.write(b"-- ")


def dump(path):
    url = db.engine.url
    if url.get_backend_name() == "postgresql":
        env = pg_environment()
        subprocess.run(["pg_dump","--clean","--if-exists","--no-owner","--no-acl","--file",str(path)],
                       env=env, check=True, capture_output=True, timeout=600)
        compatible_header(path)
        with path.open("rb") as f:
            f.seek(max(0,path.stat().st_size-1024))
            if b"PostgreSQL database dump complete" not in f.read():
                raise ValueError("incomplete dump")
    elif url.get_backend_name() == "sqlite":
        dest = sqlite3.connect(str(path))
        try:
            db.session.connection().connection.driver_connection.backup(dest)
            if dest.execute("pragma integrity_check").fetchone()[0] != "ok":
                raise ValueError("invalid snapshot")
        finally:
            dest.close()
    else:
        raise ValueError("unsupported database")


def run_backup(automatic=False, now=None):
    if not _LOCK.acquire(blocking=False):
        if automatic:
            return
        raise RuntimeError("busy")
    temp = None
    try:
        current = now or datetime.now(timezone.utc)
        local = current.astimezone(zone())
        enabled, clock, keep = config()
        if automatic:
            if not enabled or local.strftime("%H:%M") < clock:
                return
            if any(p.name.startswith("auto_") and datetime.fromtimestamp(p.stat().st_mtime, zone()).date()
                   >= local.date() for p in snapshots()):
                return
            last = setting("backup_failed_at")
            if last and current.timestamp()-float(last) < 1800:
                return
        folder = directory()
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        prefix = "auto" if automatic else "manual"
        path = folder / (prefix + current.strftime("_%Y%m%d_%H%M%S_%f.sql"))
        with tempfile.NamedTemporaryFile(dir=folder, prefix=".ipam-", delete=False) as f:
            temp = Path(f.name)
        dump(temp)
        if not temp.stat().st_size:
            raise ValueError("empty dump")
        os.chmod(temp, 0o600)
        with temp.open("r+b") as f:
            os.fsync(f.fileno())
        os.replace(temp, path)
        temp = None
        log("自动备份成功" if automatic else "手动备份成功", f"{path.name} · {path.stat().st_size} 字节")
        try:
            from nas_service import enqueue
            enqueue(path)
        except Exception:
            db.session.rollback()
            log("NAS 入队失败", path.name)
        if automatic:
            for old in [p for p in snapshots() if p.name.startswith("auto_")][keep:]:
                try:
                    old.unlink()
                except OSError:
                    log("过期备份清理失败",old.name)
        return path
    except Exception as exc:
        db.session.rollback()
        if automatic:
            from utils import set_setting
            set_setting("backup_failed_at", str(datetime.now(timezone.utc).timestamp()))
        log("自动备份失败" if automatic else "手动备份失败", type(exc).__name__)
        raise RuntimeError("backup failed") from None
    finally:
        try:
            if temp:
                temp.unlink(missing_ok=True)
        finally:
            _LOCK.release()


def scheduled_backup(app):
    with app.app_context():
        run_backup(automatic=True)
