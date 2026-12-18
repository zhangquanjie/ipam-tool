from datetime import datetime, timezone, timedelta
from tempfile import TemporaryDirectory
from unittest.mock import patch
import sqlite3
import unittest

import test_pool
from backup_service import run_backup, snapshots, directory
from extensions import db
from models import ChangeRecord, User, Subnet
from utils import set_setting


class Maintenance(unittest.TestCase):
    setUp = test_pool.PoolTest.setUp
    tearDown = test_pool.PoolTest.tearDown

    def test_change_history(self):
        self.client.post("/subnets",data=dict(name="Before",cidr="192.168.21.0/24"))
        s = Subnet.query.one()
        self.client.post(f"/subnets/{s.id}/edit",data=dict(name="After"))
        record = ChangeRecord.query.filter_by(operation="修改",category="网段").one()
        self.assertEqual(record.operator,"tester")
        self.assertEqual(record.changes["名称"],["Before","After"])
        s.name = "abort-test"
        db.session.flush()
        db.session.rollback()
        self.assertFalse(ChangeRecord.query.filter(ChangeRecord.target.contains("abort-test")).first())
        user = User.query.first()
        user.set_password("never-expose")
        db.session.commit()
        record = ChangeRecord.query.filter_by(operation="修改",category="用户").one()
        self.assertEqual(record.changes,{"登录密码":["已隐藏","已更新"]})
        html=self.client.get("/changes?operator=tester&q=Before").text
        self.assertIn("After",html)
        self.assertNotIn(user.password_hash,self.client.get("/changes").text)
        self.client.post(f"/subnets/{s.id}/delete")
        self.assertEqual(ChangeRecord.query.filter_by(operation="删除",category="网段").count(),1)

    def test_pg_compatibility(self):
        from backup_service import compatible_header
        from pathlib import Path
        with TemporaryDirectory() as root, patch.object(db.engine.dialect, "server_version_info", (16,)):
            file = Path(root) / "test.sql"
            file.write_bytes(b"-- PostgreSQL database dump\nSET transaction_timeout = 0;\nSET client_encoding = 'UTF8';\nSET transaction_timeout = 0;\n")
            compatible_header(file)
            self.assertEqual(file.read_bytes().count(b"SET transaction_timeout"), 1)

    def test_backup(self):
        with TemporaryDirectory() as temp:
            self.app.config["BACKUP_DIR"] = temp
            self.client.get("/backups")
            with self.client.session_transaction() as sess:
                token=sess["backup_token"]
            self.assertEqual(self.client.post("/backups",data={}).status_code,400)
            self.client.post("/backups",data=dict(token=token,action="configure",enabled="on",clock="02:00",keep=1))
            set_setting("timezone","UTC")
            now = datetime.now(timezone.utc).replace(hour=3)
            self.assertIsNone(run_backup(True,now-timedelta(hours=2)))
            manual = run_backup()
            old = directory()/"auto_20010101_010203_000001.sql"
            old.write_text("archived")
            import os
            os.utime(old,(1,1))
            path = run_backup(True,now)
            self.assertIsNone(run_backup(True,now))
            self.assertTrue(manual.exists())
            self.assertFalse(old.exists())
            self.assertEqual(len(snapshots()),2)
            with sqlite3.connect(path) as conn:
                self.assertEqual(conn.execute("select username from user").fetchone()[0],"tester")
            conn.close()
            response=self.client.post("/backups/download/"+path.name)
            self.assertEqual(response.data,path.read_bytes())
            response.close()
            self.assertEqual(self.client.post("/backups/download/other.sql").status_code,404)
            with patch("backup_service.dump",side_effect=TimeoutError):
                with self.assertRaises(RuntimeError):
                    run_backup()
            self.assertEqual(len(list(directory().iterdir())),2)
            User.query.first().role="user"
            db.session.commit()
            for route in ["/changes","/backups","/backups/download/"+path.name]:
                self.assertNotEqual(self.client.get(route).status_code,200)
