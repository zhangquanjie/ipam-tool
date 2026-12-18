import io
from tempfile import TemporaryDirectory
from unittest.mock import patch
from datetime import datetime,timedelta
import unittest

import test_pool
from backup_service import run_backup
from extensions import db
from models import NasTransfer, NasTarget, User
from nas_service import NasError, scheduled_nas, options, reveal
from nas_transport import deliver,TransferError


class NasTests(unittest.TestCase):
    tearDown=test_pool.PoolTest.tearDown

    def setUp(self):
        test_pool.PoolTest.setUp(self)
        temp=TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.app.config["BACKUP_DIR"]=temp.name
        self.url="/backups/nas"
        self.assertEqual(self.client.get(self.url).status_code,200)
        with self.client.session_transaction() as sess:
            token=sess["backup_token"]
        self.form=dict(token=token,protocol="smb",host="nas.invalid",share="Backup",folder="/IPAM",
                       user="demo",password="private-test",action="enable")

    @patch("nas_service.transfer")
    def test_queue(self,send):
        self.client.post(self.url,data=self.form)
        target=NasTarget.query.one()
        self.assertNotIn(self.form["password"],target.credentials)
        self.assertNotIn(reveal(target.archive_key),self.client.get(self.url).text)
        self.assertEqual(self.client.get("/backups").status_code,200)
        file=run_backup()
        job=NasTransfer.query.one()
        send.side_effect=NasError("offline")
        scheduled_nas(self.app)
        db.session.expire_all()
        self.assertEqual(job.status,"retry")
        self.assertTrue(file.exists())
        scheduled_nas(self.app)
        db.session.expire_all()
        self.assertEqual(job.attempts,1)
        job.updated=datetime.utcnow()-timedelta(minutes=31)
        db.session.commit()
        send.side_effect=None
        scheduled_nas(self.app)
        db.session.expire_all()
        self.assertEqual(job.status,"success")
        self.assertEqual(job.attempts,2)
        run_backup()
        self.client.post(self.url,data={**self.form,"action":"disable"})
        scheduled_nas(self.app)
        db.session.expire_all()
        self.assertEqual(NasTransfer.query.filter_by(status="pending").count(),1)

    @patch("nas_service.transfer")
    def test_protection(self,send):
        self.assertEqual(self.client.post(self.url,data={}).status_code,400)
        self.client.post(self.url,data={**self.form,"action":"test"})
        self.assertFalse(NasTarget.query.count())
        self.client.post(self.url,data=self.form)
        self.client.post(self.url,data={**self.form,"host":"other.invalid","password":""})
        self.assertEqual(send.call_count,2)
        self.assertEqual(NasTarget.query.one().options["host"],"nas.invalid")
        form=dict(action="key",token=self.form["token"])
        self.assertEqual(self.client.post(self.url,data=form).status_code,302)
        r=self.client.post(self.url,data={**form,"admin_password":"example-pass"})
        self.assertIn(reveal(NasTarget.query.one().archive_key),r.text)
        self.assertTrue(r.cache_control.no_store)
        User.query.first().role="user"
        db.session.commit()
        self.assertNotEqual(self.client.get(self.url).status_code,200)

    def test_protocols(self):
        for protocol in ("smb","nfs","ftp","sftp","webdav"):
            cfg=options({**self.form,"protocol":protocol})
            self.assertEqual(cfg["folder"],"/IPAM")
            with self.assertRaises(NasError):
                options({**self.form,"protocol":protocol,"folder":"../other"})
        with patch("nas_transport.FTP") as ftp:
            ftp.return_value.read.side_effect=lambda name,consume:consume(b"incorrect")
            with self.assertRaises(TransferError):
                deliver({"protocol":"ftp","folder":"/"},io.BytesIO(b"hello"),"backup")
            ftp.return_value.move.assert_not_called()
            ftp.return_value.delete.assert_called_once()
