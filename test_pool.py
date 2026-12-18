import csv, io
import os
import socket
import unittest
from unittest.mock import patch

from extensions import db
from datetime import datetime, timedelta
from models import NetworkEvent, AutoDiscovery, IPAddress, NetworkDevice, Subnet, User
from scanner import save_discovery, scheduled_scan_tick
from utils import set_setting


from flask.testing import FlaskClient
from models import LoginFactor
from utils import encrypt_secret
import pyotp


class FormClient(FlaskClient):
    def post(self,*args,**kwargs):
        with self.session_transaction() as state:
            token=state.setdefault("csrf","unit-test-csrf")
        kwargs.setdefault("headers",{}).setdefault("X-CSRF-Token",token)
        data=kwargs.setdefault("data",{})
        if isinstance(data,dict):
            data.setdefault("reauth","example-pass")
            if args[0]=="/login":
                data["otp"]=pyotp.TOTP(self.secret).now()
        return super().post(*args,**kwargs)


class PoolTest(unittest.TestCase):
    def setUp(self):
        with patch.dict(os.environ, DATABASE_URL="sqlite://"), patch("scanner.start_scheduler"):
            from app import create_app
            self.app = create_app()
        self.app.testing = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        db.create_all()
        user = User(username="tester", role="admin")
        user.set_password("example-pass")
        db.session.add(user)
        self.device = NetworkDevice(name="router", host="10.0.0.1")
        db.session.add(self.device)
        db.session.commit()
        self.app.test_client_class=FormClient
        self.client = self.app.test_client()
        self.client.secret = pyotp.random_base32()
        db.session.add(LoginFactor(user_id=user.id,secret=encrypt_secret(self.client.secret)))
        db.session.commit()
        self.client.post("/login", data=dict(username="tester", password="example-pass"))

    def tearDown(self):
        db.session.remove()
        db.engine.dispose()
        self.ctx.pop()

    def test_pool(self):
        def observe(mac):
            save_discovery(self.device, [dict(ip="192.168.2.10", mac=mac)], "snmpv3")
        observe("aa:bb:cc:dd:ee:02")
        for i in (2, 3):
            self.client.post("/subnets", data=dict(cidr=f"192.168.{i}.0/24", name="test", address_mode="pool"))
        self.assertEqual(IPAddress.query.count(), 508)
        item = IPAddress.query.filter_by(ip="192.168.2.10").one()
        self.assertEqual(item.status, "used")
        self.assertIn("address-meter", self.client.get("/pool").text)
        self.client.post("/subnets", data=dict(cidr="10.10.0.0/24", name="Office", address_mode="manual"))
        db.session.add(Subnet(name="Discovered", cidr="10.11.0.0/24", auto_created=True))
        db.session.commit()
        overview = self.client.get("/").text
        self.assertIn("4 个网段 · 1016 个主机地址", overview)
        self.assertIn("候选空闲 1015", overview)
        self.assertIn("Discovered", overview.split("</section>")[0])
        self.assertIn("Discovered", overview)
        self.assertIn("capacity-ring", overview)
        self.assertIn("Office", overview)
        self.assertTrue(AutoDiscovery.query.first().is_in_ledger)
        observe("aa:bb:cc:dd:ee:03")
        self.assertEqual(item.mac, "aa:bb:cc:dd:ee:03")
        batch = AutoDiscovery.query.order_by(AutoDiscovery.first_seen.desc()).first().first_seen.isoformat()
        path = f"/devices/{self.device.id}/additions?batch={batch}"
        self.assertIn("/additions?batch=", self.client.get("/devices").text)
        html = self.client.get(path).text
        self.assertIn("aa:bb:cc:dd:ee:03", html)
        self.assertNotIn("aa:bb:cc:dd:ee:02", html)
        self.assertIn("上一批新增", html)
        item.mac = "aa:bb:cc:dd:ee:04"
        db.session.commit()
        observe("aa:bb:cc:dd:ee:05")
        self.assertEqual(item.mac, "aa:bb:cc:dd:ee:04")
        self.client.post(f"/ips/{item.id}/delete")
        self.assertEqual(IPAddress.query.count(), 508)
        for path in ("/", "/pool", "/pool?subnet=1", "/subnets", "/manual", "/users", "/devices",
                     "/audit", "/settings", "/auto", "/history", "/subnets/1/available"):
            r = self.client.get(path)
            self.assertEqual(r.status_code, 200, path)
        url = "/pool?subnet=1&size=10"
        page = self.client.get(url).text
        self.assertLess(page.index("192.168.2.2<"), page.index("192.168.2.10<"))
        self.assertNotIn("192.168.2.11<", page)
        self.assertNotIn("192.168.2.10<", self.client.get(url+"&status=free").text)
        self.assertIn("192.168.2.10<", self.client.get(url+"&status=used").text)
        self.assertIn("192.168.2.11<", self.client.get(url+"&page=2").text)
        self.assertIn("192.168.2.254<", self.client.get(url+"&sort_by=ip&order=desc").text)
        self.assertIn("192.168.2.254<", self.client.get("/subnets/1/available?order=desc").text)

    def test_syslog(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            sock.settimeout(2)
            set_setting("syslog_host", "127.0.0.1")
            set_setting("syslog_port", str(sock.getsockname()[1]))
            LoginFactor.query.first().counter=-1
            db.session.commit()
            self.client.post("/login", data=dict(username="tester", password="example-pass"))
            msg = sock.recv(4096).decode()
            self.assertIn("登录成功", msg)
            self.assertNotIn("example-pass", msg)

            self.client.post("/subnets", data=dict(cidr="10.0.0.0/24", name="test", address_mode="pool"))
            self.assertIn("创建网段", sock.recv(4096).decode())
            rows = [dict(ip="10.0.0.10", mac="aa:bb:cc:dd:ee:01")]
            with patch("scanner.collect_snmpv3", return_value=(rows, [])):
                scheduled_scan_tick(self.app)
            msg = sock.recv(4096).decode()
            self.assertIn("自动扫描", msg)
            self.assertIn("新增接入历史 1 条", msg)
            self.assertIn("更新地址池 1 条", msg)
            self.assertEqual(IPAddress.query.filter_by(ip="10.0.0.10").one().mac, rows[0]["mac"])

    def test_switch_and_import(self):
        def upload(path, rows):
            buf = io.StringIO()
            writer = csv.DictWriter(buf, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
            return self.client.post(path, data={"file": (io.BytesIO(buf.getvalue().encode()), "test.csv")})

        self.assertEqual(self.client.get("/import").status_code, 404)
        for path in ["/manual/import", "/pool/import", "/manual/import-template.csv"]:
            self.assertEqual(self.client.get(path).status_code, 200)
        cidr = "192.168.1.0/29"
        self.client.post("/subnets", data=dict(name="test", cidr=cidr, address_mode="manual"))
        rows = [{"所属网段": cidr, "IP": f"192.168.1.{i}", "MAC": f"00:11:22:33:44:0{i}",
                 "负责人": "Original", "状态": "used"} for i in (1, 2)]
        self.assertEqual(upload("/manual/import", rows).status_code, 302)
        self.assertEqual(IPAddress.query.count(), 2)
        def switch(mode):
            return self.client.post("/subnets/1/edit", data=dict(name="test", address_mode=mode))
        self.assertEqual(switch("pool").status_code, 302)
        self.assertEqual(IPAddress.query.count(), 6)
        self.assertIn("未写入", upload("/manual/import", rows).text)
        template = self.client.get("/pool/import-template.csv?subnet=1")
        entries = list(csv.DictReader(io.StringIO(template.data.decode("utf-8-sig"))))
        self.assertEqual([x["MAC"] for x in entries], [x["MAC"] for x in rows])
        entries[0]["负责人"] = "Updated"
        first = IPAddress.query.filter_by(ip=rows[0]["IP"]).one()
        for wrong in [{"MAC": rows[0]["MAC"]}, {"IP": rows[0]["IP"]}, {"所属网段":"192.168.0.0/24"},
                      {"IP":"192.168.1.3"}, {"MAC":""}]:
            response = upload("/pool/import", [entries[0], {**entries[1], **wrong}])
            self.assertIn("未写入", response.text)
            self.assertEqual(first.owner, "Original")
        self.assertEqual(upload("/pool/import?subnet=1", entries).status_code, 302)
        self.assertEqual(first.owner, "Updated")
        self.assertEqual(IPAddress.query.filter_by(ip=rows[1]["IP"]).one().owner, "Original")
        item = IPAddress.query.filter_by(ip="192.168.1.3").one()
        item.note = "Keep"
        db.session.commit()
        self.assertEqual(switch("manual").status_code, 302)
        self.assertEqual(IPAddress.query.count(), 3)
        self.assertEqual(first.owner, "Updated")
        self.assertEqual(item.note, "Keep")
        self.assertEqual(switch("pool").status_code, 302)
        self.assertEqual(IPAddress.query.count(), 6)

    def test_monitoring(self):
        self.client.post("/subnets", data=dict(name="map", cidr="10.0.0.0/24", address_mode="pool"))
        ip = "10.0.0.12"
        a, b = "00:11:22:33:44:55", "00:11:22:33:44:66"
        def observe(*macs):
            save_discovery(self.device, [dict(ip=ip, mac=m) for m in macs], "snmpv3")
        observe(a, a)
        self.assertEqual(NetworkEvent.query.count(), 0)
        with patch("utils.send_syslog") as sent:
            set_setting("syslog_host", "127.0.0.1")
            observe(b)
            self.assertEqual(sent.call_args.args[2]["action"], "MAC 变化")
            observe(b, a)
            observe(a, b)
            self.assertEqual(sent.call_count, 2)
        self.assertEqual(NetworkEvent.query.count(), 2)
        conflict = NetworkEvent.query.filter_by(kind="conflict").one()
        self.assertEqual(conflict.occurrences, 2)
        item = IPAddress.query.filter_by(ip=ip).one()
        self.assertEqual(item.mac, b)
        html = self.client.get("/pool/1/matrix").text
        self.assertEqual(html.count("address-tile tile-"), 256)
        self.assertIn("address-tile tile-conflict", html)
        self.assertIn("疑似 IP 冲突", self.client.get("/events").text)
        with self.client.session_transaction() as session:
            token = session["event_token"]
        resp = self.client.post(f"/events/{conflict.id}", data=dict(token=token, state="allow"))
        self.assertEqual(resp.status_code, 302)
        observe(b)
        observe(a, b)
        self.assertEqual(NetworkEvent.query.filter_by(state="ignored").count(), 1)
        observe(b)
        self.assertNotIn("address-tile tile-conflict", self.client.get("/pool/1/matrix").text)
        item.mac = a
        stamp = datetime.utcnow()-timedelta(days=91)
        AutoDiscovery.query.filter_by(mac=a).one().last_seen = stamp
        db.session.commit()
        self.assertIn(ip, self.client.get("/offline?age=long").text)
        self.assertNotIn(ip, self.client.get("/offline?age=active").text)
        self.assertIn("address-tile tile-idle", self.client.get("/pool/1/matrix").text)
        self.assertIn("候选空闲", self.client.get("/").text)
        self.assertEqual(item.status, "used")

    def test_nearby_collectors(self):
        other = NetworkDevice(name="peer", host="10.0.0.2")
        db.session.add(other)
        db.session.commit()
        ip = "10.0.0.33"
        save_discovery(self.device, [dict(ip=ip, mac="001122334455")], "snmpv3")
        save_discovery(other, [dict(ip=ip, mac="001122334466")], "snmpv3")
        self.assertEqual(NetworkEvent.query.one().kind, "conflict")
