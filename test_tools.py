from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
import unittest
from unittest.mock import Mock, patch

import test_pool
import test_dhcp
from extensions import db
from capacity_alerts import evaluate
from models import AuditLog, DynamicLease, IPAddress, Subnet, User
from routes.capacity import subnet_capacities
from lease_reader import parse_leases
from dhcp_service import synchronize
from dhcp_h3c import parse_pools, DhcpError

TABLE = """IP address Client identifier Lease expiration Type
192.168.1.9   0100-1122-3344-88  Dec 18 12:00:00 2099 Auto(C)
192.168.1.8   0011-2233-4444    Unlimited Static(C)"""


class Tools(unittest.TestCase):
    setUp = test_pool.PoolTest.setUp
    tearDown = test_pool.PoolTest.tearDown

    def lease(self):
        rows = parse_leases(TABLE, timezone(timedelta(hours=5)))
        self.assertEqual(list(rows), ["192.168.1.9"])
        x = DynamicLease(device_id=self.device.id, pool="WLAN-Client", ip="192.168.1.9",
                         last_seen=datetime.utcnow(), **rows["192.168.1.9"])
        db.session.add(x)
        db.session.commit()
        self.assertEqual(x.expires.hour, 7)
        return x

    def test_scheduler(self):
        from scanner import start_scheduler
        with patch("scanner.BackgroundScheduler") as scheduler:
            start_scheduler(self.app)
            scheduler.return_value.start.assert_called_once()
            self.assertEqual({c.kwargs["id"] for c in scheduler.return_value.add_job.call_args_list},
                             {"leases","capacity","ipam_dhcp","ipam_auto_scan","backup","nas"})

    def test_dashboard_hundred(self):
        for i in range(100):
            db.session.add(Subnet(name=f"net-{i}", cidr=f"10.1.{i}.0/24",
                                  gateway="10.1.99.1" if i == 99 else None))
        db.session.commit()
        for path, marker in [("/", "1 / 20"), ("/?chart=999", "20 / 20")]:
            html = self.client.get(path).get_data(as_text=True)
            self.assertEqual(html.count('class="plot-row"'), 5)
            self.assertIn(marker, html)
            self.assertIn("100 个网段 · 25400 个主机地址", html)
            self.assertIn("候选空闲 25399", html)
            if path == "/":
                self.assertIn("<b>net-99 · 未绑定</b>", html)
                self.assertNotIn('class="card subnet-details" open', html)
        self.assertIn('class="card subnet-details" open',
                      self.client.get("/?page=2").get_data(as_text=True))

    def test_search(self):
        self.lease()
        for path in ["/leases", "/free-ranges", "/capacity-alerts", "/search", "/settings"]:
            self.assertEqual(self.client.get(path).status_code, 200)
        path = "/search?q=0011-2233-4488"
        self.assertIn(b"WLAN-Client", self.client.get(path).data)
        User.query.first().role = "user"
        db.session.commit()
        self.assertNotIn(b"WLAN-Client", self.client.get(path).data)

    def test_capacity(self):
        self.lease()
        s = Subnet(name="test", cidr="192.168.1.8/29", address_mode="pool")
        db.session.add(s)
        db.session.commit()
        db.session.add(IPAddress(subnet_id=s.id, ip="192.168.1.9",status="free"))
        db.session.commit()
        for state, expected in [("used", True), ("free", False)]:
            page = self.client.get(f"/pool?subnet={s.id}&status={state}")
            self.assertEqual(b"192.168.1.9" in page.data, expected)
        cap = subnet_capacities([s])[s.id]
        self.assertEqual(cap.free, 5)
        self.assertEqual(str(next(cap.runs(5))[0]), "192.168.1.10")
        self.assertFalse(list(cap.runs(6)))
        self.assertIn(b"192.168.1.14",self.client.get("/free-ranges").data)
        for n in range(10,15):
            db.session.add(IPAddress(ip=f"192.168.1.{n}",subnet_id=s.id,status="used"))
        db.session.commit()
        evaluate()
        evaluate()
        self.assertEqual(AuditLog.query.filter_by(action="地址容量预警").count(),1)
        self.assertIn(b"192.168.1.8/29", self.client.get("/capacity-alerts").data)
        IPAddress.query.delete()
        db.session.commit()
        evaluate()
        self.assertEqual(AuditLog.query.filter_by(action="地址容量恢复").count(),1)

    def test_conversion(self):
        test_dhcp.DhcpTests.enable(self)
        item = self.lease()
        switch = Mock()
        pools, bindings = parse_pools(test_dhcp.SAMPLE)
        after = {**bindings, (item.pool, item.ip):(item.mac, "255.255.254.0")}
        switch.snapshot.side_effect = [(pools, bindings), (pools, bindings), (pools, after)]
        switch.run.side_effect = [TABLE.replace("44-88","44-99"), "add 05:00:00", TABLE, "add 05:00:00",
            "IP address: 192.168.1.9/23\nType: Auto(C)\nClient identifier/Hardware address: 0100-1122-3344-88"]
        with patch("dhcp_service.connect",return_value=nullcontext(switch)):
            with self.assertRaises(DhcpError):
                synchronize(self.device.id, test_dhcp.NEW, lease=item)
            switch.push.assert_not_called()
            synchronize(self.device.id, test_dhcp.NEW, lease=item)
            switch.push.assert_called_once()
            self.assertEqual(DynamicLease.query.count(),0)
