from datetime import datetime, timedelta, timezone
import unittest

import test_pool
from dhcp_service import store_snapshot
from extensions import db
from mac_vendor import vendor
from models import AccessHistory, AutoDiscovery, DhcpSource, NetworkDevice, DhcpDaily
from routes.trends import access_series, dhcp_series


class TrendTest(unittest.TestCase):
    setUp = test_pool.PoolTest.setUp
    tearDown = test_pool.PoolTest.tearDown

    def test_vendor(self):
        for mac in ("0011-2233-4455", "00:11:22:33:44:55", "001122334455"):
            self.assertEqual(vendor(mac), "CIMSYS Inc")
        self.assertEqual(vendor("82bf-764f-c0b4"), "本地管理地址")
        self.assertEqual(vendor("invalid"), "无效 MAC")
        self.assertEqual(vendor("ff:ff:ff:ff:ff:ff"), "广播地址")

    def test_scopes(self):
        other = NetworkDevice(name="other", host="10.0.0.2")
        db.session.add(other)
        db.session.flush()
        now = datetime.utcnow()
        for dev in (self.device, other):
            source = DhcpSource(device_id=dev.id, enabled=True, fingerprint="fixture")
            db.session.add(source)
            store_snapshot(source, {"WLAN": {}, "other": {}},
                           {("WLAN", "192.168.1.1"): ("00:11:22:33:44:55","255.255.255.0")}, now)
        db.session.commit()
        html = self.client.get("/dhcp?device=1&pool=WLAN&q=CIMSYS").text
        self.assertEqual(html.count("编辑描述"), 1)
        self.assertIn("CIMSYS Inc", html)
        self.assertNotIn("编辑描述", self.client.get("/dhcp?device=2&pool=other").text)
        source = db.session.get(DhcpSource, 1)
        store_snapshot(source, {"WLAN": {}, "other": {}}, {}, now)
        db.session.commit()
        self.assertEqual(DhcpDaily.query.count(), 4)
        days = [(now-timedelta(days=1)).date(), now.date()]
        self.assertIsNone(dhcp_series(days, 1, "WLAN")[0]["dhcp"])
        self.assertEqual(dhcp_series(days, 1, "WLAN")[1]["dhcp"], 0)
        self.assertEqual(dhcp_series(days, None, "WLAN")[1]["dhcp"], 1)
        self.assertIn("静态绑定", self.client.get("/trends?metric=dhcp&device=2&pool=WLAN").text)

    def test_access_day(self):
        now = datetime.utcnow().replace(hour=21)
        for ip in ["192.168.1.2", "192.168.1.2", "192.168.1.3"]:
            row = dict(ip=ip, mac="00:11:22:33:44:55", device_id=1, cidr="192.168.1.0/24")
            db.session.add(AccessHistory(**row, discovered_at=now))
        db.session.add(AutoDiscovery(**row, first_seen=now))
        db.session.commit()
        dates = [now.date(), (now+timedelta(days=1)).date()]
        series, vendors = access_series(dates, timezone(timedelta(hours=5)), 1, "192.168.1.0/24")
        self.assertIsNone(series[0]["ip"])
        self.assertEqual([series[1][key] for key in ("ip", "mac", "new")], [2,1,1])
        self.assertEqual(vendors["CIMSYS Inc"], 1)
        for metric in ["ip","mac","new"]:
            html = self.client.get("/trends?metric="+metric+"&days=14").text
            self.assertEqual(html.count('class="trend-day"'), 14)
