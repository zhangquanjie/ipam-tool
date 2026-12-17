from contextlib import nullcontext
from unittest.mock import Mock, patch
from datetime import datetime
import unittest

import test_pool
from extensions import db
from models import DhcpBinding, DhcpSource, Subnet
from routes.capacity import subnet_capacities
from dhcp_service import store_snapshot, synchronize
from dhcp_h3c import Console, DhcpError, parse_pools, prepare

SAMPLE = """Pool name: WLAN-Client
  Network: 192.168.0.0 mask 255.255.252.0
  gateway-list 192.168.0.1
  static bindings:
    ip-address 192.168.1.4 mask 255.255.254.0
      hardware-address 0011-2233-4455 ethernet
      description terminal
    ip-address 192.168.1.5 mask 255.255.254.0
      hardware-address 0011-2233-4466 ethernet
    ip-address 192.168.1.6 mask 255.255.254.0
      client-identifier 0100-2233
Pool name: AP
  Network 172.20.0.0 mask 255.255.255.0
"""
NEW = ("WLAN-Client", "192.168.1.9", "255.255.254.0", "0011-2233-4488", "test description")


class DhcpTests(unittest.TestCase):
    setUp = test_pool.PoolTest.setUp
    tearDown = test_pool.PoolTest.tearDown

    def enable(self):
        source = DhcpSource(device_id=self.device.id, enabled=True, fingerprint="fixture")
        db.session.add(source)
        store_snapshot(source, *parse_pools(SAMPLE), datetime.utcnow())
        db.session.commit()
        return source

    def test_parser_and_constraints(self):
        pools, rows = parse_pools(SAMPLE)
        self.assertEqual(len(rows), 2)
        self.assertEqual(prepare(*NEW[:4], pools, rows),
                         "static-bind ip-address 192.168.1.9 mask 255.255.254.0 hardware-address 0011-2233-4488")
        for ip in ["192.168.1.6", "192.168.0.1", "192.168.1.4", "192.168.8.8", "192.168.1.255"]:
            with self.assertRaises(DhcpError):
                prepare(NEW[0], ip, *NEW[2:4], pools, rows)
        with self.assertRaises(DhcpError):
            parse_pools(SAMPLE.split("hardware-address")[0])
        with self.assertRaises(DhcpError):
            prepare("bad\nname", *NEW[1:4], pools, rows)

    def test_description_and_history(self):
        src = self.enable()
        page = self.client.get("/dhcp?device=1")
        self.assertEqual(page.status_code, 200)
        item = DhcpBinding.query.filter_by(ip="192.168.1.4").one()
        self.assertEqual(item.description, "terminal")
        with self.client.session_transaction() as session:
            token = session["dhcp_token"]
        url = f"/dhcp/description/{item.id}"
        self.assertEqual(self.client.post(url, data={}).status_code, 400)
        self.client.post(url, data=dict(token=token, description="local"))
        pools, rows = parse_pools(SAMPLE)
        store_snapshot(src, pools, {}, datetime.utcnow())
        self.assertFalse(item.active)
        store_snapshot(src, pools, rows, datetime.utcnow())
        self.assertEqual(item.description, "local")
        self.assertTrue(item.active)
        self.client.post("/subnets", data=dict(name="test", cidr="192.168.1.0/24", address_mode="pool"))
        self.assertEqual(subnet_capacities(Subnet.query.all())[1].free, 252)
        self.assertNotIn("192.168.1.4<",self.client.get("/pool?subnet=1&status=free").text)
        self.assertEqual(self.client.get("/pool/1/matrix").status_code,200)

    def test_verified_push(self):
        self.enable()
        switch = Mock()
        switch.snapshot.side_effect = [parse_pools(SAMPLE), parse_pools(SAMPLE), parse_pools(SAMPLE),
                                       parse_pools(SAMPLE.replace("1.5 ", "1.9 ").replace("4466","4488"))]
        with patch("dhcp_service.connect", return_value=nullcontext(switch)):
            with self.assertRaises(DhcpError):
                synchronize(1, NEW)
            self.assertIsNone(DhcpBinding.query.filter_by(ip=NEW[1]).first())
            synchronize(1, NEW)
        self.assertEqual(DhcpBinding.query.filter_by(ip=NEW[1]).one().description, NEW[4])
        self.assertEqual(switch.push.call_count, 2)
        self.assertNotIn(NEW[4], str(switch.push.call_args))

    def test_cli(self):
        cli = Console.__new__(Console)
        cli.run = Mock(side_effect=["[test]", "[test-ip-pool-WLAN-Client]", "[test-ip-pool-WLAN-Client]", "<test>"])
        cmd = prepare(*NEW[:4], *parse_pools(SAMPLE))
        cli.push(NEW[0], cmd)
        self.assertEqual([x.args[0] for x in cli.run.call_args_list],
                         ["system-view","dhcp server ip-pool WLAN-Client",cmd,"return"])
        cli.run = Mock(return_value="Client identifier/Hardware address: 0011-2233-4400")
        with self.assertRaises(DhcpError):
            cli.verify_lease(NEW[1],"00:11:22:33:44:88")

    def test_delete_on_switch(self):
        self.enable()
        item = DhcpBinding.query.filter_by(ip="192.168.1.4").one()
        url = f"/dhcp/delete/{item.id}"
        html = self.client.get("/dhcp").text
        self.assertIn("确认从交换机删除", html)
        with self.client.session_transaction() as sess:
            token = sess["dhcp_token"]
        form = dict(token=token, ip=item.ip, pool=item.pool, host=item.device.host,
                    mac=item.mac, mask=item.mask, confirm="delete")
        switch = Mock()
        before = parse_pools(SAMPLE)
        after = parse_pools(SAMPLE)
        del after[1][item.pool, item.ip]
        changed = parse_pools(SAMPLE.replace("4455", "4499"))
        switch.snapshot.side_effect = [changed, before, before, before, after]
        with patch("dhcp_service.connect", return_value=nullcontext(switch)):
            self.assertEqual(self.client.post(url, data={}).status_code, 400)
            self.client.post(url, data={**form, "confirm": ""})
            self.assertEqual(switch.snapshot.call_count, 0)
            self.client.post(url, data=form)
            switch.push.assert_not_called()
            self.client.post(url, data=form)
            self.assertTrue(item.active)
            self.client.post(url, data=form)
            switch.push.assert_called_with("WLAN-Client", "undo static-bind ip-address 192.168.1.4")
            self.assertFalse(item.active)
            self.assertEqual(item.description, "terminal")
            self.assertEqual(DhcpBinding.query.filter_by(active=True).count(), 1)
            self.client.post(url, data=form)
            self.assertEqual(switch.push.call_count, 2)
            self.assertNotIn("确认从交换机删除", self.client.get("/dhcp?status=history").text)

    def test_timezone(self):
        from time_display import day_bounds
        self.enable()
        stamp = datetime(2026,12,17,20,30)
        item = DhcpBinding.query.first()
        item.last_seen = stamp
        db.session.commit()
        self.client.get("/settings")
        with self.client.session_transaction() as sess:
            token = sess["syslog_token"]
        self.assertEqual(self.client.post("/settings/timezone", data={}).status_code, 400)
        self.client.post("/settings/timezone", data=dict(token=token,timezone="Asia/Dushanbe"))
        from flask import g
        g.pop("ipam_zone", None)
        self.assertIn("2026-12-18 01:30", self.client.get("/dhcp").text)
        self.assertEqual(day_bounds(stamp)[0], datetime(2026,12,17,19))
        self.assertEqual(item.last_seen, stamp)
        self.client.post("/settings/timezone", data=dict(token=token,timezone="invalid"))
        self.assertIn("Asia/Dushanbe", self.client.get("/dhcp").text)
