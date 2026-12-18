import unittest
import test_pool
from extensions import db
from models import Subnet, NetworkDevice, IPAddress, NetworkEvent, DynamicLease
from scanner import save_discovery
from datetime import datetime
from routes.capacity import subnet_capacities
from routes.ips import import_manual_rows
from routes.monitor import last_observations


class ScopeTests(unittest.TestCase):
    setUp = test_pool.PoolTest.setUp
    tearDown = test_pool.PoolTest.tearDown

    def pair(self, mode):
        peer = NetworkDevice(name="peer", host="10.0.0.2")
        db.session.add(peer)
        db.session.commit()
        for device in (self.device, peer, peer):
            self.client.post("/subnets", data=dict(name=device.name+"net", cidr="192.168.1.0/24",
                region="west" if device==peer else "east", device_id=device.id, address_mode=mode))
        a, b = Subnet.query.order_by(Subnet.id).all()
        self.assertEqual(a.device, self.device)
        self.assertEqual(b.device, peer)
        html = self.client.get(f"/subnets?region=west&device={peer.id}").text
        self.assertIn("peernet", html)
        self.assertNotIn("routernet", html)
        self.assertNotIn("peernet", self.client.get(f"/subnets?region=east&device={peer.id}").text)
        return a, b

    def test_pool(self):
        a,b = self.pair("pool")
        self.assertEqual(IPAddress.query.count(), 508)
        ip = "192.168.1.22"
        save_discovery(a.device,[dict(ip=ip,mac="001122334455")],"snmpv3")
        self.assertEqual(subnet_capacities([a,b])[b.id].free,254)
        save_discovery(b.device,[dict(ip=ip,mac="001122334466")],"snmpv3")
        self.assertEqual(NetworkEvent.query.count(),0)
        self.assertEqual([x.mac for x in IPAddress.query.filter_by(ip=ip).order_by(IPAddress.id)],
                         ["00:11:22:33:44:55","00:11:22:33:44:66"])
        self.assertEqual(last_observations().count(),2)
        db.session.add(DynamicLease(device_id=a.device_id, ip="192.168.1.23", pool="Test",
                                    state="C", client="unknown", last_seen=datetime.utcnow()))
        db.session.commit()
        caps = subnet_capacities([a,b])
        self.assertEqual((caps[a.id].free,caps[b.id].free),(252,253))
        for s, expected in [(a,False),(b,True)]:
            self.assertEqual("192.168.1.23" in self.client.get(f"/pool?subnet={s.id}&status=free").text,expected)
        self.assertEqual(self.client.get("/").status_code,200)

    def test_range_device(self):
        a, b = self.pair("manual")
        path = f"/free-ranges?device={a.device_id}&count=10&size=10&order=desc"
        html = self.client.get(path).text
        self.assertIn("routernet", html)
        self.assertNotIn("peernet", html)
        self.assertIn("192.168.1.10", html)
        self.assertIn(f"device={a.device_id}&amp;count=10", html)
        self.assertNotIn("data-copy=", self.client.get(path+f"&subnet={b.id}").text)
        self.assertNotIn("data-copy=", self.client.get("/free-ranges?device=0").text)
        self.assertEqual(self.client.get("/free-ranges?device=oops").status_code,400)

    def test_manual(self):
        a,b = self.pair("manual")
        row = {"IP":"192.168.1.22","所属网段":a.cidr}
        with self.assertRaises(ValueError):
            import_manual_rows([(1,row)])
        for s in [a,b]:
            import_manual_rows([(1,dict(row,采集设备=s.device.name,负责人=s.name))])
        db.session.commit()
        self.assertEqual([x.owner for x in IPAddress.query.order_by(IPAddress.id)], [a.name,b.name])
