from contextlib import nullcontext
import re
import unittest
from unittest.mock import Mock, patch

import test_dhcp
import test_pool
from dhcp_h3c import parse_pools, DhcpError
from models import DhcpBinding


class EditTests(unittest.TestCase):
    tearDown = test_pool.PoolTest.tearDown

    def setUp(self):
        test_pool.PoolTest.setUp(self)
        test_dhcp.DhcpTests.enable(self)
        self.old = DhcpBinding.query.filter_by(ip="192.168.1.4").one()
        self.url = f"/dhcp/edit/{self.old.id}"
        html = self.client.get(self.url).text
        self.form = dict(zip(("pool","ip","mask","mac","description"),test_dhcp.NEW))
        self.form.update(confirm="edit")
        for key in ["token","version"]:
            self.form[key] = re.search(f'name="{key}" value="([^"]+)"',html)[1]
        self.before = parse_pools(test_dhcp.SAMPLE)
        self.gap = parse_pools(test_dhcp.SAMPLE)
        del self.gap[1][self.old.pool, self.old.ip]
        self.after = parse_pools(test_dhcp.SAMPLE)
        del self.after[1][self.old.pool, self.old.ip]
        self.after[1][self.old.pool,self.form["ip"]] = ("00:11:22:33:44:88",self.old.mask)
        self.switch = Mock()
        ctx = patch("dhcp_edit.connect",return_value=nullcontext(self.switch))
        self.connection = ctx.start()
        self.addCleanup(ctx.stop)

    def test_success(self):
        self.switch.snapshot.side_effect = [self.before,self.gap,self.after]
        self.client.post(self.url,data=self.form)
        self.assertEqual(self.switch.push.call_count,2)
        self.assertFalse(self.old.active)
        self.assertEqual(DhcpBinding.query.filter_by(ip=self.form["ip"],active=True).one().description,
                         self.form["description"])
        self.assertEqual(self.client.get(self.url).status_code,302)

    def test_stale_or_conflicting(self):
        self.assertEqual(self.client.post(self.url,data={}).status_code,400)
        self.client.post(self.url,data={**self.form,"version":"invalid"})
        self.connection.assert_not_called()
        self.switch.snapshot.side_effect = [self.gap,self.before]
        self.client.post(self.url,data=self.form)
        self.client.post(self.url,data={**self.form,"ip":"192.168.1.5"})
        self.switch.push.assert_not_called()

    def test_restore(self):
        self.switch.snapshot.side_effect = [self.before,self.gap,self.gap,self.before]
        self.switch.push.side_effect = [None,DhcpError("拒绝"),None]
        r = self.client.post(self.url,data=self.form,follow_redirects=True)
        self.assertIn("已回读确认原绑定",r.text)
        self.assertIn("0011-2233-4455",self.switch.push.call_args.args[1])
        self.assertTrue(self.old.active)

    def test_timeout_after_success(self):
        self.switch.snapshot.side_effect = [self.before,self.gap,self.after]
        self.switch.push.side_effect = [None,TimeoutError()]
        self.client.post(self.url,data=self.form)
        self.assertEqual(self.switch.push.call_count,2)
        self.assertFalse(self.old.active)

    def test_mac_only(self):
        after = parse_pools(test_dhcp.SAMPLE.replace("4455","4488"))
        self.switch.snapshot.side_effect = [self.before,self.gap,after]
        self.client.post(self.url,data={**self.form,"ip":self.old.ip})
        self.assertFalse(self.old.active)
        self.assertEqual(self.switch.push.call_count,2)

    def test_local(self):
        self.client.post(self.url,data={**self.form,"ip":self.old.ip,"mac":self.old.mac})
        self.connection.assert_not_called()
        self.assertEqual(self.old.description,self.form["description"])
