import unittest
import re
from datetime import datetime,timedelta
from unittest.mock import patch
import pyotp
from flask.testing import FlaskClient
from extensions import db
from models import User,LoginFactor, WebSession,AccessRule,IPAddress,Subnet
from security import issue_activation
from utils import encrypt_secret
import test_pool


class SecurityTests(unittest.TestCase):
    setUp=test_pool.PoolTest.setUp
    tearDown=test_pool.PoolTest.tearDown

    def anonymous(self):
        return FlaskClient(self.app,self.app.response_class)

    def test_csrf(self):
        self.assertEqual(self.anonymous().post("/login",data={}).status_code,400)
        self.assertEqual(self.client.get("/logout").status_code,405)
        r=self.client.get("/security")
        self.assertEqual(r.status_code,200)
        self.assertIn("no-store",r.headers["Cache-Control"])
        self.assertEqual(self.client.post("/dhcp/device/1/add",data=dict(reauth="bad")).status_code,403)
        self.assertEqual(self.client.post("/subnets",data={"name":"test","cidr":"10.1.2.0/24"},headers={"X-CSRF-Token":"incorrect"}).status_code,400)

    def test_activation(self):
        u=User.query.first()
        code="example-activation-token-012345"
        issue_activation(u,code)
        db.session.commit()
        self.client.post("/logout")
        c=self.anonymous()
        r=c.get("/login")
        with c.session_transaction() as state:
            csrf=state["csrf"]
        data=dict(username=u.username,password="example-pass",otp=code,_csrf=csrf)
        r=c.post("/login",data=data)
        self.assertTrue(r.location.endswith("/activate"))
        html=c.get("/activate").text
        secret=re.search(r"<code>([^<]+)</code>",html)[1]
        otp=pyotp.TOTP(secret).now()
        with c.session_transaction() as state:
            csrf=state["csrf"]
        pwd="Example-new-654321"
        r=c.post("/activate",data=dict(_csrf=csrf,new_password=pwd,confirm_password=pwd,otp=otp))
        self.assertEqual(r.status_code,302)
        self.assertIsNone(LoginFactor.query.first().activation)
        self.assertEqual(c.get("/security").status_code,200)
        with c.session_transaction() as state:
            csrf=state["csrf"]
        c.post("/logout",data=dict(_csrf=csrf))
        c.get("/login")
        with c.session_transaction() as state:
            csrf=state["csrf"]
        r=c.post("/login",data=dict(username=u.username,password=pwd,otp=otp,_csrf=csrf))
        self.assertNotEqual(r.status_code,302)

    def test_permissions(self):
        s=Subnet(name="test",cidr="10.0.0.0/24")
        db.session.add(s)
        db.session.flush()
        item=IPAddress(subnet_id=s.id,ip="10.0.0.2",login_password=encrypt_secret("private-entry"))
        db.session.add(item)
        db.session.commit()
        self.assertNotIn("private-entry",self.client.get("/export.csv").text)
        self.assertNotIn("private-entry",self.client.get(f"/ips/{item.id}/edit").text)
        self.assertIn("private-entry",self.client.post(f"/security/reveal/{item.id}").text)
        User.query.first().role="viewer"
        db.session.commit()
        self.assertEqual(self.client.post("/subnets",data={}).status_code,403)
        self.assertNotEqual(self.client.get("/security").status_code,200)

    def test_expire(self):
        row=WebSession.query.one()
        row.seen=datetime.utcnow()-timedelta(minutes=32)
        db.session.commit()
        self.assertEqual(self.client.get("/").status_code,302)

    def test_lock(self):
        self.client.post("/logout")
        for _ in range(5):
            r=self.client.post("/login",data=dict(username="tester",password="invalid"))
        self.assertEqual(r.status_code,429)
        self.assertEqual(AccessRule.query.filter_by(kind="account").count(),1)
        self.assertIn("captcha",r.text)

    def test_headers(self):
        r=self.client.get("/security",headers={"X-Real-IP":"203.0.113.1","CF-Connecting-IP":"203.0.113.2"})
        self.assertNotIn("203.0.113.",r.text)
        with patch.dict("os.environ",IPAM_TRUSTED_PROXIES="127.0.0.1"):
            r=self.client.get("/security",headers={"X-Real-IP":"203.0.113.1"})
            self.assertIn("203.0.113.1",r.text)
            with patch.dict("os.environ",IPAM_CF_PROXIES="127.0.0.1/32"):
                r=self.client.get("/security",headers={"X-Real-IP":"127.0.0.1","CF-Connecting-IP":"203.0.113.2"})
                self.assertIn("203.0.113.2",r.text)
                r=self.client.get("/security",headers={"X-Real-IP":"203.0.113.1","CF-Connecting-IP":"203.0.113.2"})
                self.assertNotIn("203.0.113.2",r.text)
