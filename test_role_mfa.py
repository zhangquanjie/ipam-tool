import unittest
from flask.testing import FlaskClient
import pyotp
import test_pool
from extensions import db
from models import User, LoginFactor, WebSession
from utils import encrypt_secret


class RoleTests(unittest.TestCase):
    setUp=test_pool.PoolTest.setUp
    tearDown=test_pool.PoolTest.tearDown
    password="Example-Pass-123"

    def create(self, role, enabled=False):
        r=self.client.post("/users",data=dict(username=role,password=self.password,
            role=role,enable_mfa="on" if enabled else "off"))
        self.assertIn(r.status_code,(200,302))
        return User.query.filter_by(username=role).one()

    def login(self, user, otp=""):
        username=user.username
        with self.app.app_context():
            c=FlaskClient(self.app,self.app.response_class)
            c.get("/login")
            with c.session_transaction() as state:
                token=state["csrf"]
            r=c.post("/login",data=dict(username=username,password=self.password,otp=otp,_csrf=token))
        return r.location

    def test_optional_roles(self):
        users=[self.create(k) for k in ("viewer","user")]
        html=self.client.get("/users").text
        self.assertIn("角色权限与操作范围",html)
        self.assertIn("操作员",html)
        self.assertIn("未启用",html)
        for u in users:
            self.assertIsNone(db.session.get(LoginFactor,u.id))
            self.assertEqual(self.login(u),"/")

    def test_admin_required(self):
        u=self.create("admin")
        self.assertTrue(db.session.get(LoginFactor,u.id).activation)
        r=self.client.post(f"/security/users/{u.id}/disable-mfa")
        self.assertEqual(r.status_code,403)
        self.assertIsNone(self.login(u))
        db.session.delete(db.session.get(LoginFactor,u.id))
        db.session.commit()
        self.assertIsNone(self.login(u))

    def test_optional_enabled(self):
        u=self.create("user",True)
        factor=db.session.get(LoginFactor,u.id)
        self.assertTrue(factor.activation)
        self.assertIsNone(self.login(u))
        seed=pyotp.random_base32()
        factor.secret=encrypt_secret(seed)
        factor.activation=None
        db.session.commit()
        self.assertIsNone(self.login(u))
        self.assertEqual(self.login(u,pyotp.TOTP(seed).now()),"/")

    def test_promotion_and_demotion(self):
        u=self.create("viewer")
        url=f"/security/users/{u.id}/"
        db.session.add(WebSession(user_id=u.id,token="previous"))
        db.session.commit()
        r=self.client.post(url+"role",data={"role":"admin"})
        self.assertIn("一次性激活码",r.text)
        self.assertFalse(WebSession.query.filter_by(user_id=u.id).first())
        self.assertTrue(db.session.get(LoginFactor,u.id).activation)
        self.client.post(url+"role",data={"role":"user"})
        self.assertIsNotNone(db.session.get(LoginFactor,u.id))
        self.client.post(url+"disable-mfa")
        self.assertIsNone(db.session.get(LoginFactor,u.id))
        self.assertEqual(self.login(u),"/")
