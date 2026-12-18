# models.py
from datetime import datetime
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash
from extensions import db

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(16), default="user", nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def set_password(self, password): self.password_hash = generate_password_hash(password)
    def check_password(self, password): return check_password_hash(self.password_hash, password)

class Subnet(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    cidr = db.Column(db.String(64), nullable=False)
    region = db.Column(db.String(120), nullable=False, default="", server_default="")
    device_id = db.Column(db.Integer, db.ForeignKey("network_device.id"))
    device = db.relationship("NetworkDevice")
    __table_args__ = (db.Index("uq_subnet_device_net", db.func.coalesce(device_id, 0), cidr, unique=True),)

    @property
    def scope_label(self):
        return " · ".join(filter(None, (self.region, self.device.name if self.device else "未绑定")))
    vlan = db.Column(db.String(32), default="")
    gateway = db.Column(db.String(64), default="")
    location = db.Column(db.String(120), default="")
    description = db.Column(db.String(255), default="")
    auto_created = db.Column(db.Boolean, nullable=False, default=False, server_default=db.false())
    address_mode = db.Column(db.String(16), default="manual") 
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class IPAddress(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    subnet_id = db.Column(db.Integer, db.ForeignKey("subnet.id"), nullable=False)
    ip = db.Column(db.String(64), nullable=False, index=True)
    __table_args__ = (db.UniqueConstraint("subnet_id", "ip", name="uq_subnet_ip"),)
    status = db.Column(db.String(16), default="used", index=True)
    hostname = db.Column(db.String(120), default="")
    device_type = db.Column(db.String(80), default="")
    device_name = db.Column(db.String(120), default="")
    pool_generated = db.Column(db.Boolean, nullable=False, default=False, server_default=db.false())
    arp_mac = db.Column(db.String(64), default="")
    mac = db.Column(db.String(64), default="")
    vlan = db.Column(db.String(32), default="")
    login_method = db.Column(db.String(120), default="")
    login_ports = db.Column(db.String(120), default="")
    login_username = db.Column(db.String(120), default="")
    login_password = db.Column(db.Text, default="")
    owner = db.Column(db.String(120), default="")
    location = db.Column(db.String(120), default="")
    purpose = db.Column(db.String(255), default="")
    note = db.Column(db.String(500), default="")
    application_time = db.Column(db.DateTime, nullable=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    subnet = db.relationship("Subnet", backref=db.backref("addresses", lazy=True, cascade="all, delete-orphan"))

class NetworkDevice(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    host = db.Column(db.String(128), nullable=False)
    location = db.Column(db.String(120), default="")
    vendor = db.Column(db.String(32), default="h3c")
    collect_method = db.Column(db.String(16), default="snmpv3") 
    enabled = db.Column(db.Boolean, default=True)
    auto_scan = db.Column(db.Boolean, default=True)
    ssh_port = db.Column(db.Integer, default=22)
    ssh_username = db.Column(db.String(120), default="")
    ssh_password = db.Column(db.Text, default="")
    snmp_port = db.Column(db.Integer, default=161)
    snmp_community = db.Column(db.Text, default="")
    snmp_username = db.Column(db.String(120), default="")
    snmp_auth_protocol = db.Column(db.String(16), default="SHA")
    snmp_auth_key = db.Column(db.Text, default="")
    snmp_priv_protocol = db.Column(db.String(16), default="AES")
    snmp_priv_key = db.Column(db.Text, default="")
    last_scan_at = db.Column(db.DateTime, nullable=True)
    last_scan_status = db.Column(db.String(32), default="")
    last_scan_message = db.Column(db.String(500), default="")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class AutoDiscovery(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    device_id = db.Column(db.Integer, db.ForeignKey("network_device.id"), nullable=False, index=True)
    ip = db.Column(db.String(64), nullable=False, index=True)
    mac = db.Column(db.String(64), default="", index=True)
    vlan = db.Column(db.String(32), default="")
    interface = db.Column(db.String(120), default="")
    gateway = db.Column(db.String(64), default="")
    netmask = db.Column(db.String(64), default="")
    cidr = db.Column(db.String(64), default="")
    first_seen = db.Column(db.DateTime, default=datetime.utcnow)
    last_seen = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    seen_count = db.Column(db.Integer, default=1)
    last_method = db.Column(db.String(16), default="")
    is_in_ledger = db.Column(db.Boolean, default=False)
    device = db.relationship("NetworkDevice", backref=db.backref("discoveries", lazy=True, cascade="all, delete-orphan"))

    __table_args__ = (db.UniqueConstraint("device_id", "ip", "mac", name="uq_discovery_device_ip_mac"),)

class AccessHistory(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    device_id = db.Column(db.Integer, db.ForeignKey("network_device.id"), nullable=False, index=True)
    ip = db.Column(db.String(64), nullable=False, index=True)
    mac = db.Column(db.String(64), default="", index=True)
    vlan = db.Column(db.String(32), default="")
    interface = db.Column(db.String(120), default="")
    gateway = db.Column(db.String(64), default="")
    netmask = db.Column(db.String(64), default="")
    cidr = db.Column(db.String(64), default="")
    discovered_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    method = db.Column(db.String(16), default="")
    device = db.relationship("NetworkDevice")

class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), nullable=False)
    action = db.Column(db.String(80), nullable=False)
    detail = db.Column(db.String(500), default="")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class AppSetting(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(64), unique=True, nullable=False)
    value = db.Column(db.String(255), default="")


class NetworkEvent(db.Model):
    device_id = db.Column(db.Integer, db.ForeignKey("network_device.id", ondelete="SET NULL"))
    device = db.relationship("NetworkDevice")
    id = db.Column(db.Integer, primary_key=True)
    kind = db.Column(db.String(16), nullable=False, index=True)
    ip = db.Column(db.String(64), nullable=False, index=True)
    previous = db.Column(db.String(64), nullable=False)
    mac = db.Column(db.String(64), nullable=False)
    signature = db.Column(db.Text, nullable=False)
    evidence = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, index=True)
    last_seen = db.Column(db.DateTime, nullable=False)
    occurrences = db.Column(db.Integer, nullable=False, default=1)
    state = db.Column(db.String(16), nullable=False, default="open", index=True)
    active = db.Column(db.Boolean, nullable=False, default=False)
    handled_by = db.Column(db.String(64))
    handled_at = db.Column(db.DateTime)
    note = db.Column(db.String(255), default="")


class DhcpSource(db.Model):
    device_id = db.Column(db.Integer, db.ForeignKey("network_device.id", ondelete="CASCADE"), primary_key=True)
    device = db.relationship("NetworkDevice")
    enabled = db.Column(db.Boolean, nullable=False, default=False)
    fingerprint = db.Column(db.String(100), nullable=False)
    pools = db.Column(db.JSON, default=dict)
    last_attempt = db.Column(db.DateTime)
    last_success = db.Column(db.DateTime)
    message = db.Column(db.String(255), default="")


class DhcpBinding(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    device_id = db.Column(db.Integer, db.ForeignKey("network_device.id", ondelete="CASCADE"), index=True)
    device = db.relationship("NetworkDevice")
    pool = db.Column(db.String(128), nullable=False)
    ip = db.Column(db.String(64), nullable=False, index=True)
    mask = db.Column(db.String(15), nullable=False, default="")
    mac = db.Column(db.String(64), nullable=False, index=True)
    description = db.Column(db.String(500), nullable=False, default="")
    active = db.Column(db.Boolean, nullable=False, default=True, index=True)
    last_seen = db.Column(db.DateTime)
    __table_args__ = (db.UniqueConstraint("device_id", "pool", "ip", "mac"),)


def dhcp_ips(did=None):
    static = db.select(DhcpBinding.ip).filter_by(active=True)
    dynamic = current_leases().with_entities(DynamicLease.ip)
    if did:
        static = static.filter_by(device_id=did)
        dynamic = dynamic.filter_by(device_id=did)
    return static.union_all(dynamic.statement)


class DhcpDaily(db.Model):
    day = db.Column(db.Date, primary_key=True)
    device_id = db.Column(db.Integer, db.ForeignKey("network_device.id", ondelete="CASCADE"), primary_key=True)
    pool = db.Column(db.String(128), primary_key=True)
    bindings = db.Column(db.Integer, nullable=False)
    observed_at = db.Column(db.DateTime, nullable=False)


class DynamicLease(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    device_id = db.Column(db.Integer, db.ForeignKey("network_device.id", ondelete="CASCADE"), nullable=False, index=True)
    device = db.relationship("NetworkDevice")
    pool = db.Column(db.String(128), nullable=False)
    ip = db.Column(db.String(64), nullable=False, index=True)
    mac = db.Column(db.String(64), nullable=False, default="")
    client = db.Column(db.String(160), nullable=False)
    state = db.Column(db.String(16), nullable=False)
    expires = db.Column(db.DateTime, index=True)
    last_seen = db.Column(db.DateTime, nullable=False)
    __table_args__ = (db.UniqueConstraint("device_id", "pool", "ip"),)


class LeaseRun(db.Model):
    device_id = db.Column(db.Integer, db.ForeignKey("network_device.id", ondelete="CASCADE"), primary_key=True)
    last_success = db.Column(db.DateTime)
    last_attempt = db.Column(db.DateTime)
    message = db.Column(db.String(200))


def current_leases():
    return DynamicLease.query.filter(db.or_(DynamicLease.expires.is_(None), DynamicLease.expires > datetime.utcnow()))


class CapacityState(db.Model):
    subnet_id = db.Column(db.Integer, db.ForeignKey("subnet.id", ondelete="CASCADE"), primary_key=True)
    level = db.Column(db.String(16), nullable=False)
    changed = db.Column(db.DateTime, nullable=False)


class ChangeRecord(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow, index=True)
    operator = db.Column(db.String(128), nullable=False, index=True)
    origin = db.Column(db.String(100), nullable=False)
    category = db.Column(db.String(40), nullable=False, index=True)
    operation = db.Column(db.String(12), nullable=False)
    target = db.Column(db.Text, nullable=False)
    changes = db.Column(db.JSON, nullable=False)


class NasTarget(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    options = db.Column(db.JSON, nullable=False)
    credentials = db.Column(db.Text, nullable=False)
    archive_key = db.Column(db.Text, nullable=False)
    enabled = db.Column(db.Boolean, default=False, nullable=False)
    generation = db.Column(db.String(32), nullable=False)
    checked_at = db.Column(db.DateTime)


class NasTransfer(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    generation = db.Column(db.String(32), nullable=False)
    filename = db.Column(db.String(100), nullable=False)
    destination = db.Column(db.String(512), nullable=False)
    status = db.Column(db.String(32), nullable=False, default="pending")
    message = db.Column(db.String(200), default="")
    attempts = db.Column(db.Integer, default=0)
    updated = db.Column(db.DateTime, default=datetime.utcnow)
    __table_args__ = (db.UniqueConstraint("generation", "filename"),)


class LoginFactor(db.Model):
    user_id = db.Column(db.Integer, db.ForeignKey("user.id",ondelete="CASCADE"),primary_key=True)
    secret = db.Column(db.Text)
    activation = db.Column(db.String(256))
    setup_nonce = db.Column(db.String(64))
    counter = db.Column(db.BigInteger,default=-1)


class WebSession(db.Model):
    id = db.Column(db.Integer,primary_key=True)
    token = db.Column(db.String(64),unique=True,nullable=False)
    user_id = db.Column(db.Integer,db.ForeignKey("user.id",ondelete="CASCADE"),nullable=False)
    user = db.relationship("User")
    ip = db.Column(db.String(64))
    browser = db.Column(db.String(200))
    started = db.Column(db.DateTime,default=datetime.utcnow)
    seen = db.Column(db.DateTime,default=datetime.utcnow)


class LoginEvent(db.Model):
    id = db.Column(db.Integer,primary_key=True)
    username = db.Column(db.String(128),index=True)
    ip = db.Column(db.String(64),index=True)
    stamp = db.Column(db.DateTime,default=datetime.utcnow,index=True)
    result = db.Column(db.String(32))
    counted = db.Column(db.Boolean,default=False)


class AccessRule(db.Model):
    id = db.Column(db.Integer,primary_key=True)
    kind = db.Column(db.String(16),nullable=False)
    value = db.Column(db.String(128),nullable=False)
    expires = db.Column(db.DateTime)
    __table_args__ = (db.UniqueConstraint("kind","value"),)
