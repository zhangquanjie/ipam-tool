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
    cidr = db.Column(db.String(64), unique=True, nullable=False)
    vlan = db.Column(db.String(32), default="")
    gateway = db.Column(db.String(64), default="")
    location = db.Column(db.String(120), default="")
    description = db.Column(db.String(255), default="")
    address_mode = db.Column(db.String(16), default="manual") 
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class IPAddress(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    subnet_id = db.Column(db.Integer, db.ForeignKey("subnet.id"), nullable=False)
    ip = db.Column(db.String(64), unique=True, nullable=False, index=True)
    status = db.Column(db.String(16), default="used", index=True)
    hostname = db.Column(db.String(120), default="")
    device_type = db.Column(db.String(80), default="")
    device_name = db.Column(db.String(120), default="")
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
