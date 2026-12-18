"""Collector ownership for isolated address spaces. Unassigned legacy networks retain shared discovery."""
from ipaddress import ip_address, ip_network
from extensions import db
from models import NetworkDevice, Subnet, IPAddress


def migrate(inspector):
    if "device_id" in {x["name"] for x in inspector.get_columns("subnet")}:
        return
    if db.engine.dialect.name != "postgresql":
        raise RuntimeError("旧数据库的设备隔离升级需要 PostgreSQL")
    # PostgreSQL DDL is transactional. Build the replacement keys before dropping old ones.
    for sql in (
        "ALTER TABLE subnet ADD COLUMN region VARCHAR(120) NOT NULL DEFAULT '', ADD COLUMN device_id INTEGER REFERENCES network_device(id)",
        "ALTER TABLE network_event ADD COLUMN device_id INTEGER REFERENCES network_device(id) ON DELETE SET NULL",
        "CREATE UNIQUE INDEX uq_subnet_device_net ON subnet (coalesce(device_id,0), cidr)",
        "ALTER TABLE ip_address ADD CONSTRAINT uq_subnet_ip UNIQUE(subnet_id,ip)",
        "ALTER TABLE subnet DROP CONSTRAINT IF EXISTS subnet_cidr_key",
        "ALTER TABLE ip_address DROP CONSTRAINT IF EXISTS ip_address_ip_key",
        "DROP INDEX IF EXISTS ix_ip_address_ip",
        "CREATE INDEX ix_ip_address_ip ON ip_address(ip)",
    ):
        db.session.execute(db.text(sql))


def belongs(did):
    return db.or_(Subnet.device_id == did, Subnet.device_id.is_(None))


def source(model, did):
    return model.device_id == did if did else db.true()


def ledger(did):
    return IPAddress.query.join(Subnet).filter(belongs(did))


def choices():
    regions = sorted(r for r, in db.session.query(Subnet.region).distinct() if r)
    return dict(devices=NetworkDevice.query.order_by(NetworkDevice.name).all(), regions=regions)


def assign(subnet, form):
    raw = form.get("device_id", str(subnet.device_id or ""))
    device = db.session.get(NetworkDevice, int(raw)) if raw.isdigit() else None
    if raw and not device:
        raise ValueError("请选择有效采集设备")
    did = device.id if device else None
    region = form.get("region", subnet.region or "").strip()
    if len(region) > 120:
        raise ValueError("区域名称过长")
    if db.engine.dialect.name == "postgresql":
        db.session.execute(db.text("SELECT pg_advisory_xact_lock(904712)"))
    for other in Subnet.query.filter(Subnet.id != subnet.id).all():
        if did and other.device_id and did != other.device_id:
            continue
        if other.cidr == subnet.cidr:
            raise ValueError("相同网段必须分别绑定不同采集设备，请检查已有网段的设备归属")
        if ip_network(subnet.cidr, strict=False).overlaps(ip_network(other.cidr, strict=False)):
            if not subnet.id or did != subnet.device_id:
                raise ValueError("与同设备或未绑定网段重叠，请核对设备与掩码")
    subnet.region = region
    subnet.device = device
    subnet.device_id = did


def scope_resolver():
    nets = [ip_network(s.cidr, strict=False) for s in Subnet.query.filter(Subnet.device_id.isnot(None))]
    from functools import lru_cache
    @lru_cache(maxsize=65536)
    def isolated(ip):
        try:
            addr = ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in nets)

    def resolve(ip, did):
        return did if isolated(ip) else None
    return resolve
