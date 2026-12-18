"""Address pool membership and ARP reconciliation."""
import re
from datetime import datetime, timedelta
from ipaddress import ip_network

from extensions import db
from subnet_scope import source, belongs
from models import IPAddress, Subnet, AutoDiscovery, NetworkEvent


def boundaries(pools):
    for subnet in pools:
        net = ip_network(subnet.cidr, strict=False)
        if net.version == 4:
            yield str(net.network_address)
            yield str(net.broadcast_address)


def hosts(query, pools):
    for pool in pools:
        ends = list(boundaries([pool]))
        if ends:
            query = query.filter(db.or_(IPAddress.subnet_id != pool.id, IPAddress.ip.notin_(ends)))
    return query


def sync_pool(subnet=None, observed=None, did=None):
    pools = [subnet] if subnet else Subnet.query.filter_by(address_mode="pool").filter(belongs(did)).all()
    if subnet:
        did = subnet.device_id
    if not pools:
        return 0
    if observed is None:
        recent = AutoDiscovery.query.with_entities(AutoDiscovery.ip, AutoDiscovery.mac).filter(
            source(AutoDiscovery, did), AutoDiscovery.last_seen >= datetime.utcnow() - timedelta(days=30)
        ).order_by(AutoDiscovery.last_seen, AutoDiscovery.id)
        observed = dict(recent.all())
        for (ip,) in db.session.query(NetworkEvent.ip).filter_by(active=True).filter(source(NetworkEvent, did)):
            observed.pop(ip, None)
    if not observed:
        return 0
    query = IPAddress.query.filter(IPAddress.subnet_id.in_([s.id for s in pools]),
                                   IPAddress.status.in_(("free", "used")))
    query = hosts(query, pools)
    if len(observed) < 10000:
        query = query.filter(IPAddress.ip.in_(observed.keys()))
    changed = []
    for item in query.with_for_update():
        mac = observed.get(item.ip, "")
        if not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", mac):
            continue
        if mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            continue
        if item.mac and item.mac != item.arp_mac:
            continue
        if item.mac != mac or item.status != "used":
            item.mac = item.arp_mac = mac
            item.status = "used"
            changed.append(item.ip)
    for i in range(0, len(changed), 1000):
        AutoDiscovery.query.filter(source(AutoDiscovery, did), AutoDiscovery.ip.in_(changed[i:i+1000])).update(
            {"is_in_ledger": True}, synchronize_session=False)
    return len(changed)


def reserve_gateway(subnet):
    if subnet.gateway:
        gateway = IPAddress.query.filter_by(subnet_id=subnet.id, ip=subnet.gateway, status="free").first()
        if gateway:
            gateway.status = "reserved"


def populate_pool(subnet):
    net = ip_network(subnet.cidr, strict=False)
    if net.num_addresses > 65536:
        raise ValueError("完整地址池最多支持 65536 个地址")
    ends = set(boundaries([subnet]))
    existing = {ip for (ip,) in db.session.query(IPAddress.ip).filter_by(subnet_id=subnet.id)}
    missing = [dict(subnet_id=subnet.id, ip=ip, status="free", vlan=subnet.vlan, pool_generated=True)
               for ip in map(str, net) if ip not in ends and ip not in existing]
    if missing:
        db.session.execute(db.insert(IPAddress), missing)
    bound = sync_pool(subnet)
    reserve_gateway(subnet)
    return f"补齐 {len(missing)} 个主机地址，绑定 {bound} 个 ARP 地址"


def remove_placeholders(subnet, original_vlan):
    ends = set(boundaries([subnet]))
    blank = ("mac", "arp_mac", "hostname", "device_type", "device_name", "login_method",
             "login_ports", "login_username", "login_password", "owner", "location", "purpose", "note")
    # Old pools included reserved IPv4 endpoints. Never discard a populated record.
    query = IPAddress.query.filter_by(subnet_id=subnet.id, pool_generated=True).filter(
        db.or_(IPAddress.status == "free",
               db.and_(IPAddress.status == "reserved", IPAddress.ip.in_(ends))),
        IPAddress.application_time.is_(None),
        db.func.coalesce(IPAddress.vlan, "").in_(["", original_vlan or ""]),
        *(db.func.coalesce(getattr(IPAddress, key), "") == "" for key in blank))
    removed = query.delete(synchronize_session=False)
    IPAddress.query.filter_by(subnet_id=subnet.id).update({"pool_generated": False}, synchronize_session=False)
    return f"清理 {removed} 个空白占位，保留已登记地址"
