"""Compare complete ARP observations before writing this scan's last_seen values."""
from collections import defaultdict
from datetime import timedelta
import re

from extensions import db
from models import AuditLog, AutoDiscovery, NetworkDevice, NetworkEvent

EVENT_NAMES = {"conflict": "疑似 IP 冲突", "change": "MAC 变化"}
STATES = {"open": "待处理", "normal": "正常更换", "closed": "已处理", "ignored": "已忽略", "allow": "白名单"}


def valid_mac(mac):
    return bool(re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac)) and mac not in (
        "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff")


def analyze_scan(device, batch, now):
    """Return unambiguous bindings and notifications to forward after commit."""
    if not batch:
        return {}, []
    from subnet_scope import scope_resolver
    resolve = scope_resolver()
    scopes = {ip: resolve(ip, device.id) for ip in batch}
    previous = defaultdict(set)
    latest = db.session.query(
        AutoDiscovery.ip, db.func.max(AutoDiscovery.last_seen).label("stamp")
    ).filter_by(device_id=device.id).group_by(AutoDiscovery.ip).subquery()
    existing = db.session.query(AutoDiscovery.ip, AutoDiscovery.mac).join(
        latest, db.and_(AutoDiscovery.ip == latest.c.ip, AutoDiscovery.last_seen == latest.c.stamp)
    ).filter(AutoDiscovery.device_id == device.id)
    for ip, mac in existing:
        if ip in batch and valid_mac(mac):
            previous[ip].add(mac)

    # Only the most recent snapshot of another collector within two minutes is comparable.
    peers = db.session.query(
        AutoDiscovery.device_id, db.func.max(AutoDiscovery.last_seen).label("stamp")
    ).filter(AutoDiscovery.device_id != device.id,
             AutoDiscovery.last_seen >= now - timedelta(minutes=2)).group_by(AutoDiscovery.device_id).subquery()
    near = db.session.query(AutoDiscovery.ip, AutoDiscovery.mac, NetworkDevice.host).join(
        NetworkDevice, NetworkDevice.id == AutoDiscovery.device_id
    ).join(peers, db.and_(AutoDiscovery.device_id == peers.c.device_id,
                          AutoDiscovery.last_seen == peers.c.stamp)).filter(NetworkDevice.enabled.is_(True))
    for ip, mac, host in near:
        if ip in batch and scopes[ip] is None and valid_mac(mac):
            batch[ip].setdefault(mac, host)

    active = {(e.device_id, e.ip): e for e in NetworkEvent.query.filter_by(active=True)}
    allowed = {(e.device_id, e.kind, e.ip, e.signature) for e in NetworkEvent.query.filter_by(state="allow")}
    notices = []
    bindings = {}
    for ip, sources in batch.items():
        macs = sorted(sources)
        signature = ",".join(macs)
        ongoing = active.get((scopes[ip], ip))
        if ongoing:
            if len(macs) > 1 and ongoing.signature == signature:
                ongoing.last_seen = now
                ongoing.occurrences += 1
                continue
            ongoing.active = False
        if len(macs) > 1:
            kind = "conflict"
            old, new = macs[:2]
        else:
            new = bindings[ip] = macs[0]
            if ongoing or len(previous[ip]) != 1 or new in previous[ip]:
                continue
            kind = "change"
            old = next(iter(previous[ip]))
            signature = f"{old},{new}"
        info = " · ".join(f"{m} @ {sources[m]}" for m in macs)
        muted = (scopes[ip], kind, ip, signature) in allowed
        event = NetworkEvent(device_id=scopes[ip], kind=kind, ip=ip, previous=old, mac=new, created_at=now, last_seen=now,
                             signature=signature, evidence=info, active=kind == "conflict", state="ignored" if muted else "open")
        db.session.add(event)
        if not muted:
            action = EVENT_NAMES[kind]
            separator = " ↔ " if kind == "conflict" else " → "
            detail = f"{device.name} ({device.host}) {ip} {old}{separator}{new} · {info}"[:500]
            db.session.add(AuditLog(username="system", action=action, detail=detail))
            notices.append((action, detail))
    return bindings, notices
