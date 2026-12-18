from models import dhcp_ips, DhcpBinding
from datetime import datetime, timedelta
from ipaddress import ip_network
import secrets

from flask import Blueprint, abort, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required

from extensions import db
from models import AutoDiscovery, IPAddress, NetworkDevice, NetworkEvent, Subnet
from monitoring import EVENT_NAMES, STATES
from utils import admin_required, log, setting
from .capacity import subnet_capacities
from .lists import paginate

monitor_bp = Blueprint("monitor", __name__)
AGES = {"active": "24 小时内", "recent": "1–7 天", "idle": "7–30 天",
        "review": "30–90 天", "long": "90 天以上", "unknown": "无采集记录"}
COLORS = {"used": "已使用", "free": "候选空闲", "reserved": "网关 / 保留", "idle": "离线 / 长期未发现",
          "conflict": "疑似冲突", "seen": "近期发现", "unknown": "无台账记录"}


def normalized(column):
    for sep in (":", "-", "."):
        column = db.func.replace(column, sep, "")
    return db.func.lower(column)


def last_observations():
    # A device replacing a different MAC at the same IP must not reset the old device's timer.
    matched = db.and_(IPAddress.ip == AutoDiscovery.ip, db.or_(Subnet.device_id.is_(None), Subnet.device_id == AutoDiscovery.device_id), db.or_(
        db.func.coalesce(IPAddress.mac, "") == "",
        normalized(IPAddress.mac) == normalized(AutoDiscovery.mac)))
    return db.session.query(IPAddress.id.label("iid"), db.func.max(AutoDiscovery.last_seen).label("seen")
                            ).select_from(IPAddress).join(Subnet).join(AutoDiscovery, matched).group_by(IPAddress.id)


def age_group(seen, now):
    return db.case((seen.is_(None), "unknown"),
                   (seen <= now - timedelta(days=90), "long"),
                   (seen <= now - timedelta(days=30), "review"),
                   (seen <= now - timedelta(days=7), "idle"),
                   (seen <= now - timedelta(days=1), "recent"), else_="active")


def tracked():
    return IPAddress.query.join(Subnet).filter(IPAddress.status.in_(("used", "offline")),
        IPAddress.ip != db.func.coalesce(Subnet.gateway, ""))


def dashboard_counts():
    seen = last_observations().subquery()
    idle = tracked().join(seen, seen.c.iid == IPAddress.id).filter(
        seen.c.seen <= datetime.utcnow() - timedelta(days=7)).count()
    counts = dict(db.session.query(NetworkEvent.kind, db.func.count(NetworkEvent.id))
                  .filter_by(state="open").group_by(NetworkEvent.kind).all())
    return counts, idle


@monitor_bp.get("/offline")
@login_required
def offline():
    now = datetime.utcnow()
    sid = request.args.get("subnet", type=int)
    group = request.args.get("age", "stale")
    q = request.args.get("q", "").strip()
    times = last_observations().subquery()
    base = tracked().outerjoin(times, times.c.iid == IPAddress.id)
    if sid:
        base = base.filter(IPAddress.subnet_id == sid)
    if q:
        base = base.filter(db.or_(*(col.ilike(f"%{q}%") for col in
                                    (IPAddress.ip, IPAddress.mac, IPAddress.owner, IPAddress.device_name))))
    bucket = age_group(times.c.seen, now)
    counts = dict(base.with_entities(bucket, db.func.count(IPAddress.id)).group_by(db.text("1")).all())
    if group == "stale":
        base = base.filter(times.c.seen <= now - timedelta(days=7))
    elif group in AGES:
        base = base.filter(bucket == group)
    order = times.c.seen if not request.args.get("sort_by") else None
    p = paginate(base, IPAddress, fallback=order)
    stamps = dict(last_observations().filter(IPAddress.id.in_([x.id for x in p.items])).all())
    interval = int(setting("scan_interval_minutes", "10"))
    stale = NetworkDevice.query.filter_by(enabled=True).filter(db.or_(
        NetworkDevice.last_scan_at.is_(None), NetworkDevice.last_scan_status != "success",
        NetworkDevice.last_scan_at < now - timedelta(minutes=interval*2+5))).count()
    return render_template("offline.html", pagination=p, stamps=stamps, now=now, counts=counts,
                           ages=AGES, group=group, q=q, sid=sid, stale=stale,
                           subnets=Subnet.query.order_by(Subnet.cidr).all())


@monitor_bp.get("/events")
@login_required
def events():
    state = request.args.get("state", "open")
    kind = request.args.get("kind", "")
    q = request.args.get("q", "").strip()
    query = NetworkEvent.query
    did = request.args.get("device", type=int)
    if did:
        query = query.filter_by(device_id=did)
    if kind in EVENT_NAMES:
        query = query.filter_by(kind=kind)
    if state in STATES:
        query = query.filter_by(state=state)
    if q:
        query = query.filter(db.or_(NetworkEvent.ip.ilike(f"%{q}%"), NetworkEvent.evidence.ilike(f"%{q}%"),
                                    NetworkEvent.previous.ilike(f"%{q}%")))
    p = paginate(query, NetworkEvent, fallback=NetworkEvent.created_at.desc())
    return render_template("events.html", pagination=p, states=STATES, names=EVENT_NAMES, state=state,
                           kind=kind, q=q, token=session.setdefault("event_token", secrets.token_hex(32)))


@monitor_bp.post("/events/<int:eid>")
@login_required
@admin_required
def handle_event(eid):
    if not session.get("event_token") or request.form.get("token") != session["event_token"]:
        abort(400)
    event = db.get_or_404(NetworkEvent, eid)
    state = request.form.get("state")
    if state not in STATES or (state == "normal" and event.kind != "change"):
        abort(400)
    event.state = state
    event.handled_at = datetime.utcnow()
    event.handled_by = current_user.username
    event.note = request.form.get("note", "").strip()[:255]
    log("处理网络异常", f"#{event.id} {event.ip} {EVENT_NAMES[event.kind]} {STATES[state]}")
    flash("已更新处理状态", "success")
    return redirect(url_for("monitor.events", **request.args.to_dict()))


@monitor_bp.get("/pool/<int:sid>/matrix")
@login_required
def matrix(sid):
    subnet = Subnet.query.filter_by(id=sid, address_mode="pool").first_or_404()
    net = ip_network(subnet.cidr, strict=False)
    pages = (net.num_addresses + 255) // 256
    page = min(pages, max(1, request.args.get("page", 1, type=int)))
    start = (page-1)*256
    addresses = [net[i] for i in range(start, min(start+256, net.num_addresses))]
    ips = list(map(str, addresses))
    items = {x.ip: x for x in IPAddress.query.filter_by(subnet_id=sid).filter(IPAddress.ip.in_(ips))}
    stamps = dict(last_observations().filter(IPAddress.subnet_id == sid, IPAddress.ip.in_(ips)).all())
    from subnet_scope import source
    conflicts = {ip for (ip,) in db.session.query(NetworkEvent.ip).filter(
        source(NetworkEvent, subnet.device_id), NetworkEvent.active.is_(True), NetworkEvent.ip.in_(ips))}
    cap = subnet_capacities([subnet])[sid]
    cutoff = datetime.utcnow() - timedelta(days=7)
    bindings = dhcp_ips(subnet.device_id).subquery()
    bound_ips = set(db.session.scalars(db.select(bindings.c.ip).where(bindings.c.ip.in_(ips))))
    cells = []
    counts = {}
    for addr in addresses:
        if net.version == 4 and addr in (net.network_address, net.broadcast_address):
            cells.append(None)
            continue
        ip = str(addr)
        x = items.get(ip)
        stamp = stamps.get(x.id) if x else None
        if ip in conflicts:
            kind = "conflict"
        elif not x:
            kind = "unknown"
        elif ip == subnet.gateway or x.status == "reserved" or (x.status == "free" and ip in bound_ips):
            kind = "reserved"
        elif x.status == "free":
            kind = "seen" if addr in cap.blocked else "free"
        elif x.status == "offline" or (stamp and stamp <= cutoff):
            kind = "idle"
        else:
            kind = "used"
        counts[kind] = counts.get(kind, 0)+1
        label = int(addr) % 256 if net.version == 4 else format(int(addr) % 65536, "x")
        cells.append(dict(ip=ip, label=label, item=x, kind=kind, stamp=stamp))
    return render_template("matrix.html", subnet=subnet, cap=cap, cells=cells, colors=COLORS,
                           counts=counts, page=page, pages=pages, first=ips[0], last=ips[-1])
