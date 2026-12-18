"""Historical counts by local calendar date, with distinct endpoints per scope."""
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from flask import Blueprint, abort, render_template, request
from flask_login import current_user, login_required

from extensions import db
from mac_vendor import normalized_mac, vendor
from models import AccessHistory, AutoDiscovery, DhcpDaily, DhcpSource, NetworkDevice
from time_display import zone

trends_bp = Blueprint("trends", __name__)
METRICS = {"ip": "每日接入 IP", "mac": "每日接入 MAC", "new": "首次发现 MAC", "dhcp": "DHCP 静态绑定"}


def bounds(day, tz):
    start = datetime.combine(day, datetime.min.time(), tzinfo=tz)
    return tuple(t.astimezone(timezone.utc).replace(tzinfo=None)
                 for t in (start, start + timedelta(days=1)))


def access_series(dates, tz, did, cidr):
    start, end = bounds(dates[0], tz)[0], bounds(dates[-1], tz)[1]
    rows = db.session.query(AccessHistory.discovered_at, AccessHistory.ip, AccessHistory.mac, AccessHistory.device_id).filter(
        AccessHistory.discovered_at >= start, AccessHistory.discovered_at < end)
    first = db.session.query(AutoDiscovery.mac, db.func.min(AutoDiscovery.first_seen))
    if did:
        rows = rows.filter(AccessHistory.device_id == did)
        first = first.filter(AutoDiscovery.device_id == did)
    if cidr:
        rows = rows.filter(AccessHistory.cidr == cidr)
        first = first.filter(AutoDiscovery.cidr == cidr)
    # Scanner stores normalized MACs. Group before applying the start-date cutoff.
    first = first.group_by(AutoDiscovery.mac).having(db.func.min(AutoDiscovery.first_seen) >= start)
    ips, macs, new = defaultdict(set), defaultdict(set), defaultdict(set)
    from subnet_scope import scope_resolver
    resolve = scope_resolver()
    for stamp, ip, mac, device_id in rows.yield_per(2000):
        day = stamp.replace(tzinfo=timezone.utc).astimezone(tz).date()
        ips[day].add((resolve(ip, device_id), ip))
        key = normalized_mac(mac)
        if key:
            macs[day].add(key)
    for mac, stamp in first:
        day = stamp.replace(tzinfo=timezone.utc).astimezone(tz).date()
        key = normalized_mac(mac)
        if key:
            new[day].add(key)
    series = []
    for day in dates:
        observed = bool(ips[day])
        series.append(dict(day=day, ip=len(ips[day]) if observed else None,
                           mac=len(macs[day]) if observed else None,
                           new=len(new[day]) if observed or new[day] else None))
    unique = set().union(*macs.values())
    return series, Counter(vendor(m) for m in unique)


def dhcp_series(dates, did, pool):
    query = db.session.query(DhcpDaily.day, db.func.sum(DhcpDaily.bindings),
                             db.func.count(db.distinct(DhcpDaily.device_id))).filter(
        DhcpDaily.day.between(dates[0], dates[-1]))
    if did:
        query = query.filter(DhcpDaily.device_id == did)
    if pool:
        query = query.filter(DhcpDaily.pool == pool)
    data = {day: (n, count) for day, n, count in query.group_by(DhcpDaily.day)}
    return [dict(day=d, dhcp=data[d][0] if d in data else None,
                 devices=data[d][1] if d in data else 0) for d in dates]


@trends_bp.get("/trends")
@login_required
def index():
    metric = request.args.get("metric", "ip")
    names = METRICS.copy()
    if current_user.role != "admin":
        names.pop("dhcp")
    if metric not in names:
        abort(403 if metric == "dhcp" else 400)
    days = request.args.get("days", 7, type=int)
    if days not in (7, 14, 30):
        days = 7
    did = request.args.get("device", type=int)
    devices = NetworkDevice.query.order_by(NetworkDevice.name).all()
    if did and did not in {d.id for d in devices}:
        abort(404)
    tz = zone()
    today = datetime.now(tz).date()
    dates = [today - timedelta(days=i) for i in reversed(range(days))]
    pool = request.args.get("pool", "") if metric == "dhcp" else ""
    cidr = request.args.get("cidr", "") if metric != "dhcp" else ""
    options = set()
    if metric == "dhcp":
        for src in DhcpSource.query.all():
            if not did or did == src.device_id:
                options.update(src.pools or {})
        q = db.session.query(DhcpDaily.pool)
        if did:
            q = q.filter_by(device_id=did)
        options.update(p for (p,) in q.distinct())
        series = dhcp_series(dates, did, pool)
        vendors = Counter()
    else:
        q = db.session.query(AccessHistory.cidr).filter(AccessHistory.cidr != "")
        if did:
            q = q.filter_by(device_id=did)
        options.update(n for (n,) in q.distinct())
        series, vendors = access_series(dates, tz, did, cidr)
    samples = [row[metric] for row in series if row[metric] is not None]
    peak = max(samples, default=0)
    change = None
    if series[-1][metric] is not None and series[-2][metric] is not None:
        change = series[-1][metric] - series[-2][metric]
    return render_template("trends.html", metric=metric, names=names, days=days, did=did, devices=devices,
                           scope=pool or cidr, options=sorted(options), series=series, peak=peak,
                           change=change, samples=len(samples), vendors=vendors.most_common(10),
                           total_macs=sum(vendors.values()))
