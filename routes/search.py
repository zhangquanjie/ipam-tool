import re
from ipaddress import ip_address

from flask import Blueprint, render_template, request, url_for
from flask_login import current_user, login_required

from extensions import db
from models import (Subnet, IPAddress, AutoDiscovery, AccessHistory, NetworkEvent,
                    DhcpBinding, DynamicLease, current_leases, NetworkDevice)
from .lists import paginate

search_bp = Blueprint("search", __name__)


def destination(x):
    if isinstance(x, Subnet):
        return url_for("ips.available_ips", sid=x.id)
    if isinstance(x, IPAddress):
        endpoint = "ips.pool_manager" if x.subnet.address_mode == "pool" else "ips.manual_ledger"
        return url_for(endpoint, subnet=x.subnet_id, q=x.ip)
    if isinstance(x, NetworkDevice):
        return url_for("auto.devices")
    if isinstance(x, (DhcpBinding, DynamicLease)):
        endpoint = "leases.index" if isinstance(x, DynamicLease) else "dhcp.index"
        return url_for(endpoint, device=x.device_id, pool=x.pool, q=x.ip)
    if isinstance(x, NetworkEvent):
        return url_for("monitor.events", q=x.ip, device=x.device_id, state="all", kind=x.kind)
    if isinstance(x, AccessHistory):
        return url_for("auto.history", q=x.ip, device=x.device_id, days=30)
    return url_for("auto.auto_discovery", device=x.device_id, q=x.ip)


def matches(model, fields, q):
    try:
        addr = str(ip_address(q))
    except ValueError:
        addr = None
    if addr and hasattr(model, "ip"):
        return model.ip == addr
    digits = re.sub("[:.-]", "", q.lower())
    tests = []
    for key in fields:
        col = getattr(model, key)
        if key in ("mac", "arp_mac", "previous") and re.fullmatch("[0-9a-f]{4,12}", digits):
            value = db.func.lower(col)
            for sep in ":.-":
                value = db.func.replace(value, sep, "")
            tests.append(value.contains(digits))
        else:
            tests.append(db.func.lower(col).contains(q.lower(), autoescape=True))
    return db.or_(*tests)


@search_bp.get("/search")
@login_required
def index():
    q = request.args.get("q", "").strip()[:128]
    group = request.args.get("group")
    groups = [
        ("台账与地址池", IPAddress, "ip mac arp_mac hostname device_name owner purpose location note"),
        ("网段", Subnet, "name cidr gateway region location description"),
        ("自动获取", AutoDiscovery, "ip mac interface"),
        ("历史接入", AccessHistory, "ip mac interface"),
        ("异常", NetworkEvent, "ip mac previous kind"),
    ]
    if current_user.role == "admin":
        groups += [("静态绑定", DhcpBinding, "ip mac pool description"),
                   ("动态租约", DynamicLease, "ip mac pool client"),
                   ("采集设备", NetworkDevice, "name host location")]
    results = []
    if q:
        for label, model, columns in groups:
            if group and group != label:
                continue
            fields = columns.split()
            query = current_leases() if model is DynamicLease else model.query
            if model is DhcpBinding:
                query = query.filter_by(active=True)
            query = query.filter(matches(model, fields, q))
            default = "discovered_at" if model is AccessHistory else "last_seen" if hasattr(model,"last_seen") else None
            p = paginate(query, model, default) if group else None
            items = p.items if p else query.order_by(model.id.desc()).limit(4).all()
            if items:
                results.append((label, fields, items, p))
    return render_template("search.html", q=q, group=group, results=results, destination=destination)
