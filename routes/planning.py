from ipaddress import ip_network

from flask import Blueprint, abort, flash, redirect, render_template, request, session, url_for
from flask_login import login_required

from capacity_alerts import evaluate, LABELS
from models import NetworkDevice, Subnet
from utils import admin_required, log, set_setting
from .capacity import subnet_capacities
from .lists import size

planning_bp = Blueprint("planning", __name__)


def display(rows, **kwargs):
    n = size()
    pages = max(1, (len(rows)+n-1)//n)
    page = min(pages, max(1, request.args.get("page", 1, type=int)))
    return render_template("planning.html", rows=rows[(page-1)*n:page*n], labels=LABELS,
                           pagination=dict(page=page, pages=pages, total=len(rows), per_page=n), **kwargs)


@planning_bp.get("/capacity-alerts")
@login_required
def alerts():
    subnets = Subnet.query.all()
    caps = subnet_capacities(subnets)
    rows = [(s, caps[s.id]) for s in subnets if caps[s.id].level != "normal"]
    rows.sort(key=lambda x:x[1].percent)
    return display(rows, alerts=True)


@planning_bp.get("/free-ranges")
@login_required
def ranges():
    sid = request.args.get("subnet", type=int)
    count = request.args.get("count", 5, type=int)
    if count < 1 or count > 2**128:
        abort(400)
    devices = NetworkDevice.query.order_by(NetworkDevice.name).all()
    did = request.args.get("device", type=int)
    if request.args.get("device") and did not in {0, *(d.id for d in devices)}:
        abort(400)
    query = Subnet.query
    if did is not None:
        query = query.filter_by(device_id=did or None)
    subnets = sorted(query.all(), key=lambda s: (ip_network(s.cidr, strict=False).version,
                                                        int(ip_network(s.cidr, strict=False).network_address)))
    selected = [s for s in subnets if not sid or s.id == sid]
    if sid and not selected:
        flash("所选网段不存在或不属于该设备，请重新选择", "danger")
    caps = subnet_capacities(selected)
    rows = [(s, *run) for s in selected for run in caps[s.id].runs(count)]
    if request.args.get("order") == "desc":
        rows.reverse()
    return display(rows, alerts=False, count=count, sid=sid, subnets=subnets, devices=devices, did=did)


@planning_bp.post("/capacity-limits")
@login_required
@admin_required
def configure():
    if not session.get("syslog_token") or request.form.get("token") != session["syslog_token"]:
        abort(400)
    values = [request.form.get(k, 0, type=int) for k in ("warning","low","critical")]
    if not 100 >= values[0] > values[1] > values[2] >= 1:
        flash("阈值须为 1 到 100 的整数，关注 > 紧张 > 严重", "danger")
    else:
        set_setting("capacity_limits", ",".join(map(str, values)))
        log("修改容量预警", " / ".join(f"{v}%" for v in values))
        evaluate()
        flash("已更新容量预警", "success")
    return redirect(url_for("system.settings"))
