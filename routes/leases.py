from datetime import datetime, timedelta
import secrets

from flask import Blueprint, abort, flash, redirect, render_template, request, session, url_for
from flask_login import login_required

from dhcp_h3c import connect, DhcpError
from dhcp_service import error_message, synchronize
from extensions import db
from lease_reader import lease_detail, refresh
from models import DhcpSource, DynamicLease, LeaseRun, current_leases
from utils import admin_required
from .lists import paginate

leases_bp = Blueprint("leases", __name__, url_prefix="/leases")


@leases_bp.before_request
def token_check():
    if request.method == "POST" and (not session.get("lease_token") or
                                     request.form.get("token") != session["lease_token"]):
        abort(400)


@leases_bp.get("")
@login_required
@admin_required
def index():
    did = request.args.get("device", type=int)
    pool = request.args.get("pool", "")
    q = request.args.get("q", "").strip()
    status = request.args.get("status", "")
    sources = DhcpSource.query.all()
    options = sorted({key for src in sources if not did or did == src.device_id for key in src.pools or {}})
    now = datetime.utcnow()
    query = DynamicLease.query if status == "expired" else current_leases()
    if did:
        query = query.filter_by(device_id=did)
    if pool:
        query = query.filter_by(pool=pool)
    if status == "soon":
        query = query.filter(DynamicLease.expires <= now + timedelta(hours=1))
    if status == "expired":
        query = query.filter(DynamicLease.expires <= now)
    if q:
        query = query.filter(db.or_(*(col.contains(q, autoescape=True) for col in
            (DynamicLease.ip, DynamicLease.mac, DynamicLease.pool, DynamicLease.client))))
    p = paginate(query, DynamicLease, fallback=DynamicLease.expires.asc())
    return render_template("leases.html", sources=sources, options=options, did=did, pool=pool, q=q,
                           now=now, status=status, pagination=p, token=session.setdefault("lease_token",secrets.token_hex(32)),
                           runs={r.device_id:r for r in LeaseRun.query.all()})


@leases_bp.post("/refresh/<int:did>")
@login_required
@admin_required
def update(did):
    try:
        flash(refresh(did), "success")
    except DhcpError as exc:
        flash(str(exc), "danger")
    return redirect(url_for("leases.index", **request.args.to_dict()))


@leases_bp.route("/<int:lid>", methods=["GET", "POST"])
@login_required
@admin_required
def detail(lid):
    item = db.get_or_404(DynamicLease, lid)
    src = db.get_or_404(DhcpSource, item.device_id)
    try:
        if not src.enabled or not src.device.enabled:
            raise DhcpError("请先启用该设备的 DHCP 同步")
        if request.method == "POST":
            if (request.form.get("confirm") != "bind" or request.form.get("mac") != item.mac or
                request.form.get("ip") != item.ip or request.form.get("pool") != item.pool or
                    request.form.get("host") != item.device.host):
                abort(400)
            did, pool = item.device_id, item.pool
            values = (pool, item.ip, request.form.get("mask", ""), item.mac, request.form.get("description","")[:500])
            flash(synchronize(did, values, lease=item), "success")
            return redirect(url_for("dhcp.index", device=did, pool=pool))
        with connect(src) as console:
            info = lease_detail(console, item)
    except Exception as exc:
        from werkzeug.exceptions import HTTPException
        if isinstance(exc, HTTPException):
            raise
        flash(error_message(exc), "danger")
        return redirect(url_for("leases.index", device=item.device_id))
    return render_template("lease_detail.html", item=item, info=info,
                           token=session.setdefault("lease_token",secrets.token_hex(32)))
