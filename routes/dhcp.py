import secrets

from flask import Blueprint, abort, flash, redirect, render_template, request, session, url_for
from flask_login import login_required

from dhcp_h3c import DhcpError, fingerprint, mac_address
from dhcp_service import error_message, synchronize
from extensions import db
from models import DhcpBinding, DhcpSource, NetworkDevice
from utils import admin_required, log
from .lists import paginate
from mac_vendor import vendor

dhcp_bp = Blueprint("dhcp", __name__, url_prefix="/dhcp")


@dhcp_bp.before_request
def check_token():
    if request.method == "POST" and (not session.get("dhcp_token") or
                                     request.form.get("token") != session["dhcp_token"]):
        abort(400)


@dhcp_bp.get("")
@login_required
@admin_required
def index():
    devices = NetworkDevice.query.order_by(NetworkDevice.name).all()
    sources = {s.device_id: s for s in DhcpSource.query.all()}
    did = request.args.get("device", type=int)
    selected = sources.get(did)
    options = {d.id: set(sources[d.id].pools or {}) if d.id in sources else set() for d in devices}
    for device_id, name in db.session.query(DhcpBinding.device_id, DhcpBinding.pool).distinct():
        if device_id in options:
            options[device_id].add(name)
    options = {k: sorted(v, key=str.casefold) for k, v in options.items()}
    pool = request.args.get("pool", "")
    q = request.args.get("q", "").strip()
    active = request.args.get("status") != "history"
    query = DhcpBinding.query.filter_by(active=active)
    if did:
        query = query.filter_by(device_id=did)
    if pool:
        query = query.filter_by(pool=pool)
    if q:
        matches = [col.ilike(f"%{q}%") for col in (
            DhcpBinding.ip, DhcpBinding.mac, DhcpBinding.description, DhcpBinding.pool)]
        try:
            matches.append(DhcpBinding.mac == mac_address(q))
        except DhcpError:
            pass
        term = q.casefold()
        vendor_macs = [mac for (mac,) in query.with_entities(DhcpBinding.mac).distinct()
                       if term in vendor(mac).casefold()]
        if vendor_macs:
            matches.append(DhcpBinding.mac.in_(vendor_macs))
        query = query.filter(db.or_(*matches))
    p = paginate(query, DhcpBinding, "ip")
    return render_template("dhcp.html", devices=devices, sources=sources, selected=selected, options=options,
                           did=did, pool=pool, q=q, active=active, pagination=p,
                           token=session.setdefault("dhcp_token", secrets.token_hex(32)))


@dhcp_bp.post("/device/<int:did>/<action>")
@login_required
@admin_required
def device_action(did, action):
    device = db.get_or_404(NetworkDevice, did)
    src = db.session.get(DhcpSource, did)
    try:
        if action == "disable" and src:
            src.enabled = False
            log("暂停 DHCP 同步", device.name)
        elif action == "check":
            try:
                key = fingerprint(device)
            except Exception as exc:
                raise DhcpError(error_message(exc)) from exc
            session["dhcp_host"] = [did, device.host, device.ssh_port, key]
        elif action == "enable":
            trusted = session.pop("dhcp_host", None)
            if not trusted or trusted[:3] != [did, device.host, device.ssh_port]:
                raise DhcpError("请重新读取 SSH 指纹")
            if not src:
                src = DhcpSource(device_id=did)
                db.session.add(src)
            src.enabled, src.fingerprint = True, trusted[3]
            log("启用 DHCP 同步", device.name)
            flash(synchronize(did), "success")
        elif action == "sync":
            flash(synchronize(did), "success")
        elif action == "add":
            values = tuple(request.form.get(k, "").strip() for k in ("pool", "ip", "mask", "mac", "description"))
            if len(values[-1]) > 500:
                abort(400)
            flash(synchronize(did, values), "success")
        else:
            abort(404)
    except DhcpError as exc:
        flash(str(exc), "danger")
    return redirect(url_for("dhcp.index", device=did))


@dhcp_bp.post("/description/<int:bid>")
@login_required
@admin_required
def description(bid):
    item = db.get_or_404(DhcpBinding, bid)
    value = request.form.get("description", "").strip()
    if len(value) > 500:
        abort(400)
    item.description = value
    log("修改 DHCP 描述", f"{item.device.name} · {item.pool} · {item.ip}")
    flash("描述已保存，仅保存在 IPAM", "success")
    return redirect(url_for("dhcp.index", **request.args.to_dict()))


@dhcp_bp.post("/delete/<int:bid>")
@login_required
@admin_required
def delete_binding(bid):
    item = db.get_or_404(DhcpBinding, bid)
    expected = (item.pool, item.ip, item.mask, item.mac)
    submitted = tuple(request.form.get(key) for key in ("pool", "ip", "mask", "mac"))
    if (not item.active or expected != submitted or request.form.get("host") != item.device.host
            or request.form.get("confirm") != "delete"):
        flash("绑定已变化或未确认删除，请刷新页面后核对", "danger")
    else:
        try:
            flash(synchronize(item.device_id, deletion=expected), "success")
        except DhcpError as exc:
            flash(str(exc), "danger")
    return redirect(url_for("dhcp.index", **request.args.to_dict()))


@dhcp_bp.route("/edit/<int:bid>", methods=["GET", "POST"])
@login_required
@admin_required
def edit(bid):
    from dhcp_edit import edit_binding, signer, version
    item = db.get_or_404(DhcpBinding, bid)
    source = db.session.get(DhcpSource, item.device_id)
    args = {k:v for k,v in request.args.items() if k in ("device","pool","q","size","page","sort_by","order")}
    back = url_for("dhcp.index", **args)
    if not item.active or not source or not source.enabled or not item.device.enabled:
        flash("绑定已移除或同步已暂停", "danger")
        return redirect(back)
    if request.method == "POST":
        try:
            message = edit_binding(bid, item.device_id, request.form)
        except DhcpError as exc:
            flash(str(exc), "danger")
        else:
            flash(message, "success")
            args.update(device=item.device_id, pool=request.form["pool"].strip(),
                        q=request.form["ip"].strip(), page=1)
            back = url_for("dhcp.index", **args)
        return redirect(back)
    return render_template("dhcp_edit.html", item=item, source=source, back=back,
                           token=session.setdefault("dhcp_token", secrets.token_hex(32)),
                           revision=signer().dumps(version(item, source)))
