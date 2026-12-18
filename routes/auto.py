from .lists import paginate, size
import ipaddress
from datetime import datetime, timedelta
from flask import abort, Blueprint, render_template, request, redirect, url_for, flash
from flask_login import login_required
from extensions import db
from subnet_scope import belongs, ledger
from models import NetworkDevice, AutoDiscovery, AccessHistory, IPAddress, Subnet
from utils import log, encrypt_secret, admin_required
from scanner import scan_device

auto_bp = Blueprint('auto', __name__)

@auto_bp.route("/devices", methods=["GET","POST"])
@login_required
@admin_required
def devices():
    if request.method == "POST":
        try:
            check_name = request.form.get("name","").strip()
            check_host = request.form.get("host","").strip()
            if NetworkDevice.query.filter_by(name=check_name, host=check_host).first():
                flash("该采集设备已存在", "danger"); return redirect(url_for("auto.devices"))
            d = NetworkDevice(name=check_name, host=check_host, location=request.form.get("location","").strip(), vendor=request.form.get("vendor","h3c"), collect_method=request.form.get("collect_method","snmpv3"), enabled=True, auto_scan=request.form.get("auto_scan")=="on", ssh_port=int(request.form.get("ssh_port") or 22), ssh_username=request.form.get("ssh_username","").strip(), snmp_port=int(request.form.get("snmp_port") or 161), snmp_username=request.form.get("snmp_username","").strip(), snmp_auth_protocol=request.form.get("snmp_auth_protocol","SHA"), snmp_priv_protocol=request.form.get("snmp_priv_protocol","AES"))
            d.ssh_password = encrypt_secret(request.form.get("ssh_password","")); d.snmp_community = encrypt_secret(request.form.get("snmp_community","")); d.snmp_auth_key = encrypt_secret(request.form.get("snmp_auth_key","")); d.snmp_priv_key = encrypt_secret(request.form.get("snmp_priv_key",""))
            db.session.add(d); db.session.commit(); log("新增采集设备", f"{d.name} {d.host}"); flash("设备已添加", "success")
        except Exception as e: db.session.rollback(); flash(str(e), "danger")
    p = paginate(NetworkDevice.query, NetworkDevice)
    # save_discovery assigns the same first_seen timestamp to all new pairs in a scan.
    latest = db.session.query(
        AutoDiscovery.device_id.label("did"), db.func.max(AutoDiscovery.first_seen).label("stamp")
    ).filter(AutoDiscovery.device_id.in_([d.id for d in p.items])).group_by(AutoDiscovery.device_id).subquery()
    batches = db.session.query(latest.c.did, latest.c.stamp, db.func.count(AutoDiscovery.id).label("n")).join(
        AutoDiscovery, db.and_(AutoDiscovery.device_id == latest.c.did, AutoDiscovery.first_seen == latest.c.stamp)
    ).group_by(latest.c.did, latest.c.stamp)
    return render_template("devices.html", devices=p.items, pagination=p, batches={b.did: b for b in batches})


@auto_bp.get("/devices/<int:did>/additions")
@login_required
@admin_required
def additions(did):
    device = db.get_or_404(NetworkDevice, did)
    records = AutoDiscovery.query.filter_by(device_id=did)
    stamp = AutoDiscovery.first_seen
    try:
        selected = datetime.fromisoformat(request.args.get("batch", ""))
    except ValueError:
        abort(404)
    if selected.tzinfo:
        abort(404)
    p = paginate(records.filter(stamp == selected), AutoDiscovery, "ip")
    older = records.filter(stamp < selected).with_entities(db.func.max(stamp)).scalar()
    newer = records.filter(stamp > selected).with_entities(db.func.min(stamp)).scalar()
    return render_template("additions.html", device=device, selected=selected, pagination=p,
                           older=older, newer=newer)

@auto_bp.route("/devices/<int:did>/edit", methods=["GET","POST"])
@login_required
@admin_required
def edit_device(did):
    d = db.get_or_404(NetworkDevice, did)
    if request.method == "POST":
        d.name = request.form["name"].strip(); d.host = request.form["host"].strip(); d.location = request.form.get("location","").strip(); d.collect_method = request.form.get("collect_method","snmpv3"); d.auto_scan = request.form.get("auto_scan")=="on"; d.enabled = request.form.get("enabled")=="on"; d.ssh_port = int(request.form.get("ssh_port") or 22); d.ssh_username = request.form.get("ssh_username","").strip(); d.snmp_port = int(request.form.get("snmp_port") or 161); d.snmp_username = request.form.get("snmp_username","").strip(); d.snmp_auth_protocol = request.form.get("snmp_auth_protocol","SHA"); d.snmp_priv_protocol = request.form.get("snmp_priv_protocol","AES")
        if request.form.get("ssh_password"): d.ssh_password = encrypt_secret(request.form["ssh_password"])
        if request.form.get("snmp_community"): d.snmp_community = encrypt_secret(request.form["snmp_community"])
        if request.form.get("snmp_auth_key"): d.snmp_auth_key = encrypt_secret(request.form["snmp_auth_key"])
        if request.form.get("snmp_priv_key"): d.snmp_priv_key = encrypt_secret(request.form["snmp_priv_key"])
        db.session.commit(); log("修改采集设备", d.name); flash("保存成功", "success"); return redirect(url_for("auto.devices"))
    return render_template("device_form.html", d=d)

@auto_bp.post("/devices/<int:did>/scan")
@login_required
@admin_required
def scan_one(did):
    ok, msg = scan_device(did); flash(msg, "success" if ok else "danger"); return redirect(url_for("auto.devices"))

@auto_bp.post("/devices/scan-all")
@login_required
@admin_required
def scan_all():
    results = []
    for d in NetworkDevice.query.filter_by(enabled=True).all():
        ok, msg = scan_device(d.id); results.append(f"{d.name}: {msg}")
    log("扫描全部设备", f"共 {len(results)} 台"); flash("；".join(results), "success"); return redirect(url_for("auto.auto_discovery"))

@auto_bp.post("/devices/scan-selected")
@login_required
@admin_required
def scan_selected():
    ids = [int(x) for x in request.form.getlist("ids") if x.isdigit()]
    if not ids: flash("请先勾选设备", "danger"); return redirect(url_for("auto.devices"))
    result = []
    for did in ids: ok, msg = scan_device(did); result.append(msg)
    log("扫描选定设备", f"共 {len(ids)} 台")
    flash("；".join(result), "success"); return redirect(url_for("auto.devices"))

@auto_bp.post("/devices/<int:did>/delete")
@login_required
@admin_required
def delete_device(did):
    d = db.get_or_404(NetworkDevice, did); name = d.name
    if Subnet.query.filter(Subnet.device_id == did).first():
        flash("请先调整关联的网段设备归属", "danger")
        return redirect(url_for("auto.devices"))
    AccessHistory.query.filter_by(device_id=did).delete(synchronize_session=False)
    AutoDiscovery.query.filter_by(device_id=did).delete(synchronize_session=False)
    db.session.delete(d); db.session.commit(); log("删除采集设备", name); flash("已删除", "success"); return redirect(url_for("auto.devices"))

@auto_bp.post("/devices/bulk-delete")
@login_required
@admin_required
def bulk_delete_devices():
    ids = [int(x) for x in request.form.getlist("ids") if x.isdigit()]
    if not ids: flash("请先勾选设备", "danger"); return redirect(url_for("auto.devices"))
    if Subnet.query.filter(Subnet.device_id.in_(ids)).first():
        flash("请先调整关联的网段设备归属", "danger")
        return redirect(url_for("auto.devices"))
    ds = NetworkDevice.query.filter(NetworkDevice.id.in_(ids)).all()
    for d in ds:
        AccessHistory.query.filter_by(device_id=d.id).delete(synchronize_session=False)
        AutoDiscovery.query.filter_by(device_id=d.id).delete(synchronize_session=False)
        db.session.delete(d)
    db.session.commit(); log("批量删除采集设备", f"共 {len(ds)} 台"); flash(f"已删除 {len(ds)} 台设备", "success")
    return redirect(url_for("auto.devices"))

@auto_bp.route("/auto")
@login_required
def auto_discovery():
    q = request.args.get("q", "").strip()
    did = request.args.get("device", "")
    only_new = request.args.get("only_new", "") == "1"

    # 获取排序参数，默认按 last_seen 降序
    sort_by = request.args.get("sort_by", "last_seen")
    order = request.args.get("order", "desc")

    query = AutoDiscovery.query
    if q:
        like = f"%{q}%"
        query = query.filter(db.or_(AutoDiscovery.ip.ilike(like), AutoDiscovery.mac.ilike(like), AutoDiscovery.vlan.ilike(like), AutoDiscovery.interface.ilike(like), AutoDiscovery.cidr.ilike(like)))
    if did.isdigit():
        query = query.filter_by(device_id=int(did))
    if only_new:
        query = query.filter_by(is_in_ledger=False)

    pagination = paginate(query, AutoDiscovery, "last_seen")
    items = pagination.items
    return render_template(
        "auto.html",
        items=items,
        pagination=pagination,
        size=size(),
        devices=NetworkDevice.query.order_by(NetworkDevice.name).all(),
        q=q, did=did, only_new=only_new,
        sort_by=sort_by, order=order  # 把排序参数传给前端
    )

@auto_bp.post("/auto/<int:aid>/add-ledger")
@login_required
def auto_add_ledger(aid):
    d = db.get_or_404(AutoDiscovery, aid)
    if ledger(d.device_id).filter(IPAddress.ip==d.ip, Subnet.address_mode=="pool").first():
        flash("地址池 IP 由 ARP 自动同步", "success")
        return redirect(url_for("auto.auto_discovery"))
    try:
        subnet = None
        for s in Subnet.query.filter(belongs(d.device_id)).all():
            try:
                if ipaddress.ip_address(d.ip) in ipaddress.ip_network(s.cidr, strict=False):
                    subnet = s
                    break
            except Exception:
                pass

        if not subnet and d.cidr:
            subnet = Subnet.query.filter(belongs(d.device_id)).filter_by(cidr=d.cidr).first()
            if not subnet:
                subnet = Subnet(device_id=d.device_id, auto_created=True, name=f"自动发现 VLAN {d.vlan}" if d.vlan else "自动发现网段", cidr=d.cidr, vlan=d.vlan, gateway=d.gateway, location=d.device.location, address_mode="manual", description=f"由 {d.device.name} 自动发现")
                db.session.add(subnet)
                db.session.flush()

        if not subnet:
            raise ValueError("无法确定所属网段。请先创建包含该 IP 的网段。")

        existing = IPAddress.query.filter_by(subnet_id=subnet.id, ip=d.ip).first()
        if existing:
            existing.subnet_id = subnet.id
            existing.status = "used"
            if not existing.mac: existing.mac = d.mac
            if not existing.vlan: existing.vlan = d.vlan
            if not existing.location: existing.location = d.device.location
            if not existing.note:
                existing.note = f"由 {d.device.name} 自动发现；接口 {d.interface}"
            d.is_in_ledger = True
            db.session.commit()
            log("更新台账", d.ip)
            flash("IP 已存在于台账中，已成功关联并更新信息", "success")
            return redirect(url_for("auto.auto_discovery"))

        item = IPAddress(
            subnet_id=subnet.id,
            ip=d.ip,
            status="used",
            mac=d.mac,
            vlan=d.vlan or subnet.vlan,
            location=d.device.location,
            note=f"由 {d.device.name} 自动发现；接口 {d.interface}"
        )
        db.session.add(item)
        d.is_in_ledger = True
        db.session.commit()

        log("自动加入台账", f"{d.ip}")
        flash("已成功加入正式台账并可自由编辑", "success")

    except Exception as e:
        db.session.rollback()
        flash(str(e), "danger")

    return redirect(url_for("auto.auto_discovery"))

@auto_bp.post("/auto/bulk-add-ledger")
@login_required
@admin_required
def bulk_add_ledger():
    ids = [int(x) for x in request.form.getlist("ids") if x.isdigit()]
    if not ids:
        flash("请先勾选记录", "danger")
        return redirect(url_for("auto.auto_discovery"))

    success = 0
    for aid in ids:
        d = AutoDiscovery.query.get(aid)
        if not d or d.is_in_ledger or ledger(d.device_id).filter(IPAddress.ip==d.ip, Subnet.address_mode=="pool").first():
            continue
        try:
            subnet = None
            for s in Subnet.query.filter(belongs(d.device_id)).all():
                try:
                    if ipaddress.ip_address(d.ip) in ipaddress.ip_network(s.cidr, strict=False):
                        subnet = s
                        break
                except Exception:
                    pass

            if not subnet and d.cidr:
                subnet = Subnet.query.filter(belongs(d.device_id)).filter_by(cidr=d.cidr).first()
                if not subnet:
                    subnet = Subnet(device_id=d.device_id, auto_created=True, name=f"自动发现 VLAN {d.vlan}" if d.vlan else "自动发现网段", cidr=d.cidr, vlan=d.vlan, gateway=d.gateway, location=d.device.location, address_mode="manual", description=f"由 {d.device.name} 自动发现")
                    db.session.add(subnet)
                    db.session.flush()

            if subnet:
                existing = IPAddress.query.filter_by(subnet_id=subnet.id, ip=d.ip).first()
                if existing:
                    existing.subnet_id = subnet.id
                    existing.status = "used"
                    if not existing.mac: existing.mac = d.mac
                    if not existing.vlan: existing.vlan = d.vlan
                else:
                    item = IPAddress(
                        subnet_id=subnet.id,
                        ip=d.ip,
                        status="used",
                        mac=d.mac,
                        vlan=d.vlan or subnet.vlan,
                        location=d.device.location,
                        note=f"由 {d.device.name} 自动发现；接口 {d.interface}"
                    )
                    db.session.add(item)
                d.is_in_ledger = True
                success += 1
        except Exception:
            db.session.rollback()

    db.session.commit()
    log("批量自动加入台账", f"共 {success} 条")
    flash(f"成功加入正式台账 {success} 条", "success")
    return redirect(url_for("auto.auto_discovery"))

@auto_bp.post("/auto/bulk-delete")
@login_required
@admin_required
def bulk_delete_auto():
    ids = [int(x) for x in request.form.getlist("ids") if x.isdigit()]
    if not ids: flash("请勾选记录", "danger"); return redirect(url_for("auto.auto_discovery"))
    n = AutoDiscovery.query.filter(AutoDiscovery.id.in_(ids)).delete(synchronize_session=False)
    db.session.commit(); log("批量删除自动获取", f"共 {n} 条"); flash(f"已删除 {n} 条", "success")
    return redirect(url_for("auto.auto_discovery"))

@auto_bp.route("/history")
@login_required
def history():
    q = request.args.get("q", "").strip(); did = request.args.get("device", ""); days = request.args.get("days", "30")
    try: days = max(1, min(30, int(days)))
    except Exception: days = 30
    query = AccessHistory.query.filter(AccessHistory.discovered_at >= datetime.utcnow()-timedelta(days=days))
    if q:
        like = f"%{q}%"; query = query.filter(db.or_(AccessHistory.ip.ilike(like), AccessHistory.mac.ilike(like), AccessHistory.vlan.ilike(like), AccessHistory.interface.ilike(like)))
    if did.isdigit(): query = query.filter_by(device_id=int(did))
    pagination = paginate(query, AccessHistory, "discovered_at")
    return render_template("history.html", items=pagination.items, pagination=pagination, size=size(), devices=NetworkDevice.query.order_by(NetworkDevice.name).all(), q=q, did=did, days=days)

@auto_bp.post("/history/bulk-delete")
@login_required
@admin_required
def bulk_delete_history():
    ids = [int(x) for x in request.form.getlist("ids") if x.isdigit()]
    if not ids: flash("请勾选记录", "danger"); return redirect(url_for("auto.history"))
    n = AccessHistory.query.filter(AccessHistory.id.in_(ids)).delete(synchronize_session=False)
    db.session.commit(); log("批量删除历史接入", f"共 {n} 条"); flash(f"已删除 {n} 条", "success")
    return redirect(url_for("auto.history"))
