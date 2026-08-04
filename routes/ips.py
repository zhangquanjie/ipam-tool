import ipaddress, csv, io
from datetime import datetime
from flask import Blueprint, render_template, request, redirect, url_for, flash, send_file
from flask_login import login_required
from extensions import db
from models import Subnet, IPAddress, AutoDiscovery
from utils import log, encrypt_secret, decrypt_secret, admin_required

ips_bp = Blueprint('ips', __name__)

def apply_ip_form(item):
    for f in ["status","hostname","device_type","device_name","mac","vlan","login_method","login_ports","login_username","owner","location","purpose","note"]:
        setattr(item, f, request.form.get(f, "").strip())
    pwd = request.form.get("login_password", "")
    if pwd: item.login_password = encrypt_secret(pwd)
    ts = request.form.get("application_time", "").strip()
    item.application_time = datetime.strptime(ts, "%Y-%m-%dT%H:%M") if ts else None

def pick(row, *keys):
    for key in keys:
        if row.get(key) is not None: return row.get(key, "").strip()
    return ""

EXPORT_COLUMNS = ["IP","MAC","设备类型","设备名称","所属VLAN","登录方式","登录端口","用户名","密码","设备位置","负责人","用途","备注","申请时间","状态","所属网段"]

@ips_bp.route("/subnets", methods=["GET", "POST"])
@login_required
def subnets():
    if request.method == "POST":
        try:
            net = ipaddress.ip_network(request.form["cidr"].strip(), strict=False); cidr = str(net)
            if Subnet.query.filter_by(cidr=cidr).first(): raise ValueError("该网段已存在")
            mode = request.form.get("address_mode", "manual")
            if mode == "pool" and net.num_addresses > 65536: raise ValueError("地址池最多 65536 个地址")
            s = Subnet(name=request.form["name"].strip(), cidr=cidr, vlan=request.form.get("vlan", "").strip(),
                       gateway=request.form.get("gateway", "").strip(), location=request.form.get("location", "").strip(),
                       description=request.form.get("description", "").strip(), address_mode=mode)
            db.session.add(s); db.session.flush()
            if mode == "pool":
                for addr in net:
                    st = "reserved" if net.version == 4 and addr in (net.network_address, net.broadcast_address) else "free"
                    db.session.add(IPAddress(subnet_id=s.id, ip=str(addr), status=st, vlan=s.vlan))
            db.session.commit(); log("创建网段", f"{cidr} / {mode}"); flash("网段创建成功", "success")
        except Exception as e: db.session.rollback(); flash(str(e), "danger")
    return render_template("subnets.html", subnets=Subnet.query.order_by(Subnet.id.desc()).all())

# ������ 新增：编辑网段路由
@ips_bp.route("/subnets/<int:sid>/edit", methods=["GET", "POST"])
@login_required
@admin_required
def edit_subnet(sid):
    s = db.get_or_404(Subnet, sid)
    if request.method == "POST":
        try:
            s.name = request.form["name"].strip()
            s.vlan = request.form.get("vlan", "").strip()
            s.gateway = request.form.get("gateway", "").strip()
            s.location = request.form.get("location", "").strip()
            s.description = request.form.get("description", "").strip()
            db.session.commit()
            log("修改网段", s.cidr)
            flash("网段信息已更新", "success")
            return redirect(url_for("ips.subnets"))
        except Exception as e:
            db.session.rollback()
            flash(str(e), "danger")
    return render_template("subnet_form.html", s=s)

@ips_bp.post("/subnets/<int:sid>/delete")
@login_required
@admin_required
def delete_subnet(sid):
    s = db.get_or_404(Subnet, sid); cidr = s.cidr
    db.session.delete(s); db.session.commit()
    log("删除网段", cidr); flash("网段已删除", "success"); return redirect(url_for("ips.subnets"))

def ips_view_filtered(mode):
    q = request.args.get("q", "").strip(); page = max(int(request.args.get("page", 1)), 1)
    size = int(request.args.get("size", 30)); size = size if size in [10,30,50,100,200] else 30
    query = IPAddress.query.join(Subnet)
    query = query.filter(Subnet.address_mode == "pool") if mode == "pool" else query.filter(Subnet.address_mode != "pool")
    if q:
        like = f"%{q}%"
        query = query.filter(db.or_(IPAddress.ip.ilike(like), IPAddress.mac.ilike(like), IPAddress.device_name.ilike(like), IPAddress.device_type.ilike(like), IPAddress.vlan.ilike(like), IPAddress.owner.ilike(like)))
    items = query.all(); items.sort(key=lambda x: tuple(int(i) for i in x.ip.split('.')) if x.ip.count('.')==3 else (999,))
    total = len(items); items = items[(page-1)*size : page*size]; pages = (total+size-1)//size
    return render_template("ips.html", items=items, subnets=Subnet.query.all(), q=q, status="", sid="", page=page, size=size, total=total, pages=pages, sizes=[10,30,50,100,200], mode=mode)

@ips_bp.route("/manual")
@login_required
def manual_ledger(): return ips_view_filtered("manual")

@ips_bp.route("/pool")
@login_required
def pool_manager(): return ips_view_filtered("pool")

@ips_bp.route("/ips")
@login_required
def ips_list():
    q = request.args.get("q", "").strip(); status = request.args.get("status", ""); sid = request.args.get("subnet", "")
    page = max(int(request.args.get("page", 1)), 1); size = int(request.args.get("size", 30))
    size = size if size in [10,30,50,100,200] else 30
    query = IPAddress.query
    if q:
        like = f"%{q}%"
        query = query.filter(db.or_(IPAddress.ip.ilike(like), IPAddress.mac.ilike(like), IPAddress.device_name.ilike(like), IPAddress.device_type.ilike(like), IPAddress.vlan.ilike(like), IPAddress.owner.ilike(like), IPAddress.location.ilike(like), IPAddress.purpose.ilike(like), IPAddress.note.ilike(like)))
    if status: query = query.filter_by(status=status)
    if sid.isdigit(): query = query.filter_by(subnet_id=int(sid))
    
    all_items = query.all(); all_items.sort(key=lambda x: tuple(int(i) for i in x.ip.split('.')) if x.ip.count('.')==3 else (999,))
    total = len(all_items); items = all_items[(page-1)*size : page*size]; pages = (total+size-1)//size
    return render_template("ips.html", items=items, subnets=Subnet.query.order_by(Subnet.cidr).all(), q=q, status=status, sid=sid, page=page, size=size, total=total, pages=pages, sizes=[10,30,50,100,200])

@ips_bp.route("/ips/add", methods=["GET","POST"])
@login_required
def add_ip():
    subnets_list = Subnet.query.order_by(Subnet.cidr).all()
    if request.method == "POST":
        raw_ip = request.form.get("ip", "").strip()
        try:
            ipaddress.ip_address(raw_ip); sid = request.form.get("subnet_id", "")
            if not sid.isdigit(): raise ValueError("请选择所属网段")
            subnet = db.session.get(Subnet, int(sid))
            if not subnet or ipaddress.ip_address(raw_ip) not in ipaddress.ip_network(subnet.cidr, strict=False): raise ValueError("IP 不属于所选网段")
            item = IPAddress.query.filter_by(ip=raw_ip).first()
            if not item: 
                item = IPAddress(subnet_id=subnet.id, ip=raw_ip, status="used", vlan=subnet.vlan); db.session.add(item)
            apply_ip_form(item); db.session.commit(); log("新增/登记IP", raw_ip); flash("保存成功", "success"); return redirect(url_for("ips.ips_list", subnet=subnet.id))
        except Exception as e: db.session.rollback(); flash(str(e), "danger")
    return render_template("ip_form.html", item=None, subnets=subnets_list, password_value="")

@ips_bp.route("/ips/<int:iid>/edit", methods=["GET","POST"])
@login_required
def edit_ip(iid):
    item = db.get_or_404(IPAddress, iid)
    if request.method == "POST": 
        apply_ip_form(item); db.session.commit(); log("修改IP", item.ip); flash("保存成功", "success"); return redirect(url_for("ips.ips_list", subnet=item.subnet_id))
    return render_template("ip_form.html", item=item, subnets=Subnet.query.order_by(Subnet.cidr).all(), password_value=decrypt_secret(item.login_password))

@ips_bp.post("/ips/<int:iid>/delete")
@login_required
@admin_required
def delete_ip(iid):
    item = db.get_or_404(IPAddress, iid); ip = item.ip; mac = item.mac
    if mac:
        AutoDiscovery.query.filter(db.or_(AutoDiscovery.ip == ip, AutoDiscovery.mac == mac)).update({"is_in_ledger": False})
    else:
        AutoDiscovery.query.filter_by(ip=ip).update({"is_in_ledger": False})

    if item.subnet.address_mode == "manual": 
        db.session.delete(item); msg = "台账记录已删除"
    else:
        item.status = "free"
        for f in ["hostname","device_type","device_name","mac","login_method","login_ports","login_username","login_password","owner","location","purpose","note"]: setattr(item,f,"")
        item.vlan = item.subnet.vlan or ""; item.application_time = None; msg = "台账信息已清空并恢复为空闲"
    db.session.commit(); log("删除/清空IP", ip); flash(msg, "success"); return redirect(url_for("ips.ips_list"))

@ips_bp.post("/ips/bulk-delete")
@login_required
@admin_required
def bulk_delete_ips():
    ids = [int(x) for x in request.form.getlist("ids") if x.isdigit()]
    if not ids: flash("请勾选记录", "danger"); return redirect(request.referrer or url_for("ips.ips_list"))
    count = 0
    for item in IPAddress.query.filter(IPAddress.id.in_(ids)).all():
        ip = item.ip; mac = item.mac
        if mac:
            AutoDiscovery.query.filter(db.or_(AutoDiscovery.ip == ip, AutoDiscovery.mac == mac)).update({"is_in_ledger": False})
        else:
            AutoDiscovery.query.filter_by(ip=ip).update({"is_in_ledger": False})

        if item.subnet.address_mode == "manual": db.session.delete(item)
        else:
            item.status = "free"
            for f in ["hostname","device_type","device_name","mac","login_method","login_ports","login_username","login_password","owner","location","purpose","note"]: setattr(item,f,"")
            item.vlan = item.subnet.vlan or ""; item.application_time = None
        count += 1
    db.session.commit(); log("批量删除/清空IP", f"共 {count} 条"); flash(f"已处理 {count} 条", "success")
    return redirect(request.referrer or url_for("ips.ips_list"))

@ips_bp.route("/export.csv")
@login_required
def export_csv():
    output = io.StringIO(); w = csv.writer(output); w.writerow(EXPORT_COLUMNS)
    for x in IPAddress.query.order_by(IPAddress.subnet_id, IPAddress.id).all():
        w.writerow([x.ip, x.mac, x.device_type, x.device_name, x.vlan, x.login_method, x.login_ports, x.login_username, decrypt_secret(x.login_password), x.location, x.owner, x.purpose, x.note, x.application_time.strftime("%Y-%m-%d %H:%M") if x.application_time else "", x.status, x.subnet.cidr])
    return send_file(io.BytesIO(output.getvalue().encode("utf-8-sig")), mimetype="text/csv", as_attachment=True, download_name="ipam_export.csv")

@ips_bp.route("/import-template.csv")
@login_required
def import_template():
    output = io.StringIO(); w = csv.writer(output); w.writerow(EXPORT_COLUMNS)
    w.writerow(["192.168.1.10","00:11:22:33:44:55","交换机","SW-01","10","SSH/HTTPS","22/443","admin","示例密码","1号机房","张三","核心","示例","2026-07-30 09:00","used","192.168.1.0/24"])
    return send_file(io.BytesIO(output.getvalue().encode("utf-8-sig")), mimetype="text/csv", as_attachment=True, download_name="导入模板.csv")

@ips_bp.route("/import", methods=["GET", "POST"])
@login_required
def import_csv():
    if request.method == "POST":
        f = request.files.get("file")
        if not f: flash("请选择CSV文件", "danger"); return redirect(url_for("ips.import_csv"))
        try:
            rows = csv.DictReader(io.StringIO(f.read().decode("utf-8-sig"))); count = 0; skipped = 0
            for r in rows:
                ip = pick(r, "IP", "ip"); subnet_cidr = pick(r, "所属网段", "Subnet", "subnet")
                if not ip: skipped += 1; continue
                subnet = Subnet.query.filter_by(cidr=subnet_cidr).first() if subnet_cidr else None
                if not subnet: skipped += 1; continue
                item = IPAddress.query.filter_by(ip=ip).first()
                if not item: 
                    item = IPAddress(subnet_id=subnet.id, ip=ip, status="used", vlan=subnet.vlan); db.session.add(item)
                item.mac = pick(r, "MAC", "mac"); item.device_type = pick(r, "设备类型", "device_type"); item.device_name = pick(r, "设备名称", "device_name"); item.vlan = pick(r, "所属VLAN", "vlan") or item.vlan; item.login_method = pick(r, "登录方式", "login_method"); item.login_ports = pick(r, "登录端口", "login_ports"); item.login_username = pick(r, "用户名", "login_username")
                password = pick(r, "密码", "login_password");
                if password: item.login_password = encrypt_secret(password)
                item.location = pick(r, "设备位置", "location"); item.owner = pick(r, "负责人", "owner"); item.purpose = pick(r, "用途", "purpose"); item.note = pick(r, "备注", "note"); item.status = pick(r, "状态", "status") or item.status
                at = pick(r, "申请时间", "application_time")
                if at:
                    for fmt in ("%Y-%m-%d %H:%M","%Y-%m-%d","%Y/%m/%d %H:%M","%Y/%m/%d"):
                        try: item.application_time = datetime.strptime(at, fmt); break
                        except ValueError: pass
                count += 1
            db.session.commit(); log("CSV导入", f"更新/新增 {count} 条"); flash(f"导入完成：更新/新增 {count} 条，跳过 {skipped} 条", "success")
        except Exception as e: db.session.rollback(); flash(f"导入失败：{e}", "danger")
    return render_template("import.html")
