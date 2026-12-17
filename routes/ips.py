from models import dhcp_ips, DhcpBinding
import ipaddress, csv, io, re
from datetime import datetime
from .capacity import subnet_capacities
from .lists import paginate, size
from pool import hosts, boundaries, reserve_gateway, populate_pool, remove_placeholders
from sqlalchemy.exc import IntegrityError
from flask import abort, Blueprint, render_template, request, redirect, url_for, flash, send_file
from flask_login import login_required
from extensions import db
from models import Subnet, IPAddress, AutoDiscovery, NetworkEvent
from utils import log, encrypt_secret, decrypt_secret, admin_required

ips_bp = Blueprint('ips', __name__)

def apply_ip_form(item):
    item.pool_generated = False
    for f in ["status","hostname","device_type","device_name","mac","vlan","login_method","login_ports","login_username","owner","location","purpose","note"]:
        setattr(item, f, request.form.get(f, "").strip())
    if item.mac != item.arp_mac:
        item.arp_mac = ""
    if item.subnet.address_mode == "pool" and item.status == "free" and item.mac:
        item.status = "used"
    pwd = request.form.get("login_password", "")
    if pwd: item.login_password = encrypt_secret(pwd)
    ts = request.form.get("application_time", "").strip()
    item.application_time = datetime.strptime(ts, "%Y-%m-%dT%H:%M") if ts else None

def pick(row, *keys):
    for key in keys:
        if row.get(key) is not None: return row.get(key, "").strip()
    return ""

EXPORT_COLUMNS = ["IP","MAC","设备类型","设备名称","所属VLAN","登录方式","登录端口","用户名","密码","设备位置","负责人","用途","备注","申请时间","状态","所属网段"]

@ips_bp.get("/subnets/<int:sid>/available")
@login_required
def available_ips(sid):
    subnet = db.get_or_404(Subnet, sid)
    capacity = subnet_capacities([subnet])[sid]
    page = request.args.get("page", 1, type=int)
    return render_template("available_ips.html", subnet=subnet, cap=capacity,
                           **capacity.page(page, size(), request.args.get("order") == "desc"))


@ips_bp.route("/subnets", methods=["GET", "POST"])
@login_required
def subnets():
    if request.method == "POST":
        try:
            net = ipaddress.ip_network(request.form["cidr"].strip(), strict=False); cidr = str(net)
            if Subnet.query.filter_by(cidr=cidr).first(): raise ValueError("该网段已存在")
            mode = request.form.get("address_mode", "manual")
            if mode not in ("manual", "pool"): raise ValueError("无效的地址管理模式")
            if mode == "pool" and net.num_addresses > 65536: raise ValueError("地址池最多 65536 个地址")
            s = Subnet(name=request.form["name"].strip(), cidr=cidr, vlan=request.form.get("vlan", "").strip(),
                       gateway=request.form.get("gateway", "").strip(), location=request.form.get("location", "").strip(),
                       description=request.form.get("description", "").strip(), address_mode=mode)
            db.session.add(s); db.session.flush()
            if mode == "pool":
                summary = populate_pool(s)
            db.session.commit(); log("创建网段", f"{cidr} / {mode}"); flash("网段创建成功" + ("，" + summary if mode == "pool" else ""), "success")
        except Exception as e: db.session.rollback(); flash(str(e), "danger")
    pagination = paginate(Subnet.query, Subnet)
    items = pagination.items
    return render_template("subnets.html", subnets=items, capacities=subnet_capacities(items), pagination=pagination)


@ips_bp.route("/subnets/<int:sid>/edit", methods=["GET", "POST"])
@login_required
@admin_required
def edit_subnet(sid):
    s = db.get_or_404(Subnet, sid)
    if request.method == "POST":
        try:
            original_mode, original_vlan = s.address_mode, s.vlan
            target = request.form.get("address_mode", original_mode)
            if target not in ("manual", "pool"):
                raise ValueError("无效的地址管理模式")
            s.name = request.form["name"].strip()
            s.vlan = request.form.get("vlan", "").strip()
            s.gateway = request.form.get("gateway", "").strip()
            s.location = request.form.get("location", "").strip()
            s.description = request.form.get("description", "").strip()
            summary = ""
            if original_mode != target:
                s.address_mode = target
                summary = populate_pool(s) if target == "pool" else remove_placeholders(s, original_vlan)
            elif target == "pool":
                reserve_gateway(s)
            db.session.commit()
            log("修改网段", f"{s.cidr} {original_mode} → {target} {summary}")
            flash("网段信息已更新 " + summary, "success")
        except IntegrityError:
            db.session.rollback()
            flash("地址与其他网段记录冲突，未切换模式，请检查重叠网段。", "danger")
        except Exception as e:
            db.session.rollback()
            flash(str(e), "danger")
        else:
            return redirect(url_for("ips.subnets"))
    return render_template("subnet_form.html", s=s)

@ips_bp.post("/subnets/<int:sid>/delete")
@login_required
@admin_required
def delete_subnet(sid):
    s = db.get_or_404(Subnet, sid); cidr = s.cidr
    db.session.delete(s); db.session.commit()
    log("删除网段", cidr); flash("网段已删除", "success"); return redirect(url_for("ips.subnets"))

def filtered_ips(query):
    q = request.args.get("q", "").strip()
    status = request.args.get("status", "")
    if q:
        fields = ("ip", "mac", "device_name", "device_type", "vlan", "owner", "location", "purpose", "note")
        query = query.filter(db.or_(*(getattr(IPAddress, f).ilike(f"%{q}%") for f in fields)))
    if status:
        query = query.filter(IPAddress.status == status)
    return query


@ips_bp.get("/manual")
@login_required
def manual_ledger():
    subnets = Subnet.query.filter_by(address_mode="manual").all()
    query = IPAddress.query.join(Subnet).filter(Subnet.address_mode == "manual")
    sid = request.args.get("subnet", type=int)
    if sid:
        query = query.filter(IPAddress.subnet_id == sid)
    p = paginate(filtered_ips(query), IPAddress, "ip")
    return render_template("ips.html", items=p.items, pagination=p, subnets=subnets,
                           mode="manual", q=request.args.get("q", ""), sid=sid,
                           status=request.args.get("status", ""))


@ips_bp.get("/pool")
@login_required
def pool_manager():
    pools = Subnet.query.filter_by(address_mode="pool")
    sid = request.args.get("subnet", type=int)
    active = pools.filter_by(id=sid).first() if sid else None
    groups = paginate(pools, Subnet, "cidr", key="groups")
    p = None
    conflicts = set()
    if active:
        conflicts = {ip for (ip,) in db.session.query(NetworkEvent.ip).filter_by(active=True)}
        query = hosts(IPAddress.query.filter_by(subnet_id=sid), [active])
        if request.args.get("status") == "free":
            query = query.filter(db.func.coalesce(IPAddress.mac, "") == "", IPAddress.ip != (active.gateway or ""),
                                 IPAddress.ip.notin_(conflicts), IPAddress.ip.notin_(dhcp_ips()))
        p = paginate(filtered_ips(query), IPAddress, "ip")
    reserved = set(db.session.scalars(dhcp_ips().where(DhcpBinding.ip.in_([x.ip for x in p.items])))) if p else set()
    visible = list(groups.items)
    if active and active not in visible:
        visible.append(active)
    return render_template("pool.html", groups=groups, active=active, pagination=p, conflicts=conflicts, reserved=reserved,
                           capacities=subnet_capacities(visible) if visible else {})


@ips_bp.get("/ips")
@login_required
def ips_list():
    sid = request.args.get("subnet", type=int)
    subnet = db.session.get(Subnet, sid) if sid else None
    target = "ips.pool_manager" if subnet and subnet.address_mode == "pool" else "ips.manual_ledger"
    return redirect(url_for(target, **request.args.to_dict()))


@ips_bp.route("/ips/add", methods=["GET","POST"])
@login_required
def add_ip():
    subnets_list = Subnet.query.filter_by(address_mode="manual").order_by(Subnet.cidr).all()
    if request.method == "POST":
        raw_ip = request.form.get("ip", "").strip()
        try:
            ipaddress.ip_address(raw_ip); sid = request.form.get("subnet_id", "")
            if not sid.isdigit(): raise ValueError("请选择所属网段")
            subnet = db.session.get(Subnet, int(sid))
            if not subnet or subnet.address_mode != "manual" or ipaddress.ip_address(raw_ip) not in ipaddress.ip_network(subnet.cidr, strict=False): raise ValueError("IP 不属于所选网段")
            item = IPAddress.query.filter_by(ip=raw_ip).first()
            if item and item.subnet_id != subnet.id:
                raise ValueError("该 IP 已在其他网段中")
            if not item: 
                item = IPAddress(subnet_id=subnet.id, ip=raw_ip, status="used", vlan=subnet.vlan); db.session.add(item)
            apply_ip_form(item); db.session.commit(); log("新增/登记IP", raw_ip); flash("保存成功", "success"); return redirect(url_for("ips.ips_list", subnet=subnet.id))
        except Exception as e: db.session.rollback(); flash(str(e), "danger")
    return render_template("ip_form.html", item=None, subnets=subnets_list, password_value="")

@ips_bp.route("/ips/<int:iid>/edit", methods=["GET","POST"])
@login_required
def edit_ip(iid):
    item = db.get_or_404(IPAddress, iid)
    matrix_page = request.args.get("matrix", type=int)
    back = (url_for("monitor.matrix", sid=item.subnet_id, page=matrix_page)
            if matrix_page and item.subnet.address_mode == "pool"
            else url_for("ips.ips_list", subnet=item.subnet_id))
    if request.method == "POST": 
        apply_ip_form(item); db.session.commit(); log("修改IP", item.ip); flash("保存成功", "success"); return redirect(back)
    return render_template("ip_form.html", item=item, back=back, subnets=Subnet.query.order_by(Subnet.cidr).all(), password_value=decrypt_secret(item.login_password))

@ips_bp.post("/ips/<int:iid>/delete")
@login_required
@admin_required
def delete_ip(iid):
    item = db.get_or_404(IPAddress, iid); ip = item.ip; mac = item.mac
    if item.subnet.address_mode == "pool":
        return redirect(url_for("ips.pool_manager", subnet=item.subnet_id))
    if mac:
        AutoDiscovery.query.filter(db.or_(AutoDiscovery.ip == ip, AutoDiscovery.mac == mac)).update({"is_in_ledger": False})
    else:
        AutoDiscovery.query.filter_by(ip=ip).update({"is_in_ledger": False})

    db.session.delete(item)
    msg = "台账记录已删除"
    db.session.commit(); log("删除/清空IP", ip); flash(msg, "success"); return redirect(url_for("ips.ips_list"))

@ips_bp.post("/ips/bulk-delete")
@login_required
@admin_required
def bulk_delete_ips():
    ids = [int(x) for x in request.form.getlist("ids") if x.isdigit()]
    if not ids: flash("请勾选记录", "danger"); return redirect(request.referrer or url_for("ips.ips_list"))
    count = 0
    for item in IPAddress.query.join(Subnet).filter(Subnet.address_mode=="manual", IPAddress.id.in_(ids)).all():
        ip = item.ip; mac = item.mac
        if mac:
            AutoDiscovery.query.filter(db.or_(AutoDiscovery.ip == ip, AutoDiscovery.mac == mac)).update({"is_in_ledger": False})
        else:
            AutoDiscovery.query.filter_by(ip=ip).update({"is_in_ledger": False})

        db.session.delete(item)
        count += 1
    db.session.commit(); log("批量删除/清空IP", f"共 {count} 条"); flash(f"已处理 {count} 条", "success")
    return redirect(request.referrer or url_for("ips.ips_list"))

@ips_bp.route("/export.csv")
@login_required
def export_csv():
    output = io.StringIO(); w = csv.writer(output); w.writerow(EXPORT_COLUMNS)
    log("导出地址台账")
    for x in hosts(IPAddress.query, Subnet.query.filter_by(address_mode="pool").all()).order_by(IPAddress.subnet_id, IPAddress.id).all():
        w.writerow([x.ip, x.mac, x.device_type, x.device_name, x.vlan, x.login_method, x.login_ports, x.login_username, decrypt_secret(x.login_password), x.location, x.owner, x.purpose, x.note, x.application_time.strftime("%Y-%m-%d %H:%M") if x.application_time else "", x.status, x.subnet.cidr])
    return send_file(io.BytesIO(output.getvalue().encode("utf-8-sig")), mimetype="text/csv", as_attachment=True, download_name="ipam_export.csv")

@ips_bp.get("/manual/import-template.csv")
@login_required
def import_template():
    output = io.StringIO(); w = csv.writer(output); w.writerow(EXPORT_COLUMNS)
    w.writerow(["192.168.1.10","00:11:22:33:44:55","交换机","SW-01","10","SSH/HTTPS","22/443","admin","示例密码","1号机房","张三","核心","示例","2026-07-30 09:00","used","192.168.1.0/24"])
    return send_file(io.BytesIO(output.getvalue().encode("utf-8-sig")), mimetype="text/csv", as_attachment=True, download_name="手工台账导入模板.csv")


DETAILS = {
    "设备类型": "device_type", "设备名称": "device_name", "所属VLAN": "vlan",
    "登录方式": "login_method", "登录端口": "login_ports", "用户名": "login_username",
    "设备位置": "location", "负责人": "owner", "用途": "purpose", "备注": "note",
}
POOL_COLUMNS = ["所属网段", "IP", "MAC", *DETAILS, "申请时间", "密码"]


def read_rows(upload, pool):
    if not upload or not upload.filename:
        raise ValueError("请选择 CSV 文件")
    reader = csv.DictReader(io.StringIO(upload.read().decode("utf-8-sig")), strict=True)
    names = reader.fieldnames or []
    if not names or len(names) != len(set(names)):
        raise ValueError("缺少表头或存在重复列")
    if pool and set(names) != set(POOL_COLUMNS):
        raise ValueError("请使用地址池专用模板，保留原始列名")
    if not pool and set(names) == set(POOL_COLUMNS):
        raise ValueError("请使用手工台账模板")
    if not pool and (not {"IP", "ip"}.intersection(names) or
                     not {"所属网段", "Subnet", "subnet"}.intersection(names)):
        raise ValueError("手工模板缺少 IP 或所属网段")
    for row in reader:
        if None in row or None in row.values():
            raise ValueError(f"第 {reader.line_num} 行列数与表头不符")
        if any(v.strip() for v in row.values()):
            yield reader.line_num, row


def update_details(item, row, line):
    changed = False
    for label, attr in DETAILS.items():
        value = pick(row, label, attr)
        if not value:
            continue
        if len(value) > IPAddress.__table__.c[attr].type.length:
            raise ValueError(f"第 {line} 行的{label}过长")
        if getattr(item, attr) != value:
            setattr(item, attr, value)
            changed = True
    password = pick(row, "密码", "login_password")
    if password:
        item.login_password = encrypt_secret(password)
        changed = True
    raw = pick(row, "申请时间", "application_time")
    if raw:
        try:
            stamp = datetime.fromisoformat(raw.replace("/", "-"))
        except ValueError:
            raise ValueError(f"第 {line} 行申请时间格式错误，请使用 YYYY-MM-DD HH:MM")
        if item.application_time != stamp:
            item.application_time = stamp
            changed = True
    return changed


def import_manual_rows(rows):
    count = 0
    for line, row in rows:
        cidr = pick(row, "所属网段", "Subnet", "subnet")
        subnet = Subnet.query.filter_by(cidr=cidr, address_mode="manual").with_for_update().first()
        if not subnet:
            raise ValueError(f"第 {line} 行所属网段不存在或不属于手工台账")
        try:
            addr = ipaddress.ip_address(pick(row, "IP", "ip"))
        except ValueError:
            raise ValueError(f"第 {line} 行 IP 格式错误")
        if addr not in ipaddress.ip_network(cidr, strict=False):
            raise ValueError(f"第 {line} 行 IP 不属于该网段")
        item = IPAddress.query.filter_by(ip=str(addr)).with_for_update().first()
        if item and item.subnet_id != subnet.id:
            raise ValueError(f"第 {line} 行 IP 已属于其他网段")
        if not item:
            item = IPAddress(subnet_id=subnet.id, ip=str(addr), status="used", vlan=subnet.vlan)
            db.session.add(item)
        mac = pick(row, "MAC", "mac")
        if mac:
            item.mac, item.arp_mac = mac, ""
        status = pick(row, "状态", "status")
        if status:
            if status not in ("used", "free", "reserved", "offline"):
                raise ValueError(f"第 {line} 行状态无效")
            item.status = status
        update_details(item, row, line)
        count += 1
    return count


def pool_scope():
    raw = request.args.get("subnet")
    if raw is None:
        return None
    subnet = Subnet.query.filter_by(id=request.args.get("subnet", type=int), address_mode="pool").first_or_404()
    return subnet


def pool_records(scope):
    query = IPAddress.query.join(Subnet).filter(Subnet.address_mode == "pool", IPAddress.status == "used")
    if scope:
        query = query.filter(IPAddress.subnet_id == scope.id)
    pools = [scope] if scope else Subnet.query.filter_by(address_mode="pool").all()
    return hosts(query, pools)


@ips_bp.get("/pool/import-template.csv")
@login_required
def pool_template():
    scope = pool_scope()
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=POOL_COLUMNS)
    writer.writeheader()
    items = pool_records(scope).with_entities(Subnet.cidr, IPAddress.ip, IPAddress.mac).all()
    for cidr, ip, mac in sorted(items, key=lambda x: (x.cidr, int(ipaddress.ip_address(x.ip)))):
        writer.writerow({"所属网段": cidr, "IP": ip, "MAC": mac or ""})
    log("下载地址池模板", f"{scope.cidr if scope else '全部地址池'}，共 {len(items)} 条")
    response = send_file(io.BytesIO(output.getvalue().encode("utf-8-sig")), mimetype="text/csv",
                         as_attachment=True, download_name="地址池资料导入模板.csv")
    response.cache_control.no_store = True
    return response


def mac_key(value):
    value = (value or "").strip().lower()
    if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}|(?:[0-9a-f]{2}-){5}[0-9a-f]{2}|(?:[0-9a-f]{4}[.-]){2}[0-9a-f]{4}|[0-9a-f]{12}", value):
        return None
    key = re.sub("[:.-]", "", value)
    return key if key not in ("000000000000", "ffffffffffff") else None


def import_pool_rows(rows, scope):
    pending = {}
    for line, row in rows:
        ip = row["IP"].strip()
        if ip in pending:
            raise ValueError(f"第 {line} 行 IP 重复")
        if not ip or not mac_key(row["MAC"]):
            raise ValueError(f"第 {line} 行缺少 IP 或 MAC 无效，请删除无 MAC 的行")
        pending[ip] = (line, row)
    count = 0
    # Lock current bindings until commit so an ARP refresh cannot race the comparison.
    query = pool_records(scope).add_columns(Subnet.cidr)
    ips = sorted(pending)
    for offset in range(0, len(ips), 500):
        chunk = ips[offset:offset+500]
        found = query.filter(IPAddress.ip.in_(chunk)).order_by(IPAddress.id).with_for_update().all()
        records = {item.ip: (item, cidr) for item, cidr in found}
        for ip in chunk:
            line, row = pending[ip]
            if ip not in records:
                raise ValueError(f"第 {line} 行 IP 不属于所选地址池的已使用地址")
            item, cidr = records[ip]
            if row["所属网段"].strip() != cidr or mac_key(item.mac) != mac_key(row["MAC"]):
                raise ValueError(f"第 {line} 行所属网段、IP 和 MAC 与当前绑定不匹配")
            if update_details(item, row, line):
                count += 1
    return count


def import_page(pool, scope=None):
    if request.method == "POST":
        title = "地址池导入" if pool else "手工台账导入"
        try:
            rows = read_rows(request.files.get("file"), pool)
            count = import_pool_rows(rows, scope) if pool else import_manual_rows(rows)
            log(title, f"更新或新增 {count} 条")
        except (ValueError, csv.Error) as exc:
            db.session.rollback()
            flash(f"本次未写入任何记录：{exc}", "danger")
            log(title + "失败", "CSV 校验未通过")
        except Exception:
            db.session.rollback()
            flash("导入失败，已回滚，请检查字段长度和数据格式。", "danger")
            log(title + "失败", "写入异常")
        else:
            flash(f"导入完成，更新或新增 {count} 条", "success")
            return redirect(url_for("ips.pool_manager", subnet=scope.id if scope else None)
                            if pool else url_for("ips.manual_ledger"))
    return render_template("import.html", pool=pool, scope=scope)


@ips_bp.route("/manual/import", methods=["GET", "POST"])
@login_required
def manual_import():
    return import_page(False)


@ips_bp.route("/pool/import", methods=["GET", "POST"])
@login_required
def pool_import():
    return import_page(True, pool_scope())
