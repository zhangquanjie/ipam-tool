from time_display import day_bounds
# scanner.py
import re
import ipaddress
import asyncio
import paramiko
from datetime import datetime, timedelta
from apscheduler.schedulers.background import BackgroundScheduler
from flask import current_app

# 引入我们刚才建好的基础组件
from extensions import db
from models import NetworkDevice, AutoDiscovery, AccessHistory, IPAddress
from utils import decrypt_secret, setting, log, forward_audit
from monitoring import analyze_scan, valid_mac
from pool import sync_pool
from subnet_scope import ledger

# -------------------------- 基础解析工具 --------------------------
MAC_RE = re.compile(r"(?i)(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}|(?:[0-9a-f]{4}[-.]){2}[0-9a-f]{4}|[0-9a-f]{12}")
IPV4_RE = re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")

def normalize_mac(mac):
    h = re.sub(r"[^0-9A-Fa-f]", "", mac or "").lower()
    if len(h) != 12: return (mac or "").lower()
    return ":".join(h[i:i+2] for i in range(0, 12, 2))

def prefix_to_mask(prefix):
    try: return str(ipaddress.ip_network(f"0.0.0.0/{int(prefix)}").netmask)
    except Exception: return ""

def cidr_from(ip, mask):
    try: return str(ipaddress.ip_network(f"{ip}/{mask}", strict=False))
    except Exception: return ""

def vlan_from_interface(name):
    m = re.search(r"(?i)(?:vlan[- ]?interface|vlanif|vlan)\s*([0-9]+)", name or "")
    return m.group(1) if m else ""


# -------------------------- SSH 采集模块 --------------------------
def ssh_command(device, command, timeout=20):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(device.host, port=device.ssh_port or 22, username=device.ssh_username,
                   password=decrypt_secret(device.ssh_password), look_for_keys=False, allow_agent=False,
                   timeout=10, auth_timeout=10, banner_timeout=10)
    chan = client.invoke_shell(width=220, height=1000)
    chan.settimeout(timeout)
    chan.send("screen-length disable\n")
    chan.send(command + "\n")
    chan.send("\n")
    data = b""
    import time
    end = time.time() + timeout
    while time.time() < end:
        if chan.recv_ready():
            data += chan.recv(65535)
            end = time.time() + 1.5
        else:
            time.sleep(0.15)
    client.close()
    return data.decode("utf-8", errors="ignore")

def parse_h3c_arp(output):
    rows = []
    for line in output.splitlines():
        ips = IPV4_RE.findall(line)
        mm = MAC_RE.search(line)
        if not ips or not mm: continue
        ip = ips[0]
        try: ipaddress.ip_address(ip)
        except ValueError: continue
        mac = normalize_mac(mm.group(0))
        vlan = ""
        vm = re.search(r"(?i)\bVlan(?:-interface)?\s*([0-9]+)\b", line)
        if vm: vlan = vm.group(1)
        if not vlan:
            after_mac = line[mm.end():].strip().split()
            for token in after_mac[:3]:
                if token.isdigit() and 1 <= int(token) <= 4094:
                    vlan = token; break
        interface = ""
        im = re.search(r"(?i)\b(?:GE|GigabitEthernet|XGE|Ten-GigabitEthernet|BAGG|Bridge-Aggregation|Vlan-interface)[\w/.-]+", line)
        if im: interface = im.group(0)
        rows.append({"ip": ip, "mac": mac, "vlan": vlan, "interface": interface})
    return rows

def parse_h3c_svi(output):
    result = {}
    current_vlan = ""
    current_if = ""
    for line in output.splitlines():
        m_if = re.search(r"(?i)\bVlan-interface\s*(\d+)\b", line)
        if m_if:
            current_vlan = m_if.group(1); current_if = f"Vlan-interface{current_vlan}"
        m = re.search(r"(?i)Internet Address is\s+((?:\d{1,3}\.){3}\d{1,3})/(\d{1,2})", line)
        if m and current_vlan:
            ip, prefix = m.group(1), m.group(2); mask = prefix_to_mask(prefix)
            result[current_vlan] = {"gateway": ip, "netmask": mask, "cidr": cidr_from(ip, mask), "interface": current_if}
            continue
        m = re.search(r"(?i)^\s*ip address\s+((?:\d{1,3}\.){3}\d{1,3})\s+((?:\d{1,3}\.){3}\d{1,3}|\d{1,2})", line)
        if m and current_vlan:
            ip, maskraw = m.group(1), m.group(2); mask = prefix_to_mask(maskraw) if maskraw.isdigit() else maskraw
            result[current_vlan] = {"gateway": ip, "netmask": mask, "cidr": cidr_from(ip, mask), "interface": current_if}
    return result

def collect_ssh(device):
    arp_out = ssh_command(device, "display arp")
    svi_out = ssh_command(device, "display ip interface")
    arps = parse_h3c_arp(arp_out)
    svis = parse_h3c_svi(svi_out)
    for r in arps:
        svi = svis.get(r.get("vlan", ""), {})
        for k in ("gateway", "netmask", "cidr"):
            r[k] = svi.get(k, "")
        if not r.get("interface") and svi.get("interface"): r["interface"] = svi["interface"]
    return arps, svis


# -------------------------- SNMP 采集模块 --------------------------
def snmp_credentials(device, api):
    method = (device.collect_method or "snmpv3").lower()
    if method in ("snmpv1", "snmpv2c"):
        community = decrypt_secret(device.snmp_community) or "public"
        return api.CommunityData(community, mpModel=0 if method == "snmpv1" else 1)

    auth_name = (device.snmp_auth_protocol or "SHA").upper()
    priv_name = (device.snmp_priv_protocol or "AES").upper()
    auth_proto = {
        "SHA": api.USM_AUTH_HMAC96_SHA,
        "SHA1": api.USM_AUTH_HMAC96_SHA,
        "SHA224": api.USM_AUTH_HMAC128_SHA224,
        "SHA256": api.USM_AUTH_HMAC192_SHA256,
        "SHA384": api.USM_AUTH_HMAC256_SHA384,
        "SHA512": api.USM_AUTH_HMAC384_SHA512,
        "MD5": api.USM_AUTH_HMAC96_MD5,
        "NONE": api.USM_AUTH_NONE,
    }.get(auth_name, api.USM_AUTH_HMAC96_SHA)
    priv_proto = {
        "AES": api.USM_PRIV_CFB128_AES,
        "AES128": api.USM_PRIV_CFB128_AES,
        "AES192": api.USM_PRIV_CFB192_AES,
        "AES256": api.USM_PRIV_CFB256_AES,
        "DES": api.USM_PRIV_CBC56_DES,
        "3DES": api.USM_PRIV_CBC168_3DES,
        "NONE": api.USM_PRIV_NONE,
    }.get(priv_name, api.USM_PRIV_CFB128_AES)
    return api.UsmUserData(
        device.snmp_username,
        decrypt_secret(device.snmp_auth_key) or None,
        decrypt_secret(device.snmp_priv_key) or None,
        authProtocol=auth_proto,
        privProtocol=priv_proto,
    )

async def _snmp_walk_async(device, oid):
    import pysnmp.hlapi.v3arch.asyncio as api
    engine = api.SnmpEngine()
    rows = []
    try:
        target = await api.UdpTransportTarget.create((device.host, device.snmp_port or 161), timeout=3, retries=1)
        async for err_ind, err_stat, err_idx, var_binds in api.walk_cmd(
            engine, snmp_credentials(device, api), target, api.ContextData(),
            api.ObjectType(api.ObjectIdentity(oid)), lexicographicMode=False,
        ):
            if err_ind: raise RuntimeError(str(err_ind))
            if err_stat: raise RuntimeError(f"{err_stat.prettyPrint()} at {err_idx}")
            for name, val in var_binds: rows.append((name.prettyPrint(), val.prettyPrint(), val))
    finally:
        engine.close_dispatcher()
    return rows

def snmp_walk(device, oid):
    return asyncio.run(_snmp_walk_async(device, oid))

def collect_snmpv3(device):
    ifdescr = {}
    for oid, val, _ in snmp_walk(device, "1.3.6.1.2.1.2.2.1.2"):
        idx = oid.split(".")[-1]; ifdescr[idx] = val

    ip_to_mask, ip_to_if = {}, {}
    for oid, val, _ in snmp_walk(device, "1.3.6.1.2.1.4.20.1.3"):
        ip = ".".join(oid.split(".")[-4:]); ip_to_mask[ip] = val
    for oid, val, _ in snmp_walk(device, "1.3.6.1.2.1.4.20.1.2"):
        ip = ".".join(oid.split(".")[-4:]); ip_to_if[ip] = val

    svis = {}
    for ip, mask in ip_to_mask.items():
        iface = ifdescr.get(str(ip_to_if.get(ip, "")), "")
        vlan = vlan_from_interface(iface)
        if vlan:
            svis[vlan] = {"gateway": ip, "netmask": mask, "cidr": cidr_from(ip, mask), "interface": iface}

    arps = []
    for oid, val, raw_val in snmp_walk(device, "1.3.6.1.2.1.4.22.1.2"):
        parts = oid.split("."); ip = ".".join(parts[-4:]); ifindex = parts[-5]
        mac = ""
        try:
            octets = raw_val.asOctets(); mac = ":".join(f"{b:02x}" for b in octets)
        except Exception:
            mac = normalize_mac(val)
        iface = ifdescr.get(str(ifindex), "")
        vlan = vlan_from_interface(iface)
        svi = svis.get(vlan, {})
        arps.append({"ip": ip, "mac": mac, "vlan": vlan, "interface": iface,
                     "gateway": svi.get("gateway", ""), "netmask": svi.get("netmask", ""), "cidr": svi.get("cidr", "")})
    return arps, svis


# -------------------------- 数据入库与调度 --------------------------
def save_discovery(device, rows, method):
    now = datetime.utcnow()
    added = 0
    batch = {}
    for row in rows:
        mac = normalize_mac(row.get("mac", ""))
        if row.get("ip") and valid_mac(mac):
            source = f"{device.host} {row.get('interface', '')} VLAN {row.get('vlan', '')}"
            batch.setdefault(row["ip"], {})[mac] = source
    observed, notices = analyze_scan(device, batch, now)
    history_count = 0
    day_start, day_end = day_bounds(now)
    for r in rows:
        ip, mac = r.get("ip", ""), normalize_mac(r.get("mac", ""))
        if not ip or not mac: continue
        d = AutoDiscovery.query.filter_by(device_id=device.id, ip=ip, mac=mac).first()
        if not d:
            d = AutoDiscovery(device_id=device.id, ip=ip, mac=mac, first_seen=now, seen_count=0)
            db.session.add(d); added += 1
        d.vlan = r.get("vlan", ""); d.interface = r.get("interface", "")
        d.gateway = r.get("gateway", ""); d.netmask = r.get("netmask", ""); d.cidr = r.get("cidr", "")
        d.last_seen = now; d.last_method = method; d.seen_count = (d.seen_count or 0) + 1
        d.is_in_ledger = ledger(device.id).filter(db.or_(IPAddress.ip == ip, IPAddress.mac == mac)).first() is not None
        
        hist = AccessHistory.query.filter_by(device_id=device.id, ip=ip, mac=mac).filter(
            AccessHistory.discovered_at >= day_start, AccessHistory.discovered_at < day_end
        ).first()
        if not hist:
            hist = AccessHistory(device_id=device.id, ip=ip, mac=mac, discovered_at=now)
            db.session.add(hist)
            history_count += 1
        hist.vlan=d.vlan; hist.interface=d.interface; hist.gateway=d.gateway; hist.netmask=d.netmask; hist.cidr=d.cidr; hist.method=method
    
    bound = sync_pool(observed=observed, did=device.id)
    cutoff = now - timedelta(days=30)
    AccessHistory.query.filter(AccessHistory.discovered_at < cutoff).delete(synchronize_session=False)
    db.session.commit()
    for action, detail in notices:
        forward_audit("system", action, detail)
    return added, history_count, bound

def scan_device(device_id, app=None):
    """
    执行单台设备的扫描任务。
    参数 app: 供后台定时任务传入 Flask 实例以激活上下文。如果是在网页点击，则使用 current_app。
    """
    ctx_app = app or current_app
    with ctx_app.app_context():
        device = db.session.get(NetworkDevice, device_id)
        if not device or not device.enabled: return False, "设备未启用"
        try:
            if device.collect_method == "ssh": rows, _ = collect_ssh(device)
            else: rows, _ = collect_snmpv3(device)
            new_count, histories, bound = save_discovery(device, rows, device.collect_method)
            device.last_scan_at = datetime.utcnow(); device.last_scan_status = "success"
            device.last_scan_message = f"发现 {len(rows)} 条 ARP，新增 {new_count} 条，新增接入历史 {histories} 条，更新地址池 {bound} 条"
            db.session.commit()
            log("自动扫描" if app else "手动扫描", f"{device.name} ({device.host}) {device.last_scan_message}")
            return True, device.last_scan_message
        except Exception as e:
            db.session.rollback()
            device = db.session.get(NetworkDevice, device_id)
            if device:
                device.last_scan_at = datetime.utcnow(); device.last_scan_status = "failed"; device.last_scan_message = str(e)[:500]
                db.session.commit()
            log("扫描失败", f"设备 {device_id} / {type(e).__name__}")
            return False, str(e)

def scheduled_scan_tick(app):
    with app.app_context():
        try:
            interval = max(1, int(setting("scan_interval_minutes", "10")))
        except Exception: interval = 10
        due_before = datetime.utcnow() - timedelta(minutes=interval)
        ids = [d.id for d in NetworkDevice.query.filter_by(enabled=True, auto_scan=True).all()
               if not d.last_scan_at or d.last_scan_at <= due_before]
    
    # 逐台扫描并传入 app 实例
    for did in ids: 
        scan_device(did, app)

def start_scheduler(app):
    from dhcp_service import scheduled_dhcp
    from lease_reader import scheduled_leases
    from capacity_alerts import scheduled_capacity
    from backup_service import scheduled_backup
    from nas_service import scheduled_nas
    scheduler = BackgroundScheduler(daemon=True)
    scheduler.add_job(scheduled_nas, "interval", minutes=1, args=[app], id="nas", max_instances=1, coalesce=True)
    scheduler.add_job(scheduled_backup, "interval", minutes=1, args=[app], id="backup", max_instances=1, coalesce=True)
    scheduler.add_job(scheduled_leases, "interval", minutes=1, args=[app], id="leases", max_instances=1, coalesce=True)
    scheduler.add_job(scheduled_capacity, "interval", minutes=5, args=[app], id="capacity", max_instances=1, coalesce=True)
    scheduler.add_job(scheduled_dhcp, "interval", minutes=1, args=[app], id="ipam_dhcp", max_instances=1, coalesce=True)
    # 将 app 实例作为参数传递给定时任务函数
    scheduler.add_job(scheduled_scan_tick, "interval", minutes=1, args=[app], id="ipam_auto_scan", max_instances=1, coalesce=True)
    try: 
        scheduler.start()
        print("后台扫描定时任务已启动")
    except Exception as e: 
        print("Scheduler start failed:", e)
