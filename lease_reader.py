"""Read Comware lease tables without inferring a MAC from arbitrary client IDs."""
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address
import re

from dhcp_h3c import DhcpError, mac_address, network
from extensions import db
from models import DynamicLease, LeaseRun, DhcpSource
from time_display import zone
from utils import log


def client_mac(client):
    digits = re.sub("[:-]", "", client)
    if len(digits) == 14 and digits.startswith("01"):
        digits = digits[2:]
    try:
        return mac_address(digits)
    except DhcpError:
        return ""


def clock_zone(console):
    try:
        text = console.run("display clock")
    except DhcpError:
        return zone()
    found = re.search(r"(add|minus|subtract)\s+(\d{1,2}):(\d\d):", text, re.I)
    if not found:
        return zone()
    offset = timedelta(hours=int(found[2]), minutes=int(found[3]))
    return timezone(offset if found[1].lower() == "add" else -offset)


def table_command(pool):
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,63}", pool):
        raise DhcpError("池名不支持安全查询，保留上次租约")
    return "display dhcp server ip-in-use pool " + pool


def parse_leases(output, tz):
    if "No relevant information available" in output:
        return {}
    if "Lease expiration" not in output or "IP address" not in output:
        raise DhcpError("未获得完整租约表")
    result = {}
    for line in output.splitlines():
        if not re.match(r"^\s*\d+\.", line) or "Static(" in line:
            continue
        m = re.fullmatch(r"\s*([\d.]+)\s+(\S+)\s+(.+?)\s+Auto\(([A-Za-z]+)\)\s*", line)
        if not m:
            raise DhcpError("未识别的租约行，保留上次结果")
        ip, client, end, state = m.groups()
        ip = str(IPv4Address(ip))
        if state == "F" or end.lower() == "not used":
            continue
        if ip in result:
            raise DhcpError("租约表存在重复 IP")
        expires = None
        if end.lower() not in ("unlimited", "infinite", "never"):
            stamp = datetime.strptime(end, "%b %d %H:%M:%S %Y")
            expires = stamp.replace(tzinfo=tz).astimezone(timezone.utc).replace(tzinfo=None)
        result[ip] = dict(mac=client_mac(client), client=client, state=state, expires=expires)
    return result


def lease_detail(console, item):
    if not item.mac or item.state != "C":
        raise DhcpError("只有可识别 MAC 的已确认租约才能转为静态绑定")
    table = parse_leases(console.run(table_command(item.pool)), clock_zone(console))
    row = table.get(item.ip)
    if (not row or row["mac"] != item.mac or row["state"] != "C" or
            (row["expires"] and row["expires"] <= datetime.utcnow())):
        raise DhcpError("交换机租约已经变化或到期，请刷新后重试")
    raw = console.run("display dhcp server ip-in-use ip " + str(IPv4Address(item.ip)))
    def field(key):
        m = re.search(r"^" + re.escape(key) + r":[ \t]*(.*)$", raw, re.M | re.I)
        return m[1].strip() if m else ""
    address, _, prefix = field("IP address").partition("/")
    if (address != item.ip or field("Type") != "Auto(C)" or
            client_mac(field("Client identifier/Hardware address")) != item.mac):
        raise DhcpError("租约详情与地址池不符，未下发")
    return dict(host=field("Host name"), interface=field("Client access interface"),
                mask=str(network(address, prefix).netmask))


def refresh(did):
    from dhcp_service import _locks, error_message
    from dhcp_h3c import connect
    import threading
    lock = _locks.setdefault(did, threading.Lock())
    if not lock.acquire(blocking=False):
        raise DhcpError("设备正在同步，请稍后再试")
    try:
        src = db.session.get(DhcpSource, did)
        if not src or not src.enabled or not src.device.enabled:
            raise DhcpError("设备未启用 DHCP 同步")
        with connect(src) as console:
            pools, _ = console.snapshot()
            tz = clock_zone(console)
            data = {pool: parse_leases(console.run(table_command(pool)), tz) for pool in pools}
        now = datetime.utcnow()
        old = {(x.pool, x.ip): x for x in DynamicLease.query.filter_by(device_id=did)}
        count = 0
        for pool, entries in data.items():
            for ip, values in entries.items():
                item = old.pop((pool, ip), None)
                if not item:
                    item = DynamicLease(device_id=did, pool=pool, ip=ip)
                    db.session.add(item)
                for key, value in values.items():
                    setattr(item, key, value)
                item.last_seen = now
                count += 1
        for x in old.values():
            db.session.delete(x)
        msg = f"{len(pools)} 个地址池，{count} 条动态租约"
        db.session.merge(LeaseRun(device_id=did, last_attempt=now, last_success=now, message=msg))
        log("同步动态租约", f"{src.device.name} · {msg}")
        return msg
    except Exception as exc:
        db.session.rollback()
        msg = error_message(exc)
        if db.session.get(DhcpSource, did):
            run = db.session.get(LeaseRun, did) or LeaseRun(device_id=did)
            run.last_attempt, run.message = datetime.utcnow(), msg
            db.session.add(run)
        log("动态租约同步失败", f"设备 {did} · {msg}")
        raise DhcpError(msg) from exc
    finally:
        lock.release()


def scheduled_leases(app):
    from utils import setting
    with app.app_context():
        cutoff = datetime.utcnow() - timedelta(minutes=max(1, int(setting("scan_interval_minutes", "10"))))
        for source in DhcpSource.query.filter_by(enabled=True).all():
            run = db.session.get(LeaseRun, source.device_id)
            if source.device.enabled and (not run or not run.last_attempt or run.last_attempt <= cutoff):
                try:
                    refresh(source.device_id)
                except DhcpError:
                    db.session.rollback()
