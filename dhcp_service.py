from collections import Counter
from dhcp_stats import record_day
"""Synchronize switch snapshots without rewriting ledger data or local annotations."""
from datetime import datetime, timedelta
import threading

import paramiko

from dhcp_h3c import connect, DhcpError, mac_address, network, prepare, prepare_delete
from extensions import db
from models import DhcpSource, DhcpBinding, IPAddress, NetworkEvent, Subnet
from utils import log, setting

_locks = {}


def store_snapshot(source, pools, records, now):
    existing = {(x.pool, x.ip, x.mac): x for x in
                DhcpBinding.query.filter_by(device_id=source.device_id).all()}
    added = removed = 0
    for (pool, ip), (mac, mask) in records.items():
        item = existing.pop((pool, ip, mac), None)
        if not item:
            item = DhcpBinding(device_id=source.device_id, pool=pool, ip=ip, mac=mac)
            item.description = pools[pool].get("descriptions", {}).get(ip, "")
            db.session.add(item)
        if not item.active:
            added += 1
        item.active = True
        item.mask = mask
        item.last_seen = now
    for old in existing.values():
        if old.active:
            old.active = False
            removed += 1
    record_day(source.device_id, pools, Counter(pool for pool, ip in records), now)
    source.pools = pools
    source.last_attempt = source.last_success = now
    source.message = f"{len(pools)} 个池，{len(records)} 条绑定，新增 {added} 条，移除 {removed} 条"
    return source.message


def check_local(ip, mac, did, previous_mac=None):
    from subnet_scope import belongs, source, ledger
    if Subnet.query.filter_by(gateway=ip).filter(belongs(did)).first() or NetworkEvent.query.filter_by(ip=ip, active=True).filter(source(NetworkEvent, did)).first():
        raise DhcpError("IP 为已登记网关或存在疑似冲突")
    item = ledger(did).filter(IPAddress.ip == ip).first()
    if item and (item.status == "reserved" or (item.mac and mac_address(item.mac) not in (mac, previous_mac))
                 or (not item.mac and item.status != "free")):
        raise DhcpError("该 IP 已保留或与现有台账不匹配")


def error_message(exc):
    if isinstance(exc, DhcpError):
        return str(exc)
    if isinstance(exc, paramiko.AuthenticationException):
        return "SSH 认证失败，请核对采集设备账号"
    if isinstance(exc, TimeoutError):
        return "SSH 等待超时，请检查连接、命令权限及终端提示符"
    return f"同步失败（{type(exc).__name__}），请检查设备和 SSH 配置"


def synchronize(did, addition=None, *, deletion=None, lease=None):
    lock = _locks.setdefault(did, threading.Lock())
    if not lock.acquire(blocking=False):
        raise DhcpError("该设备正在同步，请稍后重试")
    writing = False
    target = ""
    try:
        source = db.session.get(DhcpSource, did)
        if not source or not source.enabled or not source.device.enabled:
            raise DhcpError("设备未启用 DHCP 同步")
        name = source.device.name
        with connect(source) as switch:
            pools, records = switch.snapshot()
            if deletion:
                pool, ip, mask, mac = deletion
                target = f"{pool} · {ip} · {mac}"
                command = prepare_delete(pool, ip, mask, mac, pools, records)
                writing = True
                switch.push(pool, command)
                pools, records = switch.snapshot()
                if pool not in pools or (pool, ip) in records or ip in pools[pool]["clients"]:
                    raise DhcpError("回读未确认绑定已删除")
            elif addition:
                pool, ip, mask, raw, description = addition
                mac = mac_address(raw)
                command = prepare(pool, ip, mask, mac, pools, records)
                if command:
                    if lease is not None:
                        from lease_reader import lease_detail
                        if ((lease.device_id, lease.pool, lease.ip, lease.mac) != (did, pool, ip, mac)
                                or lease_detail(switch, lease)["mask"] != mask):
                            raise DhcpError("动态租约已变化，请重新确认")
                    check_local(ip, mac, did)
                    switch.verify_lease(ip, mac)
                    writing = True
                    switch.push(pool, command)
                    pools, records = switch.snapshot()
                    if records.get((pool, ip)) != (mac, str(network(ip, mask).netmask)):
                        raise DhcpError("回读未确认新绑定")
        summary = store_snapshot(source, pools, records, datetime.utcnow())
        if addition:
            from models import DynamicLease
            DynamicLease.query.filter_by(device_id=did, pool=pool, ip=ip).delete()
            item = DhcpBinding.query.filter_by(device_id=did, pool=pool, ip=ip, mac=mac).one()
            if description:
                item.description = description
            summary = f"{pool} · {ip} · {mac} " + ("已下发并回读确认" if command else "已有相同绑定，未重复下发")
        if deletion:
            summary = f"{target} 已从交换机删除并回读确认，描述已保留在历史记录中"
        action = "删除 DHCP 静态绑定" if deletion else ("DHCP 静态绑定" if addition else "DHCP 同步")
        log(action, f"{name} · {summary}")
        return summary
    except Exception as exc:
        db.session.rollback()
        message = error_message(exc)
        if writing:
            message += "。下发结果未确认，请先同步核对，不要重复提交"
        source = db.session.get(DhcpSource, did)
        if source and not (addition or deletion):
            source.last_attempt = datetime.utcnow()
            source.message = message
        action = "DHCP 删除未完成" if deletion else ("DHCP 下发未完成" if addition else "DHCP 同步失败")
        log(action, f"设备 {did} · {target} · {message}")
        raise DhcpError(message) from exc
    finally:
        lock.release()


def scheduled_dhcp(app):
    with app.app_context():
        minutes = max(1, int(setting("scan_interval_minutes", "10")))
        due = datetime.utcnow() - timedelta(minutes=minutes)
        ids = [s.device_id for s in DhcpSource.query.filter_by(enabled=True)
               if s.device.enabled and (not s.last_attempt or s.last_attempt <= due)]
        for did in ids:
            try:
                synchronize(did)
            except DhcpError:
                db.session.rollback()
