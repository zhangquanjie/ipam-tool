"""Replace a verified hardware binding on one collector, with guarded recovery."""
from datetime import datetime
import threading

from flask import current_app
from itsdangerous import URLSafeTimedSerializer, BadData

from dhcp_h3c import connect, DhcpError, mac_address, network, prepare, prepare_delete
from dhcp_service import _locks, check_local, error_message, store_snapshot
from extensions import db
from models import DhcpBinding, DhcpSource, DynamicLease
from utils import log


def version(item, source):
    # Exclude last_seen: periodic reads of identical data should not invalidate a form.
    return [item.id, item.device_id, item.device.host, item.device.ssh_port, source.fingerprint,
            item.pool, item.ip, item.mask, item.mac, item.description]


def signer():
    return URLSafeTimedSerializer(current_app.secret_key, salt="dhcp-edit-v1")


def matches(records, binding):
    pool, ip, mask, mac = binding
    return records.get((pool, ip)) == (mac, mask)


def verified(records, old, new):
    return matches(records, new) and (old[:2] == new[:2] or old[:2] not in records)


def replace(source, old, new):
    writing = False
    try:
        with connect(source) as switch:
            pools, records = switch.snapshot()
            remove = prepare_delete(*old, pools, records)
            remaining = records.copy()
            del remaining[old[:2]]
            add = prepare(*new, pools, remaining)
            if not add:
                raise DhcpError("目标绑定已存在，请先同步核对")
            # Refuse to remove an entry we cannot reconstruct.
            prepare(*old, pools, remaining)
            check_local(new[1], new[3], source.device_id,
                        previous_mac=old[3] if old[1] == new[1] else None)
            switch.verify_lease(new[1], old[3] if new[1] == old[1] else new[3])
            writing = True
            switch.push(old[0], remove)
            pools, records = switch.snapshot()
            if old[:2] in records:
                raise DhcpError("原绑定仍存在或已被更改")
            add = prepare(*new, pools, records)
            if add:
                switch.verify_lease(new[1], new[3])
                switch.push(new[0], add)
            pools, records = switch.snapshot()
            if not verified(records, old, new):
                raise DhcpError("新绑定回读不一致")
            return pools, records
    except Exception as exc:
        if not writing:
            raise
        reason = error_message(exc)

    # A transport timeout may mean the command succeeded. Never blindly retry or
    # overwrite a third party's binding. Reconnect in user view before recovery.
    try:
        with connect(source) as switch:
            pools, records = switch.snapshot()
            if verified(records, old, new):
                return pools, records
            if not matches(records, old):
                if new[:2] in records or old[:2] in records:
                    raise DhcpError("检测到其他绑定")
                restore = prepare(*old, pools, records)
                switch.verify_lease(old[1], old[3])
                switch.push(old[0], restore)
                pools, records = switch.snapshot()
                if not matches(records, old):
                    raise DhcpError("原绑定回读失败")
    except Exception as exc:
        raise DhcpError(f"{reason}。无法确认设备状态，请立即同步核对原绑定和目标绑定，勿重复提交") from exc
    raise DhcpError(f"{reason}。已回读确认原绑定仍在设备上")


def edit_binding(bid, did, form):
    lock = _locks.setdefault(did, threading.Lock())
    if not lock.acquire(blocking=False):
        raise DhcpError("设备正在同步，请稍后再试")
    detail = f"设备 {did} · 绑定 {bid}"
    confirmed = False
    try:
        item = db.session.get(DhcpBinding, bid, populate_existing=True)
        src = db.session.get(DhcpSource, did, populate_existing=True)
        if not item or item.device_id != did or not item.active or not src or not src.enabled or not src.device.enabled:
            raise DhcpError("绑定无效或设备同步已暂停")
        try:
            expected = signer().loads(form.get("version", ""), max_age=1800)
        except BadData:
            raise DhcpError("编辑已失效，请重新打开绑定") from None
        if expected != version(item, src) or form.get("confirm") != "edit":
            raise DhcpError("设备、绑定或描述已变化，请重新打开并核对")
        pool, ip, mask, mac, description = (form.get(k, "").strip() for k in
                                             ("pool", "ip", "mask", "mac", "description"))
        if len(description) > 500:
            raise DhcpError("描述不能超过 500 字")
        old = item.pool, item.ip, item.mask, item.mac
        new = pool, ip, str(network(ip, mask).netmask), mac_address(mac)
        detail = f"{item.device.name} · {' '.join(old)} → {' '.join(new)}"
        if old == new:
            item.description = description
            log("修改 DHCP 描述", detail)
            return "绑定未变，描述已在 IPAM 保存"
        pools, records = replace(src, old, new)
        confirmed = True
        store_snapshot(src, pools, records, datetime.utcnow())
        updated = DhcpBinding.query.filter_by(device_id=did, pool=pool, ip=ip, mac=new[3], active=True).one()
        updated.description = description
        DynamicLease.query.filter_by(device_id=did, pool=pool, ip=ip).delete()
        log("修改 DHCP 静态绑定", detail)
        return f"{ip} · 已下发并回读确认"
    except Exception as exc:
        db.session.rollback()
        message = "设备已更新，本地保存异常，请立即同步核对" if confirmed else error_message(exc)
        log("修改 DHCP 静态绑定未完成", f"{detail} · {message}")
        raise DhcpError(message) from exc
    finally:
        lock.release()
