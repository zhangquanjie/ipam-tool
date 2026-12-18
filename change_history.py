"""Capture object changes in the same transaction as the business data."""
from flask import has_request_context, request
from flask_login import current_user
from sqlalchemy import event, inspect
from sqlalchemy.orm import Session

from models import (AppSetting, ChangeRecord, DhcpBinding, DhcpSource, IPAddress,
                    NetworkDevice, NetworkEvent, Subnet, User)

# Only explicitly listed fields may enter the change history.
FIELDS = {
    IPAddress: ("地址台账", "subnet_id ip status hostname device_type device_name mac vlan login_method login_ports login_username owner location purpose note application_time"),
    Subnet: ("网段", "name cidr device_id region vlan gateway location description address_mode"),
    NetworkDevice: ("采集设备", "name host location vendor collect_method enabled auto_scan ssh_port ssh_username snmp_port snmp_username snmp_auth_protocol snmp_priv_protocol"),
    User: ("用户", "username role"),
    DhcpBinding: ("DHCP 静态绑定", "device_id pool ip mac mask description active"),
    DhcpSource: ("DHCP 同步", "device_id enabled"),
    NetworkEvent: ("异常处理", "kind device_id ip mac state note handled_by"),
    AppSetting: ("系统设置", "value"),
}
SECRET_FIELDS = {User: ("password_hash",), IPAddress: ("login_password",),
                 NetworkDevice: ("ssh_password","snmp_community","snmp_auth_key","snmp_priv_key")}
SETTINGS = {"system_name":"系统名称", "scan_interval_minutes":"采集间隔", "timezone":"时区",
            "syslog_host":"日志服务器", "syslog_port":"日志端口", "capacity_limits":"容量阈值",
            "backup_schedule":"定时备份"}
LABELS = dict(subnet_id="网段编号", ip="IP", status="地址状态", hostname="主机名", device_type="设备类型",
              device_name="设备名称", mac="MAC", vlan="VLAN", login_method="登录方式", login_ports="端口",
              login_username="登录账号", owner="负责人", location="位置", purpose="用途", note="备注",
              application_time="申请时间", name="名称", cidr="网段", device_id="采集设备编号", region="区域",
              gateway="网关", description="描述", address_mode="管理模式", host="管理地址", vendor="厂商",
              collect_method="采集方式", enabled="启用", auto_scan="自动扫描", ssh_port="SSH 端口",
              ssh_username="SSH 账号", snmp_port="SNMP 端口", snmp_username="SNMP 账号",
              snmp_auth_protocol="认证协议", snmp_priv_protocol="加密协议", username="用户名", role="角色",
              pool="地址池", mask="掩码", active="生效", kind="异常类型", state="处理状态", handled_by="处理人",
              value="设置值", password_hash="登录密码", login_password="设备密码", ssh_password="SSH 密码",
              snmp_community="SNMP 团体字", snmp_auth_key="认证密钥", snmp_priv_key="加密密钥")


def identify_operator():
    if request.endpoint != "static" and current_user.is_authenticated:
        request.environ["ipam.operator"] = current_user.username


def target(obj):
    if isinstance(obj, AppSetting):
        return SETTINGS[obj.key]
    if isinstance(obj, IPAddress):
        return f"{obj.ip} · 网段 #{obj.subnet_id}"
    if isinstance(obj, Subnet):
        return f"#{obj.id} · {obj.name} · {obj.cidr}"
    if isinstance(obj, User):
        return obj.username
    if isinstance(obj, NetworkDevice):
        return f"#{obj.id} · {obj.name} · {obj.host}"
    return " · ".join(str(x) for x in (f"设备 #{obj.device_id or '共享'}", getattr(obj,"pool",None),
                              getattr(obj,"ip",None), getattr(obj,"mac",None)) if x)


def stringify(value):
    return "" if value is None else str(value)


def diff(obj, op):
    state = inspect(obj)
    result = {}
    for key in FIELDS[type(obj)][1].split():
        history = state.attrs[key].history
        if op == "修改" and not history.has_changes():
            continue
        value = state.dict.get(key)
        before = value if op == "删除" else history.deleted[0] if history.deleted else None
        pair = [stringify(before), "" if op == "删除" else stringify(value)]
        if pair[0] != pair[1]:
            result[LABELS[key]] = pair
    if op == "修改":
        for key in SECRET_FIELDS.get(type(obj), ()):
            if state.attrs[key].history.has_changes():
                result[LABELS[key]] = ["已隐藏", "已更新"]
    return result


@event.listens_for(Session, "after_flush")
def record(session, context):
    operator, origin = "system", "后台任务"
    if has_request_context():
        operator = request.environ.get("ipam.operator", "system")
        origin = request.endpoint or "web"
    rows = []
    for op, objects in (("新增",session.new), ("修改",session.dirty), ("删除",session.deleted)):
        for obj in objects:
            if type(obj) not in FIELDS or (isinstance(obj,AppSetting) and obj.key not in SETTINGS):
                continue
            if isinstance(obj, IPAddress) and op == "删除" and obj.pool_generated and obj.status == "free":
                continue
            changes = diff(obj, op)
            if changes:
                rows.append(dict(operator=operator, origin=origin, category=FIELDS[type(obj)][0],
                                 operation=op, target=target(obj), changes=changes))
    if rows:
        session.connection().execute(ChangeRecord.__table__.insert(), rows)
