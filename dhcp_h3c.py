"""H3C Comware DHCP address pools. Only fixed commands and validated fields enter SSH."""
import base64
import hashlib
from contextlib import contextmanager
from ipaddress import IPv4Address, IPv4Network
import re
import socket
import time

import paramiko

from utils import decrypt_secret


class DhcpError(Exception):
    pass


def mac_address(raw):
    if not re.fullmatch(r"(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}|(?:[0-9a-f]{4}[-.]){2}[0-9a-f]{4}|[0-9a-f]{12}", raw, re.I):
        raise DhcpError("MAC 地址格式不正确")
    digits = re.sub("[:.-]", "", raw.lower())
    if int(digits[:2], 16) & 1 or not int(digits, 16):
        raise DhcpError("请使用有效的单播 MAC 地址")
    return ":".join(digits[i:i+2] for i in range(0, 12, 2))


def network(ip, mask):
    try:
        net = IPv4Network(f"{ip}/{mask}", strict=False)
        if mask not in (str(net.netmask), str(net.prefixlen)):
            raise ValueError
        return net
    except ValueError:
        raise DhcpError("IPv4 地址或子网掩码无效") from None


def parse_pools(output):
    pools, bindings = {}, {}
    pool = pending = last_ip = None
    in_static = False
    for line in output.splitlines():
        text = line.strip()
        header = re.fullmatch(r"Pool name\s*:\s*(.+)", text, re.I)
        if header:
            pool = header[1].strip()
            if pending or pool in pools:
                raise DhcpError("地址池回显不完整或池名重复")
            last_ip = None
            pools[pool] = {"networks": [], "gateways": [], "clients": [], "descriptions": {}}
            in_static = False
            continue
        if not pool or not text:
            continue
        info = pools[pool]
        subnet = re.match(r"network:?\s+([\d.]+)\s+(?:mask\s+)?([\d.]+)", text, re.I)
        if subnet:
            info["networks"].append(str(network(*subnet.groups())))
        if text.lower().startswith("gateway-list"):
            info["gateways"].extend(text.split()[1:])
        if re.match(r"static bindings?\s*:", text, re.I):
            in_static = True
            continue
        if not in_static:
            continue
        addr = re.fullmatch(r"ip-address\s+([\d.]+)(?:\s+(?:mask\s+)?([\d.]+))?", text, re.I)
        hw = re.fullmatch(r"hardware-address\s+(\S+)(?:\s+(?:ethernet|token-ring))?", text, re.I)
        if addr and not pending:
            last_ip = None
            ip, mask = addr.groups()
            pending = str(IPv4Address(ip)), str(network(ip, mask).netmask) if mask else ""
        elif hw and pending:
            ip, mask = pending
            mac = mac_address(hw[1])
            if (pool, ip) in bindings:
                raise DhcpError("静态绑定表中出现重复 IP")
            last_ip = ip
            bindings[pool, ip] = (mac, mask)
            pending = None
        elif text.lower().startswith("client-identifier ") and pending:
            info["clients"].append(pending[0])
            pending = None
        elif text.lower().startswith("description ") and last_ip:
            info["descriptions"][last_ip] = text.split(None, 1)[1][:500]
        elif pending or re.match(r"(ip-address|hardware-address|client-identifier)\b", text, re.I):
            raise DhcpError("静态绑定回显不完整，未覆盖上次同步结果")
        else:
            in_static = False
    if len(bindings) != len(re.findall(r"(?im)^\s*hardware-address\s+", output)):
        raise DhcpError("硬件地址条数与解析结果不符，保留上次同步结果")
    if not pools or pending:
        raise DhcpError("未读取到完整的 DHCP 地址池，请核对设备、权限和回显格式")
    return pools, bindings


def prepare(pool, ip, mask, mac, pools, bindings):
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,63}", pool) or pool not in pools:
        raise DhcpError("只能在交换机已有且名称受支持的地址池中添加")
    net = network(ip, mask)
    addr = IPv4Address(ip)
    info = pools[pool]
    if addr in (net.network_address, net.broadcast_address) or ip in info["gateways"] or addr.is_multicast or addr.is_loopback:
        raise DhcpError("不能绑定网关、网络地址、广播地址或非主机地址")
    if info["networks"] and not any(net.subnet_of(IPv4Network(n)) for n in info["networks"]):
        raise DhcpError("IP 或掩码与交换机地址池网段不一致")
    mac = mac_address(mac)
    if any(ip in p["clients"] for p in pools.values()):
        raise DhcpError("该 IP 已存在客户端标识绑定")
    if bindings.get((pool, ip)) == (mac, str(net.netmask)):
        return None
    for (name, bound), (hardware, _) in bindings.items():
        if bound == ip or (name == pool and hardware == mac):
            raise DhcpError("IP 或同池 MAC 已有其他绑定，未执行覆盖")
    digits = mac.replace(":", "")
    hardware = "-".join(digits[i:i+4] for i in (0, 4, 8))
    return f"static-bind ip-address {addr} mask {net.netmask} hardware-address {hardware}"


def prepare_delete(pool, ip, mask, mac, pools, bindings):
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,63}", pool) or pool not in pools:
        raise DhcpError("未找到对应地址池或池名不受支持，未删除")
    if ip in pools[pool]["clients"] or bindings.get((pool, ip)) != (mac, mask):
        raise DhcpError("交换机上的绑定已变化或已移除，未删除，请先同步核对")
    return f"undo static-bind ip-address {IPv4Address(ip)}"


def key_id(key):
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def fingerprint(device):
    with socket.create_connection((device.host, device.ssh_port or 22), timeout=6) as sock:
        with paramiko.Transport(sock) as transport:
            transport.start_client(timeout=8)
            return key_id(transport.get_remote_server_key())


class PinnedKey(paramiko.MissingHostKeyPolicy):
    def __init__(self, expected):
        self.expected = expected

    def missing_host_key(self, client, hostname, key):
        if key_id(key) != self.expected:
            raise DhcpError("SSH 主机密钥已变化，已中止连接，请重新核验指纹")


class Console:
    def __init__(self, channel):
        self.channel = channel
        self.channel.settimeout(12)
        self.read()
        self.run("screen-length disable")

    def read(self):
        deadline = time.monotonic() + 18
        data = bytearray()
        while time.monotonic() < deadline and len(data) < 8_000_000:
            chunk = self.channel.recv(65535)
            if not chunk:
                break
            data.extend(chunk.replace(b"\x00", b""))
            if re.search(rb"(?:^|[\r\n])(?:<[^<>\r\n]+>|\[[^\r\n]+\])\s*$", data[-256:]):
                output = data.decode("utf-8", errors="replace").replace("\r", "")
                if re.search(r"(?im)^\s*(?:%|error:|failed|failure:|permission denied|.*---- more ----)", output):
                    raise DhcpError("交换机拒绝命令或回显不完整，请核对 SSH 权限与设备版本")
                return output
        raise DhcpError("未收到完整交换机提示符，请先刷新绑定表")

    def run(self, command):
        self.channel.sendall((command + "\n").encode("ascii"))
        return self.read()

    def snapshot(self):
        return parse_pools(self.run("display dhcp server pool"))

    def verify_lease(self, ip, mac):
        output = self.run("display dhcp server ip-in-use ip " + str(IPv4Address(ip)))
        if "No relevant information available" in output:
            return
        match = re.search(r"(?im)^\s*Client identifier/Hardware address:\s*([0-9a-f:-]+)\s*$", output)
        if match:
            digits = re.sub("[:-]", "", match[1].lower())
            if digits in (mac.replace(":", ""), "01" + mac.replace(":", "")):
                return
        raise DhcpError("该 IP 存在其他租约或无法确认当前租约，已停止下发")

    def push(self, pool, command):
        if not self.run("system-view").strip().endswith("]"):
            raise DhcpError("无法进入系统视图")
        prompt = self.run("dhcp server ip-pool " + pool).strip().splitlines()[-1]
        if not prompt.endswith("]") or "pool" not in prompt.lower():
            raise DhcpError("未进入 DHCP 地址池视图")
        self.run(command)
        self.run("return")


@contextmanager
def connect(source):
    device = source.device
    if not device.enabled or not device.ssh_username or not device.ssh_password:
        raise DhcpError("请启用采集设备并配置 SSH 账号和密码")
    with paramiko.SSHClient() as client:
        client.set_missing_host_key_policy(PinnedKey(source.fingerprint))
        client.connect(device.host, port=device.ssh_port or 22, username=device.ssh_username,
                       password=decrypt_secret(device.ssh_password), look_for_keys=False,
                       allow_agent=False, timeout=6, auth_timeout=8, banner_timeout=8)
        with client.invoke_shell(width=240, height=1000) as ch:
            yield Console(ch)
