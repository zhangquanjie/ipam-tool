# IPAM 地址管理

一个基于 Flask 开发的 IP 地址管理系统。

## 核心能力

- 多用户登录，管理员/普通用户权限
- 手工地址台账：IP、MAC、设备类型、VLAN、登录方式/端口、账号密码、位置、负责人、用途、备注、申请时间
- 网段两种模式：
  - 手工台账模式（默认）：只保存网段，不生成空闲 IP
  - 完整地址池模式：生成整个网段，区分已使用/未使用/保留
- 多核心/多汇聚交换机管理
- SNMPv3 自动读取 ARP 与三层接口 IP/掩码
- H3C/Comware SSH 自动执行 `display arp`、`display ip interface`
- 自动获取区：采集结果不会直接进入正式台账，可一键加入
- 历史接入：按来源核心/IP/MAC 保存近 30 天每日快照，自动清理旧记录
- 自动扫描：每个核心可独立启用，系统设置中可修改扫描间隔
- CSV 模板、导入、导出、审计日志

## 升级注意

1. **保留原来的 docker-compose.yml 和 SECRET_KEY**，不要覆盖你的数据库连接参数。
2. 用 V3 的 `app.py`、`templates/`、`static/`、`requirements.txt`、`Dockerfile` 覆盖旧版本。
3. 重新构建：

```bash
docker compose down
docker compose up -d --build --force-recreate
```

4. 查看日志：

```bash
docker compose logs --tail=100 web
```

旧 V2 数据库会自动增加 `subnet.address_mode` 字段；旧网段自动标记为“完整地址池”模式，新建网段默认使用“手工台账”模式。

## SNMPv3 说明

SNMPv3 采集使用标准 IF-MIB/IP-MIB 中的接口、IPv4 地址/掩码及 ARP 表对象，适合多数支持标准 MIB 的交换机。不同厂商/型号如果未开放对应 MIB，建议切换 SSH 模式或按现场 MIB 增加厂商适配器。

Docker 容器需要能够路由到交换机管理 IP，并允许 UDP/161（SNMP）或 TCP/22（SSH）。

## H3C/Comware SSH 说明

SSH 账号至少需要查看以下命令的权限：

```text
display arp
display ip interface
```

系统会执行 `screen-length disable` 关闭分页。不同 Comware 版本输出格式若有差异，可根据现场命令输出调整解析器。


## V4 新增
- 手工台账、自动获取、历史接入、采集设备支持勾选后批量删除。
- 手工台账、自动获取、历史接入增加“一键复制”。
- SNMP 采集升级到 PySNMP 7.1 asyncio API，修复 SnmpEngine 导入错误。
- 支持 SNMPv1、SNMPv2c、SNMPv3；v1/v2c 使用团体字，v3 使用 USM 用户认证。
- 升级会自动为 network_device 表增加 snmp_community 字段，不需要删除数据库。


V5.2 update: 自动获取和历史接入增加后端分页，支持10/30/50/100/200条每页。
