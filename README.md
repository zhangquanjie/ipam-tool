# IPAM 地址管理 v6.0

## 按功能查找源码

从下表找到页面对应的路由和模板。若一个模块包含多个功能，可以搜索表中的函数名。

| 功能 | 后端入口和处理逻辑 | 页面模板 |
| --- | --- | --- |
| 登录、用户、修改密码 | [routes/auth.py](routes/auth.py) · `change_password` | [登录](templates/login.html)、[用户](templates/users.html) |
| 总览、设置、备份、日志 | [routes/system.py](routes/system.py) · `index`、`configure_syslog`，日志转发在 [utils.py](utils.py) | [总览](templates/index.html)、[设置](templates/settings.html)、[日志](templates/audit.html) |
| 网段创建、模式切换 | [routes/ips.py](routes/ips.py) · `subnets`、`edit_subnet`，地址补齐与清理在 [pool.py](pool.py) | [网段](templates/subnets.html)、[网段编辑](templates/subnet_form.html) |
| 余量统计、空闲 IP | [routes/capacity.py](routes/capacity.py) · `subnet_capacities` | [余量条](templates/meter.html)、[空闲明细](templates/available_ips.html) |
| 手工台账、地址池 | [routes/ips.py](routes/ips.py) · `manual_ledger`、`pool_manager`、`edit_ip` | [台账](templates/ips.html)、[地址池](templates/pool.html)、[编辑](templates/ip_form.html) |
| 两种 CSV 导入 | [routes/ips.py](routes/ips.py) · `import_manual_rows`、`import_pool_rows`、`pool_template` | [导入](templates/import.html) |
| 采集设备、自动发现、接入历史 | [routes/auto.py](routes/auto.py) · `devices`、`additions`、`auto_discovery`、`history` | [设备](templates/devices.html)、[本批新增](templates/additions.html)、[自动发现](templates/auto.html)、[历史](templates/history.html) |
| 定时采集、ARP 绑定 | [scanner.py](scanner.py) · `save_discovery`、`scheduled_scan_tick`，绑定逻辑在 [pool.py](pool.py) 的 `sync_pool` | [设备](templates/devices.html) |
| 地址矩阵 | [routes/monitor.py](routes/monitor.py) · `matrix` | [矩阵](templates/matrix.html) |
| IP 冲突、MAC 变化 | [monitoring.py](monitoring.py) · `analyze_scan` 负责判断，[routes/monitor.py](routes/monitor.py) · `events`、`handle_event` 负责查询与处理 | [异常管理](templates/events.html) |
| 长期离线分析 | [routes/monitor.py](routes/monitor.py) · `last_observations`、`age_group`、`offline` | [离线分析](templates/offline.html) |
| 通用排序与分页 | [routes/lists.py](routes/lists.py) · `paginate` | [列表组件](templates/lists.html) |

应用启动、数据库升级和蓝图注册在 [app.py](app.py)，数据模型在 [models.py](models.py)。修改导航栏请查看 [base.html](templates/base.html)，公共样式在 [style.css](static/style.css)。回归测试在 [test_pool.py](test_pool.py)。

[5.x 最终版](https://github.com/zhangquanjie/ipam-tool/tree/v5-final) · [对比 5.x 与 6.0](https://github.com/zhangquanjie/ipam-tool/compare/v5-final...v6.0)

## 6.0 更新

- 地址池支持矩阵视图，每区最多 256 个地址。鼠标悬停或键盘聚焦查看详情，点击可编辑。
- 同批或不同采集设备在两分钟内发现同一 IP 对应多个 MAC 时记录疑似冲突。保留原绑定，未得到单一结果前暂停该 IP 的 ARP 自动绑定。
- 同一采集设备先后发现同一 IP 的 MAC 改变时，生成变化事件。首次上线后会使用已有自动发现记录做比较，不批量补发历史告警。
- 异常管理支持按类型、状态和地址筛选。管理员可备注、确认更换、关闭、忽略或设置白名单。白名单只对相同 IP、类型与 MAC 组合静默，白名单记录改为已处理即可取消。告警写入审计日志，按系统设置转发 Syslog。
- 长期离线分析按登记 IP 与 MAC 的最后发现时间，按 1、7、30、90 天分组。无匹配记录单列；不会自动释放地址。地址变化及 ARP 缓存老化都可能影响判断。
- 沿用原部署目录及数据库。升级前备份代码和数据库，在项目目录执行 `docker compose up -d --build`。启动时自动创建事件表。可用 `python -m unittest test_pool` 运行独立测试。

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
- 自动获取区：完整地址池自动更新 ARP 绑定，手工台账可确认加入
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
