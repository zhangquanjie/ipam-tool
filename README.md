# IPAM 地址管理 v6.1.1

用户管理页显示角色权限。管理员强制绑定 TOTP。操作员及只读用户默认密码登录，可由管理员逐个启用动态口令。启用后不可跳过，关闭时注销该账号的全部会话。提升为管理员时，未绑定账号将收到一次性激活码。降级保留已绑定的动态口令。

## V6.1 安全部署

- [安全中心](routes/security.py) 管理动态口令、登录事件、在线会话、访问规则和角色。[security.py](security.py) 处理访问控制、限速、CSRF 和会话校验。
- 新部署先在本机创建权限为 0600 的 .env。设置 IPAM_SESSION_KEY、IPAM_DATA_KEY、IPAM_DB_PASSWORD 三个独立随机值，各至少 32 字符，使用 URL 安全字符。另设 IPAM_ADMIN_USERNAME、IPAM_ADMIN_PASSWORD 和 IPAM_ACTIVATION。初始激活码至少 20 位随机字符，管理员密码至少 12 位且满足三类字符。完成初始化后移除初始密码和激活码并重建 Web 容器。通过 HTTPS 访问，首次登录凭初始密码和激活码绑定 TOTP 并更换密码。
- IPAM_HOSTS 限制允许的域名。IPAM_TRUSTED_PROXIES 仅填会覆盖 X-Real-IP 的直属反向代理源地址。IPAM_CF_PROXIES 只用于该反代背后专用的受信 cloudflared 来源，启用后才会进一步读取 CF-Connecting-IP。均使用逗号分隔。不要信任任意公网来源。
- 只有管理员可通过二次验证查看台账密码。导出不再包含密码值。恢复或下载备份、下发 DHCP 写操作和 NAS 配置等需要管理员再次输入密码。
- 登录激活码失效或丢失验证器时，可信服务器管理员可以在项目目录运行 `docker compose exec web python security_admin.py recover 用户名`。此操作注销该用户会话并输出新激活码，原登录密码仍需提供。请单独安全交付。
- 升级前离线备份数据库和对应密钥。旧版数据应先在副本验证 [security_admin.py](security_admin.py) 的 migrate 流程，迁移时停止旧应用写入。迁移使用旧 SECRET_KEY、NEW_DATA_KEY 和 ACTIVATION_CODE，适用仅有一个管理员的旧实例。多用户需逐个签发激活码。切勿直接替换 DATA_KEY 或用不匹配的密钥恢复备份。新会话密钥不应再使用旧密钥。
- 定时备份不包含环境变量。将数据密钥单独离线保管，旧版备份仍需旧密钥及相应版本才能恢复。不要把 .env、激活码或运行中的生产配置提交到 Git。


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
| DHCP 静态绑定 | [routes/dhcp.py](routes/dhcp.py) · [同步与描述](dhcp_service.py) · [H3C 命令和解析](dhcp_h3c.py) | [DHCP 绑定](templates/dhcp.html) |
| MAC 厂商识别 | [mac_vendor.py](mac_vendor.py) · 离线匹配 MA-S、MA-M 和 MA-L | [厂商库许可](registry/LICENSE-oui-data.txt) |
| 历史趋势 | [routes/trends.py](routes/trends.py) · 接入统计，[dhcp_stats.py](dhcp_stats.py) · DHCP 每日快照 | [趋势图](templates/trends.html) |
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

## H3C DHCP 静态绑定

管理员可在「采集设备」中配置 SSH 账号。原有 SNMP 模式可以保留。进入「DHCP 绑定」，按设备读取并核验 SSH 主机指纹，启用定时同步。需要支持 Comware 的 `display dhcp server pool` 回显，网页新增还需要查询租约和配置指定地址池的权限。新设备默认关闭，确认指纹后开启，扫描间隔沿用系统设置。

- 同步硬件地址类型的 IPv4 静态绑定，客户端标识类型不转换为 MAC。按设备、池名、IP、MAC 保留本地描述，移除后可查历史。遇到通信或解析错误保留上次有效结果。
- 网页新增先重新读取交换机，检查静态绑定和租约，再执行 `static-bind` 并回读核对。管理员在当前绑定列表展开“删除绑定”并确认后，系统先核对设备、地址池、IP、掩码及 MAC，再执行 `undo static-bind ip-address`，回读成功才将本地记录移入历史。不会自动替换绑定或执行整机 `save`。如提示结果未确认，请先点「立即同步」核对，不要直接重试。
- 运行 `python -m unittest test_pool test_dhcp` 验证模拟交换机和独立内存数据库。

## 系统时区

在系统设置中选择 IANA 时区。系统时间戳按 UTC 存储，显示和接入历史每日分组使用所选时区。切换时区不会改写历史时间戳或人工填写的申请时间。转换逻辑位于 [time_display.py](time_display.py)。

## 厂商识别和趋势统计

- DHCP 绑定支持按设备、地址池、绑定状态及关键词组合查询，搜索支持 MAC 厂商名称。
- 厂商数据来自 [oui-data 2.1.81](https://www.npmjs.com/package/oui-data/v/2.1.81) 的 IEEE 登记前缀和机构名称，离线文件为 registry/oui.json.gz。设备 MAC 不会发送给第三方。厂商代表地址段注册机构，可能与整机品牌不同。
- 接入趋势基于保留的接入历史按本地日期去重，首次发现按自动发现记录的最早时间计算。统计最近 7、14 或 30 个日历日；切换时区后原有 DHCP 每日快照仍按采集时的当地日期保留。
- DHCP 每日快照记录每台设备每个池当天最后一次成功同步的数量。已有设备首次升级用最近一次同步日期初始化，不推算更早日期。
- 测试命令为 `python -m unittest test_pool test_dhcp test_trends`。


## NAS 异地备份

在系统设置的「NAS 异地备份」中配置一个目标。服务端目录需事先创建，账号需有读、写、重命名及删除测试文件的权限。连接测试会上传并清理随机测试文件。验证并启用后，新增的服务器备份自动加入队列，历史文件可手动发送。直接下载数据库不会入队。

- SMB 使用共享名和子目录两个字段，要求签名。SFTP 使用密码认证及 SHA256 主机指纹，首次连接请独立核对指纹。
- FTP 可选择显式 FTPS。WebDAV 支持 Basic 登录及 PUT、GET、MOVE、DELETE，建议启用 HTTPS。关闭 TLS 时凭据明文传输。
- NFS v3/v4 使用 libnfs14，无需特权挂载。正确设置导出路径、UID、GID 和服务器端授权。
- 上传的 ZIP 使用独立密码进行 AES-256 加密。管理员可验证本人登录密码后下载解压密码，务必另存到安全位置。更换解压密码前先保管旧密码。恢复时解压出 SQL，通过系统设置恢复，并保留原部署密钥。
- 本地轮换不删除 NAS 文件，远端保留策略请在 NAS 上配置。传输后会回读核对 SHA-256。每分钟处理一个队列任务，失败后每隔 30 分钟重试，最多重试 3 次。
