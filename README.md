# zichan — 资产收集与变动监控平台

zichan 是一个用 Go 编写的 Web 端资产收集与持续监控工具：创建项目、输入主域名 / IP，自动完成子域名枚举、DNS 解析、端口扫描、HTTP 指纹识别与网络空间测绘查询，持续跟踪资产变动（新增 / 移除 / 变更 / 重新上线），并支持按主域名分页导出 Excel。

## 功能特性

- **项目化管理**：多项目隔离，每个项目独立目标、采集源、定时重扫周期
- **多源收集**（可在项目里按需勾选）：
  - 子域名：`subfinder`（外部工具 + 内置 DoH 兜底）、`crtsh` 证书透明度、`dnsbrute` 内置字典爆破
  - 解析与端口：`resolve`（DNS 解析 + 泛解析过滤）、`portscan`（内置 TCP 扫描）、`naabu`（外部工具，存在时自动启用）
  - HTTP 探测：`httpx`（内置实现 + 外部 projectdiscovery httpx 自动识别，提取标题 / Server / 状态码 / CDN 疑似；标题自动识别 UTF-8 / GBK / Big5 编码，避免中文乱码）
  - 网络空间测绘：`fofa`、`hunter`（鹰图）、`quake`（360 Quake）、`zoomeye`（知道创宇）、`censys`、`shodan`
- 子域情报源：`crtsh`、`certspotter`、`chinaz`（站长之家）、`intelx`、`urlscan.io`
  - 子域名收集：`oneforall`（外部 OneForAll 工具，PATH 中存在时启用）
- **变动监控**：每轮扫描与上轮对比，产生 `first_seen` / `removed` / `changed` / `back` 事件流；支持项目级定时重扫。资产列表 / Excel 按「最近一轮变动」标色：变更 / 下线标红，新增 / 重新上线标绿。**重扫末段自动对本项目的导入资产（`source=import`）做存活验证 + 端口扫描**，存活者并入本轮集合参与 diff（不再被误判下线）
- **CDN / 负载均衡识别**：内置厂商网段（Cloudflare / Fastly / Akamai / CloudFront / Imperva / 网宿 / 腾讯云 / 阿里云 / 百度 / 火山引擎）+ CNAME 关键字 + 同主机多 IP 判定 + HTTP 响应头（CF-RAY 等）四层启发式，命中的资产打 CDN 标签
- **实时进度**：WebSocket（`/api/ws`）推送扫描日志、资产变动事件、扫描状态，前端右下角浮窗实时展示，断线自动重连；浮窗支持收起成条或点「✕」完全隐藏（页面零遮挡），隐藏时屏幕右缘留 📡 贴边小标签可随时唤回，并带未读消息角标计数（隐藏期间进度照常缓存不丢失），显示状态自动记忆、刷新后保持
- **Excel 导出**：完整明细（「汇总」+「域名汇总」+ 按输入主域名一一对应的分页 sheet，变动行标色）与**仅域名**（一行一个域名，多 IP / 多端口逗号合并）两种视图，导出时二选一
- **资产按域名聚合**：列表默认一行一个域名，多 IP / 多端口合并展示（过多时截断 +`+N`，鼠标悬停显示全部），可一键切回明细视图
- **批量导入手工资产**：项目详情页「批量导入」按钮粘贴任意来源（其他工具 / 测绘平台导出）的域名清单——域名 / IP / URL / `host:port` 混排，换行 / 逗号 / 分号分隔均可；域名自动尝试解析补 IP，泛解析子域自动过滤；导入时**先与项目已扫出资产去重**（域名条目按 host 级、IP/端口条目按精确键），对去重后的新条目自动做**存活验证 + 端口扫描**（**后台执行**，导入立即返回、完成后经实时进度浮窗通知；DNS 解析 + TCP 快扫 + Web 端口 HTTP 指纹，解析失败的条目判定不开活、仅保留原始导入记录；导入条目自带的 `host:port` 端口只验证该端口）；子域前缀自动提取进**项目字典**；导入来源标记为 `import`，单次上限 5000 条
- **手动删除资产**：项目详情页域名旁「🗑️」可删除不属于本项目的域名（或纯 IP）——物理删除其全部资产记录并**级联清理该域名的变动事件**，同时写一条「手动删除」类型事件留痕（事件流可按类型筛选、计入仪表盘今日变动，WebSocket 实时推送）；支持填写删除原因
- **事件按域名聚合**：事件页与仪表盘「最近变动事件」默认一行一个域名，多 IP / 多端口合并、类型标签组合（新增 / 上线 / 变更 / 下线 / 手动删除），多条变动的详情合并悬浮展示（过多时截断 +`+N`），可一键切回逐条明细
- **事件流**：支持按项目与事件类型（新增 / 下线 / 变更 / 上线）双重筛选，资产拆分为域名 / IP / 端口三列
- **仪表盘**：今日扫描数、在线域名数、今日变动事件数、近 14 天扫描趋势、资产 Top 目标（按根域统计去重域名数）——统计口径统一为域名，端口 / IP 不计入
- **Webhook 通知**：设置页配置 `webhook_url` 后，资产变动/扫描状态事件实时 POST 到指定地址（可配 `X-Zichan-Secret` 签名头），订阅广播总线与 WS 同源，通知失败不影响扫描
- **全局并发扫描上限**：`max_concurrent_scans` 设置限制同时进行的扫描数（0 = 不限制），超出的扫描排队等待，手动/定时触发共用，排队期间可取消
- **v6.7.0 资产增强采集**：TLS 证书（颁发者/有效期/SAN，域名详情弹窗展示，30 天内到期红标）、技术栈指纹（~45 条内置规则：框架/CMS/中间件，资产表新增「技术栈」列）、favicon hash（FOFA 口径 mmh3，可配 fofa 后自动 icon_hash 反查同图标旁站资产）、JS 子域提取（HTTP 探测页面中的同根域候选自动解析入库，来源 jsfind）、高危暴露面探测（`exposure_enabled` 开启后检测 Actuator/Druid/Nacos/.git/Tomcat Manager 等常见未授权入口，命中记 exposure 事件）、CIDR 网段目标（`1.2.3.0/24` 自动展开为单 IP，**含 CIDR 时目标上限自动放宽到 ≥300**）
- **v6.8.0 扫描面扩展**：**同 IP 旁站反查**（启用 fofa 后对端口扫描确认存活的 IP 自动 `ip=` 反查全部旁站域名，每目标最多 5 个 IP）、**递归子域发现**（`recursive_subdomain` 开启后对发现的子域再过 crt.sh 一层，挖深层子域）、**FOFA 分页全量**（单页 500 封顶 → 最多 4 页 2000 条）、**IPv6 目标支持**（裸地址/方括号形态，全链路 含 AAAA 解析）、**MX/NS/TXT 记录**（根域资产 extra，域名详情弹窗展示）、**UDP 服务探测**（DNS/NTP/SNMP 三个可靠响应协议，有响应才记资产）、**WHOIS 采集**（注册商/到期时间/状态，进程内缓存 7 天）、**跳转链记录**（301/302 链路入 extra）、资产列表**分页控件**（500 条/页）、**扫描模板**（新建项目弹窗 快速/标准/深度 一键预选源）、事件统计口径补全（sensitive/exposure 计入事件数）
- **v6.9.0 并行扫描与情报源**：**并行目标扫描**（`scan_target_concurrency` 默认 3，多目标/CIDR 项目整轮耗时≈÷该值，单目标采集 panic 不拖垮整轮）、TLS **SAN 反哺子域**（证书里出现的同根域当场解析入库，来源 certsan）、jsfind/旁站资产**探测闭环**（TopPorts 快扫 + Web 口指纹，不再"有名无实"）、CIDR 目标 **Root 归属网段**（Excel 单 sheet）、**子域变异字典**（对项目历史子域首段做 dev/uat/api/v2 等组合变异进 dnsbrute）、**到期告警事件**（TLS 证书/域名 WHOIS 临期 <30 天记事件，30 天去重）、新增 **SecurityTrails 被动 DNS** 与 **GitHub 代码搜索**两个情报源（需配置 key）、**JSON 导出**（`export?format=json`，给 nuclei/爬虫等工具消费）、**一键扫描全部项目**（仪表盘按钮，走并发闸门排队）、资产搜索 LIKE 通配符转义、UDP 123/161 服务名补全
- **v6.10.0 内容监控与情报深化**：**页面篡改监控**（HTTP 资产响应体 hash 入库，结构指纹未变而内容变化即记「内容变化」事件，30 天去重——配 Webhook 即网页防篡改告警）、**VirusTotal 免费源**（免费 500 次/天，历史子域）、**同根域目标自动归并**（同时输入 a.com 与 sub.a.com 不再重复扫描）、**Swagger/OpenAPI 路径提取**（暴露面命中时解析文档，资产存 API 路径清单）、**SecurityTrails 历史解析 IP**（发现换过站的资产）、**同图标资产聚类**（域名详情弹窗 hash 可点击过滤列表）、**递归子域深度可配**（1/2 层）、**Webhook 噪音过滤**（关键词排除）、GitHub 源限流自动降级；**VirusTotal 免费历史子域源**（补充上一条）+ **同根域目标自动归并**（a.com 与 sub.a.com 同时录入时吸收子域）+ 修复 **mergeAsset 丢弃增强字段** 的隐性 bug（Tech/敏感信息/暴露面等自 v6/v6.7 起在端口扫描行先到时被静默丢失）
- **v6.12.0 配额保护与运维**：免费情报源**配额缓存**（VirusTotal/SecurityTrails 每项目 24h 只查一次，定时重扫不再烧配额）、**多测绘源 IP 旁站反查**（fofa/hunter/shodan 有 key 即自动反查存活 IP 的全部旁站）、**数据库每日自动备份**（VACUUM INTO，保留最近 7 份 zichan.db.bak-*）、**API Token**（设置页配置后用请求头 X-API-Token 程序化调用全部接口，curl/CI 集成）、**事件流导出**（JSON/Excel，沿用当前筛选）、仪表盘 30s 自动刷新
- **v6.13.0 / v6.13.1 Word 整备报告导出**：按模板《公共网络资产整理》一键导出 **docx**——封面（名称/时间）+ 工具整理章节 + 清单表；**全部项目合并导出**（`GET /api/export/word`）与**单项目导出**（`export?format=word`）双入口；**时间自动取导出当天**（2026.1.2 格式）；危害/建议列由扫描数据自动派生（敏感信息 > 高危暴露面 > 已下线 > 登录入口 > 无响应）；纯 Go 手写 OOXML 零依赖，Word/WPS 直接打开；v6.13.1 版式逐节点对齐模板（封面独立一页、每项目一章、每根域名一节一表独占页、模板列宽全边框、表内序号每表重新编号）+ 项目列表页 **「导出全部 Word」** 按钮
- **v6.13.2 隐私合规（Word 报告移除人员/单位）**：Word 整备报告**封面不再包含任何人员姓名 / 单位信息**——删除封面落款行；导出弹窗不再出现人员 / 单位输入框，「导出全部 Word」改为一键直接下载；设置页 `report_author` / `report_org` 配置项与 `?author=&org=` 参数一并移除（旧配置键自动忽略）。历史版本（v6.13.0/v6.13.1）的 release 资产内嵌过示例姓名，请更新到本版本
- **v6.13.3 报告版式修复与优化轮**：Word 报告**封面恢复「人员 / 单位」空行**（值恒为空、由使用者自行填写，程序不接入任何个人信息）；新增**目录页**（TOC 域 + `updateFields`，Word/WPS 打开自动生成目录条目，也可全选按 F9）；章/节标题带**大纲级别**（导航窗格可直接跳转）；修复**行距异常**（此前 12pt 正文按字号放大成三倍行距、工具列表上下间隔过大，现统一单倍行距）。工程优化：事件实时推送口径与落库一致（截断丢弃的事件不再推送 WS/Webhook）、调度器到期项目 SQL 粗筛（不再每分钟全表拉取）、导入归类 O(n²)→O(n)、HTTP 探测 client 补 30s 整体超时兜底、会话 Cookie HTTPS 下自动加 Secure、事件 asset_key 构造收敛 `store.EventAssetKey`、`api_extra.go`（971 行）按职责拆分为 assets/events/settings/import/dict 五个文件（全部 < 400 行）
- **v6.14 导出模板 v2**：**资产台账 Excel**（六 sheet 精排版：总览指标卡+分布表、明细冻结/筛选/着色、域名聚合、高危发现与处置建议、证书临期预警、变动事件；替换旧「汇总+按根域分页」）与**资产测绘报告 Word**（封面/目录/概述统计/工具整理/资产分布/高危发现与处置/证书到期/资产清单，清单按 项目→根域 两级小节）；两者均支持**单项目与全部项目**两种作用域（全项目版各 sheet 带「项目」列、Word 按 6.N 项目分组），新增 GET /api/export/excel 全项目 Excel 导出；Word 版式逐表对齐样稿（8 张表列宽与字号一致，标题字号由 styles.xml 承载：heading1 22pt 加粗 / heading2 黑体 16pt，封面表格上下垂直居中，封面底部单位/部门签署行）
- **v6.15 封面信息可填写（模板化）**：导出面板（单项目 / 全部项目）新增**人员 / 单位 / 部门**输入框，一键保存为封面模板，下次导出自动带出（GET / PUT `/api/report/cover`）；**Word 报告**封面「人员 / 单位」行与底部「单位 / 部门」签署行接入填写值，**仅域名 Excel** 汇总页同步展示三行（留空与 Word 封面口径一致）；导出链接直接携带填写值（`?person=&unit=&dept=`，优先于已存模板），下载文件与面板输入强一致；修复仅域名汇总页表头覆盖「域名数」行的存量 bug
- **v6.16.0 修复与加固轮**：修复 CIDR 目标本地扫描恒为零产出、httpx 并发写 map 崩溃、Shodan IP 反查 URL 错误、空轮次误发下线事件、导入探测取消后误判下线、导入行 service 命名与扫描产物不一致（含一次性数据迁移）、探测超时未接 ctx、台账「域名聚合」列错位、事件导出表头丢失、登录锁定改按来源 IP 隔离、**详情页新增「停止扫描」按钮**（手动/定时扫描共用）、Censys/chinaz 响应解析与 Key 验证修复（成功判定大小写/状态码反置）、SecurityTrails 历史 IP 解析修复、Hunter 域名字段修正、设置页「验证此 Key」按钮对双键平台生效、图标筛选可从 UI 清除、聚合视图分页按聚合组切页
- **v6.17.2 历史数据打包清理**：设置页一键把 180/90/60/30 天前的事件与扫描记录打包为 zip（data/archives/，JSONL 全列 + meta.txt），zip 校验通过后才分块删除原数据（打包失败绝不删数据）；归档可随时下载回查
- **v6.17.0 监控功能包**：**告警降噪**（抖动抑制窗口 / 静默时段 / 同根域超 3 条合并摘要推送）、**资产快照对比**（任意两时点全量 diff：新增/下线/变更，详情页快照面板 + Excel 导出，保留最近 20 份）、**子域名接管检测**（CNAME 指向 GitHub Pages/S3/Azure/CloudFront 等 16 种可接管服务且返回悬空页特征，命中记入高危发现）、**ASN 归属**（Team Cymru 免费查询，资产详情展示）、**cron 计划任务**（项目级 cron 表达式，与固定间隔互斥）、**Prometheus /metrics**（支持 `?token=` 接 Grafana）、**/docs API 文档页**（49 条路由）、**路径字典探测**（`path_dict`，基线对比保守判定）、**Word 封面 Logo**（PNG data URL，不设置时输出与旧版逐字节一致）、**DuckDuckGo 子域源**（`ddg_enabled`）
- **v6.17.1 大数据量性能优化**：仪表盘 5.65s→0.50s（15 万资产+40 万事件基准实测，连续点击命中 5s 缓存）、变动事件全局分组 9.24s→0.21s（事件 host 列启动回填 + 三个新索引）、今日事件 LIKE 全扫改范围比较、前端三视图（仪表盘/项目/变动事件）骨架即时渲染；首次启动自动建索引与 ANALYZE，无需手工动数据库
- **v6.17.3 命中展示补全**：资产列表命中主机红色「敏感/暴露」徽章（悬停命中数）、修复详情弹窗敏感信息解析（JSON 数组此前被当逗号串拆成乱码碎片）、聚合视图并入组内成员命中
- **v6.17.4 设置功能全量审计**：36 键三方对账（白名单/前端/消费点）+ 全键回写冒烟；修复 `ddg_enabled` 与 `path_dict` 死设置（引擎透传遗漏，此前配置不生效）
- **v6.18.0 审计改造包**：**暴露面规则库外置**（data/rules/exposure.json 热加载，内置 24 类高频未授权面规则、403/404 硬排除、命中带规则名与风险级，无需重编译即可增改检测项）、**port_scan_mode**（auto/connect/naabu，connect 超时二次确认 + HTTP 已存活端口无条件并入端口资产）、**UDP 面扩展**（`udp_ports` 可配 11 端口、SSDP 默认关、`udp/` 服务前缀与 TCP 同端口共存、无响应不入库）、**组件反查视图**（asset_tech 关联表 + 组件下拉 + /api/techs 聚合，「哪些资产用了 X」秒答）、**站内爬虫**（有界 BFS 同源采集 site_urls 表，深层 URL 喂暴露面规则与敏感检测）、**CDN 后源站检测**（5 类证据打分 + Host/SNI 主动确认三指纹比对，origin_ip/置信度/证据入资产）、**同主体主域发现**（TXT/SPF/证书SAN/MX/品牌词五线索产候选，人工确认才入扫描——候选绝不自动探测）
- **零依赖部署**：内置采集能力均为原生 Go 实现，无外部工具也能跑通全流程；单二进制 + SQLite，前端静态资源 embed 进二进制

## 快速开始

### 环境要求

- Go 1.22+（开发环境为 Go 1.26）
- 可选外部工具（存在则自动增强，不存在自动降级内置实现）：`subfinder`、`naabu`、`httpx`（projectdiscovery 版）、`OneForAll`

### 构建与运行

```bash
# 构建
go build -o zichan.exe ./cmd/zichan

# 运行（默认读取当前目录 config.yaml，不存在时自动生成默认配置）
./zichan.exe

# 指定配置文件
./zichan.exe -config /path/to/config.yaml
```

启动后访问 `http://127.0.0.1:9447`（以启动日志打印的实际地址为准）。

首次运行自动创建：

```
config.yaml      # 默认配置文件（模板见仓库根目录 config.example.yaml）
data/zichan.db   # SQLite 数据库（项目/资产/平台 Key 全部在这里，已被 .gitignore 排除，严禁提交或外传）
logs/zichan.log  # 运行日志
```

### 快速启动（Docker，一条命令起服务）

镜像内置 subfinder / naabu / httpx（Linux 版）与 OneForAll（含 Python3 与全部依赖），开箱即用：

```bash
docker build -t zichan .
docker run -d --name zichan -p 9447:9447 -v zichan_data:/app/data zichan
```

或直接 `docker compose up -d`。构建期间会从 GitHub 下载工具包（直连失败自动切换 gh-proxy.com 镜像），国内网络构建一次约 5–15 分钟，之后有缓存。

- 端口映射：`-p 9447:9447`（宿主机端口:容器端口），容器内默认监听 `0.0.0.0:9447`（非 Windows 环境自动生效，可用 `ZICHAN_HOST/ZICHAN_PORT` 覆盖）
- 数据持久化：`-v zichan_data:/app/data`（数据库含全部项目/资产/平台 Key，**务必挂卷**）；日志建议同挂 `-v zichan_logs:/app/logs`
- 管理账户：首次启动自动生成随机密码（用户名固定 `zichan`），**控制台横幅打印一次，且首次打开登录页会直接弹出显示（仅显示一次，登录成功后消失）**，之后持久化在数据卷里、重启容器不再重新生成；没看到/丢了可用 `docker logs zichan | grep "密 码"` 找回；彻底重置：删除数据卷（或进库删 `settings` 表 `auth_pass` 键）后重启容器，会重新生成并打印
- 端口扫描：naabu 的 SYN 扫描需要原始套接字能力，compose 已加 `cap_add: NET_RAW/NET_ADMIN`；`docker run` 方式请自行加 `--cap-add NET_RAW --cap-add NET_ADMIN`，不加也能跑（自动降级 TCP 连接扫描）
- Python（OneForAll）：镜像内置 python3 + pip，OneForAll 已预装到 `/opt/OneForAll` 且依赖装好，并暴露 `oneforall` 入口到 PATH，程序自动检测启用；`tool_oneforall` 留空即可，无需再填 python 路径
- 工具检测：设置页「外部工具管理」按真实 PATH 探测 + 身份校验显示每个工具的实际可用状态（命中路径 / 自报版本），点「检测」可随时重新探测（如刚手动安装了新工具）；扫描链路始终自动检测，不依赖该展示
- 在线更新（容器）：设置页检查/下载正常，下载的是 `zichan_<版本>_linux_amd64.zip`（程序按自身运行平台选包，不会误装 Windows exe），热替换完成后**重启容器**生效（`docker restart zichan`）
- 工具在线下载（容器）：设置页「外部工具管理」在容器内下载的是 Linux 版二进制（`*_linux_amd64.zip`），解压后自动补执行位、一键启用即生效
- 时区：默认 `Asia/Shanghai`（`TZ` 可覆盖）

### 登录认证（单账户）

首次启动自动生成随机管理账户并**醒目打印在控制台**（明文仅显示这一次），用户名固定为 `zichan`：

```
==============================================================
  首次启动已自动生成管理账户，请立即记录（明文仅显示这一次）：
      用户名: zichan
      密  码: xxxxxxxx
  ...
==============================================================
```

- 未登录访问页面自动跳转登录页，API 返回 401；会话有效期 12 小时
- 连续 5 次密码错误锁定 60 秒（防暴力破解）
- 密码仅以 bcrypt 哈希存于数据库 settings 表，明文不落盘
- 设置页可修改密码（修改成功后其他已登录会话全部失效）；导航栏「退出」清除本地会话
- **忘记密码**：删除数据库 `settings` 表的 `auth_pass` 键（或删除整个 `data/` 目录）后重启，程序会重新生成随机密码并打印

### 在线更新

设置页「版本更新」面板：检查 GitHub 最新 Release → 后台下载更新包（直连失败自动切换镜像源，带停滞看门狗）→ 自动热替换本程序（旧版备份为 `zichan.exe.old`）→ 重启程序生效。

> 发布约定：为仓库打 `vX.Y.Z` tag 并按平台上传更新包——Windows `zichan_<版本>_windows_amd64.zip`、Linux/容器 `zichan_<版本>_linux_amd64.zip`（包内含对应平台的二进制）。程序按自身运行平台（GOOS/GOARCH）选择匹配的更新包，不会跨平台误换二进制。程序内的源仓库地址在 `internal/update/update.go` 的 `Repo` 常量，上传 GitHub 后需改成真实仓库（owner/repo）。

### 配置说明（config.yaml）

```yaml
server:
  host: 127.0.0.1
  port: 9447
database:
  path: data/zichan.db
scan:
  http_timeout_sec: 8      # HTTP 探测超时
  http_concurrency: 20     # HTTP 探测并发
  port_timeout_ms: 1200    # 端口连接超时（毫秒）
  port_concurrency: 300    # 端口扫描并发
  dns_concurrency: 20      # DNS 解析并发
  max_targets_per_proj: 50 # 单项目最大目标数
log:
  dir: logs               # v6.6.1 起仅保留本项；日志固定输出 stdout（原 level/filename 为无效配置，已移除）
```

环境变量覆盖（便于容器化部署）：`ZICHAN_HOST`、`ZICHAN_PORT`。容器（非 Windows）环境下监听地址默认自动改为 `0.0.0.0`（端口映射可达），显式配置或环境变量仍优先生效。

### 平台凭据配置

在网页端「设置」页配置（存储于数据库 settings 表，无需改配置文件）：

| 配置项 | 说明 |
|---|---|
| `fofa_key` | FOFA API Key（新版 API 仅需 key，无需邮箱；旧 `fofa_email` 已废弃并在保存设置时自动清理） |
| `hunter_key` / `quake_token` / `zoomeye_key` | 鹰图 / 360 Quake / ZoomEye 凭据 |
| `censys_id` / `censys_secret` | Censys Basic 认证对 |
| `shodan_key` | Shodan API Key（免费账户无 host/search 权限） |
| `certspotter_token` / `chinaz_key` / `intelx_key` / `urlscan_key` | 各子域情报源凭据（certspotter / urlscan 匿名即可用，配 key 提升配额） |
| `tool_subfinder` / `tool_naabu` / `tool_httpx` / `tool_oneforall` | 外部工具路径或完整命令，留空自动从 PATH 检测；支持 `python D:\tools\x.py {{target}}` 形式（Python 工具，`{{target}}` 为目标占位符），路径可指定目录位置 |
| `port_range` | 端口扫描范围，如 `80,443,1000-2000` / `1-65535` 全端口（**更全面但耗时成倍增加**）；留空 = 内置默认端口表（约 160 个常用端口） |
| `screenshot_enabled` / `sensitive_enabled` / `event_retention_days` | 资产截图开关 / 敏感信息检测开关 / 事件保留天数 |
| `exposure_enabled` | 高危暴露面探测开关（Actuator/Druid/Nacos/.git 等常见未授权入口，命中记 exposure 事件，默认关） |
| `recursive_subdomain` | 递归子域发现开关（对发现的子域再过 crt.sh 一层，默认关；扫描耗时增加约 1-3 分钟/目标） |
| `webhook_url` / `webhook_secret` | 事件 Webhook 通知地址（资产变动/扫描状态实时 POST）与可选签名头 `X-Zichan-Secret` |
| `max_concurrent_scans` / `scan_target_concurrency` | 全局并发扫描上限（0 = 不限制）/ 单项目多目标并行度（默认 3） |
| `api_token` | 程序化调用 Token（空 = 禁用；请求头 `X-API-Token`，`/metrics` 亦可 `?token=`） |
| `webhook_ignore` | Webhook 噪音过滤（逗号分隔关键词，项目名/消息命中即不推送） |
| `alert_flap_dedup_min` / `alert_quiet_hours` | 告警降噪：事件抖动抑制窗口（分钟，0=关）/ 静默时段（如 23:00-08:00，窗口内只落库不推送） |
| `path_dict` | 路径字典探测（逗号/换行分隔，`/admin` 或 `/admin::关键词`，≤50 条；配合 `exposure_enabled`；低置信通道，与规则库并存） |
| `port_scan_mode` | 端口扫描模式（auto=勾选 naabu 源且可用则用 naabu，否则内置 connect；connect/另 naabu 强制指定；运行摘要记录实际模式） |
| `ddg_enabled` | DuckDuckGo 子域源开关（1=启用，被动子域收集补充） |
| `report_logo` | Word 封面 Logo（PNG data URL，≤512KB，空 = 不嵌入） |
| `report_person` / `report_unit` / `report_dept` | 封面模板（人员/单位/部门，导出面板保存、下次导出自动带出） |
| `entity_discovery_enabled` | 主体发现开关（勾选后项目详情页可发起候选主域发现；候选人工确认后才入扫描） |
| `udp_ports` / `udp_ssdp_probe` | UDP 探测端口清单（默认 11 端口内置集）/ SSDP 探测（默认关，单条 M-SEARCH 4KB 缓冲） |
| `crawl_enabled` / `crawl_max_depth` / `crawl_max_urls` | 站内爬虫开关 / 深度（默认 2）/ 单目标 URL 上限（默认 200），严格同源 |
| `origin_detect_enabled` | CDN 后源站检测（默认关；多线索打分 + Host/SNI 主动确认，命中写 origin_ip） |

除设置页表单外，DNS 爆破字典按「**内置系统字典 → 数据目录自定义文件 → 项目字典**」顺序扫描（所有资产收集完后统一去重）：① 在**数据目录**（数据库所在目录，默认 `data/`，容器内 `/app/data`）放一个 `dict_subdomains_custom.txt`（每行一个词条，支持 `#` 注释），无需重启即时生效；② **项目字典**在各项目里维护（项目详情「批量导入」弹窗内「编辑项目字典」入口，或 `GET/PUT /api/projects/{id}/dict`），导入资产时子域前缀会**自动提取**进字典（逐级剥离，适配三 / 四 / 五级等任意层级域名，如 `a.b.example.com` → `a.b.example.com` / `a.b.example` / `a.b` / `a`），重扫时叠加在系统字典之后一起扫。

除手动填写路径外，设置页「外部工具管理」支持在线下载：subfinder / naabu / httpx 从 GitHub Release 下载**当前平台**的包（Windows 为 `*_windows_amd64.zip` + exe，Linux/容器为 `*_linux_amd64.zip` + 无扩展名二进制，自动补执行位）并解压安装到 `data/tools/`（直连失败自动切换镜像源），OneForAll 下载源码包；点「启用」即把安装路径写入上述配置项，扫描时立即生效。

未配置的平台在扫描时自动跳过并在日志中提示，不影响其他源。各平台 Key 填写后可点输入框旁的「✅ 验证此 Key」在线验证（设置页会先自动保存再验证）：验证通过显示配额/套餐信息；Key 无效显示平台拒绝原因。OneForAll 无需配置，可在设置页指定路径/命令或在线下载后一键启用，也可把 `oneforall` 可执行文件（或 `oneforall.py`）放入 PATH 自动启用。

## 使用流程

1. **创建项目**：填写项目名、备注、目标（主域名 / IP，逗号或换行分隔）、勾选采集源、设置定时重扫间隔（分钟，0 为手动）。⚠️ 勾选子域名发现源（subfinder / crtsh / dnsbrute 等）时请同时勾选 `resolve`——发现源只产出候选域名，须经 DNS 解析才能形成资产（遗漏时引擎会自动补跑解析并在日志提示）
2. **触发扫描**：项目卡片或详情页点击「立即扫描」；同一项目同时只允许一个扫描在跑
3. **观察实时进度**：页面右下角「📡 实时进度」浮窗逐条展示扫描日志与变动事件；点标题收起成条、点「✕」完全隐藏（右缘 📡 小标签可唤回，带未读角标），不再遮挡表格内容
4. **查看资产与事件**：资产列表默认按域名聚合（多 IP / 多端口合并，悬停查看全部），可切换明细视图；事件流同样默认按域名聚合（一行一个域名、多 IP / 多端口合并），支持按项目与类型双重过滤，可切回逐条明细
5. **导出 Excel**：项目页或详情页下载，「完整明细」（一行一条 域名+IP+端口，含变动标色与域名汇总 sheet）或「仅域名」（一行一个域名）二选一

## REST API

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/dashboard` | 仪表盘统计 |
| GET / POST | `/api/projects` | 项目列表 / 创建 |
| GET / PUT / DELETE | `/api/projects/{id}` | 项目详情 / 更新 / 删除 |
| POST | `/api/projects/{id}/scan` | 触发扫描 |
| POST | `/api/projects/{id}/scan/stop` | 取消进行中的扫描 |
| GET | `/api/projects/{id}/runs` | 扫描历史 |
| GET | `/api/projects/{id}/assets` | 资产列表（`?agg=1` 按域名聚合） |
| POST | `/api/projects/{id}/assets/delete` | 手动删除资产（body `{"host":"x.com","reason":"可选原因"}`，级联清理事件并留痕） |
| GET | `/api/projects/{id}/assets/roots` | 项目全部归属目标（目标筛选下拉数据源，含未归属标记） |
| GET | `/api/projects/{id}/assets/tags` | 项目全部资产标签（标签筛选下拉数据源） |
| POST | `/api/projects/{id}/assets/import` | 批量导入手工资产（body `{"raw":"域名/IP/URL 混排文本"}`） |
| GET | `/api/projects/{id}/events` | 事件列表，默认按域名聚合（`?agg=0` 逐条明细；支持 `?type=` / `?project_id=` 过滤） |
| GET | `/api/projects/{id}/export` | 导出 Excel（`?type=domains` 仅域名视图含封面三行；`?format=json` JSON；`?format=word` 资产测绘报告 Word v2，含目录页；`?person=&unit=&dept=` 封面信息覆盖已存模板） |
| GET | `/api/export/excel` | 全部项目合并导出资产台账 Excel v2（六 sheet，多项目带「项目」列与按项目统计） |
| GET | `/api/export/word` | 全部项目合并导出资产测绘报告 Word v2（封面/目录/概述/清单按 项目→根域 两级小节；`?person=&unit=&dept=` 封面信息覆盖已存模板） |
| POST | `/api/data/archive` | 历史数据打包清理（body `{"days":180\|90\|60\|30}`，归档到 data/archives/ 后分块删除） |
| GET | `/api/data/archive/preview` | 归档统计（`?days=N`，返回可归档的事件/扫描记录条数） |
| GET | `/api/data/archives` | 归档文件列表（名称/大小/时间） |
| GET | `/api/data/archives/{name}` | 下载归档 zip（含 events.jsonl / runs.jsonl / meta.txt） |
| DELETE | `/api/data/archives/{name}` | 删除归档文件 |
| POST | `/api/rules/exposure` | 暴露面规则库读写（JSON 规则热加载，保存即生效无需重启；GET 返回当前规则或内置默认） |
| GET | `/api/techs` | 组件聚合（tech/资产数/涉及项目数/样例 host，`?project_id=` 可选） |
| POST | `/api/projects/{id}/entity-discover` | 主体发现（TXT/SAN/MX/品牌词五线索，只产候选；需 `entity_discovery_enabled`） |
| GET | `/api/projects/{id}/candidates` | 候选主域列表 |
| POST | `/api/projects/{id}/candidates/{cid}/confirm` | 确认候选（追加 targets_raw） |
| POST | `/api/projects/{id}/candidates/{cid}/reject` | 拒绝候选 |
| POST | `/api/projects/{id}/snapshots` | 创建资产快照（body `{"label":"..."}` 可空；保留最近 20 份自动淘汰） |
| GET | `/api/projects/{id}/snapshots` | 快照列表（新→旧，不含数据体） |
| DELETE | `/api/projects/{id}/snapshots/{sid}` | 删除单份快照 |
| GET | `/api/projects/{id}/snapshots/diff` | 两快照对比（`?from=旧&to=新`，返回新增/下线/变更三列表） |
| GET | `/api/projects/{id}/snapshots/diff/export` | 对比结果导出 Excel |
| GET | `/metrics` | Prometheus 指标（会话 Cookie 或 `?token=<api_token>`） |
| GET | `/docs` | API 接口文档页（全部路由与方法说明） |
| GET / PUT | `/api/rules/exposure` | 暴露面规库文件读写（data/rules/exposure.json，保存即热加载；空保存=回退内置规则） |
| GET / PUT | `/api/report/cover` | 封面模板读写（人员/单位/部门，导出面板保存、下次导出自动带出） |
| GET | `/api/events` | 全局事件流，默认按域名聚合（`?agg=0` 逐条明细；支持 `?type=` / `?project_id=` 过滤） |
| GET | `/api/ws` | WebSocket 实时进度推送 |
| GET / PUT | `/api/settings` | 平台凭据读写 |
| GET | `/api/tools` | 外部工具列表（真实检测的安装 / 启用状态 + 下载任务） |
| POST | `/api/tools/download/{name}` | 后台下载安装外部工具（subfinder / naabu / httpx / oneforall） |
| GET | `/api/tools/status` | 下载任务状态快照 |
| POST | `/api/tools/enable/{name}` | 启用已安装工具（写入 tool_* 配置） |
| POST | `/api/tools/detect/{name}` | 立即重新检测单个工具的可用性（PATH + 身份校验） |
| POST | `/api/settings/verify` | 在线验证平台 Key（`{"name":"fofa_key"}`，keys 可选） |
| GET | `/login` | 登录页（未登录访问任意页面自动跳转至此） |
| POST | `/api/auth/login` | 登录（`{"password":"..."}`，成功签发会话 Cookie） |
| GET | `/api/auth/first-password` | 首次启动密码一次性展示（匿名，读取即清除；已登录后返回空） |
| POST | `/api/auth/logout` | 退出登录 |
| POST | `/api/auth/password` | 修改密码（`{"old":"...","new":"..."}`，其他会话全部失效） |
| GET | `/api/update/check` | 检查 GitHub 最新 Release（返回是否有新版本与更新说明） |
| POST | `/api/update/apply` | 后台执行在线更新（下载 + 热替换，重启生效） |
| GET | `/api/update/status` | 当前版本与最近一次更新任务状态 |

WebSocket 消息格式（JSON）：

```json
{"ts": "16:37:41", "kind": "log", "project": "demo", "message": "开始扫描: 目标 1 个"}
```

`kind` 取值：`log`（扫描日志）、`event`（资产变动事件）、`scan`（扫描状态）。

## 项目结构

```
zichan/
├── cmd/zichan/          # 程序入口（配置加载、调度器、HTTP 服务、优雅退出）
├── internal/
│   ├── model/           # 数据模型（Project / Asset / ScanRun / AssetEvent / Setting）
│   ├── store/           # SQLite 存储层（modernc.org/sqlite 纯 Go 驱动，无 cgo）
│   ├── config/          # YAML 配置 + 环境变量覆盖
│   ├── collect/         # 采集器（注册表模式，每个源一个文件）
│   ├── engine/          # 扫描流水线、目标解析、变动 diff、定时调度
│   ├── notify/          # 进程内广播总线（WebSocket 实时推送后端）
│   ├── export/          # Excel 导出（excelize）
│   ├── tools/           # 外部工具在线下载安装 + 平台 Key 在线验证
│   ├── update/          # 程序自身在线更新（GitHub Release 检查、下载、热替换）
│   └── web/             # REST API + WebSocket + 单账户登录 + 内嵌静态页
│       └── static/      # 前端单页（原生 HTML/CSS/JS，暗色主题，无框架）
├── docs/                # 功能增强记录
└── memory/              # 开发上下文与决策记录
```

## 架构要点

- **采集器注册表**：所有采集器在 `collect` 包 `init()` 中注册，引擎按项目勾选的源名称分发
- **双轨工具策略**：外部工具（subfinder / naabu / httpx / OneForAll）先做 PATH 探测与身份校验，可用则调用，否则回退内置 Go 实现
- **泛解析过滤**：DNS 解析阶段用随机子域名探测泛解析 IP 集合，命中即丢弃，避免 wildcard 污染
- **变动 diff**：资产以 `(host, ip, port, service)` 为业务键，扫描结束与上轮对比生成事件；同轮多源结果合并 source 标签（如 `portscan,httpx`）
- **扫描互斥**：同一项目并发扫描用数据库 CAS 抢占 `status=running` 防重入
- **通知总线**：扫描过程消息发布到 `internal/notify` 广播总线，WebSocket 订阅转发；订阅者缓冲满时丢弃消息，不阻塞扫描
- **优雅退出**：捕获 SIGINT/SIGTERM，HTTP 5 秒优雅关停

## 已知限制

- 平台测绘源（FOFA / Hunter / Quake / ZoomEye）受各平台 API 配额与查询语法限制
- OneForAll 扫描较慢（内置 10 分钟超时），大目标建议单独项目跑
- Windows 下端口扫描用 TCP connect 方式（管理员权限最稳）；SYN 扫描依赖外部 naabu
