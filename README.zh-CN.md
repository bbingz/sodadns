# SodaDNS

<p align="center">
  <a href="README.md">English</a> | <strong>简体中文</strong>
</p>

<p align="center">
  <a href="https://github.com/bbingz/sodadns/releases"><img alt="GitHub Release" src="https://img.shields.io/github/v/release/bbingz/sodadns?color=2563EB"></a>
  <a href="https://github.com/bbingz/sodadns/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/bbingz/sodadns/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="License: GPL-3.0-or-later" src="https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg">
  <img alt="Go: 1.27 stdlib-only" src="https://img.shields.io/badge/Go-1.27%20(stdlib--only)-00ADD8.svg">
  <img alt="OxiDNS: v1.7.1" src="https://img.shields.io/badge/OxiDNS-v1.7.1-orange.svg">
  <img alt="Unbound: 1.26.2" src="https://img.shields.io/badge/Unbound-1.26.2-2E8B57.svg">
  <img alt="Platforms: linux/amd64, linux/arm64" src="https://img.shields.io/badge/platform-linux%2Famd64%20%7C%20linux%2Farm64-lightgrey.svg">
</p>

> 本文档为简体中文配套说明，权威与最新内容请以英文主文档 [`README.md`](README.md) 为准。

**SodaDNS** 是一款经过生产高并发验证、面向容器部署的**本地根递归 DNS** 与 **中国分流解析器**，由两套高性能 DNS 引擎（[OxiDNS](https://github.com/svenshi/oxidns) `v1.7.1` Rust 热路径缓存/策略分流/DoH/DoT/SOCKS5 与 [Unbound](https://github.com/NLnetLabs/unbound) `1.26.2` 多核本地根递归/可选 DNSSEC）配合零外部依赖的 Go 控制器（`sodadns`）构建而成。

SodaDNS 是原版 `kkkgo/PaoPaoDNS`（最后代码提交于 `2024-08-28`）的 Go/Rust 现代化继任者。它保留“国内域名本地根递归 + 境外域名加密防污染解析”的核心工作流，将原本堆叠的 5 个进程（`mosdns`、2 个 `unbound`、2 个 `dnscrypt-proxy`、`redis`）精简为 **2 个 DNS 进程**，根除负缓存查询放大，并引入确定性校验护栏、只读预检、原子晋升与 LKG 自愈闭环。

---

## 核心特性

- **双进程极简架构**：Rust 热路径（`oxidns`）+ 本地根递归（`unbound`），由纯标准库 Go 控制器（`sodadns`）统一托管；多架构 Alpine 3.22 镜像（`linux/amd64`、`linux/arm64`）约 70 MB，附带 SBOM 与 provenance 证明。
- **高吞吐与低长尾延迟**：容器压测 `96.1k QPS`（`p50 0.208 ms`，零错误）；高并发现网（前置 AdGuardHome）开启 `SERVE_EXPIRED_CLIENT_TIMEOUT=0` 与 `memswap_limit` 后，过期重复 `A` 查询 `p50` 从 `59.45 ms` 降至 `1.03 ms`（降幅 `58×`），`lazy_refresh` 成功率 `100.00%`，`VmSwap=0 kB`。
- **隐私优先的分流顺序**：本地域（`*.lan`、`*.local`、`home.arpa`、`invalid`、`internal`、完整 RFC1918/CGNAT `100.64.0.0/10`/环回/链路本地/ULA 反向区，以及从 `unbound_custom.conf` 自动提取的内网与纯拦截区）、本地 `NXDOMAIN` 与 `NODATA` 均严格留在本地，永不泄露至境外上游；`geoip_cn` 严格仅匹配 `["cn"]`（不含 `"private"`），防止私网 IP 污染。
- **确定性校验护栏、只读预检与 LKG 自愈**：永不覆盖 `/data/custom/*`。`sodadns render --validate` 对 `DATA_DIR` 与 `RUN_DIR` 均严格只读（可直接用于 `/data:ro` 升级前预检）；自定义规则热重载（`WATCH_CUSTOM=yes` 或 `SIGHUP`）与 Go 托管规则更新（`UPDATE` 叠加主机错峰 `UPDATE_JITTER` 或 `SIGUSR1`）均先在临时目录经 `unbound-checkconf`、`oxidns check`、`.sha256sum` + `oxidns export-dat` 与独立环回 `oxidns start` 干跑校验再持 `apiMu` 原子晋升，失败回滚 `.prev`，损坏重启自动回退 `/data/.sodadns-lkg/custom/`。
- **默认最小权限与 HA 就绪**：以非 root 用户 `sodadns`（`10001:10001`）运行，仅授予 `NET_BIND_SERVICE`（`cap_drop: [ALL]`）；默认内网 `ALLOW_CLIENTS`；支持多地址 `LISTEN_ADDR`；非环回 `API_LISTEN` 强制 Basic Auth；启动 `t=0` 即写入零空转写盘的 `${RUN_DIR}/status.json`（`sodadns status --json`）并内置 `sodadns test --json`。
- **资源自适应 sizing**：自动读取宿主机/容器 `RLIMIT_NOFILE` 与 Linux cgroup v1/v2 CPU/内存配额，统一计算 Unbound 线程、slab、TCP 并发、`stream-wait-size` 与 OxiDNS 缓存容量。

---

## 实测性能与现网浸泡数据

<p align="center">
  <img alt="SodaDNS 实测吞吐基准与现网浸泡表现" src="docs/assets/performance-benchmarks.zh-CN.png" width="100%">
</p>

### 高并发现网浸泡观测（Linux amd64，前置 AdGuardHome）

使用 [`deploy/docker-compose.campus.yaml`](deploy/docker-compose.campus.yaml) 预设（`network_mode: host`、环回 `API_ENABLE=yes` + Basic Auth、`SOCKS5`、`mem_limit: 8g` + `memswap_limit: 8g`、`MAX_TTL=600`、`LAZY_CACHE_TTL=300`、`SERVE_EXPIRED_TTL=86400`、`SERVE_EXPIRED_CLIENT_TIMEOUT=0`）连续 2 小时实网流量观测：

| 指标 | 实测结果 | 说明 |
| --- | --- | --- |
| 2h 实时查询量 | SodaDNS `424,793` / 前端 `1,857,471` | 错包率 `0.015%`（63 条上游黑洞域超时），`0` 条 `ERROR` 日志 |
| `cache_main` 与 `lazy_refresh` | 命中 `80.17%`（5,828 条）/ 刷新 `100.00%` | 后台刷新 `271,362 / 271,362` 全部成功（`failed=0`） |
| `forward_unbound` / `forward_overseas` | `99.97%`（均 `13.29 ms`）/ `99.96%`（均 `139.8 ms`） | 本地根递归 + 经 `SOCKS5` 加密 DoH |
| 过期重复 `A` 查询延迟（`p50`） | `1.03 ms`（`p95 25.07 ms`，`max 49.16 ms`） | 较旧默认 `1200 ms` 下的 `59.45 ms` 降低 `58×`（累计 >1,000 万查询） |
| 资源占用与防 Swap | CPU `3.65%` · RSS `388.8 MiB` · Swap `0 kB` | `VmSwap=0 kB` / `swap.current=0`（`runc < 1.6.0` + `systemd` 详见下方防 Swap 说明） |
| 实网 `SIGUSR1` 经 `SOCKS5` 热更新 | `9s` 完成，OxiDNS PID 全程不变 | `geoip.dat` SHA-256 命中跳过；`geosite.dat` 校验留 `.prev` 热重载清缓存 |
| `v0.2.2` 只读预检与 `t=0` 状态 | `test --json` `7/7` PASS · `/data/rules` 零改动 | `--read-only --tmpfs /tmp -v ...:/data:ro render --validate` 与启动 `custom_files` |

### 容器压测基准（Linux ARM64，32 并发 UDP，217 万请求 0 错误）

| 场景 | 中位 QPS | 中位 p50 | 中位 p99 | 错误数 |
| --- | --- | --- | --- | --- |
| 热缓存（`A`） | `96,131.1` | `0.208 ms` | `2.486 ms` | `0` |
| 拦截 `AAAA`（`NODATA` + `SOA`） | `95,082.8` | — | — | `0` |
| 拦截 `HTTPS`（`NODATA` + `SOA`） | `84,269.3` | — | — | `0` |
| 负缓存（`NXDOMAIN`） | `83,156.5` | — | — | `0` |

---

## SodaDNS 与原版 PaoPaoDNS 对比

<p align="center">
  <img alt="架构演进对比：Legacy PaoPaoDNS vs SodaDNS" src="docs/assets/vs-paopaodns.zh-CN.png" width="100%">
</p>

| 维度 | 原版 `kkkgo/PaoPaoDNS` (`2024-08-28`) | SodaDNS `v0.2.2` (`github.com/bbingz/sodadns`) |
| --- | --- | --- |
| 运行进程 | 5+ 进程（`mosdns`、2×`unbound`、2×`dnscrypt-proxy`、可选 `redis`） | **2 个 DNS 进程**（`OxiDNS` Rust + `Unbound` C），由零依赖 Go 控制器托管（精简 60%） |
| 负缓存路径 | 跳过已缓存 `NXDOMAIN`/`NODATA`，放大至 **3× 上游请求** | `short_circuit` + `cache_negative` + 合成 RFC 2308 `SOA` -> **0× 放大**（`83.2k–95.1k QPS`） |
| 过期缓存长尾 | 无原生 `SERVE_EXPIRED_CLIENT_TIMEOUT=0` 与 `lazy_refresh` 协同 | 原生 `SERVE_EXPIRED_CLIENT_TIMEOUT=0` + `lazy_refresh` -> 过期重复 `p50` **`1.03 ms`**（降 `58×`） |
| 隐私与分流 | 非 `A`/`AAAA` 与负应答可能外泄 | 完整内网/CGNAT/ULA 反向区与 `unbound_custom.conf` 自动提取优先；`NXDOMAIN`/`NODATA` 绝不外泄；`geoip_cn` 严格仅 `["cn"]` |
| 容错回退 | 转发超时中断序列 | Unbound 路径统一由 `fallback` 包裹，卡死/不可达平滑兜底 |
| 安全默认 | `root` + host 开放解析 + 无认证 API | 非 root `10001:10001`、`cap_drop: ALL` + `NET_BIND_SERVICE`、内网 ACL、非环回 API 强制 Basic Auth、日志脱敏 |
| 并发与防 Swap | 硬编码 `ulimit` 易静默失败；无 cgroup v2 防 Swap | 按真实 `RLIMIT_NOFILE` 与 cgroup v1/v2 精准计算；高并发预设提供 `memswap_limit: 8g` + 可选 `sodadns.slice`（`VmSwap=0 kB`） |
| 热重载与 LKG 自愈 | 升级可能覆盖 `/data/*`；改规则直接杀进程；损坏 `.dat` 崩溃循环 | 严格只读 `/data:ro` 预检；`/data/custom/*` 永不覆写；环回干跑校验 + `.dat.prev` + `UPDATE_JITTER` + LKG 重启兜底 |
| 进程托管与可观测 | `tail -f /dev/null` 掩盖死进程；无结构化状态 CLI | 离线就绪门禁、兄弟进程联动清理、启动 `t=0` `status.json`（`sodadns status --json`）与 `sodadns test --json` |

---

## 架构与分流顺序

<p align="center">
  <img alt="SodaDNS 双引擎分流数据面" src="docs/assets/architecture-split-horizon.zh-CN.png" width="100%">
</p>

### 分流匹配优先级（`CNAUTO=yes`）

1. **健康检查豁免与客户端 ACL**：仅放行环回/监听地址的 `localhost. A` 健康检查；其余不在 `ALLOW_CLIENTS` 内的源 IP 直接返回 `REFUSED`。
2. **静态与专项规则**：`hosts.txt`（`USE_HOSTS=yes`）、`force_ttl_rules.txt`（静态 IP / CNAME 重定向 / 单域指定上游转发）。
3. **查询类型过滤**：`BLOCK_HTTPS=yes` 时拦截 `SVCB`(64)/`HTTPS`(65)，`IPV6=no` 时拦截 `AAAA`（返回带 RFC 2308 `SOA` 的空 `NOERROR`）。
4. **热路径缓存（`cache_main`）**：直接命中正/负缓存（启用 `CUSTOM_FORWARD` / `AUTO_FORWARD` 时按分支隔离缓存，避免 FakeIP 污染主缓存）。
5. **本地域短路（`local_domains`）**：内置 `.lan`/`.local`/`home.arpa`/`invalid`/`internal`/`localhost` 及 RFC1918、CGNAT（`100.64.0.0/10`）、环回（`127.0.0.0/8`）、链路本地（`169.254.0.0/16`、`fe80::/10`）、ULA（`fc00::/7`）反向区，以及从 `unbound_custom.conf` 自动提取的 `forward-zone`/`stub-zone`/`auth-zone`、纯拦截 `local-zone`（`deny`/`refuse`/`inform_deny`/`always_*`）与私网 `local-data` 区域 -> 仅走本地 Unbound。
6. **域名策略**：`force_forward.txt` -> `force_cn.txt` -> `force_nocn.txt` -> `geosite:cn` -> `geosite:geolocation-!cn`。
7. **非 `A`/`AAAA` 查询**（`TXT`、`MX`、`SRV`、`PTR` 等）：走 `fallback_non_a_aaaa`（Unbound 主路径，仅超时或非 DNSSEC `SERVFAIL` 时切备用）。
8. **未分类 `A`/`AAAA` 查询**：走 `fallback_unclassified`，保留本地 `NXDOMAIN`、本地 `NOERROR` NODATA 与命中 `geoip:cn` 的国内 IP；丢弃非 CN IP（含私网 IP 污染）并转交境外加密上游（或 `AUTO_FORWARD=yes` 时的 `CUSTOM_FORWARD`）。

### 确定性校验护栏与零中断热重载闭环

所有 `/data/custom/*` 编辑与 GeoIP/GeoSite 规则镜像更新均先进入独立临时目录校验，通过后再在 `apiMu` 锁内原子晋升；非法编辑会被直接拦截并保持现网零中断，重启遇损坏配置时自动回退持久化 LKG 快照：

<p align="center">
  <img alt="SodaDNS 确定性校验护栏与零中断自愈闭环" src="docs/assets/guardrail-hot-reload.zh-CN.png" width="100%">
</p>

---

## 快速开始

### 方式一：Docker Compose（家用路由器 / Homelab）

```sh
docker compose -f deploy/docker-compose.yaml up -d
docker exec sodadns sodadns test
```

### 方式二：Docker Compose（高并发 / 校园网 / AdGuardHome 上游预设）

使用 [`deploy/docker-compose.campus.yaml`](deploy/docker-compose.campus.yaml)（预设 `nofile=65536`、`mem_limit: 8g`、`memswap_limit: 8g`、`stop_grace_period: 20s`、`CNFALL=no`、`MIN_TTL=30`、`MAX_TTL=600`、`NEG_CACHE_TTL=300`、`LAZY_CACHE_TTL=300`、`SERVE_EXPIRED_TTL=86400`、`SERVE_EXPIRED_CLIENT_TIMEOUT=0`，并开启环回 Prometheus `/api/metrics`）：

```sh
LISTEN_ADDR=192.168.1.2 API_USER=admin API_PASS=change-me \
  docker compose -f deploy/docker-compose.campus.yaml up -d
```

### 方式三：快速 `docker run`

```sh
docker run -d --name sodadns \
  --restart unless-stopped \
  --network host \
  --stop-timeout 20 \
  --cap-drop ALL \
  --cap-add NET_BIND_SERVICE \
  --ulimit nofile=65536:65536 \
  -v sodadns_data:/data \
  -e TZ=Asia/Shanghai \
  ghcr.io/bbingz/sodadns:latest
```

### 从源码构建镜像

```sh
docker build -f docker/Dockerfile -t sodadns:local .
```

> **关于 `network_mode: host` 的安全提示**：两套 Compose 均使用 host 网络以获得最低 UDP 延迟。默认 `ALLOW_CLIENTS` 仅放行环回、RFC1918 私网、CGNAT（`100.64.0.0/10`）、IPv6 ULA（`fc00::/7`）和链路本地地址（`fe80::/10`），其余源 IP 一律返回 `REFUSED`。**切勿**在具有公网 IP 的宿主机上设置 `ALLOW_CLIENTS=any`；若内网有其他合法网段，请显式追加到 `ALLOW_CLIENTS` 或通过 `LISTEN_ADDR` 仅绑定内网网卡。

---

## 目录结构与自定义规则

| 目录 | 归属 | 重启或升级镜像时的行为 |
| --- | --- | --- |
| `/data/custom/` | 用户 | 仅首次缺失时从模板初始化，永不修改或删除。`WATCH_CUSTOM=yes` 时自动监测变更、先校验再热生效，并在 `/data/.sodadns-lkg/custom/` 保留可用快照用于故障重启兜底。 |
| `/data/rules/` | 托管 | 存放 `root.hints`、`geoip.dat`、`geosite.dat`（`DNSSEC=yes` 时含 `root.key`）；镜像内带更新版本时自动刷新，并由 Go 控制器按 `UPDATE` 周期或 `SIGUSR1` 按需校验（`.sha256sum` + `oxidns export-dat`）后原子更新、重载并刷新缓存，启动时支持单文件损坏自愈。 |
| `/data/cache/` | 托管 | 仅在 `CACHE_PERSIST=yes` 时保存 `oxidns_cache.bin`。 |
| `/run/sodadns/` | 临时 | 每次启动重新生成 `unbound.conf`、`oxidns.yaml` 及 `/run/sodadns/custom/*` 暂存副本。 |

使用宿主机目录挂载（`./data:/data`）时，请先授权给 UID/GID `10001`：

```sh
mkdir -p ./data && chown -R 10001:10001 ./data
```

### `/data/custom/` 规则示例

- **`force_cn.txt` / `force_nocn.txt` / `force_forward.txt`**：
  ```text
  example.cn               # 默认 domain: 前缀（匹配主域及子域）
  full:time.apple.com      # 精确匹配
  keyword:corp-internal    # 关键词匹配
  regexp:^edge-[0-9]+\.    # 正则匹配
  ```
- **`hosts.txt`**（需开启 `USE_HOSTS=yes`）：
  ```text
  192.168.1.1 router.lan
  192.168.1.10 nas.lan storage.lan
  ```
- **`force_ttl_rules.txt`**（按行顺序生效，可配合 `RULES_TTL` 固定 TTL）：
  ```text
  # 指定域名转发到特定上游（绕过 SOCKS5 与 IPV6 改写）
  corp.example@198.51.100.53:53,203.0.113.53:53
  ipv6.corp.example@[2001:db8::53]:53

  # 静态 IP 覆盖（@@ 通配/子域，@@@ 精确匹配）
  app.example@@192.0.2.10
  exact.example@@@192.0.2.20

  # CNAME 重定向
  alias.example@@target.example
  ```
- **`unbound_custom.conf`**（经 Unbound `include-toplevel:` 引入，每个块需自带节头；其中的 `forward-zone`/`stub-zone`/`auth-zone`、纯拦截 `local-zone`（`deny`/`refuse`/`inform_deny`/`always_*`）及私网 `local-data` 区域会自动提取进 OxiDNS `local_domains`，避免外泄；使用公网 IP 的 `static`/`redirect`/`inform_redirect` 区域默认不自动提取，如需将公网域名覆盖强制留在本地 Unbound，请将其域名显式加入 `force_cn.txt`）：
  ```conf
  server:
    private-domain: "corp.internal"
    local-data: "printer.corp.internal. A 192.168.1.50"

  forward-zone:
    name: "corp.example"
    forward-addr: 192.168.1.53
  ```

---

## 常用环境变量速查

布尔值均支持 `yes`/`no`、`true`/`false`、`1`/`0`、`on`/`off`。完整说明请参考 [`README.md`](README.md#environment-variable-reference)。

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `DNSPORT`<br>`LISTEN_ADDR` | `53`<br>空 | 监听端口与可选绑定 IP（支持逗号分隔多地址，如 `127.0.0.1,192.168.1.2` 或 `192.168.1.2,fd00::2`，禁止与 `0.0.0.0`/`::` 混用；宿主机跑 `systemd-resolved` 时建议显式指定本地与内网 IP；`sodadns test`/`bench` 默认探测首个地址）。 |
| `UNBOUND_PORT` | `5301` | 内部 Unbound 环回端口（须不同于 `DNSPORT`）。 |
| `ALLOW_CLIENTS` | 环回 + 私网段 | 允许查询的客户端 IP/CIDR 列表（默认放行环回、RFC1918、CGNAT、ULA、链路本地；其余 `REFUSED`；填 `any` 关闭 ACL）。 |
| `CNAUTO`<br>`CNFALL` | `yes`<br>`no` | 开启中国分流；`CNFALL=yes` 时国内递归超时回退 `CN_FALLBACK_UPSTREAMS`（`223.5.5.5`、`119.29.29.29`）。 |
| `IPV6`<br>`UNBOUND_IPV6` | `no`<br>`no` | 客户端 `AAAA` 策略（`no`、`yes`、`cn_only`、`cn_prefer_v4`、`prefer_v4`）与 Unbound 出站 IPv6 解耦开关。 |
| `BLOCK_HTTPS` | `yes` | 拦截 `SVCB`(64)/`HTTPS`(65) 并附带 RFC 2308 `SOA`（当 `NEG_CACHE_TTL > 0`）。 |
| `SOCKS5` | 空 | 境外 DoH/DoT 与规则更新可选 SOCKS5 代理（支持 `host:port`、`user:pass@host:port`、`socks5://...`、`@host:port`）。 |
| `OVERSEAS_UPSTREAMS` | Cloudflare / Google / AdGuard 固定 IP DoH | 境外上游列表（`addr[@dial_ip]`，`@IP` 用于固定拨号 IP；配置 `SOCKS5` 时须显式指定 TCP/TLS/DoH 协议头）。 |
| `CUSTOM_FORWARD`<br>`AUTO_FORWARD`<br>`CUSTOM_FORWARD_TTL` | 空<br>`no`<br>`0` | 第三转发分支（旁路由 / FakeIP / 企业 DNS），使用独立非惰性、不持久化缓存。 |
| `RULES_TTL`<br>`USE_HOSTS`<br>`WATCH_CUSTOM` | `0`<br>`no`<br>`yes` | `force_ttl_rules.txt` 固定 TTL、启用 `hosts.txt`、自动校验并热重载 `/data/custom/*`（向 `sodadns` 发送 `SIGHUP` 如 `docker kill -s HUP sodadns` 可随时立即触发校验重载，即使 `WATCH_CUSTOM=no`）。 |
| `DNSSEC`<br>`UPDATE` | `no`<br>`weekly` | Unbound DNSSEC 校验开关（仅校验 Unbound 路径，与 `CNAUTO=yes` + `CNFALL=yes` 同时开启时会发出告警提示冷校验可能与 `CN_FALLBACK_UPSTREAMS` 竞态，严格 DNSSEC 场景建议设 `CNFALL=no`）；Go 控制器托管的 GeoIP/GeoSite 校验更新周期（`no`/`daily`/`weekly`/`monthly`，按 `TZ` 04:15 叠加主机确定性抖动执行，拒绝 `https` -> `http` 降级重定向，校验 `.sha256sum` 与 `oxidns export-dat`，晋升前备份 `.dat.prev` 并在重载/重启失败时自动回滚，在 `UPDATE != no` 时失败后按 `+15m`/`+60m` 有界重试；发送 `SIGUSR1` 可随时按需触发，即使 `UPDATE=no`）。 |
| `UPDATE_JITTER`<br>`RULES_REQUIRE_CHECKSUM` | `30m`<br>`no` | 基于主机名的确定性计划更新错峰偏移上限（`0`~`6h`，设 `0` 关闭），避免 HA 多节点同时拉取重载；设为 `yes` 时要求必须存在有效 `.sha256sum` 校验文件（连同 `HTTP 404`/`410` 一并失败封闭）。 |
| `GEOIP_URL`<br>`GEOSITE_URL` | `v2ray-rules-dat` 官方地址 | 可选 `http://` 或 `https://` 规则镜像源地址（经 `SOCKS5` 代理下载，同源 `.sha256sum` 非 `404`/`410` 异常、超限、格式错误或哈希不匹配一律失败封闭，报错与日志自动脱敏路径/查询/凭据令牌）。 |
| `CACHE_SIZE`<br>`LAZY_CACHE_TTL`<br>`CACHE_PERSIST` | `0`（自动）<br>`86400`<br>`no` | OxiDNS 缓存条目数、惰性刷新窗口（前置 AdGuardHome 建议调低至 `300`）、缓存持久化。 |
| `MIN_TTL`<br>`MAX_TTL`<br>`NEG_CACHE_TTL` | `30`<br>`3600`<br>`300` | 标准路径正缓存 TTL 下限/上限（高并发预设为 `600`）与负缓存上限。 |
| `QUERY_TIMEOUT`<br>`SERVE_EXPIRED_TTL`<br>`SERVE_EXPIRED_REPLY_TTL`<br>`SERVE_EXPIRED_CLIENT_TIMEOUT` | `3s`<br>`259200`<br>`30`<br>`auto` | 上游超时与 Unbound 过期缓存参数；`SERVE_EXPIRED_CLIENT_TIMEOUT` 支持 `auto`（默认 `max(200, fallbackThreshold-300)`，即 `1200ms`）或 `0..60000` ms（设 `0` 立即返回过期记录并异步刷新；高并发预设默认 `SERVE_EXPIRED_TTL=86400` + `0ms`；若在 `SERVE_EXPIRED_TTL=0` 时设置或 `>=` OxiDNS 回落阈值将输出启动告警）。 |
| `API_ENABLE`<br>`API_LISTEN`<br>`API_WEBUI`<br>`API_USER` / `API_PASS` | `no`<br>`127.0.0.1:9199`<br>`no`<br>空 | OxiDNS HTTP API（`/api/health`、`/api/readyz`、`/api/metrics`、`/api/reload` 及热重载控制端点）与可选 WebUI；非环回监听强制要求认证。 |
| `LOG_LEVEL` | `warn` | `off`、`trace`、`debug`、`info`、`warn`、`error`。 |

---

## 与 AdGuardHome 联动及迁移提示

- **高可用（HA）、滚动升级与防 Swap 建议**：多节点部署在 Keepalived / 负载均衡后端时，建议在 `network_mode: host` 下开启环回 `API_ENABLE=yes`（`127.0.0.1:9199`）并配置 `API_USER`/`API_PASS`，实现零停机规则与自定义配置热重载；保持 `UPDATE_JITTER`（默认 `30m`）使各主机自动错峰更新；Keepalived/LB 探活请按每个监听 IP 探测真实可缓存域名的数据面解析（如 `sodadns test --quick --target <node-ip>:53 --cn-domain www.baidu.com` 或内网业务域名；`localhost.` 仅覆盖容器存活短路径），将 `sodadns status --json`（启动 `t=0` 即写入初始 `custom_files`，含 `last_rule_success_at` 与 `consecutive_rule_failures`）用于运维监控告警，避免因规则镜像短暂故障或自定义文件告警误将正常解析节点摘除流量。滚动升级重建容器时 `SIGTERM` 停止 OxiDNS 可能让单节点瞬间少量在途 UDP 查询超时，HA 升级前请先摘流，并可用 `docker run --rm --read-only --tmpfs /tmp -v sodadns_data:/data:ro ... sodadns:<tag> render --validate` 做严格只读预检。
- **共享 Linux cgroup v2 宿主机防 Swap（含 `runc < 1.6.0` + `systemd` 踩坑说明）**：
  - cgroup v2 会忽略 `mem_swappiness`，仅配 `mem_limit` 仍允许换出，建议保持 `memswap_limit` 与 `mem_limit` 相等（如 [`deploy/docker-compose.campus.yaml`](deploy/docker-compose.campus.yaml) 的 `8g`；权衡：超限时触发 OOM-kill 并由 `restart: unless-stopped` 拉起，而非落盘换页）。
  - **已知上游问题（[`opencontainers/cgroups#74`](https://github.com/opencontainers/cgroups/issues/74)）**：在 Docker 使用 `systemd` cgroup 驱动 + cgroup v2 且 `runc < 1.6.0`（含 `1.5.x`、`1.4.x`、`1.3.x`）的宿主机上，容器启动时 `memory.swap.max` 虽为 `0`，但不会导出 `MemorySwapMax=0` 到 `docker-<CID>.scope`；Ubuntu/Debian 上常规 `apt` / `unattended-upgrades` 或其他服务触发一次 `systemctl daemon-reload` 就会把 `memory.swap.max` 静默重置为 `max`（而 `docker inspect` 仍显示 `MemorySwap == Memory`）。
  - **推荐处置顺序**：
    1. **首选**：将宿主机 `runc` 升级至 `>= 1.6.0`（合入 [`opencontainers/cgroups#78`](https://github.com/opencontainers/cgroups/pull/78)，Docker CE 随 `containerd.io` 发布；通过 `docker info` 或 `runc --version` 核对，升级后 `systemctl show docker-<CID>.scope -p MemorySwapMax` 应为 `0`）。
    2. **`runc < 1.6.0` 持久规避方案**：安装仓库自带的 [`deploy/systemd/sodadns.slice`](deploy/systemd/sodadns.slice)（在父 slice 层级设置 `MemorySwapMax=0`，不设 `MemoryMax`），取消 [`deploy/docker-compose.campus.yaml`](deploy/docker-compose.campus.yaml) 中 `cgroup_parent: sodadns.slice` 注释并重建容器（注意：`cgroup_parent` 仅在创建容器时生效，若未先安装 slice 单元或在 `cgroupfs` 驱动下会静默不生效，必须按下方命令在宿主机核验；切勿改用绑死单次 CID 的 `systemctl set-property --runtime docker-<CID>.scope`）：
       ```sh
       sudo install -m 0644 deploy/systemd/sodadns.slice /etc/systemd/system/
       sudo systemctl daemon-reload
       docker compose -f deploy/docker-compose.campus.yaml up -d --force-recreate
       ```
  - **宿主机核验命令**（注意：采用父 slice 规避后，容器命名空间内看到的 `/sys/fs/cgroup/memory.swap.max` 仍为 `max`，这属于正常现象，请核验父 slice 与实际 `VmSwap`）：
    ```sh
    docker info --format '{{.CgroupDriver}} {{.CgroupVersion}}'               # 输出 "systemd 2" 且 runc < 1.6.0 时受影响
    systemctl show sodadns.slice -p MemorySwapMax                             # 期望 MemorySwapMax=0
    cat /sys/fs/cgroup/sodadns.slice/memory.swap.max                          # 期望 0
    sudo systemctl daemon-reload                                              # 实测触发 reload 后复查上述两项仍为 0
    grep VmSwap /proc/$(docker inspect -f '{{.State.Pid}}' sodadns)/status    # 期望 0 kB
    ```
- **搭配 AdGuardHome**：建议直接使用 [`deploy/docker-compose.campus.yaml`](deploy/docker-compose.campus.yaml)（`MIN_TTL=30`、`MAX_TTL=600`、`NEG_CACHE_TTL=300`、`LAZY_CACHE_TTL=300`、`SERVE_EXPIRED_TTL=86400`、`SERVE_EXPIRED_CLIENT_TIMEOUT=0`），避免双层缓存长时间钉死旧 CDN IP 并消除过期重复查询长尾延迟；同时借助合成 RFC 2308 `SOA` 让 AGH 直接缓存被拦截的 `AAAA`/`HTTPS`。
- **从原版 PaoPaoDNS 迁移**：
  - `force_cn_list.txt` / `force_recurse_list.txt` -> `/data/custom/force_cn.txt`
  - `force_nocn_list.txt` / `force_dnscrypt_list.txt` -> `/data/custom/force_nocn.txt`
  - `force_forward_list.txt` -> `/data/custom/force_forward.txt`
  - `force_ttl_rules.txt` -> `/data/custom/force_ttl_rules.txt`
  - `hosts.txt` -> `/data/custom/hosts.txt`（设 `USE_HOSTS=yes`）
  - 自定义 Unbound 配置 -> `/data/custom/unbound_custom.conf`
  - 启动时若检测到旧环境变量或 `/data` 根目录遗留文件，`sodadns` 会在 `stderr` 输出迁移提示。

---

## 常见排错与运行注意事项

- **Ubuntu/Debian 53 端口被 `systemd-resolved` 占用**：通过 `LISTEN_ADDR` 仅绑定指定本地/内网 IP（支持逗号分隔多地址，如 `127.0.0.1,192.168.1.2` 或 `192.168.1.2,fd00::2`，不可与 `0.0.0.0`/`::` 混用，推荐），或在 `/etc/systemd/resolved.conf.d/` 设置 `DNSStubListener=no` 后重启 `systemd-resolved`。
- **非 root 绑定 53 端口**：切勿给容器加 `security_opt: [no-new-privileges:true]`，否则 Linux 会屏蔽 `/usr/local/bin/oxidns` 上的 `cap_net_bind_service=+ep` 文件能力。
- **优雅停机**：保持 `stop_grace_period: 20s`（或 `docker run --stop-timeout 20`），确保 `oxidns` 与 `unbound` 依次完成优雅退出与缓存落盘。

---

## CLI 与本地验证

- `sodadns render [--validate]`：将配置渲染到空 `RUN_DIR`；加 `--validate` 在独立系统临时目录对 `DATA_DIR` 与 `RUN_DIR` 均执行严格只读全量校验（含临时环回 `oxidns start` 干跑），绝不写入 `/data` 或 `RUN_DIR`，可直接用于 `/data:ro` 升级前预检。
- `sodadns run [--skip-validate]`：完整启动、校验/自愈、LKG 持久化、原子写入 `${RUN_DIR}/status.json`、响应 `SIGHUP`（立即重载自定义规则，含 `WATCH_CUSTOM=no`）与 `SIGUSR1`（规则更新），并托管双进程。
- `sodadns status [--json] [--run-dir <dir>]`：读取 `${RUN_DIR}/status.json`（默认 `RUN_DIR` 环境变量或 `/run/sodadns`）并检查主控 PID 存活，输出文本或 JSON（含规则新鲜度 `last_rule_success_at` 与 `consecutive_rule_failures`，规则镜像瞬态故障不影响服务态 `healthy`）；处于 LKG 回退、自定义规则校验被拒/重试中、本地域同步挂起或主控已退出等降级状态时返回退出码 `1`。
- `sodadns test [--quick] [--json] [--overseas-domain ...] [--dnssec-bad-domain ...]`：执行自检，自动继承 `LISTEN_ADDR`、`DNSPORT`、`UNBOUND_PORT`、`CNAUTO`、`IPV6`、`BLOCK_HTTPS` 与 `DNSSEC`（`CNAUTO=no` 时默认跳过 `overseas_resolution`，显式传入 `--overseas-domain` 可覆盖；开启 `DNSSEC=yes` 时同时校验端到端 `dnssec_validation`（`--target`）与直连 `unbound_dnssec`（当 `--unbound` 非空且与 `--target` 不同时）；`--json` 输出含 `passed`/`passed_count`/`total_count`/`checks` 的 JSON 报告；容器 `HEALTHCHECK` 使用离线 `--quick --cn-domain localhost.`）。
- `sodadns bench --workload warm|nxdomain|nodata|mixed`：内置多并发 UDP 压测工具。
- 本地质量门禁：`./scripts/ci-check.sh`（无需 Docker）与 `./scripts/live-e2e.sh`（24 阶段真实二进制端到端测试，含严格只读 `/data:ro` 校验、`SERVE_EXPIRED_CLIENT_TIMEOUT=0`、启动 `t=0` `custom_files`、离线 `DNSSEC=yes` 失败封闭 + `test --json`、`CACHE_PERSIST=yes` 持久化恢复、认证 `SOCKS5` + TCP 上游、`API_USER`/`API_PASS` 认证热重载，以及启动窗口 `SIGHUP`、`API_ENABLE=no` `SIGUSR1` `.dat.prev` 备份重启与 `RULES_REQUIRE_CHECKSUM=yes` 失败封闭；GitHub Actions 另跑 `--read-only` + `/data:ro` 容器烟测）。

---

## 参与贡献、安全与开源协议

- 贡献指南：[`CONTRIBUTING.md`](CONTRIBUTING.md)
- 安全策略与漏洞上报：[`SECURITY.md`](SECURITY.md)
- 变更日志：[`CHANGELOG.md`](CHANGELOG.md)
- 第三方组件声明：[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)
- 开源协议：[`GPL-3.0-or-later`](LICENSE)（与内置的 [OxiDNS](https://github.com/svenshi/oxidns) 保持兼容）。
