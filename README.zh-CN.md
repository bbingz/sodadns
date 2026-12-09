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
- **高吞吐与低长尾延迟**：容器压测 `96.1k QPS`（`p50 0.208 ms`，零错误）；16.5h 跨夜高并发现网实测（前置 AdGuardHome，累计 1,544 万前端 / 625 万 SodaDNS 查询）开启 `SERVE_EXPIRED_CLIENT_TIMEOUT=0` 后，跨夜唤醒 `p50` 仅 `0.69 ms`（2,674/2,674 全部 `<= 45 ms`），晚高峰过期重复 `A` `p50` 从 `59.45 ms` 降至 `1.05 ms`（降幅 `56×`），`lazy_refresh` 成功率 `99.9998%`，峰值 RSS 锁死 `476.4 MiB` 零泄漏，外网探针 0 失败。
- **隐私优先的分流顺序**：本地域（`*.lan`、`*.local`、`home.arpa`、`invalid`、`internal`、完整 RFC1918/CGNAT `100.64.0.0/10`/环回/链路本地/ULA 反向区，以及从 `unbound_custom.conf` 自动提取的权威 `local-zone` 与精确 `local-data` 覆盖）、可选 `PTR_LOCAL_ONLY=yes` 公网反向查询本地收敛，以及本地返回的 `NXDOMAIN`/`NODATA` 均严格留在本地（未分类域名的慢冷递归超时对冲除外）；`geoip_cn` 严格仅匹配 `["cn"]`（不含 `"private"`），防止私网 IP 污染。
- **原生无锁 SOCKS5 主动熔断高可用（`SOCKS5_FALLBACK`）**：无需额外部署宿主机代理负载均衡器，支持跨节点交叉主备 SOCKS5（含 `@`/`:`/`/`/`,` 密码全链路脱敏）。配合 `API_ENABLE=yes` 时，Go 监控器每 `5s` 做轻量 RFC 1928/1929 握手探活（零外网流量）并通过 OxiDNS 原生无锁 `MatcherRuntimeControl`（单次 `AtomicU8` 写入、零 `/api/reload`、零清缓存、零 Go 数据面代理）直切备代理，现网隔离实测主代理失联 `2s` 自动熔断、海外冷查降至 **`70.3 ms`**（较阈值对冲提速 **`22.4×`**），支持 `/api/reload` 与原地 `/api/restart` 自动对齐、`3` 次健康（`15s`）防抖回切，并与规则更新器及 `status.json`（`socks5_active`）共享状态。
- **确定性校验护栏、只读预检与 LKG 自愈**：永不覆盖 `/data/custom/*`。`sodadns render --validate` 对 `DATA_DIR` 与 `RUN_DIR` 均严格只读（可直接用于 `/data:ro` 升级前预检）；自定义规则热重载（`WATCH_CUSTOM=yes` 或 `SIGHUP`）与 Go 托管规则更新（`UPDATE` 叠加主机错峰 `UPDATE_JITTER` 或 `SIGUSR1`）均先在临时目录经 `unbound-checkconf`、`oxidns check`、`.sha256sum` + `oxidns export-dat` 与独立环回 `oxidns start` 干跑校验再持 `apiMu` 原子晋升，失败回滚 `.prev`，损坏重启自动回退 `/data/.sodadns-lkg/custom/`。
- **默认最小权限与 HA 就绪**：以非 root 用户 `sodadns`（`10001:10001`）运行，仅授予 `NET_BIND_SERVICE`（`cap_drop: [ALL]`）；默认内网 `ALLOW_CLIENTS`；支持多地址 `LISTEN_ADDR`；非环回 `API_LISTEN` 强制 Basic Auth；启动 `t=0` 即写入零空转写盘的 `${RUN_DIR}/status.json`（`sodadns status --json`，含实时 `swap_current_bytes` 与 `socks5_active`）并内置 `sodadns test --json`。
- **资源自适应 sizing**：自动读取宿主机/容器 `RLIMIT_NOFILE` 与 Linux cgroup v1/v2 CPU/内存配额，统一计算 Unbound 线程、slab、TCP 并发、`stream-wait-size` 与 OxiDNS 缓存容量。

---

## 实测性能与现网浸泡数据

<p align="center">
  <img alt="SodaDNS 实测吞吐基准与现网浸泡表现" src="docs/assets/performance-benchmarks.zh-CN.png" width="100%">
</p>

### 16.5h 跨夜高并发现网实测（Linux amd64，前置 AdGuardHome）

使用 `v0.2.2` 与 [`deploy/docker-compose.campus.yaml`](deploy/docker-compose.campus.yaml) 预设（`network_mode: host`、环回 `API_ENABLE=yes` + Basic Auth、`SOCKS5`、`mem_limit: 8g` + `memswap_limit: 8g`、`MAX_TTL=600`、`LAZY_CACHE_TTL=300`、`SERVE_EXPIRED_TTL=86400`、`SERVE_EXPIRED_CLIENT_TIMEOUT=0`）连续 16.5 小时跨夜实测（含晚高峰满载与次日跨夜唤醒）：

| 指标 | 实测结果 | 说明 |
| --- | --- | --- |
| 16.5h 实时查询量 | SodaDNS `6,253,242` / 前端约 `1,544 万` | 错包率 `0.0166%`（`1,036`），`0` 条 `ERROR` 日志，`0` 回落，外网探针全程 `0` 失败 |
| `cache_main` 与 `lazy_refresh` | 命中 `81.78%` / 刷新 `99.9998%` | 后台刷新 `3,039,214 / 3,039,221` 成功（连续 `10h` 零新增失败） |
| `forward_unbound` / `forward_overseas` | `99.95%`（均 `12.14 ms`）/ `99.85%`（均 `155.24 ms`） | 本地根递归 + 经 `SOCKS5` 加密 DoH（上游 H2 帧复位仅 `0.19%`） |
| 晚高峰过期重复 `A`（`>=10s`, n=2,231） | `p50 1.05 ms` · `p95 25.51 ms` · `max 49.02 ms` | 较旧默认 `1200 ms` 下的 `59.45 ms` 降低 `56×`；晚高峰 100% `< 50 ms` |
| 跨夜唤醒（`>=3h`, n=2,674） | `p50 0.69 ms` · `p95 3.30 ms` · `max 44.96 ms` | `2,674 / 2,674` 全部 `<= 45 ms`（`A` n=584：`p50 0.83 ms`，`p95 14.45 ms`） |
| 资源占用与零空转写盘 | CPU `4.80%`（晚峰 `9.24%`）· RSS `286.5 MiB` | `mem_peak` 锁死 `476.4 MiB`（连续 `10h` 零增长）；`status.json` 16.5h 冻结零写盘 |
| `SIGUSR1` 热更新与只读预检 | 经 `SOCKS5` `9s` 完成（PID 不变）· `7/7` PASS | `--read-only --tmpfs /tmp -v ...:/data:ro render --validate` 零改动 `/data/rules` |

### `v0.2.5` 双节点交叉高可用与无锁 SOCKS5 主动熔断现网实测（Linux amd64）

双活生产节点滚动升级 `v0.2.5`（交叉 `SOCKS5` + `SOCKS5_FALLBACK`、环回 `API_ENABLE=yes`、`PTR_LOCAL_ONLY=yes`、`runc 1.5.x` + `cgroup_parent: sodadns.slice`）及零中断隔离容灾实测结果：

| 验收项 | 实测结果 | 说明 |
| --- | --- | --- |
| 双机滚动升级与稳态零溢出 | 切换 `0` 丢拍 · `0` 备代理溢出 · `0` 公网 `PTR` 溢出 | `forward_overseas_backup=0`、`fallback_non_a_aaaa secondary=0`；`5s` 探活下 `status.json` mtime 纳秒级零变动 |
| 防 Swap 与实时观测 | `swap_current_bytes: 0` · `memory.swap.max=0` | 两台宿主机（`runc 1.5.2` / `1.5.3`）现场执行 `systemctl daemon-reload` 后 `sodadns.slice` 持续生效 |
| 隔离主代理失联熔断（`ECONNREFUSED`） | `2s` 自动熔断 · `cloudflare.com` **`70.3 ms`** | 较 `v0.2.4` 阈值对冲（`1572 ms`）降低 **`22.4×`**；`openai.com` `180 ms`、`github.com` `240 ms`，`forward_overseas=0` 零无效尝试 |
| `POST /api/restart` 原地重启自愈 | `<= 8s` 自动重放 `always_true` · **`188 ms`** | 原地 `execve` 重启后监控器自动恢复备代理直连（`forward_overseas=0`） |
| 熔断态 `SIGUSR1` 更新与对抗脱敏 | 直接跳过死主代理 · `0` 凭据明文泄露 | 含 `/`、`@`、`:`、`,` 的对抗密码在日志与 `status.json` 中均零泄露 |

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

| 维度 | 原版 `kkkgo/PaoPaoDNS` (`2024-08-28`) | SodaDNS (`github.com/bbingz/sodadns`) |
| --- | --- | --- |
| 运行进程 | 5+ 进程（`mosdns`、2×`unbound`、2×`dnscrypt-proxy`、可选 `redis`） | **2 个 DNS 进程**（`OxiDNS` Rust + `Unbound` C），由零依赖 Go 控制器托管（精简 60%） |
| 负缓存路径 | 跳过已缓存 `NXDOMAIN`/`NODATA`，放大至 **3× 上游请求** | `short_circuit` + `cache_negative` + 合成 RFC 2308 `SOA` -> **0× 放大**（`83.2k–95.1k QPS`） |
| 过期缓存长尾 | 无原生 `SERVE_EXPIRED_CLIENT_TIMEOUT=0` 与 `lazy_refresh` 协同 | 原生 `SERVE_EXPIRED_CLIENT_TIMEOUT=0` + `lazy_refresh` -> 唤醒 `p50` **`0.69 ms`** / 晚峰重复 **`1.05 ms`**（降 `56×–86×`） |
| 隐私与分流 | 非 `A`/`AAAA` 与负应答可能外泄 | 完整内网/CGNAT/ULA 反向区与 `unbound_custom.conf` 自动提取优先；可选 `PTR_LOCAL_ONLY=yes`；`NXDOMAIN`/`NODATA` 绝不外泄；`geoip_cn` 严格仅 `["cn"]` |
| 容错回退 | 转发超时中断序列 | Unbound 路径统一由 `fallback` 包裹（`DNSSEC=yes` 下 `fallback_cn` 不与慢校验竞态），卡死/不可达平滑兜底 |
| 境外代理高可用 | 仅支持单一 `SOCKS5`，代理故障即全量境外解析与更新失效 | 原生跨节点 `SOCKS5` + `SOCKS5_FALLBACK` 与 OxiDNS 无锁 `MatcherRuntimeControl` 主动熔断（`2s` 自动切换、`70.3 ms` 备代理冷查、零重载清缓存、`/api/restart` 自愈、`15s` 回切防抖，并与规则更新器共享状态） |
| 安全默认 | `root` + host 开放解析 + 无认证 API | 非 root `10001:10001`、`cap_drop: ALL` + `NET_BIND_SERVICE`、内网 ACL、非环回 API 强制 Basic Auth、日志脱敏 |
| 并发与防 Swap | 硬编码 `ulimit` 易静默失败；无 cgroup v2 防 Swap | 按真实 `RLIMIT_NOFILE` 与 cgroup v1/v2 精准计算；高并发预设提供 `memswap_limit: 8g` + 可选 `sodadns.slice`（在 `runc >= 1.6.0` 或父 slice 下 `VmSwap=0 kB`） |
| 热重载与 LKG 自愈 | 升级可能覆盖 `/data/*`；改规则直接杀进程；损坏 `.dat` 崩溃循环 | 严格只读 `/data:ro` 预检；`/data/custom/*` 永不覆写；环回干跑校验 + `.dat.prev` + `UPDATE_JITTER` + LKG 重启兜底 |
| 进程托管与可观测 | `tail -f /dev/null` 掩盖死进程；无结构化状态 CLI | 离线就绪门禁、兄弟进程联动清理、零写盘 `status.json` + 实时 `swap_current_bytes` 与 `socks5_active`（`sodadns status --json`）及 `sodadns test --json` |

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
5. **本地域短路（`local_domains`）**：内置 `.lan`/`.local`/`home.arpa`/`invalid`/`internal`/`localhost` 及 RFC1918、CGNAT（`100.64.0.0/10`）、环回（`127.0.0.0/8`）、链路本地（`169.254.0.0/16`、`fe80::/10`）、ULA（`fc00::/7`）反向区，以及从 `unbound_custom.conf` 自动提取的 `forward-zone`/`stub-zone`/`auth-zone`、权威/拦截型 `local-zone`（`static`/`redirect`/`inform_redirect`/`deny`/`refuse`/`inform_deny`/`always_*`）与全量 `local-data` 覆盖 -> 仅走本地 Unbound。
6. **域名策略**：`force_forward.txt` -> `force_cn.txt` -> `force_nocn.txt` -> `geosite:cn` -> `geosite:geolocation-!cn`。
7. **公网 `PTR` 本地收敛（可选，`PTR_LOCAL_ONLY=yes`）**：未命中前置规则的 `PTR` 查询直接走 `resolve_local`（仅本地 Unbound），避免公网跛脚反查溢出境外 DoH/`SOCKS5`（高并发预设已开启；显式写入 `force_forward.txt`/`force_nocn.txt` 仍优先）。
8. **非 `A`/`AAAA` 查询**（`TXT`、`MX`、`SRV`，及 `PTR_LOCAL_ONLY=no` 时的 `PTR` 等）：走 `fallback_non_a_aaaa`（Unbound 主路径，仅超时或非 DNSSEC `SERVFAIL` 时切备用）。
9. **未分类 `A`/`AAAA` 查询**：走 `fallback_unclassified`，保留本地 `NXDOMAIN`、本地 `NOERROR` NODATA 与命中 `geoip:cn` 的国内 IP；丢弃非 CN IP（含私网 IP 污染）并转交境外加密上游（或 `AUTO_FORWARD=yes` 时的 `CUSTOM_FORWARD`）。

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

使用 [`deploy/docker-compose.campus.yaml`](deploy/docker-compose.campus.yaml)（预设 `nofile=65536`、`mem_limit: 8g`、`memswap_limit: 8g`、`stop_grace_period: 20s`、`CNFALL=no`、`PTR_LOCAL_ONLY=yes`、`RULES_REQUIRE_CHECKSUM=yes`、`MIN_TTL=30`、`MAX_TTL=600`、`NEG_CACHE_TTL=300`、`LAZY_CACHE_TTL=300`、`SERVE_EXPIRED_TTL=86400`、`SERVE_EXPIRED_CLIENT_TIMEOUT=0`，强制要求配置 `API_USER`/`API_PASS` 保护环回控制面与 Prometheus `/api/metrics`，并支持可选 `SOCKS5` + `SOCKS5_FALLBACK` 主动熔断代理）：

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
- **`unbound_custom.conf`**（经 Unbound `include-toplevel:` 引入，每个块需自带节头；其中的 `forward-zone`/`stub-zone`/`auth-zone`、权威/拦截型 `local-zone`（`static`/`redirect`/`inform_redirect`/`deny`/`refuse`/`inform_deny`/`always_*`）与精确 `local-data` 覆盖都会自动提取进 OxiDNS `local_domains`，避免内网、公网 IP 静态覆盖或本地拦截区外泄或被 `!geoip:cn` 丢弃；Unbound `local-data` 不展开 `*` 通配符，如需本地域通配解析请使用 `local-zone: "<domain>." redirect`；根域 `"."` 及被后续 `transparent`/`typetransparent`/`inform` 覆写的区域不会误提取）：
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
| `BLOCK_HTTPS`<br>`PTR_LOCAL_ONLY` | `yes`<br>`no` | 拦截 `SVCB`(64)/`HTTPS`(65) 并附带 RFC 2308 `SOA`（当 `NEG_CACHE_TTL > 0`）；`PTR_LOCAL_ONLY=yes` 时未命中前置策略的公网 `PTR` 仅走本地 Unbound，不溢出境外 DoH/`SOCKS5`（高并发预设已开启）。 |
| `SOCKS5`<br>`SOCKS5_FALLBACK` | 空<br>空 | 境外 DoH/DoT 与规则更新可选主/备 SOCKS5 代理（支持 `host:port`、`user:pass@host:port`、`socks5://...`、`@host:port` 与含 `@`/`:`/`,` 密码并全链路脱敏；`SOCKS5_FALLBACK` 需配合 `SOCKS5`，主备重复时告警忽略；建议填 IP 字面量避免控制器 DNS 循环依赖）。开启 `API_ENABLE=yes`（高并发预设默认）时启用无锁主动熔断：Go 监控器每 `5s` 对主代理做轻量 RFC 1928/1929 握手探测（超时 `2s`、首败 `1s` 复核，最坏检出窗口拒连 `~6–7s` / 黑洞 `~12s`；连续 `3` 次健康即 `15s` 防抖回切），通过 OxiDNS 原生无锁 `MatcherRuntimeControl`（`POST /api/plugins/socks5_use_backup/mode`，单次 `AtomicU8` 写入、零 `/api/reload`、零清缓存）直切 `forward_overseas_backup`，故障期境外冷查零阈值惩罚，且在 `/api/reload` 或 `/api/restart` 后自动对齐（该匹配器由监控器托管并覆盖手工修改），并在 `status.json` 输出 `socks5_active` / `socks5_last_change_at`（不拉低 `healthy`）；`API_ENABLE=no` 时输出告警并退化为 `fallback_overseas` 阈值对冲（默认 `1500ms`）。规则更新共享熔断状态并支持单次内双代理互备回退。 |
| `OVERSEAS_UPSTREAMS` | Cloudflare / Google / AdGuard 固定 IP DoH | 境外上游列表（`addr[@dial_ip]`，`@IP` 用于固定拨号 IP；配置 `SOCKS5` 时须显式指定 TCP/TLS/DoH 协议头）。 |
| `CUSTOM_FORWARD`<br>`AUTO_FORWARD`<br>`CUSTOM_FORWARD_TTL` | 空<br>`no`<br>`0` | 第三转发分支（旁路由 / FakeIP / 企业 DNS），使用独立非惰性、不持久化缓存。 |
| `RULES_TTL`<br>`USE_HOSTS`<br>`WATCH_CUSTOM` | `0`<br>`no`<br>`yes` | `force_ttl_rules.txt` 固定 TTL、启用 `hosts.txt`、自动校验并热重载 `/data/custom/*`（向 `sodadns` 发送 `SIGHUP` 如 `docker kill -s HUP sodadns` 可随时立即触发校验重载，即使 `WATCH_CUSTOM=no`）。 |
| `DNSSEC`<br>`UPDATE` | `no`<br>`weekly` | Unbound DNSSEC 校验开关（仅校验 Unbound 路径，与 `CNAUTO=yes` + `CNFALL=yes` 同时开启时 `fallback_cn` 会将阈值提高至 `QUERY_TIMEOUT + 500ms` 以避免慢校验竞态未验证上游，并输出告警提示严格 DNSSEC 场景建议设 `CNFALL=no`）；Go 控制器托管的 GeoIP/GeoSite 校验更新周期（`no`/`daily`/`weekly`/`monthly`，按 `TZ` 04:15 叠加主机确定性抖动执行，拒绝 `https` -> `http` 降级重定向，校验 `.sha256sum` 与 `oxidns export-dat`，晋升前备份 `.dat.prev` 并在重载/重启失败时自动回滚，在 `UPDATE != no` 时失败后按 `+15m`/`+60m` 有界重试；发送 `SIGUSR1` 可随时按需触发，即使 `UPDATE=no`）。 |
| `UPDATE_JITTER`<br>`RULES_REQUIRE_CHECKSUM` | `30m`<br>`no` | 基于主机名的确定性计划更新错峰偏移上限（`0`~`6h`，设 `0` 关闭），避免 HA 多节点同时拉取重载；设为 `yes` 时要求必须存在有效 `.sha256sum` 校验文件（连同 `HTTP 404`/`410` 一并失败封闭）。 |
| `GEOIP_URL`<br>`GEOSITE_URL` | `v2ray-rules-dat` 官方地址 | 可选 `http://` 或 `https://` 规则镜像源地址（经 `SOCKS5` 代理下载，同源 `.sha256sum` 非 `404`/`410` 异常、超限、格式错误或哈希不匹配一律失败封闭，报错与日志自动脱敏路径/查询/凭据令牌）。 |
| `CACHE_SIZE`<br>`LAZY_CACHE_TTL`<br>`CACHE_PERSIST` | `0`（自动）<br>`86400`<br>`no` | OxiDNS 缓存条目数、惰性刷新窗口（前置 AdGuardHome 建议调低至 `300`）、缓存持久化。 |
| `MIN_TTL`<br>`MAX_TTL`<br>`NEG_CACHE_TTL` | `30`<br>`3600`<br>`300` | 标准路径正缓存 TTL 下限/上限（高并发预设为 `600`）与负缓存上限。 |
| `QUERY_TIMEOUT`<br>`SERVE_EXPIRED_TTL`<br>`SERVE_EXPIRED_REPLY_TTL`<br>`SERVE_EXPIRED_CLIENT_TIMEOUT` | `3s`<br>`259200`<br>`30`<br>`auto` | 上游超时与 Unbound 过期缓存参数；`SERVE_EXPIRED_CLIENT_TIMEOUT` 支持 `auto`（默认 `max(200, fallbackThreshold-300)`，即 `1200ms`）或 `0..60000` ms（设 `0` 立即返回过期记录并异步刷新；高并发预设默认 `SERVE_EXPIRED_TTL=86400` + `0ms`；若在 `SERVE_EXPIRED_TTL=0` 时设置或 `>=` OxiDNS 回落阈值将输出启动告警）。 |
| `API_ENABLE`<br>`API_LISTEN`<br>`API_WEBUI`<br>`API_USER` / `API_PASS` | `no`<br>`127.0.0.1:9199`<br>`no`<br>空 | OxiDNS HTTP API（`/api/health`、`/api/readyz`、`/api/metrics`、`/api/reload` 及热重载控制端点）与可选 WebUI；非环回监听强制要求认证。 |
| `LOG_LEVEL` | `warn` | `off`、`trace`、`debug`、`info`、`warn`、`error`。 |

---

## 与 AdGuardHome 联动及迁移提示

- **高可用（HA）、交叉 SOCKS5 主备、滚动升级与防 Swap 建议**：多节点部署在 Keepalived / 负载均衡后端时，建议在 `network_mode: host` 下开启环回 `API_ENABLE=yes`（`127.0.0.1:9199`）并配置 `API_USER`/`API_PASS`，实现零停机规则与自定义配置热重载；保持 `UPDATE_JITTER`（默认 `30m`）使各主机自动错峰更新；若两台节点各自有对端可达的常驻 SOCKS5 代理，可直接交叉配置 `SOCKS5` + `SOCKS5_FALLBACK`（建议使用 IP 字面量避免控制器 DNS 循环依赖）并配合环回 `API_ENABLE=yes` 启用原生无锁主动熔断：检出窗口内（拒连 `~1–7s` / 黑洞 `~5–12s`）由 `fallback_overseas` 零丢包兜底，熔断后经 `POST /api/plugins/socks5_use_backup/mode` 无重载零清缓存直连备代理（境外冷查零阈值惩罚、规则更新跳过 15s 黑洞握手等待），主代理连续 `3` 次健康（`15s`）后自动平滑回切，并在 `/api/reload` 或 `/api/restart` 后自动保持状态，同时在 `status.json` 暴露 `socks5_active`（不拉低 `healthy`；`API_ENABLE=no` 时告警并退化为阈值对冲）；Keepalived/LB 探活请按每个监听 IP 探测真实可缓存域名的数据面解析（如 `sodadns test --quick --target <node-ip>:53 --cn-domain www.baidu.com` 或内网业务域名；`localhost.` 仅覆盖容器存活短路径），将 `sodadns status --json`（启动 `t=0` 即写入初始 `custom_files`，含 `last_rule_success_at` 与 `consecutive_rule_failures`）用于运维监控告警，避免因规则镜像短暂故障或自定义文件告警误将正常解析节点摘除流量。滚动升级重建容器时 `SIGTERM` 停止 OxiDNS 可能让单节点瞬间少量在途 UDP 查询超时，HA 升级前请先摘流，并可用 `docker run --rm --read-only --tmpfs /tmp -v sodadns_data:/data:ro ... sodadns:<tag> render --validate` 做严格只读预检。
- **共享 Linux cgroup v2 宿主机防 Swap（含 `runc < 1.6.0` + `systemd` 踩坑说明）**：
  - cgroup v2 会忽略 `mem_swappiness`，仅配 `mem_limit` 仍允许换出，建议保持 `memswap_limit` 与 `mem_limit` 相等（如 [`deploy/docker-compose.campus.yaml`](deploy/docker-compose.campus.yaml) 的 `8g`；权衡：超限时触发 OOM-kill 并由 `restart: unless-stopped` 拉起，而非落盘换页）。
  - **已知上游问题（[`opencontainers/cgroups#74`](https://github.com/opencontainers/cgroups/issues/74)）**：在 Docker 使用 `systemd` cgroup 驱动 + cgroup v2 且 `runc < 1.6.0`（含 `1.5.x`、`1.4.x`、`1.3.x`）的宿主机上，容器启动时 `memory.swap.max` 虽为 `0`，但不会导出 `MemorySwapMax=0` 到 `docker-<CID>.scope`；Ubuntu/Debian 上常规 `apt` / `unattended-upgrades` 或其他服务触发一次 `systemctl daemon-reload` 就会把 `memory.swap.max` 静默重置为 `max`（而 `docker inspect` 仍显示 `MemorySwap == Memory`；在未规避的 `runc 1.5.2` 16.5h 跨夜实测中，宿主机一次 reload 后同机压力确曾触发 `kswapd` 换出约 `60 MiB`）。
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
- `sodadns status [--json] [--run-dir <dir>]`：读取 `${RUN_DIR}/status.json`（默认 `RUN_DIR` 环境变量或 `/run/sodadns`）并检查主控 PID 存活，在 Linux cgroup v2 宿主机上按需实时采样只读观测字段 `swap_current_bytes`（不回写 `status.json`、不耦合 `healthy`），输出文本或 JSON（含规则新鲜度 `last_rule_success_at` 与 `consecutive_rule_failures`，规则镜像瞬态故障不影响服务态 `healthy`）；处于 LKG 回退、自定义规则校验被拒/重试中、本地域同步挂起或主控已退出等降级状态时返回退出码 `1`。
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
