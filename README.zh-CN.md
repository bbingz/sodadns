# SodaDNS

<p align="center">
  <a href="README.md">English</a> | <strong>简体中文</strong>
</p>

<p align="center">
  <img alt="License: GPL-3.0-or-later" src="https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg">
  <img alt="Go: 1.27 stdlib-only" src="https://img.shields.io/badge/Go-1.27%20(stdlib--only)-00ADD8.svg">
  <img alt="OxiDNS: v1.7.1" src="https://img.shields.io/badge/OxiDNS-v1.7.1-orange.svg">
  <img alt="Unbound: 1.26.2" src="https://img.shields.io/badge/Unbound-1.26.2-2E8B57.svg">
  <img alt="Platforms: linux/amd64, linux/arm64" src="https://img.shields.io/badge/platform-linux%2Famd64%20%7C%20linux%2Farm64-lightgrey.svg">
</p>

> 本文档为简体中文配套说明，权威与最新内容请以英文主文档 [`README.md`](README.md) 为准。

**SodaDNS** 是一款面向容器部署的**本地根递归 DNS** 与 **中国分流解析器**，由两套高性能 DNS 引擎——[OxiDNS](https://github.com/svenshi/oxidns) `v1.7.1`（Rust 热路径缓存、策略分流、DoH/DoT、SOCKS5）与 [Unbound](https://github.com/NLnetLabs/unbound) `1.26.2`（多核本地根递归、可选 DNSSEC 校验）——配合零外部依赖的 Go 控制器（`sodadns`）构建而成。

SodaDNS 是原版 `kkkgo/PaoPaoDNS`（最后代码提交于 `2024-08-28`）的 Go/Rust 现代化继任者。它保留“国内域名本地根递归 + 境外域名加密防污染解析”的核心工作流，同时将原本堆叠的 5 个进程（`mosdns`、2 个 `unbound`、2 个 `dnscrypt-proxy`、`redis`）精简为 **2 个 DNS 进程**，根除负缓存查询放大、FD/线程计算错误与升级覆盖用户配置等问题。

---

## 核心特性

- **双进程极简架构**：Rust 热路径（`oxidns`）+ 本地根递归（`unbound`），由纯标准库 Go 控制器（`sodadns`）统一托管；多架构 Alpine 3.22 镜像（`linux/amd64`、`linux/arm64`）约 70 MB。
- **高吞吐与零负缓存放大**：亚毫秒级正/负缓存（`NXDOMAIN` / `NODATA`）、惰性后台刷新（`LAZY_CACHE_TTL`），并为拦截的 `AAAA`/`HTTPS`/`SVCB` 应答附带合成 RFC 2308 `SOA`，让前端解析器（如 AdGuardHome）也能直接缓存拦截结果。
- **隐私优先的分流顺序**：本地域（`*.lan`、`*.local`、`home.arpa`、`invalid`、`internal`、RFC1918/CGNAT/环回/链路本地/ULA 反向区，以及从 `unbound_custom.conf` 自动提取的内网与纯拦截区）、本地 `NXDOMAIN` 与 `NODATA` 均严格留在本地，永不泄露至境外上游；`geoip_cn` 严格仅匹配 `["cn"]`（不含 `"private"`），防止私网 IP 污染。
- **默认最小权限安全**：以非 root 用户 `sodadns`（`10001:10001`）运行，仅授予 `NET_BIND_SERVICE`（`cap_drop: [ALL]`）；`ALLOW_CLIENTS` 默认仅放行环回与内网段（其余返回 `REFUSED`）；非环回 `API_LISTEN` 强制要求 Basic Auth；校验报错自动脱敏 SOCKS5 密码与上游 URL 路径令牌。
- **安全热重载、运行态可观测与 LKG 兜底自愈**：永不覆盖 `/data/custom/*`。开启 `WATCH_CUSTOM=yes`（或在 `WATCH_CUSTOM=no` 时发送 `SIGHUP` 手动触发）后，所有编辑先在临时目录经 `unbound-checkconf`、`oxidns check` 与独立环回 `oxidns start` 干跑校验再原子生效；运行态状态原子落盘到 `${RUN_DIR}/status.json`（可通过 `sodadns status [--json]` 巡检与告警），校验通过的快照持久化到 `/data/.sodadns-lkg/custom/`，即便磁盘留有错误配置重启也能回退 LKG 正常拉起。
- **资源自适应 sizing**：自动读取宿主机/容器 `RLIMIT_NOFILE` 与 Linux cgroup v1/v2 CPU/内存配额，统一计算 Unbound 线程、slab、TCP 并发、`stream-wait-size` 与 OxiDNS 缓存容量。

---

## 架构与分流顺序

```text
客户端 (UDP/TCP :53)
  -> OxiDNS v1.7.1（客户端 ACL、hosts、force_ttl_rules、正/负缓存与惰性刷新、
                    本地域短路、强制/GeoSite 分流、fallback、SOCKS5 DoH/DoT、热重载、/api/metrics）
       |-> 本地 / 国内 / 未分类主路径
       |     -> Unbound 1.26.2 (tcp+pipeline://127.0.0.1:5301，多核本地根递归，可选 DNSSEC)
       |-> 自定义转发分支（可选）
       |     -> 旁路由 / FakeIP / 企业内网 DNS (CUSTOM_FORWARD + force_forward.txt / AUTO_FORWARD)
       `-> 境外 / 非 CN GeoIP / 超时兜底
             -> 固定 IP 拨号的加密 DoH/DoT 上游（直连或经 SOCKS5）
```

### 分流匹配优先级（`CNAUTO=yes`）

1. **健康检查豁免与客户端 ACL**：仅放行环回/监听地址的 `localhost. A` 健康检查；其余不在 `ALLOW_CLIENTS` 内的源 IP 直接返回 `REFUSED`。
2. **静态与专项规则**：`hosts.txt`（`USE_HOSTS=yes`）、`force_ttl_rules.txt`（静态 IP / CNAME 重定向 / 单域指定上游转发）。
3. **查询类型过滤**：`BLOCK_HTTPS=yes` 时拦截 `SVCB`(64)/`HTTPS`(65)，`IPV6=no` 时拦截 `AAAA`（返回带 RFC 2308 `SOA` 的空 `NOERROR`）。
4. **热路径缓存（`cache_main`）**：直接命中正/负缓存（启用 `CUSTOM_FORWARD` / `AUTO_FORWARD` 时按分支隔离缓存，避免 FakeIP 污染主缓存）。
5. **本地域短路（`local_domains`）**：内置 `.lan`/`.local`/`home.arpa`/`invalid`/`internal`/`localhost` 及 RFC1918、CGNAT（`100.64.0.0/10`）、环回（`127.0.0.0/8`）、链路本地（`169.254.0.0/16`、`fe80::/10`）、ULA（`fc00::/7`）反向区，以及从 `unbound_custom.conf` 自动提取的 `forward-zone`/`stub-zone`/`auth-zone`、纯拦截 `local-zone`（`deny`/`refuse`/`inform_deny`/`always_*`）与私网 `local-data` 区域 -> 仅走本地 Unbound。
6. **域名策略**：`force_forward.txt` -> `force_cn.txt` -> `force_nocn.txt` -> `geosite:cn` -> `geosite:geolocation-!cn`。
7. **非 `A`/`AAAA` 查询**（`TXT`、`MX`、`SRV`、`PTR` 等）：走 `fallback_non_a_aaaa`（Unbound 主路径，仅超时或非 DNSSEC `SERVFAIL` 时切备用）。
8. **未分类 `A`/`AAAA` 查询**：走 `fallback_unclassified`——保留本地 `NXDOMAIN`、本地 `NOERROR` NODATA 与命中 `geoip:cn` 的国内 IP；丢弃非 CN IP（含私网 IP 污染）并转交境外加密上游（或 `AUTO_FORWARD=yes` 时的 `CUSTOM_FORWARD`）。

---

## 相比原版 PaoPaoDNS 的改进

| 维度 | 原版 `kkkgo/PaoPaoDNS` (`2024-08-28`) | SodaDNS (`github.com/bbingz/sodadns`) |
| --- | --- | --- |
| 运行进程 | 5 个进程（`mosdns`、2×`unbound`、2×`dnscrypt-proxy`、`redis`） | 2 个 DNS 进程（`oxidns` + `unbound`），由 `sodadns` 托管 |
| 负缓存 | 跳过已缓存的 `NXDOMAIN`/`NODATA`，放大为多次上游请求 | OxiDNS `short_circuit` + `cache_negative` 亚毫秒命中，零放大 |
| 隐私与分流 | 非 A/AAAA 与负应答可能外泄 | `local_domains` / `force_*` / `geosite_*` 优先于类型分流；内网与负应答绝不外泄 |
| 容错回退 | 转发超时中断序列 | Unbound 路径统一由 `fallback` 包裹，卡死/不可达平滑兜底 |
| 安全默认 | root + host 网络开放解析 + 无认证 API | 非 root `10001:10001`、`cap_drop: ALL` + `NET_BIND_SERVICE`、内网 ACL、非环回 API 强制 Basic Auth |
| 并发与 FD  Sizing | 硬编码 `ulimit` 易静默失败；线程并发双重除法 | 按真实 `RLIMIT_NOFILE` 与 cgroup v1/v2 配额一次精准计算 |
| 持久化与热重载 | 升级可能覆盖 `/data/*`；改规则直接杀进程；损坏 `.dat` 崩溃循环 | `/data/custom` 永不覆写；干跑校验后晋升 + LKG 重启兜底；损坏 `.dat` 单文件自愈 |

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
| `DNSPORT` / `LISTEN_ADDR` | `53` / 空 | 监听端口与可选绑定 IP（支持逗号分隔多地址，如 `127.0.0.1,192.168.1.2` 或 `192.168.1.2,fd00::2`，禁止与 `0.0.0.0`/`::` 混用；宿主机跑 `systemd-resolved` 时建议显式指定本地与内网 IP；`sodadns test`/`bench` 默认探测首个地址）。 |
| `UNBOUND_PORT` | `5301` | 内部 Unbound 环回端口（须不同于 `DNSPORT`）。 |
| `ALLOW_CLIENTS` | 环回 + RFC1918 + CGNAT + ULA + 链路本地 | 允许查询的客户端 IP/CIDR 列表（其余 `REFUSED`）；填 `any` 关闭 ACL。 |
| `CNAUTO` / `CNFALL` | `yes` / `no` | 开启中国分流；`CNFALL=yes` 时国内递归超时回退 `CN_FALLBACK_UPSTREAMS`（`223.5.5.5,119.29.29.29`）。 |
| `IPV6` / `UNBOUND_IPV6` | `no` / `no` | 客户端 `AAAA` 策略（`no`、`yes`、`cn_only`、`cn_prefer_v4`、`prefer_v4`）与 Unbound 出站 IPv6 解耦开关。 |
| `BLOCK_HTTPS` | `yes` | 拦截 `SVCB`(64)/`HTTPS`(65) 并附带 RFC 2308 `SOA`（当 `NEG_CACHE_TTL > 0`）。 |
| `SOCKS5` | 空 | 境外 DoH/DoT 与规则更新可选 SOCKS5 代理（支持 `host:port`、`user:pass@host:port`、`socks5://...`、`@host:port`）。 |
| `OVERSEAS_UPSTREAMS` | Cloudflare / Google / AdGuard 固定 IP DoH | 境外上游列表（`addr[@dial_ip]`，`@IP` 用于固定拨号 IP；配置 `SOCKS5` 时须显式指定 TCP/TLS/DoH 协议头）。 |
| `CUSTOM_FORWARD` / `AUTO_FORWARD` / `CUSTOM_FORWARD_TTL` | 空 / `no` / `0` | 第三转发分支（旁路由 / FakeIP / 企业 DNS），使用独立非惰性、不持久化缓存。 |
| `RULES_TTL` / `USE_HOSTS` / `WATCH_CUSTOM` | `0` / `no` / `yes` | `force_ttl_rules.txt` 固定 TTL、启用 `hosts.txt`、自动校验并热重载 `/data/custom/*`（向 `sodadns` 发送 `SIGHUP` 如 `docker kill -s HUP sodadns` 可随时立即触发校验重载，即使 `WATCH_CUSTOM=no`）。 |
| `DNSSEC` / `UPDATE` | `no` / `weekly` | Unbound DNSSEC 校验开关（仅校验 Unbound 路径，与 `CNAUTO=yes` + `CNFALL=yes` 同时开启时会发出告警提示冷校验可能与 `CN_FALLBACK_UPSTREAMS` 竞态，严格 DNSSEC 场景建议设 `CNFALL=no`）；Go 控制器托管的 GeoIP/GeoSite 校验更新周期（`no`/`daily`/`weekly`/`monthly`，按 `TZ` 04:15 叠加主机确定性抖动执行，拒绝 `https` -> `http` 降级重定向，校验 `.sha256sum` 与 `oxidns export-dat`，晋升前备份 `.dat.prev` 并在重载/重启失败时自动回滚，在 `UPDATE != no` 时失败后按 `+15m`/`+60m` 有界重试；发送 `SIGUSR1` 可随时按需触发，即使 `UPDATE=no`）。 |
| `UPDATE_JITTER` / `RULES_REQUIRE_CHECKSUM` | `30m` / `no` | 基于主机名的确定性计划更新错峰偏移上限（`0`~`6h`，设 `0` 关闭），避免 HA 多节点同时拉取重载；设为 `yes` 时要求必须存在有效 `.sha256sum` 校验文件（连同 `HTTP 404`/`410` 一并失败封闭）。 |
| `GEOIP_URL` / `GEOSITE_URL` | Loyalsoldier `v2ray-rules-dat` 官方地址 | 可选 `http://` 或 `https://` 规则镜像源地址（经 `SOCKS5` 代理下载，同源 `.sha256sum` 非 `404`/`410` 异常、超限、格式错误或哈希不匹配一律失败封闭，报错与日志自动脱敏路径/查询/凭据令牌）。 |
| `CACHE_SIZE` / `LAZY_CACHE_TTL` / `CACHE_PERSIST` | `0`（自动）/ `86400` / `no` | OxiDNS 缓存条目数、惰性刷新窗口（前置 AdGuardHome 建议调低至 `300`）、缓存持久化。 |
| `MIN_TTL` / `MAX_TTL` / `NEG_CACHE_TTL` | `30` / `3600` / `300` | 标准路径正缓存 TTL 下限/上限（高并发预设为 `600`）与负缓存上限。 |
| `QUERY_TIMEOUT` / `SERVE_EXPIRED_TTL` / `SERVE_EXPIRED_REPLY_TTL` / `SERVE_EXPIRED_CLIENT_TIMEOUT` | `3s` / `259200` / `30` / `auto` | 上游超时与 Unbound 过期缓存参数；`SERVE_EXPIRED_CLIENT_TIMEOUT` 支持 `auto`（默认 `max(200, fallbackThreshold-300)`，即 `1200ms`）或 `0..60000` ms（设 `0` 立即返回过期记录并异步刷新；高并发预设默认 `SERVE_EXPIRED_TTL=86400` + `0ms`；若在 `SERVE_EXPIRED_TTL=0` 时设置或 `>=` OxiDNS 回落阈值将输出启动告警）。 |
| `API_ENABLE` / `API_LISTEN` / `API_WEBUI` / `API_USER` / `API_PASS` | `no` / `127.0.0.1:9199` / `no` / 空 | OxiDNS HTTP API（`/api/health`、`/api/readyz`、`/api/metrics`、`/api/reload` 及热重载控制端点）与可选 WebUI；非环回监听强制要求认证。 |
| `LOG_LEVEL` | `warn` | `off`、`trace`、`debug`、`info`、`warn`、`error`。 |

---

## 与 AdGuardHome 联动及迁移提示

- **高可用（HA）、滚动升级与防 Swap 建议**：多节点部署在 Keepalived / 负载均衡后端时，建议在 `network_mode: host` 下开启环回 `API_ENABLE=yes`（`127.0.0.1:9199`）并配置 `API_USER`/`API_PASS`，实现零停机规则与自定义配置热重载；保持 `UPDATE_JITTER`（默认 `30m`）使各主机自动错峰更新；Keepalived/LB 探活请按每个监听 IP 探测真实可缓存域名的数据面解析（如 `sodadns test --quick --target <node-ip>:53 --cn-domain www.baidu.com` 或内网业务域名；`localhost.` 仅覆盖容器存活短路径），将 `sodadns status --json`（启动 `t=0` 即写入初始 `custom_files`，含 `last_rule_success_at` 与 `consecutive_rule_failures`）用于运维监控告警，避免因规则镜像短暂故障或自定义文件告警误将正常解析节点摘除流量。滚动升级重建容器时 `SIGTERM` 停止 OxiDNS 可能让单节点瞬间少量在途 UDP 查询超时，HA 升级前请先摘流，并可用 `docker run --rm -v sodadns_data:/data:ro ... sodadns:<tag> render --validate` 做严格只读预检；共享 Linux cgroup v2 宿主机建议将 `memswap_limit` 设为与 `mem_limit` 相等（如 [`deploy/docker-compose.campus.yaml`](deploy/docker-compose.campus.yaml) 的 `8g`，`cgroup v2` 会忽略 `mem_swappiness`），以禁用容器 Swap 防止缓存被换出（权衡：超限时触发 OOM-kill 并由 `restart: unless-stopped` 拉起，而非落盘换页）。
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
- 本地质量门禁：`./scripts/ci-check.sh`（无需 Docker）与 `./scripts/live-e2e.sh`（24 阶段真实二进制端到端测试，含离线 `DNSSEC=yes` 失败封闭 + `test --json`、`CACHE_PERSIST=yes` 持久化恢复、认证 `SOCKS5` + TCP 上游、`API_USER`/`API_PASS` 认证热重载，以及 `v0.2.1` HA 加固：启动窗口 `SIGHUP`、`API_ENABLE=no` `SIGUSR1` `.dat.prev` 备份重启与 `RULES_REQUIRE_CHECKSUM=yes` 失败封闭）。

### 实测性能（Linux ARM64 容器，32 并发 UDP，217 万请求 0 错误）

| 场景 | 中位 QPS | 中位 p50 | 中位 p99 | 错误数 |
| --- | --- | --- | --- | --- |
| 热缓存（`A`） | `96,131.1` | `0.208 ms` | `2.486 ms` | `0` |
| 负缓存（`NXDOMAIN`） | `83,156.5` | — | — | `0` |
| 拦截 `AAAA`（`NODATA` + `SOA`） | `95,082.8` | — | — | `0` |
| 拦截 `HTTPS`（`NODATA` + `SOA`） | `84,269.3` | — | — | `0` |

---

## 参与贡献、安全与开源协议

- 贡献指南：[`CONTRIBUTING.md`](CONTRIBUTING.md)
- 安全策略与漏洞上报：[`SECURITY.md`](SECURITY.md)
- 变更日志：[`CHANGELOG.md`](CHANGELOG.md)
- 第三方组件声明：[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)
- 开源协议：[`GPL-3.0-or-later`](LICENSE)（与内置的 [OxiDNS](https://github.com/svenshi/oxidns) 保持兼容）。
