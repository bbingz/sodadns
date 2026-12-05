# MEMO

## Changelog Memo

### 2026-12-05

- [新增] 补齐开源协作与 Issue/PR 对应体系：新增 `.github/ISSUE_TEMPLATE/{config,bug_report,routing_dns,feature_request}.yml`（含安全漏洞私密上报导流至 Security Advisories）与一一对应的 `.github/pull_request_template.md`，同步在 `CONTRIBUTING.md` 建立映射表，并将 `.github/ISSUE_TEMPLATE/*.yml` 纳入 `scripts/ci-check.sh` YAML 校验；补正 `README.md` 中 `SOCKS5` 拒绝无协议头上游及 `/api/reload` 热重载端点说明。详见 [CHANGELOG.md](./CHANGELOG.md)。
- [新增] 完善开源仓库文档（英文为主、简中为辅）：重构英文主文档 `README.md`（新增中英切换、核心特性、目录、分流匹配优先级、`docker run` 与源码构建说明、6 类 `/data/custom/*` 规则示例、分类环境变量表、可观测性与 AdGuardHome 搭配说明及 Linux ARM64 容器压测表），新增简体中文配套 `README.zh-CN.md` 及简洁版 `CONTRIBUTING.md`、`SECURITY.md`。详见 [CHANGELOG.md](./CHANGELOG.md)。
- [验证] `HYGIENE_CHECK_HISTORY=1 ./scripts/ci-check.sh` 7/7 通过（含 8 份 YAML 校验）+ GitHub Issue Forms 结构与 Issue/PR 映射校验 + 全部文档 GFM 锚点/相对路径链接校验与隐私卫生扫描通过（0 敏感信息泄露）。详见 [CHANGELOG.md](./CHANGELOG.md)。
- [修复] 完成五轮全量评审与跨工作区生产审查的全部 P0/P1/P2 阻塞项：全部 6 个 `/data/custom/*`（含 `unbound_custom.conf`）改为临时目录先校验再原子晋升至 `/run/sodadns/custom/`，通过真实 `oxidns start` 环回干跑（20s 上限 + 瞬态重试 + `Pdeathsig`）校验；`sodadns render --validate` 在独立系统临时目录只读校验（对已有 `RunDir` 零写入、零清扫），普通 `sodadns render` 拒绝覆写已有运行态 `RunDir`；`sodadns run` 启动时具备独立主校验与 LKG 回退预算（各 30s），在 Unbound/OxiDNS 重载就绪确认后按已校验文件粒度持久化 `/data/.sodadns-lkg/custom/`（`0644`、先清 `.complete` 防撕裂）并在损坏配置重启时自动回退 LKG 正常启动。详见 [CHANGELOG.md](./CHANGELOG.md)。
- [修复] 补齐热重载与分流健壮性：`WATCH_CUSTOM` 改为内容哈希 + 组指纹失败追踪、API 开启时 provider 与全量重载完全解耦（坏 `hosts.txt` 不干扰 `force_cn.txt`）、新增 `StageAndValidateOxiDNSFromActive` + 仅 `fromActive` 走有界退避的 `oxiSyncPending`（坏用户编辑重启失败 1 次即钉死并立刻由 active 副本同步本地域，同时 SIGSTOP 瞬态失败可退避自愈）、内容变更即清退避、等待 `/api/reload/status` `last_started_ms` 推进；`geoip_cn` 严格仅 `["cn"]` 防 GFW 私网投毒，自动提取 `unbound_custom.conf` 中的 `forward-zone`/`stub-zone`/`auth-zone`/权威 `local-zone`（含 `inform_redirect`/`inform_deny`/`always_deny`）与私网 `local-data`（`transparent`/`inform` 区仅保留精确私网 `full:` 属主）至 `local_domains` 且置于 `force_forward` 之前。详见 [CHANGELOG.md](./CHANGELOG.md)。
- [修复] 补齐上游兼容性、ACL 与高并发参数：恢复非标端口 `addr:port@dial_ip`、裸主机名与含下划线 `host:port`（如 `adguard_home:53`）兼容，强化全链路凭据脱敏（覆盖含多冒号 SOCKS5 密码、畸形 scheme/port、粘贴 URL 到 `SOCKS5` 等场景且不误遮 IPv6 字面量）、补齐符号链接 `DATA_DIR`/`RUN_DIR` 重叠检查；`localhost. A` 在环回与监听地址豁免于 `ALLOW_CLIENTS`（仅放行健康检查，非 `localhost.` 仍拒 `REFUSED`）；`ttl_min_positive` 对标准解析路径同时承载 `MIN_TTL` 与 `MAX_TTL`（`RULES_TTL` 与 `CUSTOM_FORWARD`/`AUTO_FORWARD` 保留各自 TTL），`empty_nodata` 在 `NEG_CACHE_TTL > 0` 时附带合成 RFC 2308 `SOA`；`8s` 停机超时（`8s+8s < 20s`）。详见 [CHANGELOG.md](./CHANGELOG.md)。
- [变更] 补齐 GPL v3.0 `LICENSE`、`THIRD_PARTY_NOTICES.md`（含 Go 1.27 stdlib BSD-3-Clause 与 `geoip` CC-BY-SA-4.0 链接/MaxMind 声明）、镜像内 5 份许可证文件（含 `go-LICENSE`）及 OCI 标签；CI/Release 工作流安装 `actionlint@v1.7.7`（CI 缺失即失败）、冒烟增加 `--sysctl net.ipv4.ip_unprivileged_port_start=1024` 与仅 LAN `ALLOW_CLIENTS` 校验；保持单一干净开源提交历史（GitHub noreply 作者）。详见 [CHANGELOG.md](./CHANGELOG.md)。
- [验证] 本地 `./scripts/ci-check.sh`（含真 `oxidns v1.7.1`、规则文件与全历史卫生检查）7/7 通过 + `GOOS=linux GOARCH=amd64 go build` 通过；supervisor 竞态压测（`SIGKILL` 30/30、`WatchUnbound` 10/10 `-race`）全通过；17 阶段 `./scripts/live-e2e.sh` 17/17 通过；真实 RFC 1928 SOCKS5 代理 + `@dial_ip` 实测打通；授权远端 Linux ARM64 生产预设 Docker 全流程冒烟与 32 并发压测全通过（累计 217 万请求 `0` 错误：`warm A` `96.1k QPS / p50 208µs`、`nxdomain` `83.2k QPS`、`nodata AAAA+SOA` `95.1k QPS`、`nodata HTTPS+SOA` `84.3k QPS`）。详见 [CHANGELOG.md](./CHANGELOG.md)。
- [未验证] GitHub Actions 远端执行与原生 `linux/amd64` 容器构建待推送后或目标 `amd64` 宿主机执行；多日生产灰度压测与公网 DoT/DoH 证书链路待试点阶段验证。详见 [CHANGELOG.md](./CHANGELOG.md)。

### 2026-12-04

- [新增] 完成基于 **OxiDNS v1.7.1 + Unbound 1.26.2** 的两进程递归与分流 DNS 架构、零外部依赖 Go 控制器、多架构 Alpine 3.22 Dockerfile、双套 Compose 预设与 5 轮并发基准测试（warm `59.8k QPS`、`nxdomain 62.4k QPS`、`nodata 59.3k QPS`，`p99 < 1ms`，`0` 错误）。详见 [CHANGELOG.md](./CHANGELOG.md)。
