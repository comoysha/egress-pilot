# EgressPilot v2.0

> **面向实用派 AI 开发者的一站式出口路由工具箱**：多上游链式配置编译 · 绕过 TUN 的物理网卡订阅热更新 · 协议级探针与手机端零 CDN 看板 · AI Agent 可直接调用的只读全链路分诊 · CLI 幂等自愈故障切换。

[系统架构](docs/architecture.md) · [ADR-001: 去单点链式编排](docs/adr-001-chain-without-spof.md) · [ADR-002: 探针降噪与 ACK 状态机](docs/adr-002-probe-noise-reduction.md) · [ADR-003: CLI 幂等容错与并发锁](docs/adr-003-safe-cli-failover.md) · [ADR-004: TUN × Tailscale 冲突三层防线](docs/adr-004-tun-tailscale-coexistence.md) · [ADR-005: 多机同步与 iCloud 原子落盘](docs/adr-005-atomic-icloud-delivery.md) · [私有仓回灌 SOP](docs/sync-back-checklist.md)

---

## 为什么做 EgressPilot v2.0（面向实用派 AI 开发者的 4 个真实痛点）

日常重度使用海外 AI API、Coding Agent 与 GitHub 协同开发时，最耗时间的往往不是业务代码，而是出口基础设施的隐蔽故障：

1. **固定出口的「风控 vs 单点故障 vs 延迟」三角权衡**：共享机房 IP 易触发风控，单台自建 VPS 中转又成单点故障（SPOF）。通过将多上游中转池声明式编译为 `dialer-proxy` 前跳链 + 地区 `url-test` 自动组 + 固定住宅/静态出口，既保持出口 IP 稳定又消除单点瓶颈。
2. **TUN 增强模式下「订阅更新死锁」与「Tailscale 单向失联」**：代理全挂时无法走代理拉订阅，而部分代理客户端的 TUN 跳过列表默认包含 `100.64.0.0/10`，会直接把 Tailscale 路由劫持到物理网关 `192.168.x.1`。v2.0 引入物理网卡直连订阅引擎（纯 IP DoH + `IP_BOUND_IF`/`SO_BINDTODEVICE`）与一键 `--doctor` 冲突体检，并支持手机端看板一键更新。
3. **AI Coding Agent 排障缺「只读结构化视图」**：网络抖动时让 Agent 盲改代理配置或猜日志风险极高。`egress-pilot diagnose --json` 严格只读零副作用、自动绕过环境变量代理直连 Controller、还原规则命中与策略组链、对比代理 vs 直连响应头，让人类与 AI Agent 30 秒内精准定界。
4. **多终端并发跑 `git` / `gh` / `brew` 时的盲目重放风险**：在 CLI 入口建立读写幂等边界、`401/403/429` 立即熔断、写操作建连后禁重放与 `flock` 并发切换锁，避免多 Agent 并发打架与重复写入。

---

## 5 环闭环工作流（Compile → Sync → Observe → Diagnose → Failover）

```mermaid
flowchart TD
  subgraph Compile["1. 声明式配置编译与原子落盘 (compiler)"]
    SubYAML["多上游订阅 YAML + compiler.yaml"] --> Compiler["egress-pilot compile<br/>AST 无损编译 · base_groups / region_auto_groups<br/>maintenance_overrides 防回归 · NSFileCoordinator 原子落盘"]
    Compiler --> Profile["已编译 Mihomo / Clash / Stash 配置"]
  end

  subgraph Sync["2. TUN-Bypass 订阅热更新引擎 (sync)"]
    SyncCmd["egress-pilot sync list / check<br/>或手机端看板 Subscriptions Tab"] --> PhysNIC["物理网卡探测（过滤 utun / fake-ip / Tailscale）<br/>纯 IP DoH + curl --noproxy '*' --interface --resolve"]
    PhysNIC --> NodeDiff["IP_BOUND_IF / SO_BINDTODEVICE 真实 TCP RTT 探活<br/>连接字段级语义 Diff · 四态判定 · 0600 落盘"]
    NodeDiff -->|"检测到变更并触发重编"| Compiler
  end

  subgraph Observe["3. 协议级探针与手机端看板 (probe)"]
    Runner["egress-pilot probe<br/>端到端告警 + 静默 RFC 1928 SOCKS5 阶段归因"] --> StateMachine["双阈值去抖 (3 失败 / 2 恢复)<br/>Webhook ACK 确认后才推进状态机"]
    StateMachine --> DashAlert["零 CDN 本地看板 (:8793)<br/>Probe & Failover + 手机端 Subscriptions Tab"]
    StateMachine --> HealthBridge["原子写入 health.json<br/>(unhealthy_nodes)"]
  end

  subgraph Diagnose["4. AI Agent 就绪只读分诊 (diagnose)"]
    DiagCLI["egress-pilot diagnose [target] [--doctor] [--json]<br/>严格只读 · 绕代理直连 Controller · 零 Secret 回显"] --> DiagOut["规则命中还原 · 策略组递归展开<br/>代理 vs 直连响应头对比 · TUN × Tailscale 路由体检"]
  end

  subgraph Failover["5. CLI 幂等自愈故障切换 (failover)"]
    CLI["git / gh / brew (PATH shim)"] --> Classify{"语义识别与幂等边界<br/>401/403/429 熔断 · 写操作建连后禁重放"}
    Classify -->|"可安全旋转"| Controller["纯 Selector 校验 · flock 5s 锁 · 冷却防震荡"]
  end

  Profile --> Core["本地代理核心 (Mihomo / Clash / Stash)"]
  Core -.->|"http_proxy 端到端探测"| Runner
  Core -.->|"只读查询 /proxies & /rules"| DiagCLI
  HealthBridge -.->|"优先避开异常节点"| Controller
  Controller -->|"PUT /proxies/GitHub"| Core
  DashAlert -.->|"手机端一键检查/应用订阅"| SyncCmd
```

---

## 3 分钟快速体验（零真实凭据、100% 本地离线可跑）

### 方式一：本地 Python（3.11+）

```bash
git clone https://github.com/comoysha/egress-pilot.git
cd egress-pilot
python3 -m pip install -e .

# 1. 验证多上游、地区自动组与 Tailscale/STUN 防回归编译（干跑不落盘）
egress-pilot compile --config examples/compiler.example.yaml --dry-run

# 2. 只读体检本机 TUN × Tailscale 路由冲突（输出 Agent 可直接消费的 JSON）
egress-pilot diagnose --doctor --json

# 3. 查看 TUN-Bypass 订阅引擎命令入口
egress-pilot sync --help

# 4. 启动内置离线 Mock 服务（HTTP + RFC1928 SOCKS5 + Mock 订阅源）单轮验活
egress-pilot demo --once

# 5. 打开零 CDN 本地实时看板（http://127.0.0.1:8793，含桌面/手机端 Subscriptions Tab）
egress-pilot demo
```

### 方式二：Docker Compose

```bash
docker compose up --build
# 浏览器打开 http://127.0.0.1:8793
```

### 手机端访问看板与安全边界

- 看板默认仅监听本机回环 `127.0.0.1:8793`；若需在手机上使用「Subscriptions」Tab，推荐通过 **Tailscale 私有网络**（如 `tailscale serve` 或绑定到本机 Tailscale IP：`egress-pilot dashboard --host <your-tailscale-ip> --port 8793`）访问，**切勿直接暴露到公网**。
- 安全兜底：所有写操作（`POST / PUT / DELETE`）强制校验同源 `Origin/Referer` 与 `Content-Type: application/json`，阻断恶意网页跨站触发；`/api/subscriptions*` 响应均自动脱敏，仅返回掩码域名与 `has_subscription_url`，绝不回传含 token 的订阅原文。

---

## 核心能力模块（v2.0 五大模块）

| 模块 | 命令入口 | 核心工程亮点 |
| --- | --- | --- |
| **配置编译器 (`compiler`)** | `egress-pilot compile --config <yaml> [--dry-run] [--no-reload]` | `ruamel.yaml` AST 无损编译；多上游 `base_groups` 合并 + 全局假节点清扫（防空组保护）+ `region_auto_groups` 地区自动测速组；`maintenance_overrides` 防 Tailscale/STUN 规则回归；macOS iCloud `NSFileCoordinator` 原子落盘与跨机 `copy_to` 容错跳过。 |
| **TUN-Bypass 订阅引擎 (`sync`)** | `egress-pilot sync list [--json]`<br>`egress-pilot sync check --id <id>\|--all [--dry-run] [--force] [--compiler-config <yaml>] [--json]` | 自动探测物理网卡（跳过 `utun`/`awdl`/fake-ip/Tailscale）；纯 IP DoH + `curl --noproxy '*' --interface --resolve` 绕过 TUN 直连拉取；`IP_BOUND_IF`（macOS）/ `SO_BINDTODEVICE`（Linux，无权限自动降级）实测真实 TCP RTT；连接字段级语义 Diff、四态判定（`updated / unchanged / suspected_expired / fetch_failed`）、`0600` 落盘与并发锁。 |
| **协议探针与手机端看板 (`probe`)** | `egress-pilot probe --config <yaml> [--once\|--loop\|--status\|--reset]`<br>`egress-pilot dashboard [--host 127.0.0.1] [--port 8793] [--subscriptions-file ...] [--compiler-config ...]`<br>`egress-pilot demo [--once]` | 手写 RFC 1928 SOCKS5 握手将异常归因至 `connect / auth / request / data`；双阈值去抖 + Webhook ACK 状态机；零 CDN 自适应深浅色 SVG 看板（含 SLA % / P95 延迟与**手机端友好 Subscriptions Tab**，支持一键检查/应用订阅并联动重编；默认仅监听 `127.0.0.1`，写接口校验同源与 `application/json`，API 脱敏不回传订阅原文）。 |
| **只读全链路分诊 (`diagnose`)** | `egress-pilot diagnose [<domain\|url>] [--doctor] [--json] [--controller <url>] [--proxy <url>] [--config <yaml>]` | 严格只读零副作用（绝不改配置或切节点）、自动绕过代理环境变量直连 Controller、绝不回显 Secret 明文；规则命中还原 + 策略组递归展开 + 代理 vs 直连响应头与耗时对比 + fake-ip 噪音日志过滤；`--doctor` 一键排查 `100.64.0.0/10` TUN 跳过列表压过 Tailscale 路由的冲突。 |
| **安全故障转移 (`failover`)** | `egress-pilot wrap <git\|gh\|brew> -- ...`<br>`egress-pilot switch` / `status` / `install-shims` | 解析 `git -C`/`-c`/`insteadOf`/`pushRemote` 与 `gh api -f` 隐式 POST；`401/403/429` 立即熔断；写操作建连后禁重放；`flock`（5s 超时）+ 冷却防多终端震荡；结合 `health.json` 优先避开异常节点；`0600` 脱敏诊断落盘。 |

---

## Agent-Ready 只读分诊示例（`diagnose --doctor` / `--json`）

以下为脱敏后的典型终端输出示例（可直接交由 AI Coding Agent 消费 JSON，快速定位 TUN × Tailscale 路由冲突或单站点分流问题）：

### 1. 人类可读终端报告（检测到 `100.64.0.0/10` 路由冲突示例）

```text
$ egress-pilot diagnose --doctor --config ~/path/to/profile.yaml
=== EgressPilot Read-Only Diagnosis ===
[1. Config]
  file: ~/path/to/profile.yaml
  mode=rule  mixed-port=7897  groups=12  rules=184

[2. Policy Groups]
  Controller: http://127.0.0.1:9090 (OK, proxies=48, auth=env)
  - AI [Select]: Static-Chain -> StaticChain|JP-01
  - GitHub [Select]: HK-01

[Doctor: TUN x Tailscale]
  status: issue_detected (platform=darwin)
  route check: conflict
    - Route 100.64.0.0/10 points to gateway=192.168.x.1 via interface=en0
      (likely injected by proxy TUN skip-list, overriding Tailscale utun/tailscale0).
  config check: ok

[Hints]
  * Remove 100.64.0.0/10 from your proxy client's TUN skip-proxy / bypass-route list
    so Tailscale's utun/tailscale0 owns 100.64.0.0/10.
```

### 2. AI Agent 可直接消费的稳定 JSON Schema（`--doctor --json`）

```json
{
  "schema_version": "1.0",
  "read_only": true,
  "controller": {
    "url": "http://127.0.0.1:9090",
    "ok": true,
    "secret_source": "env",
    "error": null,
    "total_proxies": 48
  },
  "doctor": {
    "status": "ok",
    "platform": "darwin",
    "route_check": {
      "platform": "darwin",
      "status": "ok",
      "tailscale_routes": [
        {
          "destination": "100.64/10",
          "cidr": "100.64.0.0/10",
          "gateway": "link#15",
          "flags": "USc",
          "interface": "utun0"
        },
        {
          "destination": "100.x.y.z",
          "cidr": "100.x.y.z/32",
          "gateway": "100.x.y.z",
          "flags": "UH",
          "interface": "utun0"
        }
      ],
      "conflicting_routes": []
    },
    "config_check": {
      "status": "ok",
      "has_fake_ip_filter": true,
      "has_direct_rule": true,
      "missing_items": []
    },
    "issues": [],
    "recommendations": []
  }
}
```

---

## 脱敏生产运行基线

从私有生产运维环境持续演进并脱敏蒸馏至本仓库前，底层核心子系统已累计稳定运行：

- **链路探针与降噪（71 天 / 72,323 轮）**：连续运行 **71 天**、累计 **72,323 轮** 协议级探测，共捕获 **6,773 次** 单项异常——其中 **5,019 次** 为旁路直测路径抖动，真正影响端到端 AI 链路的仅 **768 次**；经由「端到端告警分层 + 双阈值去抖 + ACK 状态机」收敛后，极大消除半夜误报，在一段真实 2 天故障回放中（直测失败 111 次、69 次端到端正常）将误报从 **8 次压降至 1 次**。
- **CLI 安全故障转移**：连续 22 天真实开发与多 Agent 协作调用记录中，累计 **58,347 次** 零额外开销直通成功、**1,711 次** Selector 节点切换 **0 失败**，精准拦截限流与非幂等写入重放。

---

## 本地校验与贡献指南

外部贡献者克隆仓库后无需任何私有凭据，一条命令即可跑完单测、静态隐私守卫与全部 CLI smoke checks：

```bash
bash scripts/dev/checks.sh
```

从私有运维环境向公开仓同步新特性时，请遵循 [私有仓 → 公开仓定期脱敏回灌核对清单](docs/sync-back-checklist.md)。

---

## 开源协议

MIT License — 详见 [LICENSE](LICENSE)。
