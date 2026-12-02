# EgressPilot

> **面向 AI 与 GitHub 的自动化出口路由与住宅 IP 链式调度工具 + 自愈式代理故障切换套件。**

[系统架构](docs/architecture.md) · [ADR-001: 去单点链式编排](docs/adr-001-chain-without-spof.md) · [ADR-002: 探针降噪与 ACK 状态机](docs/adr-002-probe-noise-reduction.md) · [ADR-003: CLI 幂等容错与并发锁](docs/adr-003-safe-cli-failover.md)

---

## 为什么做这个项目（问题演进与工程思考）

在日常高频使用海外 AI 服务与 GitHub 协同开发时，最影响效率的往往不是业务逻辑，而是基础设施稳定性。这个项目来源于解决两类典型工程痛点时的逐步演进：

1. **AI API 固定出口的“风控 vs 单点故障 vs 延迟”三角权衡**：
   - 共享机房 IP 极易触发风控封禁，因此需要固定住宅出口作为终端出口；
   - 如果直接自建单台 VPS 中转，一旦该机器抖动或断线就成了**单点故障（SPOF）**，且跨区延迟不可控；
   - 最终演进方案：**复用大规模多区域中转节点池作为前跳（`dialer-proxy`），串联到固定出口**——单条前跳线路失效可随时切换，同时保持最终出口 IP 稳定，成本最低且无单点瓶颈。
2. **GitHub CLI（`git` / `gh` / `brew`）瞬断导致的研发阻塞与并发风险**：
   - 普通自动重试脚本无法区分“网络抖动”和“认证失败/429 限流”，更危险的是在 `git push` 或 POST 类 API 写入中断时盲目重放，容易造成状态重复或破坏工作树；
   - 因此必须在 CLI 入口层建立**读写幂等边界、并发切换锁与安全停止策略**，只旋转手动 `Selector` 组，并把故障阶段和结果沉淀成可观测指标。

---

## 核心工作流（链式出口 · 协议探针 · 自愈切换）

下图展示了 EgressPilot 从**声明式配置编译**、**双出口路由调度（AI 住宅链式出口 + GitHub 手动 Selector）**到**协议级探针观测**与**CLI 幂等自愈故障切换**的完整闭环：

```mermaid
flowchart TD
  subgraph Compile["1. 声明式配置编译 (compiler)"]
    SubYAML["上游订阅 YAML + compiler.yaml"] --> Compiler["egress-pilot compile<br/>AST 无损编译 · 防环路 DIRECT,no-resolve · 静态校验"]
    Compiler --> Profile["已编译 Mihomo / Clash 配置"]
  end

  subgraph Routing["2. 代理核心与双出口路由"]
    Core["本地代理核心 (Mihomo / Clash / Stash)"]
    Core -->|"AI 流量 (Static-Chain)"| TransitAI["多区域中转节点池<br/>前跳 dialer-proxy"]
    TransitAI -->|"链式转发 (去单点 SPOF)"| ResExit["固定住宅 / 静态 SOCKS5 出口"]
    ResExit --> AIAPI["海外 AI API (固定出口 IP)"]

    Core -->|"GitHub 流量 (纯 Selector 组)"| TransitGH["多区域中转节点池<br/>手动可控 · 剥离 url-test"]
    TransitGH --> GitHub["GitHub 服务端"]
  end

  subgraph Probe["3. 协议级探针与健康桥接 (probe)"]
    Runner["egress-pilot probe<br/>端到端告警探针 + 静默 RFC 1928 SOCKS5 阶段归因"]
    Runner --> StateMachine["双阈值去抖 (连续失败 3 次 / 恢复 2 次)<br/>Webhook ACK 确认后才推进状态机"]
    StateMachine --> DashAlert["本地实时看板 (:8793) &<br/>飞书 / Slack / Discord 告警"]
    StateMachine --> HealthBridge["原子写入 health.json<br/>(unhealthy_nodes)"]
  end

  subgraph Failover["4. CLI 自愈式故障切换 (failover)"]
    CLI["git / gh / brew 调用 (PATH shim)"] --> Scope{"语义识别与目标判定<br/>policy + git_probe + brew_tap"}
    Scope -->|"本地命令 / 非 GitHub"| Passthrough["零开销直通执行"]
    Scope -->|"GitHub 远程操作"| Exec["执行命令并捕获 stderr<br/>(0600 脱敏诊断落盘)"]
    Exec --> Result{"执行结果?"}
    Result -->|"退出码 0"| Done["记录 activity.tsv 并返回"]
    Result -->|"非 0 失败"| Classify{"错误分类与幂等边界"}
    Classify -->|"401 / 403 / 429<br/>认证或限流"| StopAuth["立即熔断停止<br/>不切换节点"]
    Classify -->|"写操作建连后中断<br/>或 clone 目录已存在"| NoReplay["调用控制器切节点后停止<br/>(no_replay，禁止自动重放)"]
    Classify -->|"幂等读网络异常<br/>或写操作建连前失败"| Controller["安全切换控制器 (controller)<br/>纯 Selector 校验 · flock 5s 锁 · 冷却防震荡"]
    Controller -->|"切换成功且未超限"| Exec
  end

  Profile --> Core
  Core -.->|"http_proxy 端到端探测"| Runner
  ResExit -.->|"SOCKS5 直测诊断 (alert: false)"| Runner
  HealthBridge -.->|"优先避开异常节点"| Controller
  Controller -->|"PUT /proxies/GitHub 旋转节点"| TransitGH
```

---

## 3 分钟快速体验（零真实凭据、纯本地离线可跑）

### 方式一：本地 Python（3.11+）

```bash
git clone https://github.com/comoysha/egress-pilot.git
cd egress-pilot
python3 -m pip install -e .

# 1. 使用脱敏示例验证声明式配置编译与静态校验
egress-pilot compile --config examples/compiler.example.yaml --dry-run

# 2. 启动内置模拟目标服务（Mock HTTP + Mock RFC1928 SOCKS5）验证一轮探针与指标聚合
egress-pilot demo --once

# 3. 打开本地实时监控看板（http://127.0.0.1:8793）
egress-pilot demo
```

### 方式二：Docker Compose

```bash
docker compose up --build
# 浏览器打开 http://127.0.0.1:8793
```

---

## 核心能力模块

| 模块 | 命令入口 | 核心工程亮点 |
| --- | --- | --- |
| **配置编译器 (`compiler`)** | `egress-pilot compile --config ...` | 基于 `ruamel.yaml` 做 AST 无损编译；自动注入前置 IP `DIRECT,no-resolve` 防止多层隧道环路；清理上游不稳定 DoH 策略；静态校验悬空 `dialer-proxy` 与假节点泄露。 |
| **协议级探针 (`probe`)** | `egress-pilot probe` / `dashboard` / `demo` | 手写 RFC 1928 SOCKS5 握手与 `CONNECT`，将异常精准归因到 `connect / auth / request / data` 阶段；双阈值去抖 + **Webhook ACK 确认后才推进状态机**；零 CDN 自适应深浅色 SVG 看板（含 SLA % 与 P95 延迟）。 |
| **安全故障转移 (`failover`)** | `egress-pilot wrap` / `switch` / `install-shims` | 解析 `git -C`/`-c`/`insteadOf`/`pushRemote` 与 `gh api -f` 隐式 POST；`401/403/429` 立即熔断；写操作连接建立后禁重放；`flock`（5s 超时）+ 冷却窗口防多终端震荡；结合探针 `health.json` 优先避开异常节点；`0600` 权限脱敏诊断落盘。 |

---

## 脱敏生产运行基线

从私有日常运维环境蒸馏出本仓库前，底层核心子系统已连续稳定运行：

- **链路探针与降噪**：连续运行 **50,985 轮**（约 52 天），共捕获 **4,132 次** 单项失败（其中旁路直测占 2,913 次），经由“端到端告警分层 + 连续失败/恢复双阈值去抖”，最终精准收敛为 **46 次** 状态跳变通知；在一段真实 2 天故障回放中（直测失败 111 次但 69 次端到端实际正常），误报次数从 **8 次降为 1 次**。
- **CLI 安全故障转移**：连续 22 天真实开发与多 Agent 协作调用记录中，累计 **58,347 次** 零额外开销直通成功、**1,711 次** Selector 节点切换 **0 失败**，同时精准拦截限流与非幂等写入重放。

---

## 开源协议

MIT License — 详见 [LICENSE](LICENSE)。
