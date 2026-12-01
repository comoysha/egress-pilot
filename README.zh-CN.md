# EgressPilot

> **零单点多跳出口配置编译器、协议级链路探针看板与幂等安全的 Git/GH/Brew 故障转移工具套件**

[English README](README.md) · [系统架构](docs/architecture.md) · [ADR-001: 去单点链式编排](docs/adr-001-chain-without-spof.md) · [ADR-002: 探针降噪与 ACK 状态机](docs/adr-002-probe-noise-reduction.md) · [ADR-003: CLI 幂等容错与并发锁](docs/adr-003-safe-cli-failover.md)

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
