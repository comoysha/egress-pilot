# 私有仓 → 公开仓定期脱敏回灌核对清单（Sync-Back SOP）

本清单用于规范维护者将私有运维仓库中经过生产验证的新特性、架构经验与统计基线，定期、安全地脱敏回灌到公开仓库 `egress-pilot`。

---

## 1. 准入判断（先过滤再搬运）

回灌前先按以下三条判断某项改动是否适合进入公开仓：

- **通用工程价值**：是否解决跨环境共性问题（如多上游编排、只读分诊、TUN 冲突治理、原子落盘、协议探针、安全故障转移），而非单一主机的临时脚本？
- **零真实凭据可运行**：能否在 `examples/` 与 `tests/` 中 100% 使用合成数据离线跑通，无需真实订阅链接、真实代理商账号或本机特定软件？
- **跨平台兼容**：macOS 专有能力（如 `NSFileCoordinator`、`osascript`、`IP_BOUND_IF`）是否具备明确的平台守卫（`sys.platform == "darwin"`）与 Linux/CI 优雅降级路径？

---

## 2. 脱敏替换规范（公开仓零泄露红线）

在搬运代码、配置示例、单测样本、ADR 文档与终端示例前，逐项执行脱敏替换：

| 敏感类别 | 禁止出现 | 统一替换标准 |
| --- | --- | --- |
| 公网 / 中转 / 出口 IP | 任何真实 VPS、住宅代理或内网真实固定 IP | RFC 5737 测试网段：`192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24` |
| Tailscale / CGNAT IP | 真实设备 Tailscale IP 或主机名 | 泛化占位 `100.x.y.z` 或保留示例 `100.64.0.10`，网关用 `192.168.x.1` |
| 域名 / 订阅 URL / STUN | 真实代理商域名、真实订阅 token、真实中转域名 | `.invalid` / `.example` 保留域名（如 `sub.example.invalid`、`static-egress.example.invalid`） |
| 服务商与节点名称 | 真实供应商/机场中文或英文品牌名、真实账号标识 | `Provider-A`、`example-transit-pool`、`HK-01`、`JP-01`、`US-01` |
| 本机路径与用户名 | `/Users/<真实用户名>/...`、私有仓库目录名 | `$HOME`、`~`、相对路径或 `/path/to/...` |
| 密钥 / Webhook / 通知地址 | Bearer secret、SOCKS5 真实口令、真实飞书/Slack Hook | `replace-me`、`test-secret`、`https://hooks.example.invalid/webhook` |
| 生产运行统计数据 | 带真实时间点/主机名/原始日志行的排查记录 | 仅保留聚合后的脱敏计数（天数、总轮次、异常分类统计、状态跳变收敛数） |

---

## 3. 跨平台降级与依赖检查

GitHub Actions CI 默认在 `ubuntu-latest`（Python 3.11 / 3.13）上运行，回灌时必须逐项核对：

1. **禁止无守卫调用 macOS 命令**：`/usr/bin/swift`、`osascript`、`defaults`、`route -n get`、`netstat -rn -f inet`、`ifconfig -u` 必须按 `sys.platform` 分支或在 Linux 上走等效 `ip -4 route` / `ip -4 -o addr` 路径。
2. **Socket 绑定权限降级**：`SO_BINDTODEVICE` 在非 root Linux 容器中通常会返回 `EPERM`，必须优雅降级为 `unbound_fallback` 并记录告警而非抛异常。
3. **严禁引入重型或外网依赖**：保持 `pyproject.toml` 最小依赖（`ruamel.yaml`、`PyYAML`、`requests`），Dashboard 保持零 CDN 纯本地 HTML/SVG，所有单测 100% 离线 Mock（禁止访问真实外网）。

---

## 4. 隐私守卫与单元测试扩展流程

每次回灌新模块或新文档时，必须同步更新测试：

1. **补齐功能单测**：
   - 新增模块均需配套离线 Mock 单测（含 macOS 与 Linux 双平台解析/降级分支、边界错误与脱敏输出断言）。
   - 验证任何 CLI `--json` / 文本输出及诊断日志均不回显 `secret`、真实 `subscription_url` 原文或凭据。
2. **审查并扩充 `tests/test_privacy_hygiene.py`**：
   - 检查是否引入了新的私有词条、私有仓库目录名或真实私有前缀需要加入 `FORBIDDEN_LITERALS`；
   - 新增拦截项必须采用**动态字符串拼接**（如 `"foo" + "bar"`），确保测试文件本身不包含敏感明文；
   - 确认扫描范围覆盖全仓代码、`docs/`、`examples/`、`scripts/` 与 `.github/`。

---

## 5. 发布前验收命令（本地与 CI 口径一致）

提交 PR 或打版本 Tag 前，在仓库根目录依次执行并确认全部绿灯：

```bash
# 1. 一键全量检查（单测 + 隐私守卫 + 全部核心 CLI smoke tests）
bash scripts/dev/checks.sh

# 2. 核对版本号输出
PYTHONPATH=src python3 -m egress_pilot --version

# 3. 逐条核对 README / ADR 中列出的 CLI 命令与参数是否与当前 cli.py 一致
PYTHONPATH=src python3 -m egress_pilot --help
PYTHONPATH=src python3 -m egress_pilot compile --help
PYTHONPATH=src python3 -m egress_pilot diagnose --help
PYTHONPATH=src python3 -m egress_pilot sync --help
PYTHONPATH=src python3 -m egress_pilot sync list --help
PYTHONPATH=src python3 -m egress_pilot sync check --help
PYTHONPATH=src python3 -m egress_pilot dashboard --help
```

额外核对：
- `README.md` 与 `docs/` 中所有相对链接均指向真实存在的文件；
- `git diff` 人工复检一遍，确认无误提交的临时文件、本地状态目录或真实凭据。
