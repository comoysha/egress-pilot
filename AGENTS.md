# AGENTS.md

本仓库（`egress-pilot`）是**公开开源**的 Python CLI 与零 CDN 本地看板项目。所有贡献者与自动化 Agent 在修改代码、文档、示例或测试时必须遵守以下规则。

## 1. 公开仓隐私卫生红线

- **严禁提交**真实代理商或中转服务名称、真实 IP/端口、个人本机绝对路径、真实订阅 URL、凭据、Token 或 Webhook 地址。
- 所有示例、测试与文档必须统一使用合成数据：
  - IP 网段使用 RFC 5737 测试网段（`192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`）；
  - 域名使用 `.invalid` / `.example` 等保留域名；
  - 配置文件与脚本路径使用 `$HOME`、`~` 或仓库相对路径，禁止硬编码个人绝对路径。
- 新增或修改任何文件后，必须确保 `tests/test_privacy_hygiene.py` 静态隐私守卫零违规通过。

## 2. 本地测试与运行（外部贡献者友好）

外部贡献者无需安装任何本地协作底座，克隆仓库后即可直接运行全量验证：

```bash
bash scripts/dev/checks.sh
```

该脚本始终通过 `PYTHONPATH=src python3 -m ...` 直接测试当前目录最新源码（避免全局旧安装版本遮蔽），依次执行：
1. `PYTHONPATH=src python3 -m unittest discover -s tests -v`
2. `PYTHONPATH=src python3 -m egress_pilot compile --config examples/compiler.example.yaml --dry-run`
3. `PYTHONPATH=src python3 -m egress_pilot demo --once`

## 3. 走共用底座（~/dev-platform）

本仓库在维护者本地已接入 `~/dev-platform` 共用底座，共用事实登记在根目录 `dev-platform.json`：

- **任务与规则**：任务流转见本机 Multica（编号 `MU-n`），流程见 `~/dev-platform/rules/multica-workflow.md` 与 `~/dev-platform/rules/workflow.md`。
- **工作目录**：开发一律在隔离 worktree 中进行（`<仓库名>-wt-<slug>`，分支 `feat/<slug>`），主库保持只读。`.claude/settings.json` 中的 Worktree 钩子统一通过 `$HOME/dev-platform/tools/worktree/` 调用底座。
- **定向测试**：开发中可先跑相关测试（`~/dev-platform/tools/tests/related.py --cmd`）；全量检查留给验收前。
- **验收与合并**：开 PR 后在工作目录运行 `~/dev-platform/tools/merge/gate.py prepare`（并入主分支并执行全量 `bash scripts/dev/checks.sh`），再按流程送审。合并仅由仓库维护者确认。
- **接入体检**：`~/dev-platform/tools/onboard/onboard.py check`。
