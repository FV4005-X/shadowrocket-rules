# Shadowrocket 安全分流与去广告配置

本仓库仅托管经过安全审计与净化的 Shadowrocket 主配置文件，与本机含 `ca-p12` 私钥的旧配置物理隔离。

## 架构概览（2 策略组 + 首页纯净家庭 IP 兜底）

- **内置 `PROXY` / `FINAL`**：在 Shadowrocket 首页直接选中 `美国-家庭IP纯净`（或 `Backup`）。所有 AI、Google 登录与核心服务、GitHub、Steam 及未列出的海外网站默认走它，杜绝漏规则导致的账号风险。
- **`⚡ 冲浪影音`**：YouTube、Netflix（净化版）、X/Twitter（`grok.com` 已前置锁死 `PROXY`）、Telegram、巴哈姆特动画疯（净化版）、哔咔漫画、禁漫天堂。平时选高速节点，按需手动切换台湾/美国住宅 IP。
- **`📺 哔哩哔哩`**：默认 `DIRECT`，观看港澳台番剧时手动切换至台湾/香港节点。

## 安全红线

- **不含私钥**：禁止提交 `ca-p12`、`ca-passphrase` 或任何个人证书/节点/订阅链接（已配 `.gitignore` + CI 拦截）。
- **不含 `update-url`**：本地主配置与远程 `RULE-SET` 解耦，避免上游更新覆盖第 1 层金融白名单。
- **全量 `no-resolve`**：所有 `IP-CIDR` / `IP-CIDR6` 规则均强制携带 `no-resolve`，防国内 DoH 泄露。
- **CI 门禁**：每次 `push` / `pull_request` 至 `main` 均自动运行 `.github/workflows/verify.yml`。

## 本地校验命令

```bash
# 离线安全与规则顺序校验（与 GitHub Actions 门禁一致）
python scripts/verify_conf.py

# 额外在线检查所有 RULE-SET 可用性、HTML 死链、no-resolve 及敏感域名误杀
python scripts/verify_conf.py --check-urls
```

## Antigravity 云端自动化巡检 Prompt（建议每 2 周执行 1 次）

```text
请对本仓库中的 Shadowrocket_安全分流去广告.conf 执行一次只读安全巡检：
1. 运行 `python3 scripts/verify_conf.py --check-urls`，核验所有 RULE-SET 是否返回正常规则文本（非 404/HTML）、远程 IP-CIDR 是否均带 no-resolve，以及 AWAvenue / reject-drop 是否新增误杀银行/支付/淘宝美团网关/AI/Google 的域名。
2. 检查我仍在使用的外部模块 `https://raw.githubusercontent.com/app2smile/rules/master/module/tieba.sgmodule` 及其引用的 `tieba-json.js`、`tieba-proto.js` 是否可正常访问，且最近提交未引入可疑网络外传或读取 Cookie/BDUSS 的代码。
3. 汇总一份简洁中文巡检报表。只有确实发现死链、误杀或安全风险时，才创建分支并提交修复 PR 等我确认；否则不要修改任何文件。
```
