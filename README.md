# Shadowrocket 安全分流与去广告配置

本仓库仅托管经过安全审计与净化的 Shadowrocket 主配置文件，与本机含 `ca-p12` 私钥的旧配置物理隔离。

## 架构概览（极简 3 策略组 + 首页纯净家庭 IP 兜底）

- **内置 `PROXY` / `FINAL`**：在 Shadowrocket 首页直接选中 `美国-家庭IP纯净`（或 `Backup`）。所有 AI、Google 登录与核心服务、GitHub、Steam 及未列出的海外网站默认走它，杜绝漏规则导致的账号风险。
- **`⚡ 冲浪影音`**：YouTube、Netflix（净化版）、X/Twitter（`grok.com` 已前置锁死 `PROXY`）、Telegram、巴哈姆特动画疯（净化版）、哔咔漫画、禁漫天堂。平时选高速节点，按需手动切换台湾/美国住宅 IP。
- **`📺 哔哩哔哩` + `🧋 港澳台节点`**：`📺 哔哩哔哩` 默认 `DIRECT`（不直接挂 `policy-regex-filter`，确保 `DIRECT` 始终显示），看港澳台番剧时一键切换至 `🧋 港澳台节点`（内含港台节点筛选，不含 `🇹🇼` 旗帜）。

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

> 本仓库根目录已配置 [AGENTS.md](./AGENTS.md) 固化全部边界与报告规范；以下 Prompt 同时重申关键红线，可直接粘贴到云端自动化（Cloud Automations）中使用：

```text
请先完整阅读本仓库根目录的 AGENTS.md，然后严格按其规范对 Shadowrocket_安全分流去广告.conf 执行一次低风险安全巡检：

【核心优先级边界（绝对不可违背）】
1. 国外软件与高敏账号（ChatGPT/Claude/Gemini/Grok/新 AI/Google/GitHub/Steam）必须稳走内置 PROXY（首页固定美国纯净家庭 IP），零 DNS 泄露、零 CN IP 误判、零被冲浪组劫持。
2. 国内支付/银行/微信/政务/强风控零影响（支付宝、AlipayHK 直连、微信/财付通、工/建/招/中/农行、银联、12306/12366/12123/大麦/BUFF 本体）；淘宝/闲鱼/美团/大众点评在不影响下单与支付的前提下少广告，严禁封杀核心调度与支付网关。
3. 国内实装高频 App 尽可能去开屏与信息流广告，但严禁封杀 bytedance.com/zijieapi 等宽泛域误伤抖音/红果短剧/懂车帝。

【架构硬约束（禁止回退）】
- 仅保留 3 个精简策略组（⚡ 冲浪影音、📺 哔哩哔哩、🧋 港澳台节点），其中 📺 哔哩哔哩 必须保持 `select, DIRECT, 🧋 港澳台节点`（禁止对其直接加 `policy-regex-filter` 以防过滤掉 DIRECT），禁用国行显示为方框的台湾旗帜 Emoji。
- 禁止写回 ca-p12/ca-passphrase/update-url、YouTube UDP443 拦截/去广规则、宽泛 DOMAIN-SUFFIX,qq.com,DIRECT；禁止改坏 Netflix/巴哈姆特手工净化版及第 3A 层 AI/Google 认证锁。
- 所有 IP-CIDR/IP-CIDR6 必须带 no-resolve；[MITM] 保留金融/银行/支付/政务/Apple 负向排除；禁止删改第 1 层「用户自定义直连预留区」。

【执行步骤】
1. 运行 `python3 scripts/verify_conf.py --check-urls`，核验全部 RULE-SET 是否返回正常规则文本（非 404/HTML）、远程 IP-CIDR 是否均带 no-resolve、以及 AWAvenue / reject-drop 是否新增敏感误杀。
2. 抽查上游 Twitter.list、YouTube.list、BiliBili.list、Google.list 近期变动，确认未新夹带高危宽泛域（如 AWS、全局证书域）或误劫持新 AI 域名。
3. 审计我仍在用的 2 个外部模块：
   - https://raw.githubusercontent.com/app2smile/rules/master/module/tieba.sgmodule 及其引用的 tieba-ad.list、tieba-json.js、tieba-proto.js（检查可达性、是否新增可疑网络外传或读取 Cookie/BDUSS）。
   - https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/script/tieba/tieba_signin.sgmodule（确认仍锁定在已审计 Commit 1363d8720c92267d0a97fcd8eb98673760891fc9）。

【改动权限与强制报告格式】
- 默认只读，严禁直接推送到 main！只有发现真实死链、误杀、泄露或安全风险时，才创建新分支做最小修复、重跑 verify_conf.py --check-urls 全绿后开 PR 等我确认；无问题不要改任何文件。
- 用简洁中文输出：① 总体结论；② 健康检查与外部模块审计摘要；③ 只要对 .conf 有任何改动，必须输出完整的「变更明细与影响评估表」，逐条列明【变更类型(+新增/-删除/~修改) | 所在层级与旧行→新行 | 变更原因 | 对边界1/2/3的正向效果与潜在副作用 | 手机端验收/回滚指引】。
```
