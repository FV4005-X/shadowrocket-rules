# Shadowrocket 配置维护与云端巡检规范（AGENTS.md）

本文件是本仓库所有自动化任务与后续 Agent 会话的长期宪章。执行任何巡检、校验或修改前，必须完整遵守以下边界与报告规范。

---

## 1. 三级优先级红线（绝对不可违背）

1. **优先级 1（最高）：国外软件与高敏账号稳定走代理**
   - ChatGPT、Claude、Gemini、Grok、新兴 AI 工具、Google 全家桶（含 Gmail / 登录认证）、GitHub、Steam（商店/社区/报价）及未列出的海外服务，必须默认锁死在首页选中的纯净住宅节点（内置 `PROXY` = `美国-家庭IP纯净` / `美国-家庭IP纯净-Backup`）。
   - 严禁 DNS 泄露、严禁 CN IP 误判直连、严禁高敏 AI/Google 认证域被劫持进 `⚡ 冲浪影音` 组。
2. **优先级 2（支付底线）：国内支付/银行/微信/政务/强风控零影响**
   - 支付宝、AlipayHK（大陆直连最稳，严禁走美/日节点）、微信/财付通、五大行及招行（工商/建设/招商/中国/农业）、银联云闪付、个人税费（12366）、铁路 12306、交管 12123、大麦、网易 BUFF 本体，必须保持第 1 层显式 `DIRECT` 且不触碰任何广告规则。
   - **淘宝 / 闲鱼 / 美团 / 大众点评**：必须在绝不影响下单与支付的前提下减少广告，严禁封杀以下核心调度/网关/风控域：`amdc.m.taobao.com`、`amdcopen.m.taobao.com`、`baichuan-sdk.taobao.com`、`hybrid.miniapp.taobao.com`、`wcp.taobao.com`、`guide-acs.m.taobao.com`、`trade-acs.m.taobao.com`、`acs.m.taobao.com`、`mtop.taobao.com`、`guide-acs.meituan.com`、`api.meituan.com`、`waimai.meituan.com`、`pay.meituan.com`、`epassport.meituan.com`。
3. **优先级 3：国内软件尽可能屏蔽开屏与应用内广告**
   - 覆盖手机实装高频国产软件：百度贴吧、知乎、小红书、微博、网易云音乐、抖音、红果短剧、懂车帝、番茄小说、起点读书、刺猬猫阅读、百度网盘、高德地图等。
   - 绝不以误杀正常业务为代价：禁止封杀 `bytedance.com`、`bytegoofy.com`、`DOMAIN-KEYWORD,zijieapi` 等宽泛域（会误杀抖音/红果短剧/懂车帝）。

---

## 2. 架构硬约束（禁止回退或破坏）

- **严格仅保留 3 个精简策略组**：`⚡ 冲浪影音`、`📺 哔哩哔哩`、`🧋 港澳台节点`。其中 `📺 哔哩哔哩` 必须保持 `select, DIRECT, 🧋 港澳台节点`，禁止直接在该组上添加 `policy-regex-filter`（否则 Shadowrocket 会把 `DIRECT` 一并过滤消失）；禁止擅自新增其他地区分组；禁止在策略组名中使用国行 iOS 会显示为缺字框 `☒` 的台湾旗帜 Emoji。
- **首页内置 `PROXY` 兜底**：AI、Google 登录与核心服务、GitHub、Steam 及 `FINAL,PROXY` 均指向内置 `PROXY`（用户首页固定选中美国纯净家庭 IP）。
- **敏感与危险项零容忍**：
  - 禁止出现有效的 `ca-p12`、`ca-passphrase`、`update-url` 或任何私钥/节点信息/机场订阅链接。
  - 所有本地与远程 `IP-CIDR` / `IP-CIDR6` 规则必须携带 `,no-resolve`。
  - 禁止添加宽泛的 `DOMAIN-SUFFIX,qq.com,DIRECT`（否则会绕过第 2 层广告拦截，放过腾讯广点通 `e.qq.com` / `gdt.qq.com`）。
- **YouTube 不做去广告、不禁 QUIC**：用户持有 Google AI Ultra（含 YouTube Premium），禁止重新加入 YouTube UDP 443 拦截规则或 YouTube 去广告脚本。
- **手工净化规则禁止替换回未净化远程列表**：
  - `Netflix` 保持手工净化版（已剔除 `us-west-2.amazonaws.com`、`onetrust.com`、`cookielaw.org`）。
  - `巴哈姆特动画疯` 保持手工净化版（已剔除 `digicert.com`、`gvt1.com`、`hinet.net`）。
  - `grok.com`、`x.ai`、`accounts.google.com`、`myaccount.google.com`、`oauth2.googleapis.com` 及 AI 规则集必须保留在第 3A 层（位于 `⚡ 冲浪影音` 之前，防止 `Twitter.list` 劫持 `grok.com`）。
- **尊重用户自定义区**：禁止擅自删除或改写第 1 层 `# --- 用户自定义直连预留区 ---` 中用户手工添加的规则。
- **MITM 负向排除红线**：`[MITM] hostname` 必须始终保留金融/银行/支付/政务/Apple 的 `-*.xxx` 负向排除列表，严禁改为 `hostname = *`。

---

## 3. 巡检范围（本地配置 + 在用外部模块）

1. **核心校验**：运行 `python3 scripts/verify_conf.py --check-urls`，检查：
   - 全部 `RULE-SET` URL 是否返回正常规则文本（非 404、非 HTML 跳转页/广告页）。
   - 远程规则集中的全部 `IP-CIDR` / `IP-CIDR6` 是否仍携带 `no-resolve`。
   - `AWAvenue-Ads-Rule` 与 `reject-drop.conf` 是否新引入未覆盖的敏感误杀（银行/支付/政务/淘宝美团核心网关/AI/Google）。
2. **上游变动复核**：检查 `Twitter.list`、`YouTube.list`、`BiliBili.list`、`Google.list` 等近期提交是否夹带高危宽泛域（如云厂商通配域、全局证书校验域、或新 AI 域名被错分进 `⚡ 冲浪影音`）。
3. **外部模块安全审计**：
   - `https://raw.githubusercontent.com/app2smile/rules/master/module/tieba.sgmodule` 及其引用的 `rule/tieba-ad.list`、`js/tieba-json.js`、`js/tieba-proto.js`：核验可访问性与近期提交，确认无新增可疑外传网络调用（如 `$httpClient`、`fetch`、`XMLHttpRequest`）或读取 `Cookie` / `BDUSS` 行为。
   - `https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/script/tieba/tieba_signin.sgmodule`：确认仍指向已审计的固定 Gist Commit `1363d8720c92267d0a97fcd8eb98673760891fc9` 且无新增可疑改动。

---

## 4. 改动权限与强制报告规范

- **默认只读，严禁直接推送到 `main` 分支！**
  - 无异常时：仅输出巡检报告，不创建分支、不修改任何文件。
  - 确有真实问题（死链/HTML 劫持、新误杀、缺少 `no-resolve`、高危跨组劫持、上游模块失效或投毒）时：创建新分支，做**最小化修复**，运行 `python3 scripts/verify_conf.py --check-urls` 确保全绿后，提交 PR 等待用户审核合并。
- **报告必须包含的固定结构**：
  1. **总体结论**：全绿无需改动 / 发现问题已开 PR（附 PR 链接）/ 发现外部模块风险需用户手机端操作。
  2. **健康检查摘要**：`RULE-SET` 可达数量、远程 `no-resolve` 核验结果、上游变动扫描结果、两个贴吧模块安全审计结论。
  3. **【若对 `.conf` 有任何改动，必须输出】变更明细与影响评估表**（严禁只写一句“已修复”）：

| 变更类型 | 所在层级与具体内容（旧行 → 新行） | 变更原因 | 对应影响评估（边界 1 国外/AI、边界 2 支付/电商、边界 3 去广/速度 + 潜在副作用） | 手机端验收 / 回滚指引 |
| :--- | :--- | :--- | :--- | :--- |
| `+ 新增` / `- 删除` / `~ 修改` | 精确到层级和完整规则文本 | 指向具体上游变动或故障证据 | 逐边界写清正向效果与副作用 | 如：强杀目标 App 测开屏 / 走下单收银台验证 / 回滚该 commit 即可 |
