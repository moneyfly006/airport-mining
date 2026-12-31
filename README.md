# Airport-Mining

SSPanel 机场列表采集 + 分类 + 节点获取（一体化）

基于 [lkmvip/sspanel-mining](https://github.com/lkmvip/sspanel-mining)（持续采集 sspanel-uim 站点），
整合多源聚合、推荐站短链解析、邮箱验证码自动注册与节点扫描，产出可直接使用的节点。

## 流程（每 12 小时自动运行，见 `.github/workflows/airport-mining.yml`）

```
┌─ Step 1: sspanel-mining 采集器 ─────────────┐
│  Google 搜索扫公网 → collector → classifier │
│  → 产出 src/.../classifier/mining_*.csv      │
└────────────────────────────────────────────┘
        ↓
┌─ Step 2: collect_airports.py（本仓库聚合器）─┐
│  1. 源聚合                                      │
│     - 本仓库 classifier 最新 CSV 优先           │
│     - 本仓库 253 + lkmvip 远程 881 个历史 CSV   │
│       的候选并集（补老候选）                    │
│     - 推荐站 GitHub 源 + 动态 GitHub 搜索       │
│     - 短链解析 (go.uukk / go2lk / sink)         │
│  2. 与 nodes/airport_registry.json 增量对比     │
│     白名单优先 → 新候选 → 历史并集候选          │
│  3. 扫描：探测 SSPanel → 登录/注册 → 拉节点    │
│     - 已有账号：SCAN_ACCOUNTS (Turnstile 站点)  │
│     - 持久账号：邮箱按站点固定 + 密码由          │
│       ACCOUNT_SALT 派生；先登录，失败才注册     │
│     - CF 邮箱：只读 Token + KV 收件箱           │
│     - 126 邮箱：两个账号 + IMAP 收码            │
│     - Gmail 点号/加号别名：@gmail.com 限制站点  │
│     - 邮箱验证码：/auth/send 或                 │
│       /auth/email/verify/1|2                    │
│  4. 产出 nodes/scan_*_nodes.txt + registry      │
│  5. sing-box 真连验活，只保留可用节点           │
└────────────────────────────────────────────┘
```

## 节点类型自动识别（不是所有站点都是 AnyTLS）

`fetch_heduian.py` 每次按 `nodeinfo.nodes[].raw_node` 判断协议，而不是写死 AnyTLS：

- 分号格式 `host;port;aid;net;tls;...` → VMess / VLESS / Trojan（再看 `type`/`protocol`/`flow`/`pbk`/`sid`）
- `port=...&obfs=...` → Hysteria2
- `min_idle_session` / `idle_session_*`，或 `|` + `outside_port` + `sni` + `fp` → AnyTLS
- `congestion_control` / `udp_relay_mode` / `zero_rtt_handshake` → TUIC
- 纯域名 → Shadowsocks
- VMess WS/TCP 节点和 VMess 中转节点同样带 `outside_port`；现在先按分号格式识别为 VMess，再把 `relayserver`/`outside_port` 写入 `add`/`port`，不会因为 `outside_port` 误判成 AnyTLS
- 之前 `outside_port` 单独就能判 AnyTLS，导致 easier/huojian/linbei 的 VMess WS 节点全部被写成 AnyTLS；2026-12-31 修正后按真实 `raw_node.server` 重新分类

当前 7 个白名单站点的实际协议分布（`probe.json`/registry 的 `protocols` 字段）：

- `bgpnet.org`: Hysteria2 ×39
- `easier.site`: VMess ×40
- `huojian888.xyz`: VMess ×196
- `huojian999.xyz`: VMess ×196
- `linbei.net`: VMess ×21 + Hysteria2 ×1
- `user.huojian999.com`: VMess ×196
- `yiyo.io`: AnyTLS ×30

失败项为 j05/sevenvpn/zifanr；`huojian888.xyz` 在 2026-12-31 的补跑中恢复并重新入
白名单。

## 目录

- `src/` — sspanel-mining 原版采集器（collector / classifier）
- `src/database/sspanel_hosts/classifier/mining_*.csv` — 采集分类快照（自动更新）
- `scripts/collect_airports.py` — 聚合 + 来源解析 + 增量对比 + 并发扫描（核心）
- `scripts/scan_sspanel_airports.py` — 单机场扫描（探测/已有账号/邮箱注册/解析）
- `scripts/verify_nodes.py` / `_singbox_verify.py` — sing-box 节点验活并过滤 dead 节点
- `scripts/fetch_heduian.py` — SSPanel `getnodelist` 节点解析；自动识别 VMess / VLESS / Trojan / Shadowsocks / Hysteria2 / AnyTLS / TUIC
- `scripts/_cf_mail.py` / `_cf_mail_register.py` — CF 邮箱（KV 直读）收码
- `scripts/_gmail_register.py` — Gmail 点号/加号别名 + IMAP 收码
- `scripts/_mail126_register.py` — 126.com 共享收件箱 + IMAP 收码（按站点标题/发件人匹配）
- `nodes/airport_registry.json` — 机场状态 registry（白名单/排除/失败，跨运行持久）
- `nodes/scan_*_nodes.txt` — 符合条件的机场节点（base64 订阅）
- `nodes/scan_*.probe.json` — 探测/注册明细

## 本地运行

```bash
# 1. 采集（可选，需 selenium + Chrome；Google 可能限制）
cd src && python main.py mining --env=production --collector --classifier --source=local

# 2. 聚合 + 扫描（核心）
python scripts/collect_airports.py

# 只探测不注册
SCAN_ONLY_PROBE=1 python scripts/collect_airports.py

# 只扫描指定机场
SCAN_AIRPORTS='[{"name":"yiyo","base":"https://yiyo.io"}]' \
SCAN_ACCOUNTS='{"yiyo.io":{"email":"...","password":"..."}}' \
python scripts/scan_sspanel_airports.py
```

## 环境变量 / Secrets

| 变量 | 说明 |
| --- | --- |
| `CF_EMAIL_DOMAIN` | CF 收信域名（catch-all 已指向读取的 Worker KV） |
| `CF_TOKEN_ENC` | repo variable：只读 CF API Token 的混淆串；工作流解码为 `CF_API_TOKEN` |
| `CF_MAIL_KV_ONLY` | 工作流固定为 `1`：不部署 Worker，只读现有 KV 收件箱 |
| `SCAN_ACCOUNTS` | 可选 secret：已有账号 JSON；用于 Turnstile/reCAPTCHA/关闭注册的站点 |
| `GMAIL_BASE` / `GMAIL_APP_PASSWORD` | Gmail 主邮箱 + App Password；处理限制 `@gmail.com` 的站点 |
| `MAIL126_ACCOUNTS` | JSON 数组：两个 126 邮箱 + IMAP 授权码；CF 不可用时收验证码 |
| `ACCOUNT_SALT` | secret：按站点/邮箱通道派生稳定账号密码，实现已注册账号直接复用 |
| `SCAN_CONCURRENCY` | 并发扫描数（默认 8；工作流 12） |
| `SCAN_PER_AIRPORT_TIMEOUT` | 单机场超时秒（默认 150） |
| `SCAN_EMAIL_CODE_TIMEOUT` | 等邮箱验证码秒数（默认 60） |
| `SCAN_MAX_QUEUE` | 可选：本轮最多扫描多少机场（默认 0 = 全部） |
| `GITHUB_TOKEN` | 工作流提供；用于 GitHub API 源，避免匿名限流 |

`SCAN_ACCOUNTS` 示例：

```json
{"yiyo.io": {"email": "your@gmail.com", "password": "your-password"}}
```

旧的 `CF_GLOBAL_KEY` / `CF_EMAIL` 已不再被工作流使用（现存值已失效）；当前 CF 通道是
`CF_TOKEN_ENC` 只读 Token 直读 `CF_EMAIL_DOMAIN` 对应 Worker 的 KV。不要把 Worker 部署/切换
catch-all 到其它脚本，否则会抢走面板的收信路由。

## 当前结果（2026-12-31）

- registry：777 个机场；6 个 qualified，写入 `whitelist`（最终以
  `nodes/airport_registry.json` 为准）
- 当前 whitelist：bgpnet.org、easier.site、huojian888.xyz、huojian999.xyz、
  linbei.net、yiyo.io
- `user.huojian999.com` 本轮掉出白名单（注册/登录链路失败）；其余 5 个
  `bgpnet`/`huojian888`/`huojian999`/`linbei` 复用持久 Gmail，`easier`
  复用 126，`yiyo` 仍用 `SCAN_ACCOUNTS`
- 新增 `sspanel-mining-remote-union` 后，lkmvip 881 个历史 CSV 补出 410 个候选，
  registry 从 519 到 777；但本轮仍没有新增 qualified，说明历史 SSPanel 候选
  大多已经失效
- yiyo.io 通过 `SCAN_ACCOUNTS` 已有账号登录（Turnstile 无法自动注册）
- 新增站点优先 CF，CF 域名受限制时用 126（两个邮箱）或 Gmail 别名 + 验证码；
  已注册账号通过 `ACCOUNT_SALT` 派生密码，下一轮先登录复用
- 站点状态会波动：例如 paofu.cloud 在触发运行中返回 HTTP 404 被排除，
  下一轮若恢复且再次进入候选，仍会重新扫描

## 节点可用性验证（2026-12-31）

用 sing-box 1.14.9 对当轮 6 个白名单站点（523 条节点）做真连接测试（每条节点
独立本地 HTTP 入站，请求 `api.ipify.org` 成功才算可用）。`huojian888.xyz` 在
该轮之后恢复，新增加的 196 条 VMess 尚未纳入这次测试。节点可用性会波动，最近一次结果：

- `huojian999.xyz`: 65/196（中位延迟 1.25s，P90 2.24s）
- `user.huojian999.com`: 12/196（中位延迟 1.17s，P90 1.51s）
- `yiyo.io`: 29/30（中位延迟 1.36s，P90 1.89s）
- `easier.site`: 0/40
- `linbei.net`: 0/22
- `bgpnet.org`: 0/39
- 合计：106/523（20.3%）

上一轮同一批节点是 146/523（huojian 58、user 58、yiyo 30），说明这些免费站点的
节点会随线路/时段波动；`user.huojian999.com` 这一轮掉得比较多。

需要特别注意：registry 的 `qualified` 只表示“能注册/登录并拉到节点列表”，
**不等于节点可连**。例如 `bgpnet.org` 的 39 条 Hysteria2 节点域名
`311xx tj.oocnodebgp.com` 全部 NXDOMAIN、4 条 `1.1.1.1` 是占位，
`eplcgame.com` 也不解析。工作流现在会在提交前运行 `verify_nodes.py`：用
sing-box 1.14.9 对每个 node 文件逐条真连，只保留能访问 `api.ipify.org` 的链接，
并写入 `usable_link_count` / `verified_at` / `nodes/verify_report.json`。

## License

[MPL-2.0](LICENSE)（继承 sspanel-mining）
