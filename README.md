# 滑块验证码 Demo（加密协议 + 行为校验）

一个可本地运行的滑块验证码：出题、轨迹采集、加密传输、行为评分与频控全部自带实现。
传输层使用自建的 ECDH + AES-GCM 信封协议，不复用任何第三方验证码的参数或算法。

## 运行

项目使用 conda 环境 `slider_demo`：

```bash
conda create -n slider_demo python=3.13 -y
conda run -n slider_demo python -m pip install -r requirements.txt
conda run -n slider_demo python -m uvicorn app:app --host 127.0.0.1 --port 8010
```

打开 <http://127.0.0.1:8010/>。

环境变量：

| 变量 | 默认 | 说明 |
|---|---|---|
| `CAPTCHA_SECRET` | 随机生成 | token 签名密钥。不设置时每次重启都会更换 |
| `DEMO_SHOW_SCORE` | `1` | 是否回传评分详情。**生产必须设为 0** |
| `DEMO_ALLOW_UNTRUSTED` | `0` | 是否放行合成事件（`isTrusted=false`）。**仅供自动化 UI 测试临时开启** |

测试：

```bash
conda run -n slider_demo python -m pytest -q
```

当前 **80 项全部通过**。

## 协议流程

```
1. POST /api/captcha/handshake        明文，要求浏览器同源请求头
   → {sid, 服务端公钥, PoW 种子与难度, ttl}
   客户端生成临时 P-256 密钥对，ECDH 协商出共享密钥（不直接当 AES 密钥用）

2. POST /api/captcha/init             加密信封（含 PoW 结果 + 设备指纹）
   → result=ok + challenge（背景图、滑块图、几何信息、一次性 lot、签名 token）

3. POST /api/captcha/verify           加密信封（轨迹 + 链式摘要 + 可信标记 + 拖前活动）
   → result=ok + ticket；被拒时 result=fail + failure

4. POST /api/demo/login               加密信封（ticket）
   → result=ok + grant；凭据一次性
```

### 信封格式（协议 v2）

```json
{"v": 2, "op": "verify", "sid": "s_xxx", "seq": 3, "ts": 1780000000, "iv": "…", "ct": "…"}
```

- `op` 标明用途（`init`、`verify`、`login`），请求和响应均与目标接口核对。服务端仍接受省略此字段的旧 v2 请求。
- **密钥按接口区分**：`HKDF(shared, salt=sid, info="sd2/{用途}/{方向}")`，
  `init` / `verify` / `login` 各一把，请求与响应方向再分开；
  同一会话里 init 的密文换到 verify 接口解不开；
- AAD：`sd2|{用途}|{方向}|{sid}|{seq}`，密文不能跨接口、跨方向、跨会话、跨序号顶替；
- 序号严格递增（每个会话从 1 开始），解密成功后才推进，天然防重放；
- 时间戳偏差超过 120 秒直接拒绝；
- **填充粒度按接口区分**：init 1024 / verify 2048 / login 512，服务端解密后还会校验
  明文长度是否落在该接口的粒度上；
- 握手使用明文。业务结果使用加密信封；无法建立会话或打开信封时返回明文传输错误。

### 反自动化信号

| 信号 | 实现 | 作用 |
|---|---|---|
| Fetch Metadata | `Sec-Fetch-Site/Mode/Dest` + `Origin` 同源校验 | 挡住直接拿 HTTP 客户端打接口 |
| UA 黑名单 | 拒绝 curl / requests / httpx / okhttp 等标识 | 低成本脚本第一道门槛 |
| 工作量证明 | 握手下发种子，客户端需找到 12 bit 前导零的 nonce | 每次会话都要付出计算成本，可临时调高难度 |
| 设备指纹 | UA、语言、时区、屏幕、DPR、CPU 核数、触摸点数、WebGL 渲染器、Canvas 哈希 | 与请求头交叉核对，纳入会话绑定 |
| 事件可信度 | 采集 `event.isTrusted`，合成事件直接拒绝 | 拦住页面内注入的伪造交互 |
| 拖前活动 | 记录拖动前的指针移动次数与设备类型 | 脚本通常“瞬移即拖”，鼠标用户会有接近轨迹 |
| 轨迹链式摘要 | 以 `HKDF(shared, salt=lot, info="sd2/traj")` 为密钥逐点链式 HMAC | 轨迹与会话、挑战、lot 绑定，改任意一点即失效 |

这些检查挡不住“把整页 JS 跑在无头浏览器里”的攻击者——那种情况下密钥和指纹都在对方手里。
它们的作用是把「抓包重放 / 直接 HTTP / 脚本注入」这几类低成本攻击的成本抬到需要完整逆向客户端协议，
与极验 4 的防护层级大致相当（约为其 2/3 的工程投入：**没有** WASM 虚拟机混淆、多轮风险引擎和图片旋转抗识图）。

## 接口与响应结构

| 方法 | 路径 | 成功 | 失败 |
|---|---|---|---|
| POST | `/api/captcha/handshake` | `result=ok` + 会话参数（明文） | `result=error` + `failure`（明文） |
| POST | `/api/captcha/init` | `result=ok` + `challenge`（加密） | `result=fail` + `failure`（加密） |
| POST | `/api/captcha/verify` | `result=ok` + `ticket`（加密） | `result=fail` + `failure`（加密） |
| POST | `/api/demo/login` | `result=ok` + `grant`（加密） | `result=fail` + `failure`（加密） |

成功与失败**结构不同**，不共用同一组字段：

```json
// verify 通过
{"result":"ok","verified":true,"ticket":{"value":"t_…","expires_in":300,"scope":"demo.login"},"detail":{…}}

// verify 被拒
{"result":"fail","verified":false,"failure":{"code":"POSITION_MISMATCH","message":"拼图位置不正确",
 "stage":"geometry","retryable":true,"remaining_attempts":2},"detail":{…}}

// 传输层失败（无法解密，只能明文返回）
{"result":"error","failure":{"code":"SESSION_INVALID","message":"会话无效或已过期",
 "stage":"transport","retryable":true}}
```

校验通过须同时满足 HTTP 200、解密成功、`result=ok`、`verified=true` 且有非空票据。业务拒绝返回 `verified=false` 与原因；传输错误没有 `verified`，表示客户端未取得校验结论。

`failure.stage` 取值：`transport` / `rate_limit` / `payload` / `challenge` / `integrity` /
`trust` / `geometry` / `behavior` / `credential`。`retryable` 表示「换新题再试」是否有意义；
`remaining_attempts` 与 `retry_after` 只在对应场景出现。

错误码：

| code | HTTP | stage | 含义 |
|---|---|---|---|
| `ENV_REJECTED` | 400 | transport | 请求头 / 指纹不符合浏览器特征 |
| `SESSION_INVALID` | 401 | transport | 会话不存在、IP 不符或已过期 |
| `SEQ_MISMATCH` | 409 | transport | 序号不匹配（重放或乱序） |
| `ENVELOPE_INVALID` | 400 | transport | 信封无法解密（含跨接口复用） |
| `INVALID_ENVELOPE` | 422 | transport | 信封外层结构不合法 |
| `POW_INVALID` | 400 | challenge | 工作量证明无效 |
| `INVALID_PAYLOAD` | 400 | payload | 加密载荷结构不合法 |
| `INVALID_TOKEN` | 400 | challenge | token 被篡改或与挑战不匹配 |
| `CHALLENGE_EXPIRED` | 410 | challenge | 超过 120 秒 |
| `CHALLENGE_CONSUMED` | 409 | challenge | 挑战已被使用 |
| `INTEGRITY_FAILED` | 400 | integrity | 轨迹链式摘要不匹配 |
| `UNTRUSTED_EVENT` | 400 | trust | 交互事件不可信（合成事件） |
| `POSITION_MISMATCH` | 400 | geometry | 终点超出 ±4px 容差 |
| `BEHAVIOR_REJECTED` | 400 | behavior | 坐标正确但轨迹不像人 |
| `TOO_MANY_ATTEMPTS` | 429 | rate_limit | 冷却或封禁中 |
| `INVALID_TICKET` | 403 | credential | 凭据无效、过期、已消费或 IP 不符 |

## 轨迹评分

硬性拒绝（直接 0 分）：采样点 < 8、耗时 < 250ms、水平位移 ≤ 0、
采样间隔抖动 < 0.04 且垂直抖动 < 0.2。

| 维度 | 权重 | 通过区间 |
|---|---|---|
| 总时长 | 18 | 400–4000ms |
| 采样点数量 | 8 | ≥ 12 |
| 间隔抖动 `cv(dt)` | 18 | ≥ 0.12 |
| 单调比例 | 14 | 0.75–0.985 |
| 速度曲线 | 18 | 起步、收尾都慢于中段 |
| 垂直抖动 | 14 | 0.4–12px |
| 拖前指针活动 | 10 | 鼠标设备下 ≥ 3 次移动 |

满分 100，≥ 65 通过。阈值是初始值，上线前需用真实样本按分位点回填。

## 频控

| 规则 | 处置 |
|---|---|
| 10 分钟内失败 3 次 | 取新题冷却 5 秒 |
| 10 分钟内失败 5 次 | 封禁 30 分钟 |
| 60 秒内取题超过 20 次 | 429 |
| 60 秒内握手超过 30 次 | 429 |
| 同一挑战校验两次 | 409 |
| 验证通过 | 失败计数减半 |

## 目录结构

```
app.py                  握手、加密接口、校验流程
captcha/crypto.py       ECDH/HKDF/AES-GCM 信封、PoW、链式摘要
captcha/session.py      加密会话、序号、IP 绑定、握手限频
captcha/guards.py       请求头校验、设备指纹规范化
captcha/image.py        背景生成、拼图缺口、滑块图
captcha/token.py        token 签名与校验
captcha/store.py        挑战、失败计数、凭据的进程内存储
captcha/behavior.py     轨迹评分
static/transport.js     前端加密传输、PoW、指纹、轨迹摘要
static/captcha.js       面板状态机、轨迹采集、提交
static/index.html       页面结构
static/style.css        面板样式
tests/                  80 项测试（含加密客户端）
```

## 界面

图片窗口 302×201；拼图块 60×72（56×56 正方体 + 12px 顶部凸起 + 2px 描边余量），
与缺口同高停在左侧。缺口是原图的「抠图」结果：该区域压暗 50%、轻微去饱和，
保留原有纹理并叠一圈内阴影，滑块拖回去才有拼合感，而不是盖一块灰色。
背景为程序生成的抽象图（斜向渐变 + 半透明几何色块 + 光斑 + 颗粒 + 暗角），无外部素材。
面板 340 宽、深色 `#2b2d30`、顶部 6px 状态条、轨道 302×18、拖动按钮 81×51。
失败时状态条与提示条变红并抖动，成功后变绿并收起。

## 生产前必须处理

1. **HTTPS**：握手公钥目前依赖 TLS 保证来源可信；纯 HTTP 下中间人可以替换公钥。
   更高强度可加长期签名密钥，由前端固定公钥指纹。
2. **共享存储**：会话、挑战、失败计数都是进程内字典，多 worker 需换 Redis；
   `take()` 的原子性与序号推进要在同一个原子操作里完成。
3. **可信 IP**：反向代理后要读可信的 `X-Forwarded-For`，否则频控可被绕过。
4. **关闭调试**：`DEMO_SHOW_SCORE=0`，并确保 `DEMO_ALLOW_UNTRUSTED` 未开启。
5. **风险信号可伪造**：指纹与 `isTrusted` 在“运行了整页 JS”的对手面前都可伪造，
   它们提高的是成本，不是证明。需要更强强度时再上 WASM/虚拟机混淆与多轮风险评分。
6. **抗识图**：缺口轮廓固定、无旋转缩放，模板匹配仍可解出位置；建议随机轮廓 + 旋转 + 缩放，
   并同步记录补偿量保证可解。
7. **无障碍**：滑块不支持键盘（键盘轨迹也会被判成机器），需要点选/语音等备用验证。