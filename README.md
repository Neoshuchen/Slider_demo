# 滑块验证码 Demo（加密协议 + 行为校验）

一个可本地运行的滑块验证码：出题、轨迹采集、加密传输、行为评分与频控全部自带实现。
当前使用协议 v3。浏览器与服务端共用公开协议表，业务后台凭本轮一次性票据授权演示登录。

## 运行

项目使用 conda 环境 `slider_demo`：

```bash
conda create -n slider_demo python=3.13 -y
conda run -n slider_demo python -m pip install -r requirements.txt
conda run -n slider_demo python -m uvicorn app:app --host 127.0.0.1 --port 8010 --no-proxy-headers
```

打开 <http://127.0.0.1:8010/>。

环境变量：

| 变量 | 默认 | 说明 |
|---|---|---|
| `CAPTCHA_SECRET` | 随机生成 | token 签名密钥。不设置时每次重启都会更换 |
| `DEMO_SHOW_SCORE` | `0` | 本地教学时可设为 `1` 查看评分，答案坐标及偏差始终只留在服务端 |
| `DEMO_ALLOW_UNTRUSTED` | `0` | 是否放行合成事件（`isTrusted=false`）。**仅供自动化 UI 测试临时开启** |

测试：

```bash
conda run -n slider_demo python -m pytest -q
node --test tests/test_protocol.cjs
```

Python 测试覆盖协议、服务端判定、限流和凭据消费。Node 内置测试运行器检查页面实际使用的响应校验器。

## 设计与参考

极验演示页可以选择滑动拼图，并提供独立的登录操作。其 Web SDK 分别通知验证成功与组件错误。业务后台取得客户端验证输出后，使用服务端密钥签名并提交二次校验；请求状态和校验结果各有独立含义。[演示页](https://gt4.geetest.com/) · [Web API](https://docs.geetest.com/gt4/apirefer/api/web) · [服务端部署](https://docs.geetest.com/gt4/deploy/server/)

本项目用本地挑战和一次性登录票据实现这一职责划分。一次操作有三个服务端条件：出题必须消耗新工作量证明，校验必须消费签发给当前会话的挑战，登录必须核销同一会话的有效票据。评分算法和协议均由本项目维护。

## v3 接口契约

运行后可从 [OpenAPI 描述](http://127.0.0.1:8010/openapi.json) 查看每条路由的必填请求字段、响应信封和 HTTP 错误结构。下表列出密文内的业务含义。

三个加密接口共用公开头 `v, op, sid, seq, ts, iv`，再加下表指定的**唯一密文字段**。其中 `op` 为用途，`ts` 为 Unix 秒，`iv` 为 12 字节随机数，二进制字段使用无填充 Base64URL。初次握手通过 HTTPS 建立信任，本机回环地址可通过 HTTP 开发。

| POST 路由 | 请求字段及承载内容 | 成功响应 | 填充粒度 |
|---|---|---|---|
| `/api/captcha/handshake` | 明文 `v=3, pub, ts, nonce`，其中 `pub` 为 65 字节 P-256 公钥，`nonce` 为 16 字节随机数 | 明文 `result=ok, v, sid, pub, nonce, pow:{seed,bits}, ts, ttl`，须回显本次 nonce | — |
| `/api/captcha/init` | `op=init`，`challenge_request` 加密 `{pow,fp}` | `challenge_reply` 加密 `{result:"ok",challenge}` | 1024 字节 |
| `/api/captcha/verify` | `op=verify`，`attempt` 加密 `{challenge_id,token,track,x_end,chain,trusted,pre}` | `decision` 加密 `{result:"ok",verified:true,ticket}` | 2048 字节 |
| `/api/demo/login` | `op=login`，`credential` 加密 `{ticket}`，取上一阶段的 `ticket.value` | `authorization` 加密 `{result:"ok",grant:{subject,message}}` | 512 字节 |

- `fp` 包含 `ua,lang,tz,sw,sh,dpr,hc,mt,gl,ch`。UA 与主语言和请求头核对，其他字段检查类型、范围或格式。
- `challenge` 包含 `challenge_id,token,lot,bg,piece,image_w,image_h,piece_w,piece_h,piece_x,piece_y,max_offset,expires_in`。两张图片是 PNG data URL，坐标单位为原图像素。答案数值保存在服务端。
- `track` 是最多 2000 个 `{x,y,t}` 采样点，位移相对按下时的起点，时间单位为毫秒。`pre` 包含指针类型 `pointer` 与拖动前移动次数 `moves`。`x_end` 为拼图末端位置（拼图左边缘的绝对横坐标）。服务端从采样时间得出耗时。
- `ticket` 包含非空 `value`、`scope:"demo.login"` 和正整数秒 `expires_in`。公布的挑战和票据有效期取配置值与会话剩余寿命中的较小值。

### 密文的生成和验收

1. 浏览器与服务端每轮各生成一对临时 P-256 密钥，通过 ECDH 生成共享密钥。HKDF-SHA256 使用会话 ID 作为盐，`sd3/{op}/{direction}` 作为 info，派生 32 字节 AES 密钥。三个接口共六个收发方向密钥。
2. 紧凑 UTF-8 JSON 使用保留字符串字段 `_p` 填充到接口粒度。浏览器用 AES-256-GCM 加密，请求方向为 `c2s`，响应方向为 `s2c`，认证标签 16 字节。
3. 双方独立计算认证数据 `sd3|POST|{路由路径}|{方向}|{sid}|{seq}|{ts}|{status}`。请求的 `status` 固定为 `0`，响应使用实际 HTTP 状态。接收方核对字段、会话、时间窗口、GCM 标签与填充粒度，再解释业务数据。
4. 同一会话的请求序号从 1 开始，服务端在会话锁内验证并推进。工作量证明仅可成功使用一次，刷新会重新握手。轨迹摘要使用独立的 `sd3/traj` 派生用途，绑定会话、挑战、批次和有序采样。
5. v3 是配套升级。保持四条 URL，旧 v2 信封由接口拒绝；部署时同步更新 Python 服务和静态资源，已打开的页面刷新并重新取题。

### 调用方如何消费结果

| 情况 | 必须成立的条件 | 页面动作 |
|---|---|---|
| 取题 | HTTP 200、`challenge_reply` 认证通过、两张图片和几何字段完整 | 展开当前轮次的题目 |
| 校验通过 | HTTP 200、`decision` 认证通过、`verified=true` 且含有效登录票据 | 启用一次登录操作 |
| 业务放行 | HTTP 200、`authorization` 认证通过、`grant.subject="demo"` 且存在消息 | 显示演示登录成功 |
| 业务拒绝 | 认证响应中 `result=fail`；verify 还要求 `verified=false` | 按服务端的 `failure.action` 处理 |
| 无法建立会话、打开信封或请求被入口限流 | 非 200 明文 `result=error`，错误码、状态和动作符合契约 | 提示未完成或进入冷却 |
| 超时、字段矛盾、无授权对象、认证失败 | 无可用业务结论 | 保持登录禁用，需要时重新取题 |

正常登录流程中，前端只消费本轮会话的响应。关闭或换题后迟到的回调均无权覆盖新一轮状态。题目和票据到期后界面会提示重新验证，用户提交时也会核对截止时间。登录票据提交后即从页面移除。

校验拒绝的解密示例：

```json
{"result":"fail","verified":false,"failure":{"code":"ATTEMPT_REJECTED","stage":"verification","action":"new_challenge","message":"验证未通过，请重新尝试"}}
```

`new_challenge` 表示重新发起一轮，`wait` 表示等待指定的正整数秒数 `retry_after`（HTTP 429 同时设置 `Retry-After`），`stop` 表示停止自动重试。默认响应统一处理位置、行为、来源标记和证据一致性拒绝。显式打开本地教学调试时可查看白名单内的评分和原因。接口密文字段、请求长度上限、错误码对应的 HTTP 状态、阶段与动作集中在 [v3 公开协议表](static/protocol-v3.json)。

## 轨迹评分

服务端先核对轨迹的零起点和时间顺序，用拼图初始位置加末点水平位移计算终点，并核对上报终点和缺口位置。服务端还用出题时的单调时钟核对拖动耗时，允许浏览器计时取整误差。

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
| 10 分钟内失败 3 次 | 取题与校验冷却 5 秒 |
| 10 分钟内失败 5 次 | 封禁 30 分钟 |
| 60 秒内取题超过 20 次 | 429 |
| 60 秒内握手超过 30 次 | 429 |
| 60 秒内单 IP 的四类 API 请求超过 120 次（含格式错误） | 在解析请求体前返回 429 |
| 单接口请求体超限（含分块请求） | 413，请求不进入加密业务处理 |
| 同一挑战再次使用或属于其他会话 | 409；他人的挑战仍由其所有者使用 |
| 验证通过 | 失败计数减半 |

## 目录结构

```
app.py                  握手、加密接口、校验流程
captcha/protocol.py     严格的请求模型与成功响应字段白名单
static/protocol-v3.json 共享的路由、认证参数与错误处置
static/protocol.js      浏览器响应契约校验
captcha/crypto.py       ECDH/HKDF/AES-GCM 信封、PoW、链式摘要
captcha/session.py      加密会话、序号、IP 绑定、握手限频
captcha/guards.py       同源请求与设备环境字段检查
captcha/image.py        背景生成、拼图缺口、滑块图
captcha/token.py        token 签名与校验
captcha/store.py        挑战、失败计数、凭据的进程内存储
captcha/behavior.py     轨迹评分
static/transport.js     前端加密传输、PoW、指纹、轨迹摘要
static/captcha.js       面板状态机、轨迹采集、提交
static/index.html       页面结构
static/style.css        面板样式
tests/                  单元与接口测试（含加密客户端）
```

## 界面

图片窗口 302×201；拼图块 60×72（56×56 正方体 + 12px 凸起 + 2px 描边余量），
与缺口同高停在左侧。缺口是原图的「抠图」结果：该区域压暗 50%、轻微去饱和，
保留原有纹理并叠一圈内阴影，滑块拖回去才有拼合感，而不是盖一块灰色。
背景为程序生成的抽象图（斜向渐变 + 半透明几何色块 + 光斑 + 颗粒 + 暗角），无外部素材。
面板 340 宽、深色 `#2b2d30`、顶部 6px 状态条、轨道 302×18、拖动按钮 81×51。
失败时状态条与提示条变红并抖动，成功后变绿并收起。

## 生产前必须处理

1. **传输与代理**。公网服务使用 HTTPS。反代部署时只信任已知代理对协议与客户端 IP 的转发，以便同源检查和 IP 额度准确工作。
2. **部署范围**。当前状态和额度属于单进程。多 worker 或多实例需要共享会话、挑战、票据和频控记录，并保留原子消费语义。分布式流量和连接层压力还需要入口流控。
3. **效果评估**。每题共用随机遮罩生成拼图与缺口，凸起位置、凹槽位置及朝向会变化。协议与回归测试可验证重放、越权、错误响应和限流处置；识图抵抗力、真人首轮通过率和误拒率需要单独用有标签的样本评估。
4. **业务接入**。演示登录固定主体为 demo。真实登录、领券等业务应在核销时绑定实际业务主体、操作与目标资源，分别制定失败策略。滑块仅支持指针输入，面向公众使用还需提供无障碍替代验证。
