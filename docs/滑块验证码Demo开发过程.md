# 滑块验证码 Demo 开发过程

> 本文根据会话 `sess_b63c8cdd-662c-4514-87ef-b27adccbb811`（标题「滑块验证码开发实现方案」）的完整交互记录整理，并对照当前工作区代码核实。
>
> - 开发时间：2026-11-27（UTC+8，约 16:13–17:42）
> - 工作区：`D:\code_house\python\slider_create`
> - 技术栈：Python 3.13 + FastAPI + Pillow + 原生 HTML/CSS/JS
> - 当前状态：演示服务在 `http://127.0.0.1:8010/` 可访问（HTTP 200）；测试 **78 项全部通过**
>
> **阅读提示**：第 1–13 节记录的是第一版（v1，明文接口 + 31 项测试）。第二轮加固把接口改成
> ECDH + AES-GCM 加密信封、新增 PoW / 设备指纹 / 事件可信度 / 轨迹链式摘要，并把拼图块比例从
> 72×72 调整为 60×72。第三轮（协议 v2）把密钥、AAD、填充按接口拆分，并把响应改成
> `result` + `failure` 的判别结构，见第 15 节。接口、错误码、评分配置与测试数量以第 15 节和
> 根目录 `README.md` 为准。

---

## 1. 需求是怎么一步步收敛的

### 1.1 起点：一个开放式的技术咨询

最初的问题是：

> 你了解滑块验证码吗，如果我现在想要自己开发一款滑块验证码应该怎么实现呢？

工作区当时是空的，目录名 `slider_create` 说明目标是自己实现一套，而不是接入第三方。此时并没有直接写代码，而是先讲清楚安全模型和可落地方案，再用选择项确认技术栈与范围。

### 1.2 第一轮范围决策

通过提问得到两个关键结论：

| 问题 | 用户选择 |
|---|---|
| 技术栈 | **先不写代码**（只要设计规格） |
| 功能范围 | 轨迹评分 + 失败重试/频控；**只需要滑块**，不需要点选、旋转等其他形式 |

因此第一阶段的交付物是一份设计规格，而不是项目代码。规格中明确了组件职责、接口契约、状态机、Redis 键设计、轨迹评分指标与阈值、频控规则和安全清单。

其中一条后来被证明是错的，也在实现阶段被修正（见 9.1）：设计里建议把缺口坐标放进 HMAC 签名的 token。

### 1.3 第二轮：参考极验 4 实现 Demo

随后用户给出参照物：

> `https://gt4.geetest.com/` 这个验证码的小 demo 开发可以适当参考极验 4 的滑块验证码的实现

需求从「设计文档」转为「可运行的 Demo」，并要求界面与交互向极验 4 靠拢。为了拿到真实尺寸与配色，先做了一轮浏览器实测（见第 3 节），再进入编码。

### 1.4 第三轮：两个验收问题的修正

Demo 首次跑通后，用户指出两个问题：

> 你看看你给出的这个验证码对的上吗，缺口和滑块 y 轴都不一样，这样用户怎么去对，还有项目使用环境 slider_demo

对应两项修改：

1. **滑块与缺口改为同高**。初版照搬了极验 4 的观测结果（滑块固定在左下角、只做水平校验），导致用户无法通过视觉对齐判断位置。改为 `piece_y = answer_y`。
2. **建立 conda 环境 `slider_demo`**，README 的运行命令同步改为 `conda run -n slider_demo ...`。

### 1.5 最终范围

| 做 | 不做 |
|---|---|
| 单一滑块、仅水平拖动 | 旋转/缩放、随机缺口轮廓 |
| 服务端出图、坐标不下发 | 移动端专项适配（用 pointer 事件天然兼容鼠标/触摸） |
| 轨迹评分 + 硬性拒绝 | 点选/短信等二次验证兜底 |
| 失败冷却、封禁、取题限频 | 设备指纹、`isTrusted` 事件可信度校验 |
| 一次性 token / 一次性 ticket | 分布式存储（Demo 使用进程内字典） |
| 单元测试 + 接口测试 + 浏览器端到端验证 | — |

---

## 2. 安全模型：先想清楚在验证什么

滑块验证码的本质**不是**让机器猜不出缺口坐标——缺口在图上肉眼可见。它真正依赖两件事：

1. **服务端掌握答案**：缺口坐标只存在服务端，客户端提交的是「拖动轨迹 + 终点位移」，不是坐标。
2. **行为特征区分人机**：人拖动有起步加速、中段快、收尾减速、轻微回退修正、Y 轴抖动；脚本通常等间隔线性插值到终点。

由此确定整个流程：

```
1. GET /api/captcha/init
   服务端随机生成背景、缺口、滑块
   → 返回背景图/滑块图(data URL) + 几何信息 + 签名 token
   → 服务端存 challenge：answer_x / answer_y / piece_x / piece_y / TTL

2. 前端渲染，用户拖动
   → 记录 pointerdown → pointermove → pointerup 的 {x, y, t}

3. POST /api/captcha/verify
   {challenge_id, token, track, x_end, duration}

4. 服务端按顺序校验
   token 签名 → 未过期 → cid 匹配 → 取出即删除(防重放)
   → 终点坐标容差(±4px) → 轨迹评分 → 通过则签发 ticket

5. POST /api/demo/login
   凭一次性 ticket 放行，二次使用返回 403
```

**红线**：返回给客户端的 JSON 里永远不出现缺口坐标；所有判定只在服务端做。

---

## 3. 极验 4 调研：把 UI 参数变成可复刻的数值

### 3.1 调研方法

使用浏览器自动化打开 `https://gt4.geetest.com/`，过程比预想的曲折：

1. 页面有隐私声明弹窗，需要先点击「同意」；
2. 点击「点击按钮开始验证」展开验证面板；
3. 面板由 DOM + CSS 绘制（不是 iframe，也没有 Shadow DOM），因此可以直接读取 `getBoundingClientRect()` 与 `getComputedStyle()`；
4. 为拿到失败态，故意拖到错误位置，再读取提示条与顶部状态条的颜色、尺寸；
5. 截图与 DOM 数值互相印证，避免只看截图估尺寸。

中途遇到过标签页被关闭、隐私弹窗重复出现、Playwright 点击命中失败等问题，通过重建标签页、把「同意 → 触发 → 测量」放在同一次执行里解决。

### 3.2 实测数据

| 元素 | 实测值 |
|---|---|
| 面板 | 340 × 386，背景 `#2b2d30`，圆角 4px |
| 顶部状态条 | 340 × 6，正常/进行中为 `#5381fd` |
| 标题 | 「请拖动滑块完成拼图」，约 14px，浅色 |
| 图片窗口 | 302 × 201，圆角 4px |
| 切片（滑块） | 实测 80 × 80（Demo 采用 72 × 72，见 9.6） |
| 轨道 | 302 × 18，背景 `#414447`，圆角 9px |
| 拖动按钮 | 81 × 51，渐变 `#6d93fe → #5381fd` |
| 触发按钮 | 260 × 50，左侧 6px 蓝色竖条 |
| 失败提示条 | 302 × 30，背景 `#ff5d39`，白色文字 |
| 失败时的顶部条 | 同步变为 `#ff5d39`，面板抖动并自动换题 |

### 3.3 一个被照搬错的观测

实测时看到：**缺口在图片上部，滑块却固定在左下角**，且拖动只改变水平位置。当时的结论是「极验 4 只校验水平方向，纵向只是装饰位置」，Demo 便照此实现。

这个结论直接导致了 1.4 中用户指出的问题：缺口与滑块不同高，用户无法直观判断何时对齐。最终的修正不是改前端，而是把服务端的 `piece_y` 直接设为 `answer_y`——纵向对齐在出题时就成立，拖动仍然只改变水平位置。这也说明：**参考产品行为不等于可以直接复用它的取舍，必须回到「用户能不能对上」这个第一原则**。

---

## 4. 技术选型与环境

### 4.1 选型

| 项 | 选择 | 理由 |
|---|---|---|
| Web 框架 | FastAPI | 类型校验直接复用 Pydantic，接口少、启动快 |
| 图像生成 | Pillow | 渐变、噪声、拼图 mask、PNG 编码都够用，无外部素材依赖 |
| 存储 | 进程内字典 + 互斥锁 | Demo 单进程即可；接口语义按 Redis 设计（`take` 取出即删、ticket 消费即失效） |
| 前端 | 原生 HTML/CSS/JS | 逻辑集中在轨迹采集与绘制，不需要构建链 |
| 测试 | pytest + FastAPI TestClient | 时间窗口通过注入假时钟验证，不依赖真实等待 |

### 4.2 环境

- Python 3.13.5
- Pillow 11.3.0、pytest 8.4.2、httpx 0.28.1（开发机已有）
- FastAPI / Uvicorn 通过 `pip install fastapi uvicorn` 安装
- conda 环境 `slider_demo` 在最后一轮创建（`D:\file\minconda3\envs\slider_demo`）

> 注意：截至本文整理时，`slider_demo` 环境**已创建但依赖尚未安装完成**——会话结束时 `pip install -r requirements.txt` 仍在执行。当前测试是使用 base 环境跑通的。首次使用前需先执行：
>
> ```bash
> conda run -n slider_demo python -m pip install -r requirements.txt
> ```

---

## 5. 项目结构

```
slider_create/
├── app.py                 FastAPI 入口：init / verify / demo-login + 静态页
├── captcha/
│   ├── __init__.py
│   ├── image.py           背景生成、拼图缺口、滑块与坐标
│   ├── token.py           HMAC-SHA256 签发与校验
│   ├── store.py           挑战、失败计数、ticket 的进程内存储与频控
│   └── behavior.py        拖动轨迹评分
├── static/
│   ├── index.html         页面结构（登录表单 + 验证组件 + 调试区）
│   ├── style.css          极验 4 风格面板与状态样式
│   └── captcha.js         pointer 轨迹采集、面板状态机、提交与登录
├── tests/
│   ├── helpers.py         人类轨迹 / 脚本轨迹生成器
│   ├── test_token.py      token 签发、篡改、过期、畸形输入
│   ├── test_behavior.py   轨迹评分与硬性拒绝
│   ├── test_store.py      TTL、一次性、频控、封禁、ticket
│   └── test_api.py        接口层：出题、校验、重放、限流、同高
├── requirements.txt
└── README.md              运行说明、接口、评分与生产注意事项
```

开发顺序：调研 → 后端（image / token / store / behavior / app）→ 前端 → 测试 → 浏览器端到端 → 清理与 README → 按反馈修正。

---

## 6. 后端实现

### 6.1 `captcha/image.py`：出题与出图

**几何常量**（与极验 4 的图片窗口一致）：

```python
IMAGE_W = 302
IMAGE_H = 201
PIECE_SIZE = 72
PIECE_MARGIN = 6        # 滑块初始位置距图片左边
GAP_MARGIN = 6          # 缺口距图片右边缘的最小距离
TAB_RATIO = 0.16        # 凹凸半径占滑块边长的比例
TAB_MIN_X = 150         # 缺口左边缘最小值，保证有足够的拖动距离
```

**背景生成**（无素材依赖，避免版权问题）：

1. 从 8 组低饱和配色中选一对颜色，画纵向渐变底图；
2. 生成 7×5 的低分辨率色块，放大后高斯模糊，模拟照片的明暗分布，与原图按 0.55 混合；
3. 叠加 5% 的细颗粒噪声，避免大面积纯色；
4. 用径向渐变做暗角，边缘压暗 35%。

**拼图 mask**：在 4 倍尺寸下绘制再缩小（LANCZOS），得到平滑边缘：

- 圆角方块为主体，顶部预留凸起空间；
- 顶部一个半圆作为凸起；
- 右侧以边缘为圆心挖掉一个半圆作为凹槽。

**关键点：滑块与缺口同源**。滑块直接从背景图的缺口位置裁下，保证纹理完全一致：

```python
answer_x = rng.randint(TAB_MIN_X, IMAGE_W - PIECE_SIZE - GAP_MARGIN)  # 150..224
answer_y = rng.randint(8, IMAGE_H - PIECE_SIZE - 8)                   # 8..121
piece_x = PIECE_MARGIN
piece_y = answer_y        # 与缺口同高，用户只需水平对齐
```

- 滑块加 1px 白色描边（`MaxFilter(3)` 膨胀减原 mask），否则在相近底色上难以辨认；
- 缺口整体压暗 55%，并在内边缘叠一圈 22% 的白色高光，让洞口清晰可辨；
- `max_offset = 302 - 72 - 6 - 6 = 218`，作为前端拖动上限，避免把滑块拖出图片。

### 6.2 `captcha/token.py`：签名而不是加密

token 结构：

```
base64url(payload JSON) + "." + base64url(HMAC-SHA256)
```

payload 只包含 `{"cid": ..., "exp": ...}`。实现要点：

- JSON 使用 `sort_keys=True` 与紧凑分隔符，保证签名可复现；
- base64url 去掉 `=` 填充，解码时补齐；
- 用 `hmac.compare_digest` 做常数时间比较；
- `TokenError` 表示格式/签名/内容错误，`ExpiredToken` 继承它表示过期，接口层据此返回 400 或 410；
- `verify` 支持注入 `now`，便于测试过期而不等待。

**签名不等于加密**：payload 是明文 base64，任何人解码就能读。这正是设计阶段那条「把缺口坐标放进 token」的建议被推翻的原因（见 9.1）。

### 6.3 `captcha/store.py`：TTL、一次性与频控

核心状态：

| 键 | 内容 | 生命周期 |
|---|---|---|
| `_challenges` | `challenge_id → Challenge{answer_x, answer_y, piece_x, piece_y, piece_size, ip, expires_at}` | 120s |
| `_failures` | `ip → 失败时间队列 + 最近失败时间 + 封禁截止` | 窗口 600s |
| `_init_hits` | `ip → 取题时间队列` | 窗口 60s |
| `_tickets` | `ticket → (ip, expires_at)` | 300s |

参数：

```python
CHALLENGE_TTL = 120        # 挑战有效期
TICKET_TTL = 300           # 凭据有效期
FAIL_WINDOW = 600          # 失败计数窗口
FAIL_LIMIT = 3             # 达到后取新题需冷却
FAIL_HARD_LIMIT = 5        # 达到后直接封禁
COOLDOWN_SECONDS = 5
BAN_SECONDS = 1800
INIT_LIMIT = 20            # 单 IP 窗口内取题上限
INIT_WINDOW = 60
```

关键语义：

- **一次校验**：`take()` 用 `pop` 取出并删除，挑战被消费后第二次请求只能拿到 `None` → 409。这是抗盲试的核心——4px 容差配一张可反复试的图，几十次枚举就能命中。
- **取题限频**：`allow_init()` 先检查封禁与冷却，再检查窗口内取题次数；只有允许时才记录一次取题。
- **失败升级**：`record_failure()` 在窗口内累计，达到 `FAIL_HARD_LIMIT` 直接封禁 30 分钟。
- **成功减半**：`soften_failures()` 把失败计数减半而非清零，避免「猜中一次即洗白」。
- **凭据一次性**：`use_ticket()` 用 `pop` 消费，并校验 IP 与过期时间。
- **可测试**：构造函数接受 `clock`，测试用 `FakeClock` 推进时间，不产生真实等待。

### 6.4 `captcha/behavior.py`：轨迹评分

**预处理**：过滤 NaN/Inf，按时间排序（客户端乱序或少量脏数据不影响统计）。

**硬性拒绝**（任一命中直接 0 分，不进入加权）：

| 规则 | 含义 |
|---|---|
| 采样点 < 8 | 无法统计，也是脚本只发两点的典型特征 |
| 总时长 < 250ms | 人手完成一次拖动的物理下限 |
| 水平位移 ≤ 0 | 不构成有效拖动 |
| `cv(dt) < 0.04` 且 `std(y) < 0.2` | 等间隔 + 零抖动，合成事件特征 |

**加权评分**（满分 100，≥ 65 通过）：

| 维度 | 权重 | 得分系数 |
|---|---|---|
| 总时长 | 20 | 400–4000ms → 1.0；250–400ms 或 4000–8000ms → 0.6；其余 0.2 |
| 采样点数 | 10 | ≥ 12 → 1.0；否则 0.7 |
| 间隔抖动 `cv(dt)` | 20 | ≥ 0.12 → 1.0；≥ 0.05 → 0.6；否则 0.2 |
| 单调比例 | 15 | 0.75–0.985 → 1.0；≥ 0.985 → 0.7；≥ 0.6 → 0.5；否则 0.2 |
| 速度曲线 | 20 | 起步、收尾都慢于中段 → 1.0；满足其一 → 0.6；否则 0.2 |
| 垂直抖动 | 15 | 0.4–12px → 1.0；0.1–0.4 → 0.6；否则 0.2 |

速度曲线取归一化时段：起手 = 前 20%，中段 = 25%–80%，收尾 = 后 20%。人类典型是「加速—匀速—减速」，脚本往往线性插值到终点。

评分结果包含 `score`、`passed`、`reasons`（未满分的维度标签）与 `metrics`（原始统计量），后两者只用于日志与 Demo 调试。

**客户端自报的 `duration` 不参与评分**：服务端用轨迹首末点的时间差计算，`test_bot_track_with_correct_position_rejected` 里故意传 `duration=999999`，脚本轨迹仍被拒。

### 6.5 `app.py`：接口层

三个接口与两条静态路由：

| 方法 | 路径 | 职责 |
|---|---|---|
| GET | `/api/captcha/init` | 限频检查 → 出图 → 登记挑战 → 签名 token → 返回 data URL 与几何信息 |
| POST | `/api/captcha/verify` | 校验 token → cid → 取出挑战 → 坐标容差 → 轨迹评分 → 签发 ticket |
| POST | `/api/demo/login` | 消费 ticket，演示业务放行 |
| GET | `/` | 返回 `index.html`（`no-store`） |
| — | `/static` | 静态资源 |

实现细节：

- 所有响应带 `Cache-Control: no-store`，避免挑战图片被中间层缓存；
- `VerifyRequest` 用 Pydantic 限制：`challenge_id ≤ 64`、`token ≤ 2048`、`track ≤ 2000` 点；超限直接 422（`test_oversized_track_rejected`）；
- 校验顺序：token → cid → `take()` → 坐标 → 轨迹。坐标不符或轨迹被拒都会记录一次失败并返回剩余次数；
- `create_app(secret=..., challenge_store=...)` 支持注入，测试可指定密钥与全新存储，避免用例间互相污染；
- `DEMO_SHOW_SCORE`（默认开）控制是否在响应里回传 `answer_x`、`score`、`reasons`、`metrics`。**这只是调试开关，生产必须关闭**。

错误码：

| code | HTTP | 含义 |
|---|---|---|
| `INVALID_TOKEN` | 400 | 签名错误、格式错误或 cid 不匹配 |
| `CHALLENGE_EXPIRED` | 410 | 超过 120 秒 |
| `CHALLENGE_CONSUMED` | 409 | 已被校验过（重放） |
| `POSITION_MISMATCH` | 400 | 终点超出 ±4px |
| `BEHAVIOR_REJECTED` | 400 | 坐标正确但轨迹不像人 |
| `TOO_MANY_ATTEMPTS` | 429 | 冷却或封禁中，带 `retry_after` |
| `INVALID_TICKET` | 403 | ticket 无效、过期、已消费或 IP 不匹配 |

---

## 7. 前端实现

### 7.1 页面结构（`static/index.html`）

```
页头：SLIDER CAPTCHA / 本地行为验证演示
卡片：登录表单（只读演示账号）+ 验证组件 + 登录按钮
验证组件：
  ├─ 触发按钮（260×50，左侧 6px 蓝色竖条）
  └─ 面板（340 宽）
       ├─ 顶部状态条（6px）
       ├─ 标题「请拖动滑块完成拼图」
       ├─ 图片舞台（302×201）：背景图 + 滑块图 + 结果提示条
       ├─ 轨道（302×18）：填充条 + 81×51 拖动按钮
       └─ 底部：关闭 / 刷新 / 品牌
调试区：展示服务端返回的请求与评分详情
```

`handle` 使用 `role="slider"` 并同步 `aria-valuenow`，属于基础可访问性处理；但键盘无法完成拖动（见第 10 节）。

### 7.2 样式（`static/style.css`）

按实测值定义 CSS 变量：主色 `#5381fd`、按钮浅色 `#6d93fe`、面板 `#2b2d30`、轨道 `#414447`、失败 `#ff5d39`、成功 `#4fc98a`。面板宽 340px，图片 302×201，轨道 302×18，按钮 81×51；按钮使用 `#6d93fe → #5381fd` 渐变。

状态类：

- `.panel-status.is-fail / .is-ok`：顶部条变色；
- `.result-tip.is-fail / .is-ok`：图片底部的结果条；
- `.panel.is-shaking`：失败抖动；
- `.handle.is-ok`：滑块按钮变为对勾；
- `.trigger.is-loading / .is-ok`：触发按钮的加载/成功态。

### 7.3 交互与轨迹采集（`static/captcha.js`）

前端只做三件事：取题、采集轨迹、提交；**不持有缺口坐标，也不做任何通过与否的判断**。

**坐标换算**：图片按原图等比缩放显示，`ratio = stage.clientWidth / image_w`。所有指针位移先除以 `ratio` 换回原图像素，服务端只认这个坐标系：

```js
dx = (event.clientX - startClientX) / ratio
dy = (event.clientY - startClientY) / ratio
offset = clamp(dx, 0, max_offset)
```

**轨迹**：

- `pointerdown` 时重置并写入 `{x:0, y:0, t:0}`；
- `pointermove` 每帧追加 `{x: offset, y: dy, t: now - start}`；
- `pointerup` 补一个结束点，保证终点与 `x_end` 一致；
- `pointermove/up/cancel` 绑定在 `window` 上，指针移出按钮也能继续拖动。

**提交**：

```js
x_end = piece_x + offset     // 滑块左边缘在原图中的最终坐标
duration = track[last].t     // 仅用于展示；服务端用轨迹自行计算
```

**状态机**：

| 状态 | 触发 | 行为 |
|---|---|---|
| 初始 | 页面加载 | 触发按钮可见，面板隐藏 |
| 取题中 | 点击触发 | 按钮「验证中」+ spinner，请求 init |
| 拖动中 | pointerdown/move | 滑块与轨道填充跟随，轨迹累积 |
| 成功 | `ok: true` | 顶部条变绿、滑块变对勾、按钮「验证成功」，900ms 后收起面板并启用登录 |
| 失败 | 400 | 顶部条变红、提示「验证失败 请重新尝试」、面板抖动；900ms 后自动换新题 |
| 冷却 | 429 | 收起面板，按钮显示「请稍后再试（Ns）」倒计时，期间禁用 |
| 换题失败 | init 失败 | 作废本地 challenge，标题提示「刷新失败，请关闭后重试」，防止继续提交已被删除的 id |

另外：`Esc` 关闭面板；关闭面板会清空本地 challenge；登录失败会清空 ticket 并要求重新验证。

---

## 8. 开发过程中走的弯路（调试记录）

这一节记录会话中真实出现、并已解决的问题，保留它们比只写结论更有参考价值。

### 8.1 测试收集失败：静态目录还不存在

第一次跑 `pytest` 时报：

```
RuntimeError: Directory 'D:\code_house\python\slider_create\static' does not exist
```

原因不是测试写错，而是 `app.py` 在模块导入时执行 `create_app()`，其中 `StaticFiles(directory=STATIC_DIR)` 要求目录存在；当时前端还没写。解决方式是先把前端文件补齐，再跑测试。这也提示了模块级 `app = create_app()` 的副作用——如果后续要做纯后端测试，可考虑把挂载延迟到 lifespan 或让测试注入临时目录。

### 8.2 前端残留的无意义代码

`onRejected` 里出现了：

```js
els.handle.classList.add("is-ok");
els.handle.classList.remove("is-ok");
```

两行互相抵消，属于写代码时的残留，已删除。

### 8.3 换题失败后仍可拖动旧 challenge

`refreshChallenge()` 失败时，面板仍展开且 `verifying=false`，用户继续拖动会提交一个已被服务端删除（或因失败被消费）的 challenge，得到 409 并再记一次失败。修正：失败分支把 `state.challenge = null`，标题提示「刷新失败，请关闭后重试」，`pointerdown` 因没有 challenge 直接返回。

### 8.4 先算尺寸后显示面板，比例算错

`startVerification()` 最初先 `applyChallenge(data)` 再显示面板。面板隐藏时 `stage.clientWidth` 为 0，`ratio` 退化为 1，滑块尺寸与坐标全错。修正为：先 `panel.hidden = false`，再 `applyChallenge`，保证按真实布局宽度计算比例。

### 8.5 连续失败时抖动动画不重播

连续失败时 `is-shaking` 类已存在，CSS 动画不会重新触发。修正为标准做法：移除类 → 强制回流（读取 `offsetWidth`）→ 重新加类。

### 8.6 滑块与缺口不同高（用户验收发现）

见 1.4 与 3.3。服务端改为 `piece_y = answer_y`，删除已无用的 `PIECE_BOTTOM_GAP` 常量，同步更新模块 docstring、README，并新增测试 `test_piece_is_aligned_with_gap_row`。

### 8.7 Playwright 在 IAB 标签上无法点击

端到端验证时，`#trigger` 明明可见、`elementFromPoint` 也命中，但 Playwright 一直报：

```
Timeout waiting for click actionability
Playwright pointer probe returned no click point
```

判断是后台标签的命中检测失效（标签非前台时取不到点击点）。最终改用**页面内合成 PointerEvent** 完成点击与拖动：

```js
handle.dispatchEvent(new PointerEvent("pointerdown", {...}));
window.dispatchEvent(new PointerEvent("pointermove", {...}));
window.dispatchEvent(new PointerEvent("pointerup", {...}));
```

这满足了验证实现逻辑的需要，但也暴露了一个真实局限：**评分函数只能判断轨迹形状，挡不住合成事件**（见第 10 节）。

### 8.8 `remain_attempts` 比预期少

脚本轨迹第一次被拒时返回 `remain_attempts: 1`，而按「首次失败」预期应为 2。查看服务日志发现此前存在额外的 `POST verify`（非本轮脚本发起），失败计数因此累加。结论是计数逻辑正确、测试环境被额外请求干扰，不是缺陷。

---

## 9. 编码过程中修正的设计缺陷

### 9.1 把缺口坐标签进 token（安全缺陷）

设计阶段建议 token payload 含 `x/y/exp/nonce`，实现时也照此写了：

```python
signed = token.sign({"cid": ..., "x": answer_x, "exp": ...}, secret)
```

写测试时意识到问题：**签名只保证不可篡改，不保证不可读**。payload 是明文 base64，抓包或控制台解码就能拿到 `x`，等于把答案直接发给攻击者。

修正：token 只保留 `{"cid", "exp"}`，坐标只存在服务端 `ChallengeStore`。同时补了断言：

```python
payload = token.verify(data["token"], SECRET)
assert set(payload) == {"cid", "exp"}
```

这是整个开发过程中最重要的一次修正，也说明「加签」经常被误当成「加密」。

### 9.2 坐标校验与轨迹校验的顺序

实现选择先校验坐标、再评分：坐标超差直接返回 `POSITION_MISMATCH`，不进入评分。好处是响应语义清晰、失败原因可区分；代价是攻击者可以先解决坐标问题再针对评分调参——这在 `DEMO_SHOW_SCORE=1` 时尤其明显，所以生产开关必须关闭。

### 9.3 成功后的失败计数减半而不是清零

如果成功后清零，攻击者可以「猜中一次即洗白」，反复消耗。减半保留了历史风险信号，同时给真实用户留出恢复空间。

### 9.4 每张图只允许校验一次

`take()` 取出即删除。这条比「限制失败次数」更关键：4px 容差下，同一张图可反复尝试的成本很低。一次性挑战把盲试成本抬到「每试一次都要重新取题」，再叠加取题频率限制。

### 9.5 前端不参与判定

即使前端能算出缺口位置（Demo 里做端到端验证时确实用 canvas 分析出来了），判定仍只在服务端。前端代码里没有答案字段，也没有「通过条件」。

### 9.6 Demo 滑块取 72×72 而非实测 80×80

极验 4 实测切片为 80×80。Demo 采用 72×72，为缺口四周留出更稳定的边距，也便于在 302×201 的图上保证 `answer_x ≥ 150` 时仍有足够的拖动距离。README 与代码注释按 72 标注；对照表里的 80 属于极验实测值，两者不是同一个对象的尺寸。

---

## 10. 测试与验证

### 10.1 测试覆盖（当前 31 项全部通过）

| 文件 | 用例数 | 覆盖内容 |
|---|---|---|
| `test_token.py` | 9（4 + 5 个畸形参数） | 往返签名、篡改 payload、过期、错误密钥、空串/无分隔符/非法 base64/非对象 payload |
| `test_behavior.py` | 7 | 人类轨迹通过、脚本轨迹 0 分、过短、点数不足、零位移、乱序归一化、NaN 忽略 |
| `test_store.py` | 6 | 挑战一次性、TTL 过期、取题限频、失败冷却→封禁、成功减半、ticket 一次性 + IP 绑定 |
| `test_api.py` | 9 | 出题不泄露答案、滑块与缺口同高、错误坐标消费挑战、人类轨迹通过 + ticket 单次、正确坐标的脚本轨迹被拒、过期/篡改 token、封禁 IP、超长轨迹 422 |

本次整理时重新执行：

```
$ python -m pytest -q
31 passed, 1 warning in 2.34s
```

warning 来自 `starlette.testclient` 对 httpx 的弃用提示，与本项目逻辑无关。

### 10.2 浏览器端到端验证（开发期间记录）

| 路径 | 轨迹特征 | 结果 |
|---|---|---|
| 人类轨迹 | 30 步、余弦加减速、Y 抖动、1030ms、32 个采样点 | `200 OK`，`score 96`，签发 ticket；凭据登录成功 |
| 脚本轨迹 | 等间隔、零 Y 抖动、347ms、22 个采样点、**终点坐标正确** | `400 BEHAVIOR_REJECTED`，`score 52`，命中 5 条原因 |

脚本轨迹被拒时的原因：

```
拖动时长分布异常
采样间隔过于规律
水平轨迹缺少人类特征
速度曲线过于匀速
垂直方向没有自然抖动
```

人类轨迹只丢了 4 分，原因是单调比例为 1.0（没有产生真正的回退），该维度得 0.7 系数而不是 1.0：

```
score = 20 + 10 + 20 + (15 × 0.7) + 20 + 15 = 96
```

这组数字说明：**评分阈值确实能把「形状像脚本」的轨迹拦下来，即使坐标完全正确**；但 96 分也说明当前权重对「没有回退」的惩罚很轻，真实标定时需要重新分配。

### 10.3 界面验证

开发期间通过截图确认：

- 面板宽度、图片尺寸、轨道、按钮几何与极验 4 实测值一致；
- 缺口与滑块同高后可以直观对齐；
- 成功后顶部条变绿、滑块变对勾、面板收起、登录按钮可用；
- 失败时顶部条与提示条同步变红、面板抖动、随后自动换题；
- 调试区能看到 `x_end`、`answer_x`、`score`、`reasons`、`metrics`。

---

## 11. 当前状态与运行方式

### 11.1 当前状态（本文整理时核实）

| 项 | 状态 |
|---|---|
| 演示服务 | `http://127.0.0.1:8010/` 返回 200，仍在运行 |
| 测试 | 31 passed |
| conda 环境 `slider_demo` | 已创建（Python 3.13），**依赖尚未安装完成** |
| 代码 | `app.py` 234 行，`captcha/` 共 639 行，前端 1048 行，测试 434 行 |

### 11.2 启动

```bash
conda create -n slider_demo python=3.13 -y
conda run -n slider_demo python -m pip install -r requirements.txt
conda run -n slider_demo python -m uvicorn app:app --host 127.0.0.1 --port 8010
```

打开 <http://127.0.0.1:8010/>。

测试：

```bash
conda run -n slider_demo python -m pytest -q
```

环境变量：

| 变量 | 默认 | 说明 |
|---|---|---|
| `CAPTCHA_SECRET` | 随机生成 | token 签名密钥；不设置时每次重启更换，旧 token 全部失效 |
| `DEMO_SHOW_SCORE` | `1` | 是否回传坐标与评分详情；**生产必须为 0** |

### 11.3 文档与代码的两处不一致（已发现，待处理）

1. `README.md` 目录结构中写「测试（30 项）」，实际为 31 项（新增了滑块同高测试后未同步）。
2. `captcha/token.py` 模块开头仍写着「缺口坐标随 payload 一起签名」，与 9.1 修正后的实现不符。

两处都属于文档性陈述，不影响运行，但会误导后续维护者，建议一并修正。

---

## 12. 已知限制与生产化清单

按优先级排序：

### P0（不处理不能上线）

1. **存储换成 Redis**：`ChallengeStore` 是进程内字典，多 worker/多实例会各存一份。关键是保持 `take()` 的原子语义（`DEL` 返回值），不要「先 get 再 del」。
2. **关闭调试回传**：`DEMO_SHOW_SCORE=0`。当前失败响应会带 `answer_x` 和评分明细，方便演示，也方便攻击者逐轮调参。
3. **可信客户端 IP**：反向代理后 `request.client.host` 是代理地址，需要从可信 `X-Forwarded-For` 取值并校验代理白名单，否则频控可被绕过。
4. **密钥管理**：`CAPTCHA_SECRET` 必须固定并妥善保管；随机生成只适合 Demo。

### P1（安全强度）

5. **事件可信度**：未校验 `isTrusted`、无设备指纹、无环境校验。页面内构造的 PointerEvent 只要轨迹形状像人就能通过——这正是 Demo 端到端验证时使用的方法。
6. **抗识图**：缺口形状固定、无旋转缩放，模板匹配可以稳定解出位置。至少加入随机缺口轮廓；再加滑块旋转/缩放时，必须同步记录补偿量保证可解。
7. **阈值标定**：当前 6 维权重与区间是初始值。上线前先跑灰度「只记录不拦截」，积累真实通过/拒绝样本，再按分位点回填。触屏、手写笔、远程桌面、无障碍设备的轨迹分布差异很大，容易误伤。

### P2（体验与合规）

8. **无障碍**：滑块不支持键盘；键盘轨迹也会被判成机器。需要点选/语音等备用验证。
9. **图片素材**：当前背景由程序生成，无版权风险；换真实图片需确认授权。
10. **多语言与主题**：仅中文、深色面板；极验 4 支持多语言与亮/暗主题，如有需要再扩展。
11. **可观测性**：建议记录 `ip`、`ua_hash`、`challenge_id`、失败原因、评分指标与耗时，用于阈值标定和攻击分析。当前只有 uvicorn 访问日志与 Demo 调试区。

---

## 13. 复盘：这次开发做对了什么、代价是什么

### 做对的

- **先定安全模型再写代码**：明确了「答案在服务端 + 行为特征」两个支点，后续所有模块都围绕它展开。
- **先实测再复刻**：极验 4 的尺寸、配色、失败态不是凭印象写的，而是从 DOM 与 CSS 读出来的。
- **用测试发现设计错误**：token 泄露坐标的问题是在写接口测试时暴露的，而不是上线后。
- **一次性挑战 + 一次性 ticket + 频控**三者配合，把「坐标容差可盲试」的成本抬了起来。
- **评分只做辅助、不替代坐标校验**，职责边界清楚。

### 代价与教训

- **照搬参考产品会连它的取舍一起搬**：极验 4 的滑块固定左下角是它的设计，不是通用最优解；用户对不上就是硬伤。
- **行为评分不能证明「是人」**：它只能证明「轨迹看起来像人」。真要区分事件来源，需要浏览器侧的可信度信号，而这类信号本身也可被绕过。
- **Demo 与生产之间隔着一整套基础设施**：Redis、密钥、可信 IP、灰度标定、监控，缺一项都不能算完成。

---

## 附录 A：关键参数速查

| 参数 | 值 | 位置 |
|---|---|---|
| 图片尺寸 | 302 × 201 | `image.py` |
| 滑块尺寸 | 72 × 72 | `image.py` |
| 滑块初始位置 | x=6，y=answer_y | `image.py` |
| 缺口 x 范围 | 150–224 | `image.py` |
| 缺口 y 范围 | 8–121 | `image.py` |
| 最大水平位移 | 218 | `image.py` |
| 坐标容差 | ±4px | `app.py` |
| 挑战 TTL | 120s | `store.py` / `app.py` |
| 凭据 TTL | 300s | `store.py` |
| 失败窗口 | 600s | `store.py` |
| 冷却 / 封禁 | 5s / 1800s | `store.py` |
| 取题限频 | 20 次 / 60s | `store.py` |
| 轨迹通过分 | ≥ 65 | `behavior.py` |
| 最少采样点 | 8（低于直接 0 分） | `behavior.py` |
| 最短时长 | 250ms | `behavior.py` |
| 轨迹点上限 | 2000 | `app.py` |

## 附录 B：开发时间线

| 阶段 | 内容 | 产出 |
|---|---|---|
| 需求澄清 | 安全模型、交互流程、项目结构；确认「先不写代码」 | 设计规格（聊天中） |
| 参考产品调研 | 打开极验 4，处理隐私弹窗，触发面板，读取 DOM/CSS，捕获失败态 | 尺寸与配色实测值 |
| 后端实现 | `image.py` → `behavior.py` → `store.py` → `app.py` | 出题、校验、频控、凭据 |
| 前端实现 | `index.html` / `style.css` / `captcha.js` | 面板、拖动、轨迹、状态 |
| 测试 | token / behavior / store / api | 30 项通过 |
| 端到端 | 人类轨迹 96 分通过；脚本轨迹 52 分被拒 | 浏览器验证记录 |
| 清理与说明 | 删除缓存，补 README | 可运行 Demo |
| 验收修正 | 滑块与缺口同高；建立 `slider_demo` 环境 | 31 项通过，README 同步 |

## 附录 C：本次会话产出的文件

| 文件 | 说明 |
|---|---|
| `app.py` | 服务入口与三个接口 |
| `captcha/image.py` | 出题与出图 |
| `captcha/token.py` | HMAC 签名 |
| `captcha/store.py` | 挑战/失败/ticket 存储与频控 |
| `captcha/behavior.py` | 轨迹评分 |
| `static/index.html` | 页面结构 |
| `static/style.css` | 极验 4 风格样式 |
| `static/captcha.js` | 轨迹采集与交互 |
| `tests/helpers.py` | 人类/脚本轨迹生成器 |
| `tests/test_token.py` | token 测试 |
| `tests/test_behavior.py` | 评分测试 |
| `tests/test_store.py` | 存储与频控测试 |
| `tests/test_api.py` | 接口测试 |
| `requirements.txt` | 依赖清单 |
| `README.md` | 运行、接口、生产注意事项 |
| `docs/滑块验证码Demo开发过程.md` | 本文档 |
---

## 14. 第二轮：协议加固（v2）

### 14.1 需求与取舍

v1 的接口全部是明文：init 是 GET、verify 是 JSON，轨迹可被抓包直接重放或伪造。
本轮要求加上接近极验 4 的反爬强度（约 2/3），并且**不能照搬极验 4 的参数**，要有自己的加密特征。

极验 4 可迁移的思路只有三层：参数/载荷加密、轨迹与一次性标识（lot）绑定、环境与行为信号。
具体算法、字段名、信封结构全部重新设计：

| 能力 | 极验 4 的做法（不复用） | 本 Demo 的做法 |
|---|---|---|
| 参数加密 | WASM 内的参数加密 + WAF 载荷 | P-256 ECDH + HKDF + AES-256-GCM 信封 |
| 轨迹绑定 | `w` / `td_sign` 与 lot 绑定 | 链式 HMAC（密钥由 lot 派生）+ 序号/AAD |
| 一次性标识 | `lot_number` 贯穿取题与校验 | 8 字节 `lot`，同时进入 token 与轨迹摘要 |
| 环境信号 | 指纹 + 风险引擎 | 指纹摘要 + Fetch Metadata + UA 黑名单 |
| 工作量 | 无固定 PoW | 握手种子 + 12 bit 前导零 |

### 14.2 协议

```
handshake（明文）: client_pub + ts + nonce
  → sid, server_pub, pow{seed,bits}, ttl

init（加密）: pow 结果 + 指纹
  → 背景图/滑块图/几何/ lot / token

verify（加密）: 轨迹 + 链式摘要 + trusted + 拖前活动
  → 评分结果 + ticket

login（加密）: ticket
```

信封 `{v,sid,seq,ts,iv,ct}`，AAD 为 `sd1|{方向}|{sid}|{seq}`；
方向密钥由 HKDF 用不同 info 派生；序号严格递增；时间戳偏差 120s 内；
明文按 512 字节填充；错误响应也加密，只有握手是明文。

### 14.3 关键实现

- `captcha/crypto.py`：ECDH/HKDF/AES-GCM、PoW 校验与求解、链式摘要、量化规则；
- `captcha/session.py`：会话 TTL、IP 绑定、序号推进（解密成功才推进）、握手限频、容量上限；
- `captcha/guards.py`：Fetch Metadata + Origin + UA + 语言头；指纹字段校验与摘要；
- `captcha/behavior.py`：新增「拖前指针活动」维度，权重重新分配为 18/8/18/14/18/14/10；
- `static/transport.js`：浏览器侧握手、PoW 求解、信封收发、Canvas/WebGL 指纹、轨迹摘要；
- `static/captcha.js`：采集 `isTrusted` 与拖前活动，提交时计算链式摘要；
- 拼图块从 72×72 改为 60×72（56×56 正方体 + 12px 凸起 + 2px 描边余量），描边加粗到 2px；
  缺口按「抠图」实现：原图压暗 50%、轻微去饱和、保留纹理，再叠内阴影与极细高光边，
  而不是填一块灰色；背景改为斜向渐变 + 半透明几何色块 + 光斑 + 颗粒 + 暗角，
  滑块加入磨砂蒙层与顶部高光，整体比例和质感接近极验 4 的浅色主题。

### 14.4 本轮踩到的问题

1. **`async` 工厂导致接口缺失**：`createTransport` 被写成 `async function`，调用方拿到的其实是 Promise，
   `transport.ensure` 为 undefined。改为同步工厂，并给前端 catch 增加 `clientError` 调试输出。
2. **静态资源 304 缓存**：修改 `transport.js` 后浏览器仍用旧文件（服务端返回 304），
   加 `?v=2` 版本号解决。这个坑在纯前端调试里很常见。
3. **后台标签的定时器节流**：用 `setTimeout` 模拟人类拖动时，30 步实际耗时 30 秒，
   服务端记录 `duration=29928` 并判定异常。改用 `performance.now()` 忙等产生真实间隔，
   得到 `duration=803ms`、28 个采样点，评分 96。
4. **客户端先组载荷后握手**：PoW 结果在握手中产生，测试客户端第一版在握手前就取了 `pow`，
   导致第一次 init 必然 `POW_INVALID`。前端已在 `requestChallenge` 里先 `await ensure()`。

### 14.5 验证结果

- 单元/接口测试 **72 项全部通过**（加密信封、序号、PoW、指纹、完整性、事件可信度、频控、评分）。
- 浏览器实测（`DEMO_ALLOW_UNTRUSTED=1`）：
  - 握手 + PoW + 加密出题成功，图片正常；
  - 人类轨迹：`duration 803ms`，`score 96`，票据签发，加密登录成功；
  - 轨迹摘要错误、令牌篡改、序号跳变均被对应错误码拒绝。
- 严格模式（默认）：相同轨迹、正确坐标、正确时长，因 `isTrusted=false` 返回
  `UNTRUSTED_EVENT`，界面显示验证失败。

### 14.6 剩余风险

- 指纹与 `isTrusted` 在“运行整页 JS”的对手面前都可伪造，只能提高成本；
- 握手公钥依赖 TLS 保证来源，纯 HTTP 下可被中间人替换；
- 缺口轮廓固定，模板匹配仍可解位置（未做旋转/缩放抗识图）；
- 会话与挑战仍是进程内存储，多 worker 需换 Redis；
- `DEMO_SHOW_SCORE` 会把答案和评分回传给客户端，生产必须关闭。

---

## 15. 第三轮：接口分密钥与响应结构（协议 v2）

### 15.1 需求

1. verify 的成功与失败不应共用同一组字段（原来都是 `ok/code/message`）。
2. 各接口的加密方式不能完全一致：四个接口共用同一对 AES 密钥与同一个 AAD 模板，
   只是靠序号不同来防互换，属于“参数相同、靠约定约束”的弱绑定。

### 15.2 改动

**密钥按接口拆分**：

```
key = HKDF-SHA256(shared, salt=sid, info="sd2/{用途}/{方向}")
用途 ∈ {init, verify, login}，方向 ∈ {c2s, s2c}
```

同一会话内共 6 把派生密钥，每次请求按需派生（HKDF 成本可忽略），不在内存里常驻。
init 的密文拿到 verify 接口下会直接解密失败，不是靠序号碰巧错开来挡。

**AAD 带上用途**：`sd2|{用途}|{方向}|{sid}|{seq}`。跨接口、跨方向、跨会话、跨序号都无法顶替。

**填充粒度按接口区分**：init 1024 / verify 2048 / login 512；服务端解密后校验
`len(plaintext) % unit == 0`，长度不符合该接口约定的一律拒绝。填充算法同时修正为
“把固定开销算进目标长度”，保证补出来的明文一定是整数倍。

**协议版本升到 2**：信封 `v=2`，握手请求也带 `v=2`。

**响应结构改成判别联合**：

```json
// 成功
{"result":"ok","ticket":{"value":"t_…","expires_in":300,"scope":"demo.login"},"detail":{…}}
// 业务失败
{"result":"fail","failure":{"code":"POSITION_MISMATCH","message":"…","stage":"geometry",
 "retryable":true,"remaining_attempts":2},"detail":{…}}
// 传输层失败（明文）
{"result":"error","failure":{"code":"SESSION_INVALID","message":"…","stage":"transport",
 "retryable":true}}
```

成功响应不会出现 `failure`，失败响应不会出现 `ticket`/`grant`/`challenge`。
`stage` 取 transport / rate_limit / payload / challenge / integrity / trust / geometry /
behavior / credential，`retryable` 表示换题重试是否有意义。

init 的成功响应改成 `{"result":"ok","challenge":{…}}`；login 改成
`{"result":"ok","grant":{"subject":"demo","message":…}}`。

### 15.3 为什么不是“每个接口换一套算法”

换算法（比如 init 用 AES-GCM、verify 用 ChaCha20）不会增加实际强度：
攻击者拿到的是同一份客户端代码，换算法只是多写一个分支。真正起作用的是
**密钥分离 + AAD 绑定**——它保证一个信封不能被搬到另一个接口上使用。
所以算法保持 AES-256-GCM，变化集中在密钥派生、AAD 与填充这三个参数上。

### 15.4 验证

- 测试 78 项全部通过；新增用例覆盖：init 密文换到 login 接口被拒（`ENVELOPE_INVALID`）、
  不同用途/方向的派生密钥两两不同、每个用途的填充粒度、失败结构字段。
- 浏览器实测：
  - 成功：`result=ok`，`ticket.value/expires_in/scope` 齐全，`detail.score=96`；
  - 失败：`result=fail`，`failure.code=POSITION_MISMATCH`、`stage=geometry`、
    `retryable=true`、`remaining_attempts=2`，同时带 `detail.delta`；
  - 登录：`grant.message=验证通过，登录成功（演示）`。

### 15.5 兼容性

协议 v2 的客户端与旧版不兼容：旧客户端发 `v=1` 信封会被判 `ENVELOPE_INVALID`。
静态资源版本号同步升到 `?v=4`，避免浏览器继续使用缓存里的旧脚本。
