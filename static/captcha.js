/**
 * 滑块验证码前端。
 *
 * 只做三件事：
 * 1. 取题：拿到背景图、滑块图和签名 token；
 * 2. 采集 pointerdown → pointermove → pointerup 的完整轨迹（相对位移 + 时间戳）；
 * 3. 上报滑块终点与轨迹，由服务端判定。
 *
 * 前端不持有缺口坐标，也不参与任何“是否通过”的判断。
 */
(function () {
  "use strict";

  const HANDLE_WIDTH = 81;      // 与 CSS 中 .handle 的宽度保持一致
  const RESULT_HOLD_MS = 900;   // 成功/失败提示的停留时间

  const byId = (id) => document.getElementById(id);
  const round = (value) => Math.round(value * 10) / 10;
  const transport = window.SliderTransport.create();

  // 拖动前的指针活动统计：鼠标用户通常在页面上已有移动轨迹，脚本往往直接开拖
  const preStats = { moves: 0, lastX: 0, lastY: 0, active: false };

  const els = {
    trigger: byId("trigger"),
    triggerText: byId("triggerText"),
    panel: byId("panel"),
    statusBar: byId("statusBar"),
    headText: byId("headText"),
    stage: byId("stage"),
    bgImg: byId("bgImg"),
    pieceImg: byId("pieceImg"),
    resultTip: byId("resultTip"),
    trackFill: byId("trackFill"),
    handle: byId("handle"),
    closeBtn: byId("closeBtn"),
    refreshBtn: byId("refreshBtn"),
    loginBtn: byId("loginBtn"),
    loginNote: byId("loginNote"),
    debugBody: byId("debugBody"),
  };

  const state = {
    challenge: null,
    ticket: null,
    ratio: 1,          // 显示尺寸 / 原图像素的换算比例
    offset: 0,         // 当前水平位移（原图像素）
    lastY: 0,          // 最近一次的垂直位移，用于补齐结束采样点
    dragging: false,
    verifying: false,
    startClientX: 0,
    startClientY: 0,
    startTime: 0,
    track: [],
    cooldownTimer: 0,
    trusted: true,
    pre: { moves: 0, pointer: "" },
  };

  // ---------- UI 状态 ----------

  /**
   * 设置触发按钮文案与状态。
   *
   * @param {string} text 按钮文案。
   * @param {string} className ``is-loading`` / ``is-ok`` 或空字符串。
   */
  function setTrigger(text, className) {
    els.triggerText.textContent = text;
    els.trigger.classList.remove("is-loading", "is-ok");
    if (className) {
      els.trigger.classList.add(className);
    }
    els.trigger.disabled = false;
  }

  /**
   * 切换结果提示条与顶部状态色。
   *
   * @param {"idle"|"ok"|"fail"} mode 结果状态。
   * @param {string} [text] 提示文案。
   */
  function showResult(mode, text) {
    els.statusBar.className = "panel-status" + (mode === "ok" ? " is-ok" : mode === "fail" ? " is-fail" : "");
    if (mode === "idle") {
      els.resultTip.hidden = true;
      return;
    }
    els.resultTip.hidden = false;
    els.resultTip.className = "result-tip" + (mode === "ok" ? " is-ok" : " is-fail");
    els.resultTip.textContent = text || "";
  }

  /** 展示服务端返回的校验详情，便于演示评分过程。 */
  function setDebug(value) {
    els.debugBody.textContent = JSON.stringify(value, null, 2);
  }

  // ---------- 取题 ----------

  /**
   * 请求一次新挑战。
   *
   * @returns {Promise<object|null>} 成功返回挑战数据，失败返回 null（UI 已处理）。
   */
  async function requestChallenge() {
    try {
      // 先完成握手（含 PoW 与指纹采集），再组请求载荷
      await transport.ensure();
      const { status, data } = await transport.post(
        "/api/captcha/init",
        { pow: transport.pow, fp: transport.fingerprint },
        "init"
      );
      if (status >= 400 || data.result !== "ok") {
        const failure = data.failure || {};
        if (failure.code === "TOO_MANY_ATTEMPTS") {
          startCooldown(failure.retry_after || 5, failure.message || "请求过于频繁");
        } else {
          setTrigger("获取失败，点击重试", "");
        }
        return null;
      }
      return data.challenge;
    } catch (error) {
      setDebug({ clientError: String((error && error.stack) || error) });
      setTrigger("连接失败，点击重试", "");
      return null;
    }
  }

  /** 把挑战数据渲染到面板上。 */
  function applyChallenge(data) {
    state.challenge = data;
    state.ratio = els.stage.clientWidth / data.image_w || 1;

    els.bgImg.src = data.bg;
    els.pieceImg.src = data.piece;
    els.pieceImg.style.width = `${data.piece_w * state.ratio}px`;
    els.pieceImg.style.height = `${data.piece_h * state.ratio}px`;
    els.pieceImg.style.left = `${data.piece_x * state.ratio}px`;
    els.pieceImg.style.top = `${data.piece_y * state.ratio}px`;

    state.trusted = true;
    resetSlider();
  }

  /** 重置滑块、提示与轨迹状态。 */
  function resetSlider() {
    state.offset = 0;
    state.lastY = 0;
    state.track = [];
    state.dragging = false;
    els.pieceImg.style.transform = "translateX(0px)";
    els.handle.style.transform = "translateX(0px)";
    els.handle.classList.remove("is-dragging", "is-ok");
    els.trackFill.style.width = "0px";
    els.handle.setAttribute("aria-valuenow", "0");
    els.panel.classList.remove("is-shaking");
    els.headText.textContent = "请拖动滑块完成拼图";
    showResult("idle");
  }

  // ---------- 拖动与轨迹采集 ----------

  function maxOffset() {
    return state.challenge ? state.challenge.max_offset : 0;
  }

  function renderSlider() {
    const px = state.offset * state.ratio;
    els.pieceImg.style.transform = `translateX(${px}px)`;
    els.handle.style.transform = `translateX(${px}px)`;
    els.trackFill.style.width = `${Math.min(px + HANDLE_WIDTH / 2, els.stage.clientWidth)}px`;

    const limit = maxOffset();
    els.handle.setAttribute(
      "aria-valuenow",
      limit ? String(Math.round((state.offset / limit) * 100)) : "0"
    );
  }

  function onPointerDown(event) {
    if (!state.challenge || state.dragging || state.verifying) {
      return;
    }
    if (event.button !== undefined && event.button !== 0) {
      return;
    }
    state.dragging = true;
    state.startClientX = event.clientX;
    state.startClientY = event.clientY;
    state.startTime = performance.now();
    state.offset = 0;
    state.lastY = 0;
    state.track = [{ x: 0, y: 0, t: 0 }];
    // 记录拖动前的指针活动与事件可信度，随验证请求一起上报
    state.pre = { moves: preStats.moves, pointer: event.pointerType || "mouse" };
    state.trusted = event.isTrusted;
    preStats.moves = 0;
    preStats.active = false;
    els.handle.classList.add("is-dragging");
    event.preventDefault();
  }

  function onPointerMove(event) {
    if (!state.dragging) {
      return;
    }
    state.trusted = state.trusted && event.isTrusted;
    // 位移换算回原图像素，服务端只认这个坐标系
    const dx = (event.clientX - state.startClientX) / state.ratio;
    const dy = (event.clientY - state.startClientY) / state.ratio;
    state.offset = Math.min(Math.max(dx, 0), maxOffset());
    state.lastY = dy;
    state.track.push({
      x: round(state.offset),
      y: round(dy),
      t: Math.round(performance.now() - state.startTime),
    });
    renderSlider();
  }

  function onPointerUp(event) {
    if (!state.dragging) {
      return;
    }
    state.trusted = state.trusted && event.isTrusted;
    state.dragging = false;
    els.handle.classList.remove("is-dragging");
    state.track.push({
      x: round(state.offset),
      y: round(state.lastY),
      t: Math.round(performance.now() - state.startTime),
    });
    void submitAttempt();
  }

  // ---------- 校验 ----------

  /** 把终点位置、完整轨迹与链式摘要提交给服务端。 */
  async function submitAttempt() {
    if (!state.challenge || state.verifying) {
      return;
    }
    state.verifying = true;

    const last = state.track[state.track.length - 1];
    const xEnd = round(state.challenge.piece_x + state.offset);

    try {
      // 轨迹摘要绑定会话、挑战与一次性 lot，服务端会用同样顺序重算
      const chain = await transport.chainDigest(
        state.challenge.lot,
        state.challenge.challenge_id,
        state.track
      );
      const payload = {
        challenge_id: state.challenge.challenge_id,
        token: state.challenge.token,
        track: state.track,
        x_end: xEnd,
        duration: last.t,
        chain,
        trusted: state.trusted,
        pre: state.pre,
      };

      const { status, data } = await transport.post("/api/captcha/verify", payload, "verify");
      setDebug({
        request: { x_end: xEnd, duration: last.t, points: payload.track.length },
        response: data,
      });
      if (status === 200 && data.result === "ok" && data.verified === true &&
          typeof data.ticket?.value === "string" && data.ticket.value) {
        onVerified(data);
      } else if (status >= 400 && data.result === "fail" && data.verified === false && data.failure?.code) {
        onRejected(data);
      } else {
        throw new Error(data.failure?.message || "响应格式异常");
      }
    } catch (error) {
      state.challenge = null;
      els.headText.textContent = "未完成校验，请刷新题目";
      setDebug({ clientError: String(error) });
      state.verifying = false;
    }
  }

  function onVerified(data) {
    // 成功响应里 ticket 是一个带有效期与作用域的对象，不只是裸字符串
    state.ticket = data.ticket.value;
    state.verifying = false;
    showResult("ok", "验证成功");
    els.handle.classList.add("is-ok");
    els.loginBtn.disabled = false;
    setTrigger("验证成功", "is-ok");
    window.setTimeout(() => {
      els.panel.hidden = true;
      els.trigger.hidden = false;
    }, RESULT_HOLD_MS);
  }

  function onRejected(data) {
    // 失败结构统一在 failure 字段里，带 code/stage/retryable
    const failure = data.failure || {};
    if (failure.code === "TOO_MANY_ATTEMPTS") {
      state.verifying = false;
      els.panel.hidden = true;
      startCooldown(failure.retry_after || 5, failure.message || "请求过于频繁");
      return;
    }

    showResult("fail", failure.message || "验证未通过，请重新尝试");

    // 移除后再强制回流，保证连续失败时抖动动画可以重新播放
    els.panel.classList.remove("is-shaking");
    void els.panel.offsetWidth;
    els.panel.classList.add("is-shaking");

    // 失败后挑战已在服务端作废，必须换一张新图再试
    window.setTimeout(() => {
      void refreshChallenge();
    }, RESULT_HOLD_MS);
  }

  /** 进入冷却：禁用按钮并倒计时，避免前端反复重试放大限流。 */
  function startCooldown(seconds, message) {
    window.clearInterval(state.cooldownTimer);
    els.panel.hidden = true;
    els.trigger.hidden = false;
    els.trigger.disabled = true;
    els.trigger.classList.remove("is-loading", "is-ok");

    let remain = Math.max(1, Math.ceil(seconds));
    els.triggerText.textContent = `${message}（${remain}s）`;
    state.cooldownTimer = window.setInterval(() => {
      remain -= 1;
      if (remain <= 0) {
        window.clearInterval(state.cooldownTimer);
        state.cooldownTimer = 0;
        setTrigger("点击按钮开始验证", "");
        return;
      }
      els.triggerText.textContent = `${message}（${remain}s）`;
    }, 1000);
  }

  // ---------- 流程入口 ----------

  /** 点击触发按钮：取题后展开面板。 */
  async function startVerification() {
    if (state.verifying || state.cooldownTimer) {
      return;
    }
    state.ticket = null;
    els.loginBtn.disabled = true;
    els.loginNote.hidden = true;
    state.verifying = true;
    setTrigger("验证中", "is-loading");
    els.trigger.disabled = true;

    const data = await requestChallenge();
    if (!data) {
      state.verifying = false;
      return;
    }
    // 先展示面板再取尺寸，保证响应式缩放时比例换算正确
    els.trigger.hidden = true;
    els.panel.hidden = false;
    applyChallenge(data);
    state.verifying = false;
  }

  /** 换一道新题，保持面板展开。 */
  async function refreshChallenge() {
    state.verifying = true;
    const data = await requestChallenge();
    if (data) {
      applyChallenge(data);
      els.trigger.hidden = true;
      els.panel.hidden = false;
    } else if (!els.panel.hidden) {
      // 换题失败时作废本地挑战，避免继续提交一个已被服务端删除的 id
      state.challenge = null;
      els.headText.textContent = "刷新失败，请关闭后重试";
    }
    state.verifying = false;
  }

  function closePanel() {
    els.panel.hidden = true;
    els.panel.classList.remove("is-shaking");
    els.trigger.hidden = false;
    state.challenge = null;
    state.verifying = false;
    if (!state.ticket) {
      setTrigger("点击按钮开始验证", "");
    }
  }

  // ---------- 业务侧：凭票据登录 ----------

  async function loginWithTicket() {
    if (!state.ticket) {
      return;
    }
    els.loginBtn.disabled = true;
    try {
      const { data } = await transport.post("/api/demo/login", { ticket: state.ticket }, "login");
      const passed = data.result === "ok";
      els.loginNote.hidden = false;
      els.loginNote.textContent = passed
        ? (data.grant && data.grant.message) || "登录成功"
        : (data.failure && data.failure.message) || "登录失败";
      els.loginNote.classList.toggle("is-ok", passed);
      els.loginNote.classList.toggle("is-fail", !passed);

      if (!passed) {
        // 凭据已被消费，需要重新验证
        state.ticket = null;
        setTrigger("点击按钮开始验证", "");
      }
    } catch (error) {
      els.loginNote.hidden = false;
      els.loginNote.textContent = "网络异常，请重试";
      els.loginNote.classList.add("is-fail");
      els.loginBtn.disabled = false;
    }
  }

  // ---------- 事件绑定 ----------

  els.trigger.addEventListener("click", () => {
    void startVerification();
  });
  els.handle.addEventListener("pointerdown", onPointerDown);
  // 统计拖动前的指针活动；该信号只能由真实输入产生，脚本通常直接跳到滑块
  window.addEventListener("pointermove", (event) => {
    if (state.dragging) {
      return;
    }
    if (preStats.active && (event.clientX !== preStats.lastX || event.clientY !== preStats.lastY)) {
      preStats.moves = Math.min(preStats.moves + 1, 1000);
    }
    preStats.active = true;
    preStats.lastX = event.clientX;
    preStats.lastY = event.clientY;
  });
  window.addEventListener("pointermove", onPointerMove);
  window.addEventListener("pointerup", onPointerUp);
  window.addEventListener("pointercancel", onPointerUp);
  els.closeBtn.addEventListener("click", closePanel);
  els.refreshBtn.addEventListener("click", () => {
    if (!state.verifying) {
      void refreshChallenge();
    }
  });
  els.loginBtn.addEventListener("click", () => {
    void loginWithTicket();
  });
  window.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !els.panel.hidden) {
      closePanel();
    }
  });
})();