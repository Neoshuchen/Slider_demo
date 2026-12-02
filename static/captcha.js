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
  const roundCoord = (value) => Math.round(value * 10) / 10;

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
    round: null,       // 换题即创建新会话；只允许当前轮次更新界面
    expiresAt: 0,
    expiryTimer: 0,
    ratio: 1,          // 显示尺寸 / 原图像素的换算比例
    offset: 0,         // 当前水平位移（原图像素）
    pointerId: null,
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

  /** 使用服务端公布的有效期更新当前题目或票据的本地截止时间，最终期限由服务端裁决。 */
  function setExpiry(seconds) {
    window.clearTimeout(state.expiryTimer);
    state.expiresAt = performance.now() + seconds * 1000;
    const round = state.round;
    state.expiryTimer = window.setTimeout(() => {
      if (state.round === round) expireIfNeeded();
    }, seconds * 1000);
  }

  /** 检查当前轮次是否过期并更新可操作状态；后台标签页也在点击时重新核对。 */
  function expireIfNeeded() {
    if (state.verifying || performance.now() < state.expiresAt) return false;
    if (state.ticket) {
      state.ticket = null;
      els.loginBtn.disabled = true;
      closePanel();
      setTrigger("登录凭据已过期，点击重新验证", "");
    } else if (state.challenge) {
      resetSlider();
      state.challenge = null;
      els.headText.textContent = "题目已过期，请刷新";
    }
    return true;
  }

  // ---------- 取题 ----------

  /** 把挑战数据渲染到面板上。 */
  function applyChallenge(data) {
    state.challenge = data;
    setExpiry(data.expires_in);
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
    state.track = [];
    state.pointerId = null;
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
    if (!state.challenge || state.pointerId !== null || state.verifying || expireIfNeeded()) {
      return;
    }
    if (event.button !== undefined && event.button !== 0) {
      return;
    }
    state.pointerId = event.pointerId;
    state.startClientX = event.clientX;
    state.startClientY = event.clientY;
    state.startTime = performance.now();
    state.offset = 0;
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
    if (event.pointerId !== state.pointerId) {
      return;
    }
    state.trusted = state.trusted && event.isTrusted;
    // 位移换算回原图像素，服务端只认这个坐标系
    const dx = (event.clientX - state.startClientX) / state.ratio;
    const dy = (event.clientY - state.startClientY) / state.ratio;
    state.offset = Math.min(Math.max(dx, 0), maxOffset());
    state.track.push({
      x: roundCoord(state.offset),
      y: roundCoord(dy),
      t: Math.round(performance.now() - state.startTime),
    });
    renderSlider();
  }

  function onPointerUp(event) {
    if (event.pointerId !== state.pointerId) {
      return;
    }
    // 抬起事件可能带来最后一段位移，与移动事件共用坐标换算。
    onPointerMove(event);
    state.pointerId = null;
    els.handle.classList.remove("is-dragging");
    void submitAttempt();
  }

  // ---------- 校验 ----------

  /** 把终点位置、完整轨迹与链式摘要提交给服务端。 */
  async function submitAttempt() {
    if (!state.challenge || state.verifying || expireIfNeeded()) {
      return;
    }
    state.verifying = true;

    const round = state.round;
    const challenge = state.challenge;
    const evidence = {
      track: state.track,
      x_end: roundCoord(challenge.piece_x + state.track.at(-1).x),
      trusted: state.trusted,
      pre: state.pre,
    };
    try {
      const data = await round.verify(challenge, evidence);
      if (round !== state.round) return;
      state.challenge = null;
      // 票据仅交给登录接口；调试面板只显示操作结果与可公开的诊断。
      setDebug({ result: data.result, verified: data.verified, failure: data.failure, detail: data.detail });
      if (data.result === "ok") {
        onVerified(data, round);
      } else {
        onRejected(data, round);
      }
    } catch (error) {
      if (round !== state.round) return;
      state.challenge = null;
      els.headText.textContent = "未完成校验，请刷新题目";
      setDebug({ clientError: String(error) });
      state.verifying = false;
    }
  }

  function onVerified(data, round) {
    // 成功响应里 ticket 是一个带有效期与作用域的对象，不只是裸字符串
    state.ticket = data.ticket.value;
    setExpiry(data.ticket.expires_in);
    state.verifying = false;
    showResult("ok", "验证成功");
    els.handle.classList.add("is-ok");
    els.loginBtn.disabled = false;
    setTrigger("验证成功", "is-ok");
    window.setTimeout(() => {
      if (round !== state.round) return;
      els.panel.hidden = true;
      els.trigger.hidden = false;
    }, RESULT_HOLD_MS);
  }

  function onRejected(data, round) {
    const failure = data.failure;
    if (failure.action === "wait") {
      startCooldown(failure.retry_after, failure.message);
      return;
    }
    showResult("fail", data.result === "error" ? "未完成校验：" + failure.message : failure.message);
    if (failure.action === "stop") {
      state.verifying = false;
      return;
    }

    // 移除后再强制回流，保证连续失败时抖动动画可以重新播放
    els.panel.classList.remove("is-shaking");
    void els.panel.offsetWidth;
    els.panel.classList.add("is-shaking");

    // 失败后挑战已在服务端作废，必须换一张新图再试
    window.setTimeout(() => {
      if (round === state.round) void refreshChallenge();
    }, RESULT_HOLD_MS);
  }

  /** 进入冷却：禁用按钮并倒计时，避免前端反复重试放大限流。 */
  function startCooldown(seconds, message) {
    window.clearTimeout(state.expiryTimer);
    state.round = null;
    state.verifying = false;
    state.challenge = null;
    state.ticket = null;
    els.loginBtn.disabled = true;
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

  /** 开始或刷新一轮验证；关闭面板或再次换题后忽略旧请求的结果。 */
  async function refreshChallenge() {
    window.clearTimeout(state.expiryTimer);
    const round = window.SliderTransport.create();
    state.round = round;
    state.challenge = null;
    state.ticket = null;
    state.pointerId = null;
    els.loginBtn.disabled = true;
    els.loginNote.hidden = true;
    state.verifying = true;
    setTrigger("验证中", "is-loading");
    els.trigger.disabled = true;
    try {
      const data = await round.init();
      if (state.round !== round) return;
      if (data.result !== "ok") {
        closePanel();
        if (data.failure.action === "wait") startCooldown(data.failure.retry_after, data.failure.message);
        else setTrigger(data.failure.message + "，点击重试", "");
        return;
      }
      // 展开后才有真实的布局宽度，图片与指针使用同一缩放比例。
      els.trigger.hidden = true;
      els.panel.hidden = false;
      applyChallenge(data.challenge);
    } catch (error) {
      if (state.round !== round) return;
      closePanel();
      setDebug({ clientError: String(error) });
      setTrigger("取题失败，点击重试", "");
    } finally {
      if (state.round === round) state.verifying = false;
    }
  }

  function closePanel() {
    state.pointerId = null;
    els.panel.hidden = true;
    els.panel.classList.remove("is-shaking");
    els.trigger.hidden = false;
    state.challenge = null;
    state.verifying = false;
    if (!state.ticket) {
      window.clearTimeout(state.expiryTimer);
      state.round = null;
      setTrigger("点击按钮开始验证", "");
    }
  }

  // ---------- 业务侧：凭票据登录 ----------

  async function loginWithTicket() {
    if (!state.ticket || expireIfNeeded()) {
      return;
    }
    const round = state.round;
    const ticket = state.ticket;
    window.clearTimeout(state.expiryTimer);
    state.ticket = null;
    els.loginBtn.disabled = true;
    try {
      const data = await round.login(ticket);
      if (state.round !== round) return;
      const passed = data.result === "ok";
      els.loginNote.hidden = false;
      els.loginNote.textContent = passed ? data.grant.message : data.failure.message;
      els.loginNote.classList.toggle("is-ok", passed);
      els.loginNote.classList.toggle("is-fail", !passed);
      if (!passed && data.failure.action === "wait") {
        startCooldown(data.failure.retry_after, data.failure.message);
      } else {
        setTrigger("点击按钮开始验证", "");
      }
    } catch (error) {
      if (state.round !== round) return;
      // 请求可能已抵达服务端，因此重新验证，不自动重发一次性票据。
      setTrigger("点击按钮重新验证", "");
      els.loginNote.hidden = false;
      els.loginNote.textContent = "未取得登录结果，请重新验证";
      els.loginNote.classList.remove("is-ok");
      els.loginNote.classList.add("is-fail");
    }
  }

  // ---------- 事件绑定 ----------

  els.trigger.addEventListener("click", () => {
    if (!state.verifying && !state.cooldownTimer) void refreshChallenge();
  });
  els.handle.addEventListener("pointerdown", onPointerDown);
  // 拖前指针活动仅作评分参考。
  window.addEventListener("pointermove", (event) => {
    if (state.pointerId !== null) {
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
  window.addEventListener("pointercancel", (event) => {
    // 系统接管手势只取消本次拖动，保留题目供用户重新操作。
    if (event.pointerId === state.pointerId) resetSlider();
  });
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
