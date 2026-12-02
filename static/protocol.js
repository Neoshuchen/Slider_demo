/** v3 的浏览器收包契约。只有验证通过的响应才会交给界面。 */
(() => {
  "use strict";

  let spec;
  let loading;

  /** 读取两端共用的 v3 协议表；并发请求共用一次读取，网络错误后允许重新加载。 */
  async function load() {
    if (!loading) {
      loading = fetch("/static/protocol-v3.json", { mode: "same-origin", signal: AbortSignal.timeout(30000) })
        .then(async response => {
          if (!response.ok) throw new Error("无法读取接口契约");
          const data = await response.json();
          expect(data.version === 3);
          spec = data;
          return data;
        }).catch(error => {
          loading = null;
          throw error;
        });
    }
    return loading;
  }

  const object = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
  const string = (v) => typeof v === "string" && v.length > 0;
  const positive = (v) => Number.isSafeInteger(v) && v > 0;
  const fresh = (v) => Number.isSafeInteger(v) && Math.abs(Math.floor(Date.now() / 1000) - v) <= spec.max_clock_skew;
  // 服务端签发 24 字节随机数，编码后的票据固定为前缀加 32 个 Base64URL 字符。
  const ticketValue = /^t_[A-Za-z0-9_-]{32}$/;
  const png = (v) => string(v) && v.startsWith("data:image/png;base64,iVBORw0KGgo");

  /** 检查 value 是否具备全部 required 字段，且额外字段仅来自 optional，返回布尔值。 */
  function shape(value, required, optional = []) {
    return object(value) && required.every(k => Object.hasOwn(value, k)) &&
      Object.keys(value).every(k => required.includes(k) || optional.includes(k));
  }

  /** 协议条件 valid 为假时中断消费，避免界面从残缺数据推断授权。 */
  function expect(valid) {
    if (!valid) throw new Error("服务响应不符合当前接口契约");
  }

  function diagnostics(value) {
    if (value === undefined) return;
    expect(shape(value, ["x_end", "points"], ["score", "metrics", "reasons", "reason_code"]));
    expect(Number.isFinite(value.x_end) && positive(value.points));
    if ("score" in value) expect(Number.isInteger(value.score) && value.score >= 0 && value.score <= 100);
    if ("reason_code" in value) expect(string(value.reason_code));
    if ("reasons" in value) expect(Array.isArray(value.reasons) && value.reasons.every(string));
    if ("metrics" in value) expect(object(value.metrics) && Object.values(value.metrics).every(Number.isFinite));
  }

  /** 按实际 HTTP status、接口 op 与 plain 通道验证错误，返回可供页面处理的 body。 */
  function readFailure(body, status, op, plain) {
    const decision = !plain && op === "verify";
    const keys = decision ? ["result", "verified", "failure"] : ["result", "failure"];
    expect(shape(body, keys, decision ? ["detail"] : []));
    expect(body.result === (plain ? "error" : "fail") && (!decision || body.verified === false));
    const f = body.failure;
    expect(shape(f, ["code", "stage", "action", "message"], status === 429 ? ["retry_after"] : []));
    // 握手额度错误仅能从握手端点返回；其余错误必须属于当前通道与业务步骤。
    const allowed = plain ? spec.transport_errors : spec.business_errors[op];
    expect(allowed.includes(f.code) || (plain && op === "handshake" && f.code === "TOO_MANY_HANDSHAKE"));
    const [codeStatus, stage, action] = spec.errors[f.code];
    expect(status === codeStatus && f.stage === stage && f.action === action && string(f.message));
    if (action === "wait") expect(positive(f.retry_after));
    diagnostics(body.detail);
    return body;
  }

  /** 根据实际 status 和本次 nonce 验证明文握手 body，返回会话参数或传输错误。 */
  function readHandshake(body, status, nonce) {
    if (status !== 200) return readFailure(body, status, "handshake", true);
    expect(shape(body, ["v", "result", "sid", "nonce", "pub", "pow", "ts", "ttl"]));
    expect(body.v === 3 && body.result === "ok" && body.nonce === nonce && fresh(body.ts));
    expect(string(body.sid) && body.sid.startsWith("s_") && body.sid.length <= 64 && positive(body.ttl));
    expect(string(body.pub) && body.pub.length === 87 && shape(body.pow, ["seed", "bits"]));
    expect(string(body.pow.seed) && body.pow.seed.length === 22 && positive(body.pow.bits) && body.pow.bits <= 16);
    return body;
  }

  /** 校验已认证的 body 与 op、实际 HTTP status 一致，返回完整的业务响应。 */
  function readBusiness(body, status, op) {
    if (status !== 200) return readFailure(body, status, op, false);
    expect(body?.result === "ok");
    if (op === "init") {
      expect(shape(body, ["result", "challenge"]));
      const c = body.challenge;
      expect(shape(c, ["challenge_id", "token", "lot", "bg", "piece", "image_w", "image_h",
        "piece_w", "piece_h", "piece_x", "piece_y", "max_offset", "expires_in"]));
      expect([c.challenge_id, c.token, c.lot].every(string) && png(c.bg) && png(c.piece));
      expect([c.image_w, c.image_h, c.piece_w, c.piece_h, c.max_offset, c.expires_in].every(positive));
      expect([c.piece_x, c.piece_y].every(n => Number.isSafeInteger(n) && n >= 0));
      expect(c.piece_x + c.piece_w + c.max_offset <= c.image_w && c.piece_y + c.piece_h <= c.image_h);
    } else if (op === "verify") {
      expect(shape(body, ["result", "verified", "ticket"], ["detail"]) && body.verified === true);
      const t = body.ticket;
      expect(shape(t, ["value", "scope", "expires_in"]) && t.scope === "demo.login");
      expect(string(t.value) && ticketValue.test(t.value) && positive(t.expires_in));
      diagnostics(body.detail);
    } else {
      expect(op === "login" && shape(body, ["result", "grant"]));
      expect(shape(body.grant, ["subject", "message"]) && body.grant.subject === "demo" && string(body.grant.message));
    }
    return body;
  }

  window.SliderProtocol = { load, shape, expect, fresh, readHandshake, readFailure, readBusiness };
})();
