/** 滑块 v3 传输层。每轮握手使用一份 PoW，三个接口各自绑定路由、方向与 HTTP 状态。 */
(function () {
  "use strict";

  const PROTOCOL_VERSION = 3;
  let endpoints;
  const { load, shape, expect, fresh, readHandshake, readFailure, readBusiness } = window.SliderProtocol;
  const TEXT = new TextEncoder();
  const PAD_OVERHEAD = 8; // 追加 `,"_p":""` 的固定字符数
  const REQUEST_TIMEOUT_MS = 30_000; // 异常连接必须释放页面的验证中状态

  // ---------- 编码工具 ----------

  function b64e(bytes) {
    let binary = "";
    for (let offset = 0; offset < bytes.length; offset += 0x8000) {
      binary += String.fromCharCode.apply(null, bytes.subarray(offset, offset + 0x8000));
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function b64d(text) {
    const normalized = text.replace(/-/g, "+").replace(/_/g, "/");
    const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index++) {
      bytes[index] = binary.charCodeAt(index);
    }
    expect(b64e(bytes) === text);
    return bytes;
  }

  function concat(first, second) {
    const out = new Uint8Array(first.length + second.length);
    out.set(first, 0);
    out.set(second, first.length);
    return out;
  }

  function hex(bytes) {
    return Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
  }

  async function sha256(bytes) {
    return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  }

  // ---------- 密钥派生 ----------

  async function hkdf(shared, salt, info) {
    const base = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: TEXT.encode(salt), info: TEXT.encode(info) },
      base,
      256
    );
    return new Uint8Array(bits);
  }

  /** 按本轮共享密钥、用途与方向派生 AES 密钥，仅供当前收发使用。 */
  async function keyFor(current, purpose, direction) {
    const raw = await hkdf(current.shared, current.sid, `sd3/${purpose}/${direction}`);
    return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
  }

  // ---------- 信封 ----------

  function padPayload(payload, unit) {
    if (Object.prototype.hasOwnProperty.call(payload, "_p")) {
      throw new Error("保留字段冲突");
    }
    const raw = JSON.stringify(payload);
    const length = TEXT.encode(raw).length;
    // 先把固定开销算进目标长度，保证补出来的明文是 unit 的整数倍
    const overhead = Object.keys(payload).length ? PAD_OVERHEAD : PAD_OVERHEAD - 1;
    const target = Math.ceil((length + overhead) / unit) * unit;
    const padded = Object.assign({}, payload, {
      _p: "a".repeat(target - length - overhead),
    });
    return JSON.stringify(padded);
  }

  function aad(endpoint, direction, sid, seq, ts, status) {
    return TEXT.encode(`sd3|POST|${endpoint.path}|${direction}|${sid}|${seq}|${ts}|${status}`);
  }

  async function seal(key, purpose, sid, seq, payload) {
    const endpoint = endpoints[purpose];
    const ts = Math.floor(Date.now() / 1000);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad(endpoint, "c2s", sid, seq, ts, 0) },
      key, TEXT.encode(padPayload(payload, endpoint.bucket))
    );
    return { v: PROTOCOL_VERSION, op: purpose, sid, seq, ts, iv: b64e(iv),
      [endpoint.request]: b64e(new Uint8Array(ciphertext)) };
  }

  async function openEnvelope(key, purpose, sid, seq, envelope, status) {
    const endpoint = endpoints[purpose];
    expect(shape(envelope, ["v", "op", "sid", "seq", "ts", "iv", endpoint.response]));
    expect(envelope.v === PROTOCOL_VERSION && envelope.op === purpose &&
      envelope.sid === sid && envelope.seq === seq && fresh(envelope.ts));
    const iv = b64d(envelope.iv);
    expect(iv.length === 12);
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: aad(endpoint, "s2c", sid, seq, envelope.ts, status) },
      key, b64d(envelope[endpoint.response])
    );
    expect(plaintext.byteLength > 0 && plaintext.byteLength % endpoint.bucket === 0);
    const payload = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plaintext));
    expect(typeof payload?._p === "string");
    delete payload._p;
    return readBusiness(payload, status, purpose);
  }

  // ---------- 工作量证明 ----------

  function leadingZeroBits(bytes) {
    let bits = 0;
    for (const byte of bytes) {
      if (byte === 0) {
        bits += 8;
        continue;
      }
      bits += 8 - byte.toString(2).length;
      break;
    }
    return bits;
  }

  async function solvePow(seed, bits, limit) {
    const nonce = new Uint8Array(8);
    const view = new DataView(nonce.buffer);
    for (let counter = 0; counter < (limit || 1 << 20); counter++) {
      view.setUint32(4, counter);
      if (leadingZeroBits(await sha256(concat(seed, nonce))) >= bits) {
        return nonce.slice();
      }
    }
    throw new Error("工作量证明求解失败");
  }

  // ---------- 设备指纹 ----------

  async function canvasFingerprint() {
    const canvas = document.createElement("canvas");
    canvas.width = 180;
    canvas.height = 60;
    const ctx = canvas.getContext("2d");
    ctx.textBaseline = "top";
    ctx.font = "14px Arial";
    ctx.fillStyle = "#f60";
    ctx.fillRect(0, 0, 180, 60);
    ctx.fillStyle = "#069";
    ctx.fillText("slider-captcha-v3", 4, 4);
    ctx.fillStyle = "rgba(102,204,0,0.7)";
    ctx.beginPath();
    ctx.arc(120, 30, 18, 0, Math.PI * 2);
    ctx.fill();
    ctx.strokeStyle = "rgba(255,255,255,0.8)";
    ctx.strokeRect(80, 10, 60, 40);
    return hex(await sha256(TEXT.encode(canvas.toDataURL()))).slice(0, 24);
  }

  function rendererInfo() {
    try {
      const canvas = document.createElement("canvas");
      const gl = canvas.getContext("webgl") || canvas.getContext("experimental-webgl");
      if (!gl) {
        return "none";
      }
      const info = gl.getExtension("WEBGL_debug_renderer_info");
      return String(info ? gl.getParameter(info.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER) || "unknown");
    } catch (error) {
      return "error";
    }
  }

  async function collectFingerprint() {
    return {
      ua: navigator.userAgent,
      lang: navigator.language || "zh-CN",
      tz: Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC",
      sw: screen.width,
      sh: screen.height,
      dpr: window.devicePixelRatio || 1,
      hc: navigator.hardwareConcurrency || 1,
      mt: navigator.maxTouchPoints || 0,
      gl: rendererInfo(),
      ch: await canvasFingerprint(),
    };
  }

  // ---------- 会话 ----------

  function send(path, payload) {
    return fetch(path, {
      method: "POST", mode: "same-origin", redirect: "error", cache: "no-store",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload), signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
  }

  /** 创建一次独立验证轮次，返回取题、提交轨迹和核销票据三个方法。 */
  function createTransport() {
    let state = null;

    async function handshake() {
      ({ endpoints } = await load());
      const pair = await crypto.subtle.generateKey(
        { name: "ECDH", namedCurve: "P-256" },
        false,
        ["deriveBits"]
      );
      const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));

      const nonce = b64e(crypto.getRandomValues(new Uint8Array(16)));
      const response = await send("/api/captcha/handshake", {
        v: PROTOCOL_VERSION, pub: b64e(publicKey), ts: Math.floor(Date.now() / 1000), nonce,
      });
      const data = readHandshake(await response.json(), response.status, nonce);
      if (data.result === "error") return data;

      const serverKey = await crypto.subtle.importKey(
        "raw",
        b64d(data.pub),
        { name: "ECDH", namedCurve: "P-256" },
        false,
        []
      );
      const shared = new Uint8Array(
        await crypto.subtle.deriveBits({ name: "ECDH", public: serverKey }, pair.privateKey, 256)
      );

      state = { sid: data.sid, shared, seq: 0 };
      const pow = b64e(await solvePow(b64d(data.pow.seed), data.pow.bits));
      return post("init", { pow, fp: await collectFingerprint() });
    }

    async function post(purpose, payload) {
      const current = state;
      if (!current) throw new Error("会话未建立");
      const seq = ++current.seq;
      const envelope = await seal(await keyFor(current, purpose, "c2s"), purpose, current.sid, seq, payload);
      const response = await send(endpoints[purpose].path, envelope);
      const body = await response.json();
      // 明文仅可表示传输错误。业务拒绝也必须先认证，否则 UI 无法确认判定来源。
      if (body?.v !== PROTOCOL_VERSION) return readFailure(body, response.status, purpose, true);
      return openEnvelope(await keyFor(current, purpose, "s2c"), purpose, current.sid, seq, body, response.status);
    }

    async function chainDigest(lot, challengeId, samples) {
      const current = state;
      const keyBytes = await hkdf(current.shared, lot, "sd3/traj");
      const key = await crypto.subtle.importKey(
        "raw",
        keyBytes,
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"]
      );
      let tag = new Uint8Array(
        await crypto.subtle.sign(
          "HMAC",
          key,
          TEXT.encode(`sd3/traj|${current.sid}|${challengeId}|${lot}`)
        )
      );
      for (let index = 0; index < samples.length; index++) {
        const sample = samples[index];
        const step = TEXT.encode(
          `|${index}|${Math.floor(sample.x * 10 + 0.5)}|${Math.floor(sample.y * 10 + 0.5)}|${sample.t}`
        );
        tag = new Uint8Array(await crypto.subtle.sign("HMAC", key, concat(tag, step)));
      }
      return b64e(tag);
    }

    return {
      init: handshake,
      /** 对本轮 challenge 和 evidence.track 计算摘要，返回经验证的校验结果。 */
      async verify(challenge, evidence) {
        const chain = await chainDigest(challenge.lot, challenge.challenge_id, evidence.track);
        return post("verify", { challenge_id: challenge.challenge_id, token: challenge.token, ...evidence, chain });
      },
      /** 在同一会话中核销 ticket，返回授权或失败结果。 */
      login(ticket) {
        return post("login", { ticket });
      },
    };
  }

  window.SliderTransport = { create: createTransport };
})();
