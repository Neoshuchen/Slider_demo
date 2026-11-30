/**
 * 加密传输层（协议 v2）。
 *
 * 流程：P-256 ECDH 握手 → 按“接口用途 + 方向”用 HKDF 派生独立 AES-256-GCM 密钥
 * → 每个请求封装成 {v, op, sid, seq, ts, iv, ct} 信封，AAD 为
 * `sd2|{用途}|{方向}|{sid}|{seq}`。init / verify / login 的密钥与填充粒度
 * 各不相同，信封不能跨接口复用。
 *
 * 另提供：工作量证明求解、设备指纹采集、轨迹链式摘要。
 */
(function () {
  "use strict";

  const PROTOCOL_VERSION = 2;
  const TEXT = new TextEncoder();
  // 每个接口使用不同填充粒度，密文长度也带上接口特征
  const PAD_BUCKETS = { init: 1024, verify: 2048, login: 512 };
  const PAD_OVERHEAD = 8; // 追加 `,"_p":""` 的固定字符数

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

  async function importAesKey(raw) {
    return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  }

  /** 按接口用途与方向取密钥，首次使用时派生并缓存到当前会话。 */
  async function keyFor(current, purpose, direction) {
    const id = `${purpose}/${direction}`;
    let key = current.keys.get(id);
    if (!key) {
      key = await importAesKey(
        await hkdf(current.shared, current.sid, `sd2/${purpose}/${direction}`)
      );
      current.keys.set(id, key);
    }
    return key;
  }

  // ---------- 信封 ----------

  function padPayload(payload, unit) {
    if (Object.prototype.hasOwnProperty.call(payload, "_p")) {
      throw new Error("保留字段冲突");
    }
    const raw = JSON.stringify(payload);
    const length = TEXT.encode(raw).length;
    // 先把固定开销算进目标长度，保证补出来的明文是 unit 的整数倍
    const target = Math.max(unit, (Math.floor((length + PAD_OVERHEAD) / unit) + 1) * unit);
    const padded = Object.assign({}, payload, {
      _p: "a".repeat(target - length - PAD_OVERHEAD),
    });
    return JSON.stringify(padded);
  }

  async function seal(key, purpose, direction, sid, seq, payload) {
    if (!PAD_BUCKETS[purpose]) {
      throw new Error("未知接口用途");
    }
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: TEXT.encode(`sd2|${purpose}|${direction}|${sid}|${seq}`),
      },
      key,
      TEXT.encode(padPayload(payload, PAD_BUCKETS[purpose]))
    );
    return {
      v: PROTOCOL_VERSION,
      op: purpose,
      sid,
      seq,
      ts: Math.floor(Date.now() / 1000),
      iv: b64e(iv),
      ct: b64e(new Uint8Array(ciphertext)),
    };
  }

  async function openEnvelope(key, purpose, direction, sid, seq, envelope) {
    if (!envelope || envelope.v !== PROTOCOL_VERSION) {
      throw new Error("信封版本不支持");
    }
    if (envelope.op !== purpose || envelope.sid !== sid || envelope.seq !== seq) {
      throw new Error("响应信封与请求不匹配");
    }
    const plaintext = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: b64d(envelope.iv),
        additionalData: TEXT.encode(`sd2|${purpose}|${direction}|${sid}|${seq}`),
      },
      key,
      b64d(envelope.ct)
    );
    const payload = JSON.parse(new TextDecoder().decode(plaintext));
    delete payload._p;
    return payload;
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
    ctx.fillText("slider-captcha-v2", 4, 4);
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

  function createTransport() {
    let state = null;
    let connecting = null;

    async function handshake() {
      const pair = await crypto.subtle.generateKey(
        { name: "ECDH", namedCurve: "P-256" },
        true,
        ["deriveBits"]
      );
      const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));

      const response = await fetch("/api/captcha/handshake", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          v: PROTOCOL_VERSION,
          pub: b64e(publicKey),
          ts: Math.floor(Date.now() / 1000),
          nonce: b64e(crypto.getRandomValues(new Uint8Array(16))),
        }),
      });
      const data = await response.json();
      if (!response.ok || data.result !== "ok" || data.v !== PROTOCOL_VERSION) {
        throw new Error((data.failure && data.failure.message) || "握手失败");
      }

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

      state = {
        sid: data.sid,
        shared,
        keys: new Map(),
        seq: 0,
        pow: b64e(await solvePow(b64d(data.pow.seed), data.pow.bits)),
        fingerprint: await collectFingerprint(),
      };
      return state;
    }

    async function ensure() {
      if (state) {
        return state;
      }
      if (!connecting) {
        connecting = handshake().finally(() => {
          connecting = null;
        });
      }
      return connecting;
    }

    async function post(path, payload, purpose, allowRetry) {
      const current = await ensure();
      const seq = ++current.seq;
      const envelope = await seal(
        await keyFor(current, purpose, "c2s"),
        purpose,
        "c2s",
        current.sid,
        seq,
        payload
      );

      const response = await fetch(path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(envelope),
      });
      const body = await response.json();

      if (body && body.v === PROTOCOL_VERSION) {
        const decrypted = await openEnvelope(
          await keyFor(current, purpose, "s2c"),
          purpose,
          "s2c",
          current.sid,
          seq,
          body
        );
        return { status: response.status, data: decrypted };
      }

      // 会话层失败只能返回明文；重建会话后重试一次
      if (response.ok || body?.result !== "error" || !body.failure?.code) {
        throw new Error("缺少有效的加密响应");
      }
      const failure = body.failure;
      const retryable =
        failure &&
        failure.retryable &&
        ["SESSION_INVALID", "SEQ_MISMATCH", "ENVELOPE_INVALID"].includes(failure.code);
      if (allowRetry !== false && retryable) {
        state = null;
        // 轨迹绑定旧会话，需重新取题；取题请求则可以使用新握手的 PoW。
        if (purpose === "verify") return { status: response.status, data: body };
        const fresh = await ensure();
        if (purpose === "init") payload = { pow: fresh.pow, fp: fresh.fingerprint };
        return post(path, payload, purpose, false);
      }
      return { status: response.status, data: body };
    }

    async function chainDigest(lot, challengeId, samples) {
      const current = await ensure();
      const keyBytes = await hkdf(current.shared, lot, "sd2/traj");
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
          TEXT.encode(`sd2/traj|${current.sid}|${challengeId}|${lot}`)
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
      post,
      chainDigest,
      ensure,
      get pow() {
        return state ? state.pow : "";
      },
      get fingerprint() {
        return state ? state.fingerprint : null;
      },
      get sid() {
        return state ? state.sid : "";
      },
    };
  }

  window.SliderTransport = { create: createTransport };
})();