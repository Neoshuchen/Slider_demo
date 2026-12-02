/** 浏览器响应契约回归测试，用 Node 内置运行器加载页面实际使用的校验器。 */
const { test, before } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const staticDir = path.join(__dirname, "../static");
const spec = JSON.parse(fs.readFileSync(path.join(staticDir, "protocol-v3.json"), "utf8"));
const context = { window: {}, AbortSignal, fetch: async () => ({ ok: true, json: async () => spec }) };
vm.runInNewContext(fs.readFileSync(path.join(staticDir, "protocol.js"), "utf8"), context);
const protocol = context.window.SliderProtocol;
before(() => protocol.load());

const passed = { result: "ok", verified: true, ticket: { value: "t_" + "A".repeat(32), scope: "demo.login", expires_in: 30 } };
const grant = { result: "ok", grant: { subject: "demo", message: "登录成功" } };
const denied = { result: "fail", verified: false, failure: {
  code: "ATTEMPT_REJECTED", stage: "verification", action: "new_challenge", message: "请重新尝试",
} };

test("校验、登录的正面结果只能由各自的认证响应消费", () => {
  assert.equal(protocol.readBusiness(passed, 200, "verify"), passed);
  assert.equal(protocol.readBusiness(grant, 200, "login"), grant);
  assert.throws(() => protocol.readBusiness(passed, 200, "login"));
  assert.throws(() => protocol.readBusiness(grant, 200, "verify"));
  assert.throws(() => protocol.readFailure(passed, 200, "verify", true));
  assert.throws(() => protocol.readFailure(grant, 200, "login", true));
});

test("缺少授权、作用域错误、矛盾字段和错误的 HTTP 状态均不能放行", () => {
  for (const body of [
    { result: "ok" }, { ...passed, verified: false }, { ...passed, failure: denied.failure },
    { ...passed, ticket: { ...passed.ticket, scope: "other" } },
    { ...passed, ticket: { ...passed.ticket, expires_in: 0 } },
  ]) assert.throws(() => protocol.readBusiness(body, 200, "verify"));
  assert.throws(() => protocol.readBusiness({ result: "ok" }, 200, "login"));
  assert.throws(() => protocol.readBusiness(passed, 403, "verify"));
  assert.throws(() => protocol.readBusiness({ result: "ok", challenge: {} }, 200, "init"));
});

test("拒绝必须与通道、状态和动作一致，限流必须给出等待时间", () => {
  assert.equal(protocol.readBusiness(denied, 400, "verify"), denied);
  assert.throws(() => protocol.readBusiness({ ...denied, ticket: passed.ticket }, 400, "verify"));
  assert.throws(() => protocol.readBusiness(denied, 200, "verify"));
  const limited = { result: "error", failure: {
    code: "TOO_MANY_REQUESTS", stage: "rate_limit", action: "wait", message: "请等待", retry_after: 8,
  } };
  assert.equal(protocol.readFailure(limited, 429, "init", true), limited);
  assert.throws(() => protocol.readFailure(limited, 400, "init", true));
  delete limited.failure.retry_after;
  assert.throws(() => protocol.readFailure(limited, 429, "init", true));
});
