import { test, describe } from "node:test";
import assert from "node:assert/strict";
import supertest from "supertest";
import { createApp } from "../src/app.js";

function mockCheckBreach(result) {
  return async () => result;
}

describe("GET /health", () => {
  test("returns status ok", async () => {
    const app = createApp();
    const res = await supertest(app).get("/health");
    assert.equal(res.status, 200);
    assert.deepEqual(res.body, { status: "ok" });
  });
});

describe("POST /v1/password/strength", () => {
  test("returns a strength analysis for a valid password (no network call)", async () => {
    const app = createApp();
    const res = await supertest(app)
      .post("/v1/password/strength")
      .send({ password: "correcthorsebatterystaple" });
    assert.equal(res.status, 200);
    assert.equal(res.body.strength.score, 4);
    assert.equal(res.body.strength.label, "Very Strong");
  });

  test("400s when password is missing", async () => {
    const app = createApp();
    const res = await supertest(app).post("/v1/password/strength").send({});
    assert.equal(res.status, 400);
    assert.match(res.body.error, /required/);
  });

  test("400s when password is empty string", async () => {
    const app = createApp();
    const res = await supertest(app).post("/v1/password/strength").send({ password: "" });
    assert.equal(res.status, 400);
  });

  test("400s when password is not a string", async () => {
    const app = createApp();
    const res = await supertest(app).post("/v1/password/strength").send({ password: 12345678 });
    assert.equal(res.status, 400);
  });

  test("400s when password exceeds max length", async () => {
    const app = createApp();
    const res = await supertest(app)
      .post("/v1/password/strength")
      .send({ password: "a".repeat(257) });
    assert.equal(res.status, 400);
    assert.match(res.body.error, /256 characters or fewer/);
  });

  test("400s on malformed JSON body", async () => {
    const app = createApp();
    const res = await supertest(app)
      .post("/v1/password/strength")
      .set("Content-Type", "application/json")
      .send("{not valid json");
    assert.equal(res.status, 400);
    assert.match(res.body.error, /valid JSON/);
  });
});

describe("POST /v1/password/check", () => {
  test("returns combined breach + strength result (breach check mocked)", async () => {
    const app = createApp({ checkBreach: mockCheckBreach({ breached: true, breachCount: 42 }) });
    const res = await supertest(app).post("/v1/password/check").send({ password: "hunter2" });
    assert.equal(res.status, 200);
    assert.deepEqual(res.body.breach, { breached: true, breachCount: 42 });
    assert.ok(res.body.strength);
    assert.equal(typeof res.body.strength.score, "number");
  });

  test("400s when password is missing, without calling the breach checker", async () => {
    let called = false;
    const app = createApp({
      checkBreach: async () => {
        called = true;
        return { breached: false, breachCount: 0 };
      },
    });
    const res = await supertest(app).post("/v1/password/check").send({});
    assert.equal(res.status, 400);
    assert.equal(called, false);
  });

  test("502s with strength still included when the breach service fails", async () => {
    const app = createApp({
      checkBreach: async () => {
        const { HibpError } = await import("../src/hibp.js");
        throw new HibpError("upstream down");
      },
    });
    const res = await supertest(app).post("/v1/password/check").send({ password: "Xk9#mQ2$vL7pR" });
    assert.equal(res.status, 502);
    assert.ok(res.body.strength);
  });
});

describe("GET /v1/password/breach/:prefix", () => {
  test("returns matches for a valid 5-hex-char prefix", async () => {
    const app = createApp({
      fetchRange: async () => [{ suffix: "ABCDEF", count: 10 }],
    });
    const res = await supertest(app).get("/v1/password/breach/5BAA6");
    assert.equal(res.status, 200);
    assert.equal(res.body.prefix, "5BAA6");
    assert.deepEqual(res.body.matches, [{ suffix: "ABCDEF", count: 10 }]);
  });

  test("400s on a prefix that is not 5 hex characters", async () => {
    const app = createApp();
    const res1 = await supertest(app).get("/v1/password/breach/ZZZZZ");
    assert.equal(res1.status, 400);
    const res2 = await supertest(app).get("/v1/password/breach/ABC");
    assert.equal(res2.status, 400);
  });

  test("502s when the upstream service fails", async () => {
    const app = createApp({
      fetchRange: async () => {
        const { HibpError } = await import("../src/hibp.js");
        throw new HibpError("upstream down");
      },
    });
    const res = await supertest(app).get("/v1/password/breach/5BAA6");
    assert.equal(res.status, 502);
  });
});

describe("unknown routes", () => {
  test("404s", async () => {
    const app = createApp();
    const res = await supertest(app).get("/v1/does-not-exist");
    assert.equal(res.status, 404);
  });
});

describe("live end-to-end (real HIBP call through the real Express app)", () => {
  test("POST /v1/password/check against the real breach service", async () => {
    const app = createApp();
    const res = await supertest(app).post("/v1/password/check").send({ password: "password" });
    assert.equal(res.status, 200);
    assert.equal(res.body.breach.breached, true);
    assert.equal(res.body.strength.score, 0);
  });
});
