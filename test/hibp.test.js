import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { sha1Hex, fetchBreachRange, checkPasswordBreach, HibpError } from "../src/hibp.js";

describe("sha1Hex", () => {
  test("matches the known SHA-1 hash of 'password'", () => {
    assert.equal(sha1Hex("password"), "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");
  });
});

describe("fetchBreachRange (mocked transport)", () => {
  test("parses colon-separated suffix:count lines", async () => {
    const fakeFetch = async () => ({
      ok: true,
      text: async () => "0018A45C4D1DEF81644B54AB7F969B88D65:12\r\n003D68EB55068C33ACE09247EE4C639306B:5\r\n",
    });
    const result = await fetchBreachRange("5BAA6", { fetchImpl: fakeFetch });
    assert.deepEqual(result, [
      { suffix: "0018A45C4D1DEF81644B54AB7F969B88D65", count: 12 },
      { suffix: "003D68EB55068C33ACE09247EE4C639306B", count: 5 },
    ]);
  });

  test("filters out zero-count padding entries", async () => {
    const fakeFetch = async () => ({
      ok: true,
      text: async () => "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\r\nBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB:3\r\n",
    });
    const result = await fetchBreachRange("5BAA6", { fetchImpl: fakeFetch });
    assert.deepEqual(result, [{ suffix: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", count: 3 }]);
  });

  test("rejects a prefix that is not exactly 5 hex characters", async () => {
    await assert.rejects(() => fetchBreachRange("ZZZZZ"), RangeError);
    await assert.rejects(() => fetchBreachRange("AB"), RangeError);
    await assert.rejects(() => fetchBreachRange("ABCDEF"), RangeError);
  });

  test("wraps a non-OK response in HibpError", async () => {
    const fakeFetch = async () => ({ ok: false, status: 503 });
    await assert.rejects(() => fetchBreachRange("5BAA6", { fetchImpl: fakeFetch }), HibpError);
  });

  test("wraps a network failure in HibpError", async () => {
    const fakeFetch = async () => {
      throw new Error("ECONNRESET");
    };
    await assert.rejects(() => fetchBreachRange("5BAA6", { fetchImpl: fakeFetch }), HibpError);
  });
});

describe("checkPasswordBreach (mocked transport)", () => {
  test("reports breached=true when the suffix matches", async () => {
    const suffix = sha1Hex("hunter2").slice(5);
    const fakeFetch = async () => ({
      ok: true,
      text: async () => `${suffix}:999\r\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:1\r\n`,
    });
    const result = await checkPasswordBreach("hunter2", { fetchImpl: fakeFetch });
    assert.deepEqual(result, { breached: true, breachCount: 999 });
  });

  test("reports breached=false when the suffix does not match", async () => {
    const fakeFetch = async () => ({
      ok: true,
      text: async () => "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:1\r\n",
    });
    const result = await checkPasswordBreach("some-unrelated-password", { fetchImpl: fakeFetch });
    assert.deepEqual(result, { breached: false, breachCount: 0 });
  });
});

describe("live HIBP integration (real, unmocked network call)", () => {
  test("a known breached password ('password') is reported as breached with a large count", async () => {
    const result = await checkPasswordBreach("password");
    assert.equal(result.breached, true);
    assert.ok(result.breachCount > 1000000, `expected a large breach count, got ${result.breachCount}`);
  });

  test("a freshly-generated random password is not found in the breach corpus", async () => {
    const random = `Zq7$vN2-${Date.now()}-kR9!wLpXm`;
    const result = await checkPasswordBreach(random);
    assert.equal(result.breached, false);
    assert.equal(result.breachCount, 0);
  });
});
