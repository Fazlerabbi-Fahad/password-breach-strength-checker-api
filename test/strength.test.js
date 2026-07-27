import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { analyzeStrength } from "../src/strength.js";

describe("analyzeStrength", () => {
  test("flags a top-10000 common password as Very Weak (score 0)", () => {
    const result = analyzeStrength("password");
    assert.equal(result.score, 0);
    assert.equal(result.label, "Very Weak");
    assert.equal(result.weaknesses.isCommonPassword, true);
  });

  test("flags a common password with a trailing digit suffix as common too", () => {
    const result = analyzeStrength("password123");
    assert.equal(result.weaknesses.isCommonPassword, true);
    assert.equal(result.score, 0);
  });

  test("detects sequential characters", () => {
    const result = analyzeStrength("123456");
    assert.equal(result.weaknesses.hasSequentialCharacters, true);
  });

  test("detects repeated-character runs", () => {
    const result = analyzeStrength("aaaaaaaa");
    assert.equal(result.weaknesses.hasRepeatedCharacters, true);
  });

  test("detects keyboard-adjacent patterns", () => {
    const result = analyzeStrength("qwertyuiop");
    assert.equal(result.weaknesses.hasKeyboardPattern, true);
  });

  test("caps score at Weak for passwords under 8 characters regardless of variety", () => {
    const result = analyzeStrength("ab1!");
    assert.equal(result.length, 4);
    assert.ok(result.score <= 1);
  });

  test("scores a long, uncommon, all-lowercase passphrase as Very Strong (length compensates for variety)", () => {
    const result = analyzeStrength("correcthorsebatterystaple");
    assert.equal(result.score, 4);
    assert.equal(result.label, "Very Strong");
    assert.equal(result.weaknesses.isCommonPassword, false);
  });

  test("scores a random high-variety 13-char password as Strong with no weaknesses flagged", () => {
    const result = analyzeStrength("Xk9#mQ2$vL7pR");
    assert.equal(result.score, 3);
    assert.deepEqual(result.weaknesses, {
      isCommonPassword: false,
      hasSequentialCharacters: false,
      hasRepeatedCharacters: false,
      hasKeyboardPattern: false,
    });
    assert.deepEqual(result.feedback, ["No obvious weaknesses detected."]);
  });

  test("rewards more character variety at equal length (P@ssw0rd vs password)", () => {
    const weak = analyzeStrength("password");
    const stronger = analyzeStrength("P@ssw0rd");
    assert.ok(stronger.entropyBits > weak.entropyBits);
  });

  test("penalizes sequential run even when character variety is present", () => {
    const result = analyzeStrength("abcdefgh12345");
    assert.equal(result.weaknesses.hasSequentialCharacters, true);
  });

  test("detects each character class independently", () => {
    const result = analyzeStrength("Xk9#mQ2$vL7pR");
    assert.deepEqual(result.characterVariety, {
      lowercase: true,
      uppercase: true,
      digits: true,
      symbols: true,
      other: false,
    });
  });

  test("detects non-ASCII characters as the 'other' character class", () => {
    const result = analyzeStrength("pässwörd123ü");
    assert.equal(result.characterVariety.other, true);
  });

  test("formats crack time in human-readable units and pluralizes correctly", () => {
    assert.equal(analyzeStrength("Tr0ub4dor&3").estimatedCrackTime, "about 180 centuries");
    assert.match(analyzeStrength("password").estimatedCrackTime, /^(less than a second|about \d+ seconds?)$/);
  });

  test("is deterministic for the same input", () => {
    const a = analyzeStrength("Sup3r$ecureP@ss99");
    const b = analyzeStrength("Sup3r$ecureP@ss99");
    assert.deepEqual(a, b);
  });

  test("handles a single-character password without throwing", () => {
    const result = analyzeStrength("a");
    assert.equal(result.length, 1);
    assert.equal(result.score, 0);
  });
});
