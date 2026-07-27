import { isCommonPassword } from "./commonPasswords.js";

const POOL_LOWER = 26;
const POOL_UPPER = 26;
const POOL_DIGIT = 10;
const POOL_SYMBOL = 33;
const POOL_OTHER = 100; // unicode/extended characters outside the four classes above

const KEYBOARD_PATTERNS = [
  "qwertyuiop",
  "asdfghjkl",
  "zxcvbnm",
  "1qaz2wsx",
  "1q2w3e4r",
  "qazwsx",
];

const SCORE_LABELS = ["Very Weak", "Weak", "Fair", "Strong", "Very Strong"];

function charPools(password) {
  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasDigit = /[0-9]/.test(password);
  const hasSymbol = /[!-/:-@[-`{-~]/.test(password);
  const hasOther = /[^\x20-\x7E]/.test(password);

  let poolSize = 0;
  if (hasLower) poolSize += POOL_LOWER;
  if (hasUpper) poolSize += POOL_UPPER;
  if (hasDigit) poolSize += POOL_DIGIT;
  if (hasSymbol) poolSize += POOL_SYMBOL;
  if (hasOther) poolSize += POOL_OTHER;
  if (poolSize === 0) poolSize = 1;

  return { hasLower, hasUpper, hasDigit, hasSymbol, hasOther, poolSize };
}

function baseEntropyBits(password, poolSize) {
  return password.length * Math.log2(poolSize);
}

// Detects runs of 4+ ascending or descending consecutive character codes,
// e.g. "abcd", "4321", "wxyz" — a common weak-password pattern.
function hasSequentialRun(password, minRun = 4) {
  const lower = password.toLowerCase();
  let ascRun = 1;
  let descRun = 1;
  for (let i = 1; i < lower.length; i++) {
    const diff = lower.charCodeAt(i) - lower.charCodeAt(i - 1);
    ascRun = diff === 1 ? ascRun + 1 : 1;
    descRun = diff === -1 ? descRun + 1 : 1;
    if (ascRun >= minRun || descRun >= minRun) return true;
  }
  return false;
}

// Detects a character repeated 3+ times in a row, e.g. "aaa", "111".
function hasRepeatedRun(password, minRun = 3) {
  return new RegExp(`(.)\\1{${minRun - 1},}`).test(password);
}

function hasKeyboardPattern(password) {
  const lower = password.toLowerCase();
  return KEYBOARD_PATTERNS.some((pattern) => {
    for (let len = pattern.length; len >= 4; len--) {
      for (let start = 0; start + len <= pattern.length; start++) {
        const chunk = pattern.slice(start, start + len);
        if (lower.includes(chunk) || lower.includes([...chunk].reverse().join(""))) {
          return true;
        }
      }
    }
    return false;
  });
}

function formatCrackTime(seconds) {
  if (!Number.isFinite(seconds)) return "centuries";
  if (seconds < 1) return "less than a second";
  const units = [
    ["century", 60 * 60 * 24 * 365 * 100],
    ["year", 60 * 60 * 24 * 365],
    ["day", 60 * 60 * 24],
    ["hour", 60 * 60],
    ["minute", 60],
    ["second", 1],
  ];
  for (const [name, unitSeconds] of units) {
    if (seconds >= unitSeconds) {
      const count = Math.floor(seconds / unitSeconds);
      if (name === "century" && count > 1000) return "many centuries";
      const plural = name === "century" ? "centuries" : `${name}s`;
      return `about ${count} ${count === 1 ? name : plural}`;
    }
  }
  return "less than a second";
}

function scoreFromEntropy(entropyBits) {
  if (entropyBits < 30) return 0;
  if (entropyBits < 45) return 1;
  if (entropyBits < 65) return 2;
  if (entropyBits < 90) return 3;
  return 4;
}

/**
 * Analyzes password strength entirely offline (no network calls).
 * @param {string} password
 */
export function analyzeStrength(password) {
  const pools = charPools(password);
  const base = baseEntropyBits(password, pools.poolSize);

  const feedback = [];
  let penalty = 0;

  const common = isCommonPassword(password);
  if (common) {
    feedback.push("This password (or a close variation) appears on lists of the most commonly used passwords.");
  }

  const sequential = hasSequentialRun(password);
  if (sequential) {
    feedback.push("Avoid sequential characters like 'abcd' or '1234'.");
    penalty += 20;
  }

  const repeated = hasRepeatedRun(password);
  if (repeated) {
    feedback.push("Avoid repeating the same character multiple times in a row.");
    penalty += 15;
  }

  const keyboardPattern = hasKeyboardPattern(password);
  if (keyboardPattern) {
    feedback.push("Avoid keyboard-adjacent patterns like 'qwerty' or 'asdf'.");
    penalty += 20;
  }

  if (password.length < 8) {
    feedback.push("Use at least 8 characters; 12 or more is recommended.");
  } else if (password.length < 12) {
    feedback.push("Consider using 12 or more characters for stronger security.");
  }

  if (!pools.hasUpper || !pools.hasLower) {
    feedback.push("Mix uppercase and lowercase letters.");
  }
  if (!pools.hasDigit) {
    feedback.push("Add numbers.");
  }
  if (!pools.hasSymbol) {
    feedback.push("Add symbols (e.g. !, #, %, *).");
  }

  const adjustedEntropy = Math.max(0, base - penalty);

  let score;
  if (common) {
    score = 0;
  } else if (password.length < 8) {
    score = Math.min(1, scoreFromEntropy(adjustedEntropy));
  } else {
    score = scoreFromEntropy(adjustedEntropy);
  }

  // Offline fast-hash attack assumption (e.g. leaked hash cracked with GPUs):
  // a conservative, security-conscious 10 billion guesses/second.
  const guessesPerSecond = 1e10;
  const guesses = Math.pow(2, adjustedEntropy);
  const crackTimeSeconds = guesses / guessesPerSecond;

  if (feedback.length === 0) {
    feedback.push("No obvious weaknesses detected.");
  }

  return {
    score,
    label: SCORE_LABELS[score],
    entropyBits: Math.round(adjustedEntropy * 100) / 100,
    estimatedCrackTime: formatCrackTime(crackTimeSeconds),
    length: password.length,
    characterVariety: {
      lowercase: pools.hasLower,
      uppercase: pools.hasUpper,
      digits: pools.hasDigit,
      symbols: pools.hasSymbol,
      other: pools.hasOther,
    },
    weaknesses: {
      isCommonPassword: common,
      hasSequentialCharacters: sequential,
      hasRepeatedCharacters: repeated,
      hasKeyboardPattern: keyboardPattern,
    },
    feedback,
  };
}
