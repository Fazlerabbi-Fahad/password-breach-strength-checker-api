import { createHash } from "node:crypto";

const HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/";
const USER_AGENT = "password-breach-strength-checker-api";

export class HibpError extends Error {
  constructor(message, { status } = {}) {
    super(message);
    this.name = "HibpError";
    this.status = status;
  }
}

export function sha1Hex(input) {
  return createHash("sha1").update(input, "utf8").digest("hex").toUpperCase();
}

/**
 * Queries the HIBP Pwned Passwords range endpoint for a given 5-char hex
 * hash prefix. Returns an array of { suffix, count } entries — the raw
 * k-anonymity result set for that prefix.
 */
export async function fetchBreachRange(prefix, { fetchImpl = fetch } = {}) {
  if (!/^[0-9A-Fa-f]{5}$/.test(prefix)) {
    throw new RangeError("prefix must be exactly 5 hex characters");
  }

  let response;
  try {
    response = await fetchImpl(`${HIBP_RANGE_URL}${prefix.toUpperCase()}`, {
      headers: { "User-Agent": USER_AGENT, "Add-Padding": "true" },
    });
  } catch (err) {
    throw new HibpError(`Failed to reach breach-check service: ${err.message}`);
  }

  if (!response.ok) {
    throw new HibpError(`Breach-check service returned status ${response.status}`, {
      status: response.status,
    });
  }

  const text = await response.text();
  return text
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const [suffix, count] = line.split(":");
      return { suffix: suffix.trim(), count: Number(count.trim()) };
    })
    // padding entries (Add-Padding) come back with a count of 0 and must be
    // filtered out — they exist only to obscure the real response size.
    .filter((entry) => entry.count > 0);
}

/**
 * Checks whether a plaintext password appears in the HIBP breach corpus.
 * Only the SHA-1 prefix (5 hex chars) is ever sent over the network — the
 * full hash and the plaintext password never leave this process.
 */
export async function checkPasswordBreach(password, opts = {}) {
  const hash = sha1Hex(password);
  const prefix = hash.slice(0, 5);
  const suffix = hash.slice(5);

  const range = await fetchBreachRange(prefix, opts);
  const match = range.find((entry) => entry.suffix === suffix);

  return {
    breached: Boolean(match),
    breachCount: match ? match.count : 0,
  };
}
