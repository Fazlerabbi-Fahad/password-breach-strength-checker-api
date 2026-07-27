import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DATA_PATH = path.join(__dirname, "..", "data", "common-passwords.txt");

let cache = null;

export function loadCommonPasswords() {
  if (cache) return cache;
  const raw = readFileSync(DATA_PATH, "utf8");
  cache = new Set(
    raw
      .split("\n")
      .map((line) => line.trim().toLowerCase())
      .filter((line) => line.length > 0)
  );
  return cache;
}

// Strips a trailing run of digits and/or common suffix punctuation (e.g.
// "password123" -> "password", "letmein!" -> "letmein") so that trivial
// variations of a common password are still caught.
export function stripCommonSuffix(password) {
  return password.toLowerCase().replace(/[\d!@#$*]+$/, "");
}

export function isCommonPassword(password) {
  const list = loadCommonPasswords();
  const lower = password.toLowerCase();
  if (list.has(lower)) return true;
  const stripped = stripCommonSuffix(password);
  return stripped.length >= 4 && list.has(stripped);
}
