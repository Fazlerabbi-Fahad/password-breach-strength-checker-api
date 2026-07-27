import express from "express";
import { analyzeStrength } from "./strength.js";
import { checkPasswordBreach, fetchBreachRange, HibpError } from "./hibp.js";

const MAX_PASSWORD_LENGTH = 256;

function validatePassword(body) {
  if (!body || typeof body.password !== "string") {
    return "'password' is required and must be a string.";
  }
  if (body.password.length === 0) {
    return "'password' must not be empty.";
  }
  if (body.password.length > MAX_PASSWORD_LENGTH) {
    return `'password' must be ${MAX_PASSWORD_LENGTH} characters or fewer.`;
  }
  return null;
}

export function createApp({ checkBreach = checkPasswordBreach, fetchRange = fetchBreachRange } = {}) {
  const app = express();
  app.use(express.json({ limit: "10kb" }));

  // Malformed JSON bodies otherwise fall through to Express's default HTML
  // error page — return a clean JSON 400 instead.
  app.use((err, req, res, next) => {
    if (err.type === "entity.parse.failed" || err instanceof SyntaxError) {
      return res.status(400).json({ error: "Request body must be valid JSON." });
    }
    return next(err);
  });

  app.get("/health", (req, res) => {
    res.json({ status: "ok" });
  });

  app.post("/v1/password/strength", (req, res) => {
    const validationError = validatePassword(req.body);
    if (validationError) {
      return res.status(400).json({ error: validationError });
    }
    return res.json({ strength: analyzeStrength(req.body.password) });
  });

  app.post("/v1/password/check", async (req, res) => {
    const validationError = validatePassword(req.body);
    if (validationError) {
      return res.status(400).json({ error: validationError });
    }

    const strength = analyzeStrength(req.body.password);

    try {
      const breach = await checkBreach(req.body.password);
      return res.json({ breach, strength });
    } catch (err) {
      if (err instanceof HibpError) {
        return res.status(502).json({
          error: "Failed to reach breach-check service.",
          detail: err.message,
          strength,
        });
      }
      throw err;
    }
  });

  app.get("/v1/password/breach/:prefix", async (req, res) => {
    const { prefix } = req.params;
    if (!/^[0-9A-Fa-f]{5}$/.test(prefix)) {
      return res.status(400).json({ error: "'prefix' must be exactly 5 hexadecimal characters." });
    }

    try {
      const range = await fetchRange(prefix);
      return res.json({ prefix: prefix.toUpperCase(), matches: range });
    } catch (err) {
      if (err instanceof HibpError) {
        return res.status(502).json({
          error: "Failed to reach breach-check service.",
          detail: err.message,
        });
      }
      throw err;
    }
  });

  app.use((req, res) => {
    res.status(404).json({ error: "Not found." });
  });

  // Final safety net so an unexpected error never leaks a stack trace (or a
  // password echoed back inside one) to the client.
  app.use((err, req, res, next) => {
    res.status(500).json({ error: "Internal server error." });
  });

  return app;
}
