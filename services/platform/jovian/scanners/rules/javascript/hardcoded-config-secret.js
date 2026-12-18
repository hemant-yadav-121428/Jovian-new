// Test file for hardcoded-config-secret (the rule only runs on config-like paths; opengrep test ignores paths).
module.exports = {
  // ruleid: jovian.js.hardcoded-config-secret
  cookieSecret: "session_cookie_secret_key_here",
  // ruleid: jovian.js.hardcoded-config-secret
  zapApiKey: "example-not-a-real-key-0000",
  // ok: jovian.js.hardcoded-config-secret
  sessionSecret: process.env.SESSION_SECRET,
  // ok: jovian.js.hardcoded-config-secret
  passwordMinLength: 12,
  // ok: jovian.js.hardcoded-config-secret
  tokenHeader: "x-api",
  // ok: jovian.js.hardcoded-config-secret
  port: "3000",
};
