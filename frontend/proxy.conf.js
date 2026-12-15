// Dev server proxy: the new UI calls /api/v1 on its own origin; the dev server forwards to the
// platform API. In docker compose PLATFORM_API_URL=http://platform-api:8100.
module.exports = {
  "/api/v1": {
    target: process.env.PLATFORM_API_URL || "http://localhost:8100",
    secure: false,
    changeOrigin: false,
  },
};
