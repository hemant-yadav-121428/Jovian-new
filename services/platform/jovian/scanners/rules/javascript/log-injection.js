function handleLogin(req, res) {
  const { userName } = req.body;
  // ruleid: jovian.js.log-injection
  console.log("Error: attempt to login with invalid user: ", userName);
  // ruleid: jovian.js.log-injection
  logger.warn(`password reset for ${req.query.email}`);
  // ok: jovian.js.log-injection
  console.log("Error: attempt to login with invalid user: %s", userName.replace(/(\r\n|\r|\n)/g, "_"));
  // ok: jovian.js.log-injection
  console.log("redirecting to login");
  res.redirect("/login");
}
