function byThreshold(userId, threshold) {
  // ruleid: jovian.js.mongodb-where-injection
  const q1 = { $where: `this.userId == ${userId} && this.stocks > '${threshold}'` };
  // ruleid: jovian.js.mongodb-where-injection
  const q2 = { "$where": "this.stocks > " + threshold };
  // ruleid: jovian.js.mongodb-where-injection
  const q3 = { $where: clause + threshold };
  // ok: jovian.js.mongodb-where-injection
  const q4 = { $where: "this.stocks > 10" };
  // ok: jovian.js.mongodb-where-injection
  const q5 = { userId: userId, stocks: { $gt: Number(threshold) } };
  return [q1, q2, q3, q4, q5];
}
