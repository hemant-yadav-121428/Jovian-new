function check(bankRouting, email) {
  // ruleid: jovian.js.redos-nested-quantifier
  const routing = /([0-9]+)+\#/;
  // ruleid: jovian.js.redos-nested-quantifier
  const mail = new RegExp("^([a-zA-Z0-9]+)*@example\\.com$");
  // ok: jovian.js.redos-nested-quantifier
  const fixed = /([0-9]+)\#/;
  // ok: jovian.js.redos-nested-quantifier
  const simple = /^[a-z]+$/;
  return routing.test(bankRouting) && mail.test(email) && fixed.test(bankRouting) && simple.test(email);
}
