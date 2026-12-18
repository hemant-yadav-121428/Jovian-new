const needle = require("needle");
const axios = require("axios");

function research(req, res) {
  const url = req.query.url + req.query.symbol;
  // ruleid: jovian.js.ssrf-http-client
  needle.get(url, (err, response) => res.send(response.body));
}

async function preview(req, res) {
  // ruleid: jovian.js.ssrf-http-client
  const page = await axios.get(req.body.link);
  res.send(page.data);
}

async function fixed(req, res) {
  const symbol = encodeURIComponent(req.query.symbol);
  // ok: jovian.js.ssrf-http-client
  const quote = await axios.get("https://quotes.example.com/v1/quote");
  // ok: jovian.js.ssrf-http-client
  await fetch(CONFIG_URL);
  res.send(quote.data);
}
