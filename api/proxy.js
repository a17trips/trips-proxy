// Reverse proxy for the ALAMID Trip app on Render.
// The app, its Neon database and its backups stay where they are; this only
// gives the app a second address that is not onrender.com.
const crypto = require('crypto');

const ORIGIN = 'https://a17-trips.onrender.com';
const REQUIRE_AUTH = false;          // flipped on once the gate is verified
const USER = 'alamid';
const PASS_SHA256 = '4cf5bb2421e80a7b92ceaf3c06ef72c0e9d2adef2b4ffc6f2a602621cda4f300';        // sha256 of the password; the password itself is not in this repo
const REALM = 'ALAMID Trip';

module.exports.config = { api: { bodyParser: false } };

function same(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function allowed(header) {
  if (!header || !/^Basic /i.test(header)) return false;
  let decoded;
  try {
    decoded = Buffer.from(header.slice(6).trim(), 'base64').toString('utf8');
  } catch (e) {
    return false;
  }
  const i = decoded.indexOf(':');
  if (i < 0) return false;
  const hash = crypto.createHash('sha256').update(decoded.slice(i + 1)).digest('hex');
  return same(decoded.slice(0, i), USER) && same(hash, PASS_SHA256);
}

module.exports = async (req, res) => {
  if (REQUIRE_AUTH && !allowed(req.headers.authorization || '')) {
    res.statusCode = 401;
    res.setHeader('WWW-Authenticate', 'Basic realm="' + REALM + '", charset="UTF-8"');
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.end('Password required');
    return;
  }

  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const body = Buffer.concat(chunks);

  const headers = {};
  for (const [k, v] of Object.entries(req.headers)) {
    const key = k.toLowerCase();
    if (['host', 'authorization', 'connection', 'content-length', 'accept-encoding'].includes(key)) continue;
    headers[key] = v;
  }
  headers['x-forwarded-proto'] = 'https';

  let upstream;
  try {
    upstream = await fetch(ORIGIN + req.url, {
      method: req.method,
      headers,
      body: req.method === 'GET' || req.method === 'HEAD' ? undefined : body,
      redirect: 'manual',
    });
  } catch (err) {
    res.statusCode = 502;
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.end('The app did not answer. Try again in a moment.');
    return;
  }

  res.statusCode = upstream.status;
  const cookies = typeof upstream.headers.getSetCookie === 'function' ? upstream.headers.getSetCookie() : [];
  upstream.headers.forEach((value, key) => {
    const k = key.toLowerCase();
    if (['content-encoding', 'content-length', 'transfer-encoding', 'connection', 'set-cookie'].includes(k)) return;
    res.setHeader(key, value);
  });
  if (cookies.length) res.setHeader('set-cookie', cookies);
  res.end(Buffer.from(await upstream.arrayBuffer()));
};
