// Password gate + reverse proxy to the A17 trips app on Render.
// The app, its database and its backups stay where they are; this only changes
// the address and puts a password in front of it.
const crypto = require('crypto');

const ORIGIN = 'https://a17-trips.onrender.com';
const USER = 'alamid';
// sha256 of the password. The plain password is not in this repository.
const PASS_SHA256 = '4cf5bb2421e80a7b92ceaf3c06ef72c0e9d2adef2b4ffc6f2a602621cda4f300';
const REALM = 'ALAMID Trip';

function safeEqual(a, b) {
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
  const user = decoded.slice(0, i);
  const pass = decoded.slice(i + 1);
  const hash = crypto.createHash('sha256').update(pass).digest('hex');
  return safeEqual(user, USER) && safeEqual(hash, PASS_SHA256);
}

exports.handler = async (event) => {
  const headersIn = event.headers || {};
  const auth = headersIn.authorization || headersIn.Authorization || '';
  if (!allowed(auth)) {
    return {
      statusCode: 401,
      headers: {
        'WWW-Authenticate': 'Basic realm="' + REALM + '", charset="UTF-8"',
        'Content-Type': 'text/plain; charset=utf-8',
        'Cache-Control': 'no-store',
      },
      body: 'Password required',
    };
  }

  const rawUrl = event.rawUrl || '';
  const path = rawUrl.replace(/^https?:\/\/[^/]+/i, '') || '/';

  const out = {};
  for (const [k, v] of Object.entries(headersIn)) {
    const key = k.toLowerCase();
    if (['host', 'authorization', 'connection', 'content-length', 'accept-encoding'].includes(key)) continue;
    out[key] = v;
  }
  out['x-forwarded-proto'] = 'https';
  out['x-forwarded-host'] = headersIn.host || '';

  const bodyless = event.httpMethod === 'GET' || event.httpMethod === 'HEAD';
  const body = bodyless ? undefined : (event.isBase64Encoded ? Buffer.from(event.body || '', 'base64') : (event.body || undefined));

  let res;
  try {
    res = await fetch(ORIGIN + path, {
      method: event.httpMethod,
      headers: out,
      body,
      redirect: 'manual',
    });
  } catch (err) {
    return {
      statusCode: 502,
      headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' },
      body: 'The app did not answer. Try again in a moment.',
    };
  }

  const resHeaders = {};
  res.headers.forEach((value, key) => {
    if (['content-encoding', 'content-length', 'transfer-encoding', 'connection'].includes(key.toLowerCase())) return;
    resHeaders[key] = value;
  });
  if (typeof res.headers.getSetCookie === 'function') {
    const cookies = res.headers.getSetCookie();
    if (cookies && cookies.length) resHeaders['set-cookie'] = cookies;
  }

  const buf = Buffer.from(await res.arrayBuffer());
  return {
    statusCode: res.status,
    headers: resHeaders,
    body: buf.toString('base64'),
    isBase64Encoded: true,
  };
};
