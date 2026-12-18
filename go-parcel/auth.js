// GO PARCEL auth. No dependencies. Signup with password, phone OTP verification, OTP login, cookie sessions.
// Env: NODE_ENV=production, APP_SECRET (required in production), COOKIE_SECURE=1 (when served over HTTPS),
//      SMS_PROVIDER=console|twilio, TWILIO_SID, TWILIO_TOKEN, TWILIO_FROM
const crypto = require('crypto');
const https = require('https');

const TERMS_VERSION = '2026-12-14'; // bump when terms.html changes; users re-accept on next signup
const PROD = process.env.NODE_ENV === 'production';
const SECRET = process.env.APP_SECRET || crypto.randomBytes(32).toString('hex');
const PROVIDER = process.env.SMS_PROVIDER || 'console';
const SECURE = PROD || process.env.COOKIE_SECURE === '1';
if (PROD && (!process.env.APP_SECRET || PROVIDER === 'console')) console.warn('WARNING: set APP_SECRET and a real SMS_PROVIDER before going live');

const hmac = (v) => crypto.createHmac('sha256', SECRET).update(v).digest('hex');
const sha = (v) => crypto.createHash('sha256').update(v).digest('hex');
const e164 = (p) => (p.startsWith('+') ? p : p.length === 10 ? '+91' + p : '+' + p);
const same = (a, b) => a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
const hashPw = (pw) => { const s = crypto.randomBytes(16).toString('hex'); return s + ':' + crypto.scryptSync(pw, s, 64).toString('hex'); };
const checkPw = (pw, stored) => { const [s, h] = stored.split(':'); return same(crypto.scryptSync(pw, s, 64).toString('hex'), h); };
const DUMMY = hashPw('x'); // burns the same time for unknown phones, so login timing doesn't reveal who has an account

function sendSms(to, text) {
  if (PROVIDER !== 'twilio') { console.log(`[SMS -> ${to}] ${text}`); return Promise.resolve(); }
  const { TWILIO_SID: sid, TWILIO_TOKEN: token, TWILIO_FROM: from } = process.env;
  const body = new URLSearchParams({ To: to, From: from, Body: text }).toString();
  return new Promise((resolve, reject) => {
    const r = https.request({
      hostname: 'api.twilio.com', method: 'POST', path: `/2010-04-01/Accounts/${sid}/Messages.json`, auth: `${sid}:${token}`,
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(body) },
    }, (res) => { res.resume(); res.on('end', () => (res.statusCode < 300 ? resolve() : reject(new Error('sms ' + res.statusCode)))); });
    r.on('error', reject);
    r.end(body);
  });
}

module.exports = ({ db, save, httpError, normPhone, validPhone, clean }) => {
  const hits = new Map();
  const limit = (key, max, ms) => {
    const t = Date.now();
    const arr = (hits.get(key) || []).filter((x) => t - x < ms);
    if (arr.length >= max) throw httpError(429, 'too many attempts, try again later');
    arr.push(t); hits.set(key, arr);
  };
  const pub = (u) => ({ id: u.id, name: u.name, phone: u.phone });
  const cookieOf = (req) => ((req.headers.cookie || '').split(';').map((s) => s.trim().split('=')).find(([k]) => k === 'gp_session') || [])[1];

  function userFrom(req) {
    const t = cookieOf(req);
    const s = t && db.sessions.find((x) => x.h === sha(t) && x.expires > Date.now());
    return s ? db.users.find((u) => u.id === s.uid) || null : null;
  }

  function startSession(res, user) {
    const token = crypto.randomBytes(32).toString('hex');
    db.sessions = db.sessions.filter((s) => s.expires > Date.now());
    db.sessions.push({ h: sha(token), uid: user.id, expires: Date.now() + 30 * 864e5 });
    save();
    res.setHeader('Set-Cookie', `gp_session=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${30 * 86400}${SECURE ? '; Secure' : ''}`);
    return { user: pub(user) };
  }

  async function issueOtp(phone) {
    limit('otp:' + phone, 5, 3600e3);
    const prev = db.otps.find((o) => o.phone === phone);
    if (prev && Date.now() - prev.sentAt < 30e3) throw httpError(429, 'wait 30 seconds before asking for another code');
    const code = String(crypto.randomInt(100000, 1000000));
    db.otps = db.otps.filter((o) => o.phone !== phone);
    db.otps.push({ phone, hash: hmac(phone + ':' + code), expires: Date.now() + 300e3, tries: 0, sentAt: Date.now() });
    save();
    try { await sendSms(phone, `${code} is your GO PARCEL code. Valid for 5 minutes. Never share it.`); }
    catch { throw httpError(502, 'could not send the SMS, please try again'); }
    return { needsOtp: true, ...(PROD ? {} : { devOtp: code }) }; // devOtp exists only outside production
  }

  async function route(req, res, action, method, b, send) {
    if (action === 'me' && method === 'GET') {
      const u = userFrom(req);
      return send(res, 200, { user: u ? pub(u) : null, termsVersion: TERMS_VERSION });
    }
    if (method !== 'POST') throw httpError(404, 'not found');
    limit('ip:' + req.socket.remoteAddress, 40, 600e3);

    if (action === 'logout') {
      const t = cookieOf(req);
      if (t) { db.sessions = db.sessions.filter((s) => s.h !== sha(t)); save(); }
      res.setHeader('Set-Cookie', 'gp_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');
      return send(res, 200, { ok: true });
    }

    const raw = normPhone(b.phone);
    if (!validPhone(raw)) throw httpError(400, 'enter a valid phone number');
    const phone = e164(raw);
    const user = db.users.find((u) => u.phone === phone);

    if (action === 'signup') {
      const name = clean(b.name, 80), pw = String(b.password ?? '');
      if (!name || pw.length < 8) throw httpError(400, 'name and a password of at least 8 characters are required');
      if (b.acceptTerms !== true) throw httpError(400, 'you must accept the Terms & Conditions');
      if (user && user.phoneVerified) throw httpError(409, 'this phone is already registered, please log in');
      const u = user || { id: 'u_' + crypto.randomBytes(6).toString('hex'), phone, createdAt: new Date().toISOString(), phoneVerified: false };
      Object.assign(u, { name, passHash: hashPw(pw), termsVersion: TERMS_VERSION, termsAcceptedAt: new Date().toISOString() });
      if (!user) db.users.push(u);
      return send(res, 200, await issueOtp(phone));
    }

    if (action === 'login') {
      limit('login:' + phone, 8, 600e3);
      const ok = checkPw(String(b.password ?? ''), user ? user.passHash : DUMMY);
      if (!user || !ok) throw httpError(401, 'wrong phone or password');
      return send(res, 200, user.phoneVerified ? startSession(res, user) : await issueOtp(phone));
    }

    if (action === 'otp') { // request a code: used for OTP login and for "resend"
      if (user) return send(res, 200, await issueOtp(phone));
      return send(res, 200, { needsOtp: true }); // same answer for unknown phones, no account enumeration
    }

    if (action === 'verify') {
      const o = db.otps.find((x) => x.phone === phone);
      if (!o || o.expires < Date.now()) throw httpError(400, 'code expired, request a new one');
      if (o.tries >= 5) { db.otps = db.otps.filter((x) => x !== o); save(); throw httpError(429, 'too many wrong codes, request a new one'); }
      if (!same(hmac(phone + ':' + String(b.otp ?? '')), o.hash)) { o.tries += 1; save(); throw httpError(403, 'wrong code'); }
      if (!user) throw httpError(404, 'no account for this phone, please sign up');
      db.otps = db.otps.filter((x) => x !== o);
      user.phoneVerified = true;
      return send(res, 200, startSession(res, user));
    }

    throw httpError(404, 'not found');
  }

  return { route, userFrom };
};
