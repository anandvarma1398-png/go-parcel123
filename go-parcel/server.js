// GO PARCEL backend. No dependencies: needs Node.js 18 or newer.
// Run:  node server.js        then open http://localhost:3000
// Optional: PORT=8080 ADMIN_KEY=your-secret node server.js
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const ADMIN_KEY = process.env.ADMIN_KEY || ''; // admin endpoint stays off until this is set
const PUBLIC_DIR = path.join(__dirname, 'public');
const DB_FILE = path.join(__dirname, 'data.json');

let db = { parcels: [], journeys: [] };
if (fs.existsSync(DB_FILE)) {
  try {
    const raw = fs.readFileSync(DB_FILE, 'utf8').trim();
    const parsed = raw ? JSON.parse(raw) : null;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) db = parsed;
  } catch (err) { // empty or corrupt file: keep a copy, start fresh instead of crashing
    const backup = DB_FILE + '.corrupt-' + Date.now();
    fs.renameSync(DB_FILE, backup);
    console.error(`data.json was unreadable (${err.message}). Saved a copy as ${path.basename(backup)} and started fresh.`);
  }
}
const save = () => { // write to a temp file then rename, so a crash can never leave half a file
  const tmp = DB_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  fs.renameSync(tmp, DB_FILE);
};

const now = () => new Date().toISOString();
const newId = (prefix) => prefix + crypto.randomBytes(6).toString('hex');
const otp = () => String(crypto.randomInt(100000, 1000000));
const clean = (v, max = 200) => String(v ?? '').trim().slice(0, max);
const normPhone = (v) => String(v ?? '').replace(/[\s-]/g, '');
const validPhone = (p) => /^\+?\d{10,13}$/.test(p);
const httpError = (status, message) => Object.assign(new Error(message), { status });
const send = (res, status, body) => {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
};

db = { parcels: [], journeys: [], users: [], sessions: [], otps: [], ...db };
const auth = require('./auth')({ db, save, httpError, normPhone, validPhone, clean });

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (chunk) => {
      data += chunk;
      if (data.length > 1e6) {
        reject(httpError(413, 'request too large'));
        req.destroy();
      }
    });
    req.on('end', () => {
      try {
        const parsed = data ? JSON.parse(data) : {};
        resolve(parsed && typeof parsed === 'object' ? parsed : {});
      } catch {
        reject(httpError(400, 'invalid JSON'));
      }
    });
  });
}

// What the public may see: never phone numbers or OTPs
const publicJourney = ({ travellerPhone, travellerId, ...rest }) => rest;
const publicParcel = (p) => ({
  id: p.id, from: p.from, to: p.to, category: p.category, weightKg: p.weightKg,
  status: p.status, traveller: p.traveller ? { name: p.traveller.name } : null,
  timeline: p.timeline,
});

const findParcel = (id) => {
  const p = db.parcels.find((x) => x.id === id);
  if (!p) throw httpError(404, 'parcel not found');
  return p;
};

function checkOtp(p, given, expected) {
  if (p.attempts >= 5) throw httpError(423, 'too many wrong codes, parcel locked');
  if (String(given ?? '') !== expected) {
    p.attempts += 1;
    save();
    throw httpError(403, 'wrong OTP');
  }
  p.attempts = 0;
}

async function api(req, res, url) {
  const [, resource, id, action] = url.pathname.split('/').filter(Boolean);
  const m = req.method;
  if (resource === 'auth') return auth.route(req, res, id, m, m === 'POST' ? await readBody(req) : {}, send);
  const user = auth.userFrom(req);
  const need = () => { if (!user) throw httpError(401, 'please log in first'); return user; };

  if (resource === 'stats' && m === 'GET') {
    const members = new Set([
      ...db.parcels.map((p) => p.senderPhone),
      ...db.journeys.map((j) => j.travellerPhone),
    ]);
    return send(res, 200, {
      parcelsPosted: db.parcels.length,
      journeysPublished: db.journeys.length,
      parcelsDelivered: db.parcels.filter((p) => p.status === 'delivered').length,
      members: members.size,
    });
  }

  if (resource === 'parcels' && !id && m === 'GET') {
    need();
    const list = db.parcels.filter((p) => p.senderPhone === user.phone
      || (p.traveller && p.traveller.phone === user.phone));
    return send(res, 200, list.map((p) => ({
      ...publicParcel(p),
      role: p.senderPhone === user.phone ? 'sender' : 'traveller',
      ...(p.senderPhone === user.phone
        ? { pickupOtp: p.pickupOtp, deliveryOtp: p.deliveryOtp }
        : { pickupOtp: null, deliveryOtp: null }),
      ...(p.traveller && (p.senderPhone === user.phone || p.traveller.phone === user.phone)
        ? { travellerPhone: p.traveller.phone }
        : {}),
    })).sort((a, b) => (b.createdAt || '').localeCompare(a.createdAt || '')));
  }

  if (resource === 'journeys' && !id) {
    if (m === 'GET') {
      const from = clean(url.searchParams.get('from'), 80).toLowerCase();
      const to = clean(url.searchParams.get('to'), 80).toLowerCase();
      const date = clean(url.searchParams.get('date'), 10);
      const list = db.journeys
        .filter((j) => j.from.toLowerCase().includes(from) && j.to.toLowerCase().includes(to)
          && (!date || !j.date || j.date === date))
        .sort((a, b) => (a.date || '9999').localeCompare(b.date || '9999'))
        .slice(0, 20);
      return send(res, 200, list.map(publicJourney));
    }
    if (m === 'POST') {
      const b = await readBody(req);
      const j = {
        id: newId('j_'), createdAt: now(),
        travellerName: need().name, travellerPhone: user.phone, travellerId: user.id,
        from: clean(b.from, 80), to: clean(b.to, 80),
        date: clean(b.date, 10), charge: Math.max(0, Number(b.charge) || 0),
      };
      if (!j.travellerName || !validPhone(j.travellerPhone) || !j.from || !j.to) {
        throw httpError(400, 'name, a valid phone, from and to are required');
      }
      db.journeys.push(j);
      save();
      return send(res, 201, publicJourney(j));
    }
  }

  if (resource === 'parcels' && !id && m === 'POST') {
    const b = await readBody(req);
    const p = {
      id: newId('p_'), createdAt: now(), status: 'posted', journeyId: null, traveller: null,
      senderName: need().name, senderPhone: user.phone,
      from: clean(b.from, 80), to: clean(b.to, 80), category: clean(b.category, 40),
      weightKg: Number(b.weightKg), budget: Math.max(0, Number(b.budget) || 0),
      description: clean(b.description, 300),
      pickupOtp: otp(), deliveryOtp: otp(), attempts: 0,
      timeline: [{ at: now(), event: 'Parcel posted' }],
    };
    if (!p.senderName || !validPhone(p.senderPhone) || !p.from || !p.to || !p.category || !(p.weightKg > 0)) {
      throw httpError(400, 'name, a valid phone, from, to, category and weight are required');
    }
    db.parcels.push(p);
    save();
    return send(res, 201, {
      ...publicParcel(p),
      pickupOtp: p.pickupOtp,
      deliveryOtp: p.deliveryOtp,
      note: 'Give the pickup OTP to the traveller at handover and the delivery OTP to the receiver.',
    });
  }

  if (resource === 'parcels' && id && m === 'POST') {
    need();
    const p = findParcel(id);
    const b = await readBody(req);
    const mine = p.traveller && p.traveller.phone === user.phone;

    if (action === 'match') {
      if (p.senderPhone !== user.phone) throw httpError(403, 'only the sender can match this parcel');
      if (p.status !== 'posted') throw httpError(409, 'parcel is not open for matching');
      const j = db.journeys.find((x) => x.id === b.journeyId);
      if (!j) throw httpError(404, 'journey not found');
      if (j.travellerPhone === user.phone) throw httpError(400, 'a traveller cannot match their own parcel');
      p.status = 'matched';
      p.journeyId = j.id;
      p.traveller = { name: j.travellerName, phone: j.travellerPhone };
      p.timeline.push({ at: now(), event: `Matched with ${j.travellerName}` });
      save();
      return send(res, 200, publicParcel(p));
    }

    if (action === 'pickup') {
      if (!mine) throw httpError(403, 'only the matched traveller can confirm pickup');
      if (p.status !== 'matched') throw httpError(409, 'parcel must be matched before pickup');
      checkOtp(p, b.otp, p.pickupOtp);
      p.status = 'in_transit';
      p.timeline.push({ at: now(), event: 'Picked up by traveller' });
      save();
      return send(res, 200, publicParcel(p));
    }

    if (action === 'deliver') {
      if (!mine) throw httpError(403, 'only the matched traveller can confirm delivery');
      if (p.status !== 'in_transit') throw httpError(409, 'parcel is not in transit');
      checkOtp(p, b.otp, p.deliveryOtp);
      p.status = 'delivered';
      p.timeline.push({ at: now(), event: 'Delivered' });
      save();
      return send(res, 200, publicParcel(p));
    }
  }

  if (resource === 'track' && id && m === 'GET') {
    return send(res, 200, publicParcel(findParcel(id)));
  }

  if (resource === 'admin' && id === 'parcels' && m === 'GET') {
    if (!ADMIN_KEY || req.headers['x-admin-key'] !== ADMIN_KEY) throw httpError(401, 'unauthorised');
    return send(res, 200, db.parcels.map(({ pickupOtp, deliveryOtp, attempts, ...rest }) => rest));
  }

  throw httpError(404, 'not found');
}

const TYPES = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.ico': 'image/x-icon',
};

function serveStatic(res, pathname) {
  const rel = pathname === '/' ? 'index.html' : decodeURIComponent(pathname.slice(1));
  const file = path.join(PUBLIC_DIR, rel);
  if (!file.startsWith(PUBLIC_DIR + path.sep) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    return res.end('Not found');
  }
  res.writeHead(200, { 'Content-Type': TYPES[path.extname(file)] || 'application/octet-stream' });
  fs.createReadStream(file).pipe(res);
}

http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  try {
    if (url.pathname.startsWith('/api/')) await api(req, res, url);
    else serveStatic(res, url.pathname);
  } catch (err) {
    send(res, err.status || 500, { error: err.status ? err.message : 'server error' });
  }
}).listen(PORT, () => console.log(`GO PARCEL running at http://localhost:${PORT}`));
