/*
 * Serveur calcul.com v2.20 — comptes (pseudo ou mail), sauvegarde en ligne, classements, 2FA (TOTP).
 * Zéro dépendance : Node.js seul suffit.  Lancer :  node server.js
 * Port configurable :  PORT=3000 node server.js
 * Données stockées dans ./data/db.json (créé automatiquement).
 */
'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const DATA_DIR = path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');
const MODES = ['auto', 'circuit', 'lap', 'aventure'];

const TOKEN_DAYS = 30;
function legacyHashPin(pin) {
  return crypto.createHash('sha256').update('calcul.com:' + pin).digest('hex');
}
function newSalt() {
  return crypto.randomBytes(16).toString('hex');
}
function hashPin(pin, salt) {
  return crypto.scryptSync(String(pin), salt, 32, { N: 16384, r: 8, p: 1 }).toString('hex');
}
function newToken() {
  return crypto.randomBytes(24).toString('hex');
}
function newSession() {
  return { token: newToken(), texp: Date.now() + TOKEN_DAYS * 86400000 };
}
function tokenEq(a, b) {
  const ha = Buffer.from(String(a || ''));
  const hb = Buffer.from(String(b || ''));
  return ha.length === hb.length && crypto.timingSafeEqual(ha, hb);
}

let db = { users: {}, scores: {} };
MODES.forEach(m => { db.scores[m] = []; });

function loadDb() {
  try {
    const raw = fs.readFileSync(DB_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    db.users = parsed.users || {};
    Object.keys(db.users).forEach(n => {
      const u = db.users[n];
      u.friends = Array.isArray(u.friends) ? u.friends : [];
      u.reqIn = Array.isArray(u.reqIn) ? u.reqIn : [];
      u.reqOut = Array.isArray(u.reqOut) ? u.reqOut : [];
    });
    db.scores = parsed.scores || {};
    MODES.forEach(m => { if (!Array.isArray(db.scores[m])) db.scores[m] = []; });
  } catch (e) { /* première exécution : base vide */ }
}

function saveDb() {
  try {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(DB_FILE, JSON.stringify(db));
  } catch (e) { console.error('Écriture base impossible :', e.message); }
}

function findUserByToken(token) {
  if (!token) return null;
  for (const name of Object.keys(db.users)) {
    const u = db.users[name];
    if (u.token && tokenEq(u.token, token)) {
      if (u.texp && u.texp < Date.now()) return null;
      return u;
    }
  }
  return null;
}

function bearerToken(req) {
  const h = req.headers['authorization'] || '';
  return h.startsWith('Bearer ') ? h.slice(7) : null;
}

const ipHits = {};
function ipOf(req) { return (req.socket && req.socket.remoteAddress) || '?'; }
function rateLimit(key, max, windowMs) {
  const now = Date.now();
  ipHits[key] = (ipHits[key] || []).filter(t => now - t < windowMs);
  if (ipHits[key].length >= max) return false;
  ipHits[key].push(now);
  if (Math.random() < 0.02) {
    for (const k of Object.keys(ipHits)) {
      ipHits[k] = ipHits[k].filter(t => now - t < 3600000);
      if (!ipHits[k].length) delete ipHits[k];
    }
  }
  return true;
}

function validEmail(e) { return typeof e === 'string' && e.length <= 80 && /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e); }
function findUserByEmail(email) {
  if (!email) return null;
  const em = String(email).toLowerCase();
  for (const name of Object.keys(db.users)) {
    if (db.users[name].email === em) return db.users[name];
  }
  return null;
}
function validPseudo(p) { return typeof p === 'string' && /^[A-Za-z0-9_-]{3,16}$/.test(p); }
function validPin(p) { return typeof p === 'string' && /^[0-9]{4,8}$/.test(p); }

// ---------- 2FA : TOTP (RFC 6238) compatible Google Authenticator, zéro dépendance ----------
const B32A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function b32e(buf) {
  let bits = 0, val = 0, out = '';
  for (const b of buf) { val = (val << 8) | b; bits += 8; while (bits >= 5) { out += B32A[(val >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits > 0) out += B32A[(val << (5 - bits)) & 31];
  return out;
}
function b32d(s) {
  s = String(s || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0, val = 0; const out = [];
  for (const c of s) { const i = B32A.indexOf(c); if (i < 0) continue; val = (val << 5) | i; bits += 5; if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; } }
  return Buffer.from(out);
}
function totpAt(secretBuf, counter) {
  const buf = Buffer.alloc(8);
  buf.writeUInt32BE(Math.floor(counter / 4294967296), 0);
  buf.writeUInt32BE(counter >>> 0, 4);
  const h = crypto.createHmac('sha1', secretBuf).update(buf).digest();
  const off = h[h.length - 1] & 0xf;
  const code = ((h[off] & 0x7f) << 24) | (h[off + 1] << 16) | (h[off + 2] << 8) | h[off + 3];
  return String(code % 1000000).padStart(6, '0');
}
function totpVerify(sec, code) {
  if (!sec || !/^[0-9]{6}$/.test(String(code || ''))) return false;
  const key = b32d(sec), t = Math.floor(Date.now() / 30000);
  for (let w = -1; w <= 1; w++) {
    try { if (tokenEq(totpAt(key, t + w), String(code))) return true; } catch (e) {}
  }
  return false;
}

function publicUser(u) {
  return { pseudo: u.pseudo, updated: u.updated };
}

function publicProfile(u) {
  const s = u.save || {};
  const best = (s.best && typeof s.best === 'object') ? s.best : {};
  const tops = {};
  MODES.forEach(m => {
    const l = (db.scores[m] || []).filter(e => e.pseudo === u.pseudo).sort((a, b) => b.value - a.value)[0];
    if (l && l.value > 0) tops[m] = l.value;
  });
  return {
    pseudo: u.pseudo,
    updated: u.updated,
    avatar: (s.profil && s.profil.avatar) || '🏎️',
    title: s.title || '',
    xp: s.xp || 0,
    level: Math.floor((s.xp || 0) / 150) + 1,
    ach: s.ach ? Object.keys(s.ach).length : 0,
    vehicles: Array.isArray(s.owned) ? s.owned.length : 0,
    best: { auto: best.auto || 0, r3d: best.r3d || 0 },
    laps: (best.laps && typeof best.laps === 'object') ? best.laps : {},
    tops,
    runs: (s.stat && s.stat.runs) || 0,
    dist: Math.round((s.stat && s.stat.dist) || 0),
    coins: (s.stat && s.stat.coins) || 0,
  };
}

const SCORE_LIMITS = { auto: 5000000, circuit: 5000000, lap: 5000000, aventure: 5000000 };
function addScore(mode, pseudo, value, meta) {
  if (!MODES.includes(mode) || typeof value !== 'number' || !isFinite(value) || value < 0) return null;
  if (value > (SCORE_LIMITS[mode] != null ? SCORE_LIMITS[mode] : 5000000)) return null;
  if (!rateLimit('S' + pseudo, 120, 3600000)) return null;
  const list = db.scores[mode];
  list.push({ pseudo, value: Math.round(value), meta: meta || null, t: Date.now() });
  list.sort((a, b) => b.value - a.value);
  db.scores[mode] = list.slice(0, 100);
  return true;
}

function send(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    let size = 0;
    req.on('data', chunk => {
      size += chunk.length;
      if (size > 2 * 1024 * 1024) { reject(new Error('Corps trop volumineux')); req.destroy(); return; }
      data += chunk;
    });
    req.on('end', () => {
      try { resolve(data ? JSON.parse(data) : {}); }
      catch (e) { reject(new Error('JSON invalide')); }
    });
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const route = url.pathname;

  if (req.method === 'OPTIONS') { send(res, 204, {}); return; }

  try {
    // ---------- Santé ----------
    if (route === '/health') { send(res, 200, { ok: true, name: 'calcul.com server', users: Object.keys(db.users).length }); return; }

    // ---------- Inscription ----------
    if (route === '/api/register' && req.method === 'POST') {
      if (!rateLimit('R' + ipOf(req), 5, 3600000)) return send(res, 429, { error: 'Trop de comptes créés depuis cette adresse — réessaie plus tard' });
      const b = await readBody(req);
      if (!validPseudo(b.pseudo)) return send(res, 400, { error: 'Pseudo invalide (3 à 16 caractères : lettres, chiffres, - ou _)' });
      if (!validPin(b.pin)) return send(res, 400, { error: 'Code PIN invalide (4 à 8 chiffres)' });
      let email = null;
      if (b.email != null && b.email !== '') {
        if (!validEmail(b.email)) return send(res, 400, { error: 'Adresse mail invalide' });
        email = b.email.toLowerCase();
        if (findUserByEmail(email)) return send(res, 409, { error: 'Cette adresse mail est déjà utilisée' });
      }
      const name = b.pseudo;
      if (db.users[name]) return send(res, 409, { error: 'Ce pseudo est déjà pris' });
      const salt = newSalt();
      const sess = newSession();
      db.users[name] = { pseudo: name, email, salt, hash: hashPin(b.pin, salt), token: sess.token, texp: sess.texp, save: null, updated: Date.now(), friends: [], reqIn: [], reqOut: [] };
      addScore('aventure', name, 0, null);
      saveDb();
      return send(res, 200, { ok: true, token: sess.token });
    }

    // ---------- Connexion ----------
    if (route === '/api/login' && req.method === 'POST') {
      if (!rateLimit('L' + ipOf(req), 10, 5 * 60000)) return send(res, 429, { error: 'Trop de tentatives — attends quelques minutes' });
      const b = await readBody(req);
      const ident = String(b.pseudo || '');
      const u = ident.indexOf('@') >= 0 ? findUserByEmail(ident) : db.users[ident];
      let ok = false, legacy = false;
      if (u && validPin(b.pin)) {
        if (u.salt) ok = tokenEq(u.hash, hashPin(b.pin, u.salt));
        else if (u.pin) { ok = tokenEq(u.pin, legacyHashPin(b.pin)); legacy = ok; }
      }
      if (!ok) return send(res, 401, { error: 'Pseudo ou code PIN incorrect' });
      if (legacy) { const salt = newSalt(); u.salt = salt; u.hash = hashPin(b.pin, salt); delete u.pin; }
      if (u.totp && u.totp.on) {
        const t2 = newToken();
        u.t2 = { t: t2, exp: Date.now() + 5 * 60000 };
        saveDb();
        return send(res, 200, { need2fa: true, ticket: t2 });
      }
      const sess = newSession();
      u.token = sess.token; u.texp = sess.texp;
      saveDb();
      return send(res, 200, { ok: true, token: sess.token, save: u.save });
    }

    // ---------- Double authentification (2FA) ----------
    if (route === '/api/2fa/login' && req.method === 'POST') {
      if (!rateLimit('2L' + ipOf(req), 12, 5 * 60000)) return send(res, 429, { error: 'Trop de tentatives — attends quelques minutes' });
      const b = await readBody(req);
      for (const name of Object.keys(db.users)) {
        const u = db.users[name];
        if (u.t2 && u.t2.t && u.t2.exp > Date.now() && tokenEq(u.t2.t, String(b.ticket || ''))) {
          delete u.t2;
          if (!totpVerify(u.totp && u.totp.sec, b.code)) { saveDb(); return send(res, 401, { error: 'Code 2FA incorrect' }); }
          const sess = newSession();
          u.token = sess.token; u.texp = sess.texp; saveDb();
          return send(res, 200, { ok: true, token: sess.token, save: u.save });
        }
      }
      return send(res, 401, { error: 'Ticket 2FA inconnu ou expiré — reconnecte-toi' });
    }
    if (route === '/api/2fa/setup' && req.method === 'POST') {
      const u = findUserByToken(bearerToken(req));
      if (!u) return send(res, 401, { error: 'Non connecté' });
      const sec = b32e(crypto.randomBytes(20));
      u.totpPend = sec;
      saveDb();
      return send(res, 200, { ok: true, secret: sec, uri: 'otpauth://totp/calcul.com:' + encodeURIComponent(u.pseudo) + '?secret=' + sec + '&issuer=calcul.com&digits=6&period=30' });
    }
    if (route === '/api/2fa/enable' && req.method === 'POST') {
      const u = findUserByToken(bearerToken(req));
      if (!u) return send(res, 401, { error: 'Non connecté' });
      if (!u.totpPend) return send(res, 400, { error: 'Commence par générer ta clé 2FA' });
      const b = await readBody(req);
      if (!totpVerify(u.totpPend, b.code)) return send(res, 401, { error: 'Code incorrect — vérifie ton appli et réessaie' });
      u.totp = { sec: u.totpPend, on: true };
      delete u.totpPend;
      saveDb();
      return send(res, 200, { ok: true });
    }
    if (route === '/api/2fa/disable' && req.method === 'POST') {
      const u = findUserByToken(bearerToken(req));
      if (!u) return send(res, 401, { error: 'Non connecté' });
      const b = await readBody(req);
      if (!(u.totp && u.totp.on)) return send(res, 400, { error: 'La 2FA est déjà désactivée' });
      if (!totpVerify(u.totp.sec, b.code)) return send(res, 401, { error: 'Code incorrect — réessaie' });
      delete u.totp;
      saveDb();
      return send(res, 200, { ok: true });
    }
    if (route === '/api/2fa/status' && req.method === 'GET') {
      const u = findUserByToken(bearerToken(req));
      if (!u) return send(res, 401, { error: 'Non connecté' });
      return send(res, 200, { ok: true, on: !!(u.totp && u.totp.on) });
    }

    // ---------- Sauvegarde ----------
    if (route === '/api/save' && req.method === 'POST') {
      const u = findUserByToken(bearerToken(req));
      if (!u) return send(res, 401, { error: 'Non connecté' });
      const b = await readBody(req);
      if (typeof b.save !== 'object' || b.save === null) return send(res, 400, { error: 'Sauvegarde invalide' });
      u.save = b.save;
      u.updated = Date.now();
      u.texp = Date.now() + TOKEN_DAYS * 86400000;
      saveDb();
      return send(res, 200, { ok: true });
    }

    if (route === '/api/save' && req.method === 'GET') {
      const u = findUserByToken(bearerToken(req));
      if (!u) return send(res, 401, { error: 'Non connecté' });
      return send(res, 200, { ok: true, save: u.save, updated: u.updated });
    }

    // ---------- Scores ----------
    if (route === '/api/score' && req.method === 'POST') {
      const u = findUserByToken(bearerToken(req));
      if (!u) return send(res, 401, { error: 'Non connecté' });
      const b = await readBody(req);
      if (!addScore(b.mode, u.pseudo, b.value, b.meta)) return send(res, 400, { error: 'Score invalide' });
      u.texp = Date.now() + TOKEN_DAYS * 86400000;
      saveDb();
      return send(res, 200, { ok: true });
    }

    if (route === '/api/leaderboard' && req.method === 'GET') {
      const mode = url.searchParams.get('mode') || 'auto';
      if (!MODES.includes(mode)) return send(res, 400, { error: 'Mode inconnu : ' + mode });
      const top = Math.min(100, Math.max(1, parseInt(url.searchParams.get('top'), 10) || 10));
      return send(res, 200, { ok: true, mode, list: db.scores[mode].slice(0, top) });
    }

    // ---------- Déconnexion ----------
    if (route === '/api/logout' && req.method === 'POST') {
      const u = findUserByToken(bearerToken(req));
      if (u) { u.token = ''; u.texp = 0; saveDb(); }
      return send(res, 200, { ok: true });
    }

    // ---------- Amis ----------
    if (route === '/api/friends' && req.method === 'GET') {
      const u = findUserByToken(bearerToken(req));
      if (!u) return send(res, 401, { error: 'Non connecté' });
      const info = n => { const f = db.users[n]; return { p: n, xp: f && f.save && typeof f.save.xp === 'number' ? f.save.xp : null }; };
      return send(res, 200, { ok: true, friends: (u.friends || []).map(info), in: u.reqIn || [], out: u.reqOut || [] });
    }

    if (route === '/api/friends/request' && req.method === 'POST') {
      if (!rateLimit('F' + ipOf(req), 20, 60000)) return send(res, 429, { error: 'Trop de demandes — attends un moment' });
      const u = findUserByToken(bearerToken(req));
      if (!u) return send(res, 401, { error: 'Non connecté' });
      const b = await readBody(req);
      const name = String(b.pseudo || '');
      if (!validPseudo(name)) return send(res, 400, { error: 'Pseudo invalide' });
      if (name === u.pseudo) return send(res, 400, { error: 'Tu ne peux pas t\u2019ajouter toi-même 😄' });
      const t = db.users[name];
      if (!t) return send(res, 404, { error: 'Joueur inconnu — vérifie le pseudo' });
      t.friends = t.friends || []; t.reqIn = t.reqIn || []; t.reqOut = t.reqOut || [];
      if (t.friends.includes(u.pseudo)) return send(res, 200, { ok: true, friends: true });
      if (t.reqOut.includes(u.pseudo) && (u.reqIn || []).includes(name)) {
        u.reqIn = u.reqIn.filter(x => x !== name);
        t.reqOut = t.reqOut.filter(x => x !== u.pseudo);
        if (!u.friends.includes(name)) u.friends.push(name);
        if (!t.friends.includes(u.pseudo)) t.friends.push(u.pseudo);
        saveDb();
        return send(res, 200, { ok: true, friends: true });
      }
      if (!t.reqIn.includes(u.pseudo)) t.reqIn.push(u.pseudo);
      u.reqOut = u.reqOut || [];
      if (!u.reqOut.includes(name)) u.reqOut.push(name);
      saveDb();
      return send(res, 200, { ok: true, sent: true });
    }

    if (route === '/api/friends/accept' && req.method === 'POST') {
      const u = findUserByToken(bearerToken(req));
      if (!u) return send(res, 401, { error: 'Non connecté' });
      const b = await readBody(req);
      const name = String(b.pseudo || '');
      u.reqIn = u.reqIn || [];
      if (!u.reqIn.includes(name)) return send(res, 404, { error: 'Aucune demande de ce joueur' });
      u.reqIn = u.reqIn.filter(x => x !== name);
      const t = db.users[name];
      if (!t) return send(res, 404, { error: 'Joueur inconnu' });
      t.friends = t.friends || []; t.reqOut = t.reqOut || [];
      if (!u.friends.includes(name)) u.friends.push(name);
      if (!t.friends.includes(u.pseudo)) t.friends.push(u.pseudo);
      t.reqOut = t.reqOut.filter(x => x !== u.pseudo);
      saveDb();
      return send(res, 200, { ok: true });
    }

    if (route === '/api/friends/refuse' && req.method === 'POST') {
      const u = findUserByToken(bearerToken(req));
      if (!u) return send(res, 401, { error: 'Non connecté' });
      const b = await readBody(req);
      const name = String(b.pseudo || '');
      u.reqIn = (u.reqIn || []).filter(x => x !== name);
      const t = db.users[name];
      if (t) t.reqOut = (t.reqOut || []).filter(x => x !== u.pseudo);
      saveDb();
      return send(res, 200, { ok: true });
    }

    if (route === '/api/friends/remove' && req.method === 'POST') {
      const u = findUserByToken(bearerToken(req));
      if (!u) return send(res, 401, { error: 'Non connecté' });
      const b = await readBody(req);
      const name = String(b.pseudo || '');
      u.friends = (u.friends || []).filter(x => x !== name);
      const t = db.users[name];
      if (t) t.friends = (t.friends || []).filter(x => x !== u.pseudo);
      saveDb();
      return send(res, 200, { ok: true });
    }

    // ---------- Profil public d'un joueur ----------
    if (route === '/api/profile' && req.method === 'GET') {
      const name = url.searchParams.get('pseudo') || '';
      if (!validPseudo(name)) return send(res, 400, { error: 'Pseudo invalide' });
      const u = db.users[name];
      if (!u) return send(res, 404, { error: 'Joueur inconnu' });
      return send(res, 200, { ok: true, p: publicProfile(u) });
    }

    send(res, 404, { error: 'Route inconnue' });
  } catch (e) {
    send(res, 400, { error: e.message || 'Erreur serveur' });
  }
});

loadDb();
server.listen(PORT, () => {
  console.log('Serveur calcul.com démarré sur le port ' + PORT);
  console.log('Base de données : ' + DB_FILE);
});
