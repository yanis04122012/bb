/*
 * Serveur calcul.com v2.19 — comptes (pseudo ou mail), sauvegarde en ligne, classements mondiaux.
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

function addScore(mode, pseudo, value, meta) {
  if (!MODES.includes(mode) || typeof value !== 'number' || !isFinite(value)) return null;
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
      const sess = newSession();
      u.token = sess.token; u.texp = sess.texp;
      saveDb();
      return send(res, 200, { ok: true, token: sess.token, save: u.save });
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
