/*
 * Serveur calcul.com — comptes, sauvegarde en ligne, classements mondiaux.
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
const MODES = ['auto', 'circuit', 'lap', 'aventure', 'drag'];

function hashPin(pin) {
  return crypto.createHash('sha256').update('calcul.com:' + pin).digest('hex');
}

function newToken() {
  return crypto.randomBytes(24).toString('hex');
}

let db = { users: {}, scores: {} };
MODES.forEach(m => { db.scores[m] = []; });

function loadDb() {
  try {
    const raw = fs.readFileSync(DB_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    db.users = parsed.users || {};
    db.scores = parsed.scores || {};
    MODES.forEach(m => { if (!Array.isArray(db.scores[m])) db.scores[m] = []; });
    Object.values(db.users).forEach(u => { if (!Array.isArray(u.friends)) u.friends = []; });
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
    if (db.users[name].token === token) return db.users[name];
  }
  return null;
}

function bearerToken(req) {
  const h = req.headers['authorization'] || '';
  return h.startsWith('Bearer ') ? h.slice(7) : null;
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
    best: { auto: best.auto || 0, r3d: best.r3d || 0, drag: best.drag || 0, park: best.park || 0 },
    garage: (Array.isArray(s.owned) ? s.owned : [])
      .filter(id => !(Array.isArray(s.sold) && s.sold.includes(id)))
      .slice(0, 40)
      .map(id => ({ id: String(id), col: (s.cols && s.cols[id]) || '' })),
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
      const b = await readBody(req);
      if (!validPseudo(b.pseudo)) return send(res, 400, { error: 'Pseudo invalide (3 à 16 caractères : lettres, chiffres, - ou _)' });
      if (!validPin(b.pin)) return send(res, 400, { error: 'Code PIN invalide (4 à 8 chiffres)' });
      const name = b.pseudo;
      if (db.users[name]) return send(res, 409, { error: 'Ce pseudo est déjà pris' });
      const token = newToken();
      db.users[name] = { pseudo: name, pin: hashPin(b.pin), token, save: null, updated: Date.now() };
      addScore('aventure', name, 0, null);
      saveDb();
      return send(res, 200, { ok: true, token });
    }

    // ---------- Connexion ----------
    if (route === '/api/login' && req.method === 'POST') {
      const b = await readBody(req);
      const u = db.users[b.pseudo];
      if (!u || u.pin !== hashPin(b.pin)) return send(res, 401, { error: 'Pseudo ou code PIN incorrect' });
      u.token = newToken();
      saveDb();
      return send(res, 200, { ok: true, token: u.token, save: u.save });
    }

    // ---------- Sauvegarde ----------
    if (route === '/api/save' && req.method === 'POST') {
      const u = findUserByToken(bearerToken(req));
      if (!u) return send(res, 401, { error: 'Non connecté' });
      const b = await readBody(req);
      if (typeof b.save !== 'object' || b.save === null) return send(res, 400, { error: 'Sauvegarde invalide' });
      u.save = b.save;
      u.updated = Date.now();
      saveDb();
      return send(res, 200, { ok: true });
    }

    if (route === '/api/save' && req.method === 'GET') {
      const u = findUserByToken(bearerToken(req) || url.searchParams.get('token'));
      if (!u) return send(res, 401, { error: 'Non connecté' });
      return send(res, 200, { ok: true, save: u.save, updated: u.updated });
    }

    // ---------- Scores ----------
    if (route === '/api/score' && req.method === 'POST') {
      const u = findUserByToken(bearerToken(req));
      if (!u) return send(res, 401, { error: 'Non connecté' });
      const b = await readBody(req);
      if (!addScore(b.mode, u.pseudo, b.value, b.meta)) return send(res, 400, { error: 'Score invalide' });
      saveDb();
      return send(res, 200, { ok: true });
    }

    if (route === '/api/leaderboard' && req.method === 'GET') {
      const mode = url.searchParams.get('mode') || 'auto';
      if (!MODES.includes(mode)) return send(res, 400, { error: 'Mode inconnu : ' + mode });
      const top = Math.min(100, Math.max(1, parseInt(url.searchParams.get('top'), 10) || 10));
      return send(res, 200, { ok: true, mode, list: db.scores[mode].slice(0, top) });
    }

    // ---------- Profil public d'un joueur ----------
    // ---------- Amis ----------
    if (route === '/api/friends' && req.method === 'GET') {
      const u = findUserByToken(bearerToken(req));
      if (!u) return send(res, 401, { error: 'Non connecté' });
      if (!Array.isArray(u.friends)) u.friends = [];
      const list = u.friends
        .map(n => db.users[n])
        .filter(Boolean)
        .map(x => {
          const sv = x.save || {};
          const pf = publicProfile(x);
          return { pseudo: x.pseudo, avatar: pf.avatar, level: pf.level, xp: pf.xp,
                   best: pf.best, vehicles: pf.vehicles, updated: x.updated };
        });
      return send(res, 200, { ok: true, list });
    }

    if (route === '/api/friends' && req.method === 'POST') {
      const u = findUserByToken(bearerToken(req));
      if (!u) return send(res, 401, { error: 'Non connecté' });
      if (!Array.isArray(u.friends)) u.friends = [];
      const b = await readBody(req);
      const name = String(b.pseudo || '');
      if (!validPseudo(name)) return send(res, 400, { error: 'Pseudo invalide' });
      if (b.del) {
        u.friends = u.friends.filter(f => f !== name);
        saveDb();
        return send(res, 200, { ok: true });
      }
      if (name === u.pseudo) return send(res, 400, { error: 'Tu ne peux pas t\'ajouter toi-même !' });
      if (!db.users[name]) return send(res, 404, { error: 'Aucun joueur avec ce pseudo' });
      if (u.friends.includes(name)) return send(res, 400, { error: 'Déjà dans tes amis' });
      if (u.friends.length >= 20) return send(res, 400, { error: 'Maximum 20 amis' });
      u.friends.push(name);
      saveDb();
      return send(res, 200, { ok: true });
    }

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
