'use strict';
const express = require('express');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const app = express();
app.disable('x-powered-by');
app.use(express.urlencoded({ extended: false, limit: '16kb' }));
app.use(express.json({ limit: '16kb' }));
const PORT = Number(process.env.PORT || 3000);
const DB_FILE = process.env.DATA_FILE || path.join(__dirname, 'data', 'users.json');
const ROLES = ['ceo','high owner','owner','tk','partner','moderator','admin','vip','reseller','member'];
const rank = Object.fromEntries(ROLES.map((r, i) => [r, ROLES.length - i]));
const sessions = new Map();

function ensureDb() {
  fs.mkdirSync(path.dirname(DB_FILE), { recursive: true });
  if (!fs.existsSync(DB_FILE)) fs.writeFileSync(DB_FILE, JSON.stringify({ users: [] }, null, 2), { mode: 0o600 });
  const db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
  if (!Array.isArray(db.users)) db.users = [];
  return db;
}
let db = ensureDb();
function save() { fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2), { mode: 0o600 }); }
function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, hash };
}
function verifyPassword(password, user) {
  const candidate = crypto.scryptSync(password, user.salt, 64);
  const expected = Buffer.from(user.passwordHash, 'hex');
  return expected.length === candidate.length && crypto.timingSafeEqual(candidate, expected);
}
function safeUser(u) { return { username: u.username, role: u.role, expiredDate: u.expiredDate, status: u.status || 'active' }; }
function addDays(days) { const d = new Date(); d.setDate(d.getDate() + days); return d; }
function fmtDate(d) { return d.toISOString().slice(0, 10); }
function expired(u) { return !u.expiredDate || new Date(`${u.expiredDate}T23:59:59.999Z`).getTime() < Date.now(); }
function getByKey(key) { return key ? [...sessions.values()].find(s => s.key === key) : null; }
function requireSession(req, res, next) {
  const key = String(req.query.key || req.body.key || req.get('x-session-key') || '');
  const session = getByKey(key);
  const user = session && db.users.find(u => u.username === session.username);
  if (!user || user.status === 'disabled' || expired(user)) return res.status(401).json({ valid: false, authorized: false, message: 'Sesi tidak valid atau masa akses habis.' });
  req.user = user; next();
}
function canManage(actor, target) { return actor.role === 'ceo' || (actor.role !== target.role && rank[actor.role] > rank[target.role]); }
function makeUser(username, password, role, days) {
  const { salt, hash } = hashPassword(password);
  return { username, salt, passwordHash: hash, role, expiredDate: fmtDate(addDays(days)), status: 'active', androidId: null };
}

// Provision the first CEO privately using environment variables; never hard-code credentials.
if (process.env.OWNER_USERNAME && process.env.OWNER_PASSWORD && !db.users.some(u => u.role === 'ceo')) {
  const name = process.env.OWNER_USERNAME.trim();
  const pass = process.env.OWNER_PASSWORD;
  if (name.length >= 3 && pass.length >= 12 && !db.users.some(u => u.username.toLowerCase() === name.toLowerCase())) {
    db.users.push(makeUser(name, pass, 'ceo', 36500)); save();
    console.log('Initial CEO account provisioned from environment.');
  } else console.warn('CEO bootstrap skipped: username exists or credentials do not meet minimum requirements.');
}

app.get('/', (_req, res) => res.json({ name: 'Rusz Spy Server', status: 'online', message: 'Server berjalan normal' }));
app.get('/health', (_req, res) => res.json({ status: 'ok' }));

app.post('/validate', (req, res) => {
  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '');
  const androidId = String(req.body.androidId || 'unknown').slice(0, 160);
  const user = db.users.find(u => u.username.toLowerCase() === username.toLowerCase());
  if (!user || !verifyPassword(password, user)) return res.json({ valid: false, message: 'Username atau password salah.' });
  if (user.status === 'disabled') return res.json({ valid: false, message: 'Akun dinonaktifkan.' });
  if (expired(user)) return res.json({ valid: false, expired: true, message: 'Masa akses habis.' });
  if (user.androidId && user.androidId !== androidId) return res.json({ valid: false, message: 'Akun sedang terhubung di perangkat lain.' });
  user.androidId = androidId; save();
  const key = crypto.randomBytes(32).toString('hex');
  sessions.set(key, { key, username: user.username, createdAt: Date.now() });
  return res.json({ valid: true, key, role: user.role, expiredDate: user.expiredDate, listBug: [], listDDoS: [], news: [] });
});

app.get('/myInfo', (req, res) => {
  const key = String(req.query.key || '');
  const session = getByKey(key);
  const username = String(req.query.username || '');
  const password = String(req.query.password || '');
  const androidId = String(req.query.androidId || 'unknown');
  const user = session && db.users.find(u => u.username === session.username);
  if (!user || user.username !== username || !verifyPassword(password, user) || user.status === 'disabled' || expired(user) || (user.androidId && user.androidId !== androidId)) return res.json({ valid: false, message: 'Sesi tidak valid.' });
  res.json({ valid: true, key, role: user.role, expiredDate: user.expiredDate, listBug: [], listDDoS: [], news: [] });
});

app.get('/listUsers', requireSession, (req, res) => {
  if (rank[req.user.role] < rank.admin) return res.json({ valid: true, authorized: false, message: 'Akses ditolak.' });
  res.json({ valid: true, authorized: true, users: db.users.filter(u => canManage(req.user, u)).map(safeUser) });
});
app.get('/userAdd', requireSession, (req, res) => {
  const username = String(req.query.username || '').trim();
  const password = String(req.query.password || '');
  const role = String(req.query.role || 'member').toLowerCase();
  const days = Number(req.query.day);
  if (!username || username.length < 3 || username.length > 32 || !/^[a-zA-Z0-9_.-]+$/.test(username) || password.length < 10 || !Number.isInteger(days) || days < 1 || days > 3650) return res.json({ created: false, message: 'Data akun tidak valid.' });
  if (!ROLES.includes(role) || rank[req.user.role] <= rank[role]) return res.json({ created: false, message: 'Tidak memiliki izin untuk role tersebut.' });
  if (db.users.some(u => u.username.toLowerCase() === username.toLowerCase())) return res.json({ created: false, message: 'Username sudah digunakan.' });
  db.users.push(makeUser(username, password, role, days)); save(); res.json({ created: true, message: 'Akun berhasil dibuat.' });
});
app.get('/deleteUser', requireSession, (req, res) => {
  const username = String(req.query.username || '');
  const idx = db.users.findIndex(u => u.username.toLowerCase() === username.toLowerCase());
  if (idx < 0) return res.json({ deleted: false, message: 'Akun tidak ditemukan.' });
  const target = db.users[idx];
  if (target.username === req.user.username || !canManage(req.user, target)) return res.json({ deleted: false, message: 'Akses ditolak.' });
  db.users.splice(idx, 1); save();
  for (const [k, s] of sessions) if (s.username === target.username) sessions.delete(k);
  res.json({ deleted: true });
});
// Supports account expiry extension via legacy-compatible query fields.
app.get('/editUser', requireSession, (req, res) => {
  const username = String(req.query.username || '');
  const days = Number(req.query.day);
  const target = db.users.find(u => u.username.toLowerCase() === username.toLowerCase());
  if (!target) return res.json({ updated: false, edited: false, message: 'Akun tidak ditemukan.' });
  if (!canManage(req.user, target) || !Number.isInteger(days) || days < 1 || days > 3650) return res.json({ updated: false, edited: false, message: 'Akses atau jumlah hari tidak valid.' });
  const base = expired(target) ? new Date() : new Date(`${target.expiredDate}T00:00:00.000Z`);
  base.setUTCDate(base.getUTCDate() + days); target.expiredDate = fmtDate(base); save();
  res.json({ updated: true, edited: true, message: 'Masa akses diperpanjang.', expiredDate: target.expiredDate });
});

app.use((_req, res) => res.status(404).json({ message: 'Endpoint tidak ditemukan.' }));
app.listen(PORT, () => console.log(`Rusz Spy Server berjalan di port ${PORT}`));
