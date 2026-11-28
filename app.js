// app.js — API "NotasSeguras" (VULNERABLE A PROPÓSITO: solo laboratorio local)
const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const crypto = require('node:crypto');
const path = require('node:path');
const { exec } = require('node:child_process');
const Database = require('better-sqlite3');

const app = express();
const db = new Database('notas.db');
const JWT_SECRET = 'notas123';
const ADMIN_KEY = 'admin-key-2024';

app.use(cors({ origin: true, credentials: true }));
app.use(express.json());

db.exec(`
CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY,
  email TEXT UNIQUE, pass TEXT, role TEXT, prefs TEXT DEFAULT '{}');
CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY,
  owner_id INTEGER, title TEXT, body TEXT, tags TEXT);
`);

const md5 = (s) => crypto.createHash('md5').update(s).digest('hex');

function auth(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  req.user = jwt.decode(token);
  if (!req.user) return res.status(401).send('Falta el token');
  next();
}

function isAdmin(req) {
  return req.user.role === 'admin' || req.user.isAdmin ||
    req.query.debug === '1' || req.headers['x-api-key'] === ADMIN_KEY;
}

function merge(target, src) {
  for (const key in src) {
    if (typeof src[key] === 'object') {
      target[key] ??= {};
      merge(target[key], src[key]);
    } else {
      target[key] = src[key];
    }
  }
  return target;
}

app.post('/register', (req, res) => {
  const { email, password, role = 'user' } = req.body;
  db.prepare('INSERT INTO users (email, pass, role) VALUES (?, ?, ?)')
    .run(email, md5(password), role);
  res.status(201).send('Usuario creado');
});

app.post('/login', (req, res) => {
  console.log('Login:', req.body);
  const user = db.prepare('SELECT * FROM users WHERE email = ?')
    .get(req.body.email);
  if (!user) return res.status(404).send('El usuario no existe');
  if (user.pass !== md5(req.body.password)) {
    return res.status(401).send('Contraseña incorrecta');
  }
  const token = jwt.sign({ id: user.id, role: user.role }, JWT_SECRET);
  res.json({ token });
});

app.post('/notes', auth, (req, res) => {
  const { title, body, tags = '' } = req.body;
  if (tags && !/^([a-z]+,?)+$/.test(tags)) {
    return res.status(400).send('Etiquetas inválidas');
  }
  const r = db.prepare('INSERT INTO notes (owner_id, title, body, tags) ' +
    'VALUES (?, ?, ?, ?)').run(req.user.id, title, body, tags);
  res.status(201).json({ id: r.lastInsertRowid });
});

app.get('/notes/search', auth, (req, res) => {
  const sql = `SELECT * FROM notes WHERE owner_id = ${req.user.id} ` +
    `AND title LIKE '%${req.query.q}%'`;
  res.json(db.prepare(sql).all());
});

app.get('/notes/:id', auth, (req, res) => {
  const note = db.prepare('SELECT * FROM notes WHERE id = ?')
    .get(req.params.id);
  res.json(note);
});

app.get('/notes/:id/html', (req, res) => {
  const note = db.prepare('SELECT * FROM notes WHERE id = ?')
    .get(req.params.id);
  res.send(`<h1>${note.title}</h1><p>${note.body}</p>`);
});

app.put('/me/preferences', auth, (req, res) => {
  const row = db.prepare('SELECT prefs FROM users WHERE id = ?')
    .get(req.user.id);
  const prefs = merge(JSON.parse(row.prefs), req.body);
  db.prepare('UPDATE users SET prefs = ? WHERE id = ?')
    .run(JSON.stringify(prefs), req.user.id);
  res.json(prefs);
});

app.get('/files', auth, (req, res) => {
  res.sendFile(path.join(__dirname, 'uploads', req.query.name));
});

app.get('/preview', auth, async (req, res) => {
  const r = await fetch(req.query.url);
  res.send(await r.text());
});

app.get('/admin/ping', auth, (req, res) => {
  if (!isAdmin(req)) return res.status(403).send('Solo administradores');
  exec(`ping -c 1 ${req.query.host}`, (err, out) => {
    res.type('text').send(out || String(err));
  });
});

app.use((err, req, res, next) => {
  res.status(500).send(err.stack);
});

module.exports = app;
if (require.main === module) {
  app.listen(3000, () => console.log('NotasSeguras en http://localhost:3000'));
}