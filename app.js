// app.js — API "NotasSeguras" (VULNERABLE A PROPÓSITO: solo laboratorio local)
const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const crypto = require('node:crypto');
const path = require('node:path');
const { exec } = require('node:child_process');
const Database = require('better-sqlite3');
const argon2 = require('argon2');
const rateLimit = require('express-rate-limit');
const { z } = require('zod');

// .strict() hace que CUALQUIER campo que no esté definido aquí
// haga fallar la validación. Así, mandar "role" en el registro
// ya no cuela, porque no existe en este esquema.
const registroSchema = z.object({
  email: z.string().email(),
  password: z.string().min(8), // longitud mínima razonable
}).strict();

const loginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(1),
}).strict();

// Crea un middleware que valida req.body contra el esquema dado.
// Si falla, responde 400 con el detalle del error; si pasa,
// reemplaza req.body por los datos ya validados y limpios.
function validar(schema) {
  return (req, res, next) => {
    const resultado = schema.safeParse(req.body);
    if (!resultado.success) {
      return res.status(400).json({
        error: 'Datos inválidos',
        detalles: resultado.error.issues,
      });
    }
    req.body = resultado.data;
    next();
  };
}

// Para las notas: título y cuerpo son texto obligatorio, tags es opcional
// y ya trae su propia validación de formato (letras y comas) más abajo
const notaSchema = z.object({
  title: z.string().min(1).max(200),
  body: z.string().min(1).max(5000),
  tags: z.string().max(100).optional(),
}).strict();

const app = express();
const db = new Database('notas.db');

// Los secretos ya no viven en el código: se leen de las variables de entorno
// que vienen del archivo .env (Node las carga automáticamente con --env-file)
const JWT_SECRET = process.env.JWT_SECRET;
const ADMIN_KEY = process.env.ADMIN_KEY;

// Si falta cualquiera de los dos, el servidor se detiene en vez de arrancar
// con un valor por defecto inseguro. Esto es "fallar seguro": preferimos
// que la app no inicie a que inicie mal protegida.
if (!JWT_SECRET || !ADMIN_KEY) {
  console.error('Faltan variables de entorno: JWT_SECRET y/o ADMIN_KEY. Revisa tu archivo .env');
  process.exit(1);
}

app.use(cors({ origin: true, credentials: true }));
app.use(express.json());

// Limita a 5 intentos por IP cada 15 minutos; el intento número 6 responde 429
// sin siquiera llegar a revisar la contraseña
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // ventana de 15 minutos
  max: 5,                   // máximo 5 intentos dentro de esa ventana
  standardHeaders: true,    // informa el límite en las cabeceras de la respuesta
  legacyHeaders: false,
  message: 'Demasiados intentos. Intenta de nuevo más tarde.',
});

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

app.post('/register', validar(registroSchema), async (req, res) => {
  // Ya no se desestructura "role" del body: el rol siempre es fijo
  const { email, password } = req.body;
  const hash = await argon2.hash(password, { type: argon2.argon2id });
  db.prepare('INSERT INTO users (email, pass, role) VALUES (?, ?, ?)')
    .run(email, hash, 'user'); // el rol lo decide el servidor, nunca el cliente
  res.status(201).send('Usuario creado');
});

// El segundo parámetro "loginLimiter" es un middleware: se ejecuta antes
// que la función de la ruta, y corta la petición si ya se pasó del límite
app.post('/login', loginLimiter, validar(loginSchema), async (req, res) => {
  const user = db.prepare('SELECT * FROM users WHERE email = ?')
    .get(req.body.email);

  // Mismo mensaje y mismo código tanto si el usuario no existe
  // como si la contraseña es incorrecta, para no revelar cuáles
  // correos están registrados
  if (!user) {
    return res.status(401).send('Credenciales inválidas');
  }

  // argon2.verify compara la contraseña contra el hash guardado
  const valido = await argon2.verify(user.pass, req.body.password);
  if (!valido) {
    return res.status(401).send('Credenciales inválidas');
  }

  const token = jwt.sign({ id: user.id, role: user.role }, JWT_SECRET);
  res.json({ token });
});

app.post('/notes', auth, validar(notaSchema), (req, res) => {  const { title, body, tags = '' } = req.body;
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