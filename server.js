'use strict';

const express = require('express');
const path = require('path');
const Database = require('better-sqlite3');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const PORT = 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'kohi-dev-secret-change-in-prod';
const BCRYPT_ROUNDS = 10;

const db = new Database(path.join(__dirname, 'kohi.db'));

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ── Middleware JWT ────────────────────────────────────────────────────────────
function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Token requerido' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Token inválido o expirado' });
  }
}

// ── POST /api/register ────────────────────────────────────────────────────────
app.post('/api/register', async (req, res) => {
  const { name, email, password } = req.body ?? {};
  if (!name || !email || !password) {
    return res.status(400).json({ error: 'name, email y password son requeridos' });
  }

  const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);

  const nextPosition = (() => {
    const row = db.prepare('SELECT COALESCE(MAX(position), 0) + 1 AS pos FROM waitlist').get();
    return row.pos;
  })();

  try {
    const stmt = db.prepare(
      'INSERT INTO waitlist (name, email, password_hash, position) VALUES (?, ?, ?, ?)'
    );
    const info = stmt.run(name, email, passwordHash, nextPosition);
    res.status(201).json({
      success: true,
      id: info.lastInsertRowid,
      position: nextPosition,
    });
  } catch (err) {
    if (err.message.includes('UNIQUE constraint failed')) {
      return res.status(409).json({ error: 'El email ya está registrado' });
    }
    throw err;
  }
});

// ── POST /api/login ───────────────────────────────────────────────────────────
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body ?? {};
  if (!email || !password) {
    return res.status(400).json({ error: 'email y password son requeridos' });
  }

  const user = db.prepare('SELECT * FROM waitlist WHERE email = ?').get(email);
  if (!user) return res.status(401).json({ error: 'Credenciales inválidas' });

  const match = await bcrypt.compare(password, user.password_hash);
  if (!match) return res.status(401).json({ error: 'Credenciales inválidas' });

  const token = jwt.sign(
    { sub: user.id, email: user.email },
    JWT_SECRET,
    { expiresIn: '7d' }
  );
  res.json({ token });
});

// ── GET /api/me ───────────────────────────────────────────────────────────────
app.get('/api/me', requireAuth, (req, res) => {
  const user = db.prepare('SELECT name, email, position FROM waitlist WHERE id = ?').get(req.user.sub);
  if (!user) return res.status(404).json({ error: 'Usuario no encontrado' });

  const { total } = db.prepare('SELECT COUNT(*) AS total FROM waitlist').get();
  res.json({ ...user, total });
});

// ── Error handler ─────────────────────────────────────────────────────────────
app.use((err, req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: 'Error interno del servidor' });
});

app.listen(PORT, () => console.log(`Kōhi backend escuchando en http://localhost:${PORT}`));
