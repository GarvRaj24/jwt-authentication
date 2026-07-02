/**
 * Task 03 - JWT-Based Authentication & Authorization
 * Features: Registration, Login, Protected routes, Role-based access control
 * Roles: admin, user, owner
 */

require('dotenv').config();
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const low = require('lowdb');
const FileSync = require('lowdb/adapters/FileSync');
const path = require('path');
const fs = require('fs');

const app = express();
app.use(express.json());

// ─── Config ──────────────────────────────────────────────────────────
const JWT_SECRET = process.env.JWT_SECRET || 'prodigy_infotech_jwt_secret_2025_change_in_production';
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '24h';
const SALT_ROUNDS = 12;

// ─── Database ────────────────────────────────────────────────────────
const dbDir = path.join(__dirname, 'data');
if (!fs.existsSync(dbDir)) fs.mkdirSync(dbDir, { recursive: true });
const db = low(new FileSync(path.join(dbDir, 'auth.json')));
db.defaults({ users: [] }).write();

// ─── Middleware: Authenticate JWT ────────────────────────────────────
function authenticate(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ success: false, message: 'Authorization token required' });
  }

  const token = authHeader.split(' ')[1];
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    if (err.name === 'TokenExpiredError') {
      return res.status(401).json({ success: false, message: 'Token has expired' });
    }
    return res.status(401).json({ success: false, message: 'Invalid token' });
  }
}

// ─── Middleware: Role-Based Access Control ───────────────────────────
function authorize(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({
        success: false,
        message: `Access denied. Required role(s): ${roles.join(', ')}`,
      });
    }
    next();
  };
}

// ─── Validation ──────────────────────────────────────────────────────
function validateRegistration(data) {
  const errors = [];
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  const validRoles = ['admin', 'user', 'owner'];

  if (!data.name || data.name.trim().length < 2)
    errors.push('name must be at least 2 characters');
  if (!data.email || !emailRegex.test(data.email))
    errors.push('valid email is required');
  if (!data.password || data.password.length < 6)
    errors.push('password must be at least 6 characters');
  if (data.role && !validRoles.includes(data.role))
    errors.push(`role must be one of: ${validRoles.join(', ')}`);

  return errors;
}

// ─── Auth Routes ──────────────────────────────────────────────────────

// POST /auth/register
app.post('/auth/register', async (req, res) => {
  try {
    const errors = validateRegistration(req.body);
    if (errors.length) return res.status(400).json({ success: false, errors });

    const existing = db.get('users').find(
      (u) => u.email.toLowerCase() === req.body.email.toLowerCase()
    ).value();

    if (existing) {
      return res.status(400).json({ success: false, message: 'Email already registered' });
    }

    const hashedPassword = await bcrypt.hash(req.body.password, SALT_ROUNDS);

    const user = {
      id: uuidv4(),
      name: req.body.name.trim(),
      email: req.body.email.toLowerCase().trim(),
      password: hashedPassword,
      role: req.body.role || 'user', // default role
      createdAt: new Date().toISOString(),
    };

    db.get('users').push(user).write();

    const token = jwt.sign(
      { id: user.id, email: user.email, role: user.role, name: user.name },
      JWT_SECRET,
      { expiresIn: JWT_EXPIRES_IN }
    );

    const { password, ...userWithoutPassword } = user;
    res.status(201).json({
      success: true,
      message: 'Registration successful',
      data: { user: userWithoutPassword, token },
    });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Internal server error' });
  }
});

// POST /auth/login
app.post('/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ success: false, message: 'Email and password are required' });
    }

    const user = db.get('users').find(
      (u) => u.email.toLowerCase() === email.toLowerCase()
    ).value();

    if (!user) {
      return res.status(401).json({ success: false, message: 'Invalid email or password' });
    }

    const isValidPassword = await bcrypt.compare(password, user.password);
    if (!isValidPassword) {
      return res.status(401).json({ success: false, message: 'Invalid email or password' });
    }

    const token = jwt.sign(
      { id: user.id, email: user.email, role: user.role, name: user.name },
      JWT_SECRET,
      { expiresIn: JWT_EXPIRES_IN }
    );

    const { password: _, ...userWithoutPassword } = user;
    res.json({
      success: true,
      message: 'Login successful',
      data: { user: userWithoutPassword, token },
    });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Internal server error' });
  }
});

// ─── Protected Routes ────────────────────────────────────────────────

// GET /profile - Any authenticated user
app.get('/profile', authenticate, (req, res) => {
  const user = db.get('users').find({ id: req.user.id }).value();
  if (!user) return res.status(404).json({ success: false, message: 'User not found' });

  const { password, ...userWithoutPassword } = user;
  res.json({ success: true, data: userWithoutPassword });
});

// GET /users - Admin only
app.get('/users', authenticate, authorize('admin'), (req, res) => {
  const users = db.get('users').map(({ password, ...u }) => u).value();
  res.json({ success: true, count: users.length, data: users });
});

// GET /users/:id - Admin or the user themselves
app.get('/users/:id', authenticate, (req, res) => {
  if (req.user.role !== 'admin' && req.user.id !== req.params.id) {
    return res.status(403).json({ success: false, message: 'Access denied' });
  }
  const user = db.get('users').find({ id: req.params.id }).value();
  if (!user) return res.status(404).json({ success: false, message: 'User not found' });

  const { password, ...userWithoutPassword } = user;
  res.json({ success: true, data: userWithoutPassword });
});

// DELETE /users/:id - Admin only
app.delete('/users/:id', authenticate, authorize('admin'), (req, res) => {
  const user = db.get('users').find({ id: req.params.id }).value();
  if (!user) return res.status(404).json({ success: false, message: 'User not found' });

  db.get('users').remove({ id: req.params.id }).write();
  res.json({ success: true, message: 'User deleted by admin' });
});

// Owner-only route example
app.get('/owner/dashboard', authenticate, authorize('owner', 'admin'), (req, res) => {
  res.json({
    success: true,
    message: 'Owner dashboard',
    data: { accessedBy: req.user.name, role: req.user.role },
  });
});

app.use((req, res) => {
  res.status(404).json({ success: false, message: 'Route not found' });
});

const PORT = process.env.PORT || 3003;
app.listen(PORT, () => {
  console.log(`Task 03 - JWT Auth running on port ${PORT}`);
  console.log('Routes: POST /auth/register | POST /auth/login | GET /profile (protected)');
});

module.exports = app;
