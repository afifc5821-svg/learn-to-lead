const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const multer = require('multer');
const nodemailer = require('nodemailer');

const app = express();
const PORT = process.env.PORT || 3000;
const APP_BASE_URL = process.env.APP_BASE_URL || `http://localhost:${PORT}`;
const SESSION_SECRET = process.env.SESSION_SECRET || 'learn-to-lead-secret-change-me';
const ADMIN_EMAIL = process.env.ADMIN_APPROVAL_EMAIL || 'afifc5821@gmail.com';

const DATA_DIR = path.join(__dirname, 'data');
const UPLOAD_DIR = path.join(__dirname, 'uploads');
const DB_PATH = path.join(DATA_DIR, 'db.json');

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

app.use(express.json());
app.use(express.static(path.join(__dirname, '..', 'public')));
app.use(express.static(__dirname));

app.get('/', (req, res) => {
  const candidates = [
    path.join(__dirname, 'index.html'),
    path.join(__dirname, '..', 'public', 'index.html')
  ];
  const found = candidates.find(p => fs.existsSync(p));
  if (found) return res.sendFile(found);
  res.status(404).send('index.html not found');
});

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, key] = String(stored || '').split(':');
  if (!salt || !key) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(key, 'hex');
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

function loadDb() {
  if (!fs.existsSync(DB_PATH)) {
    const initial = {
      users: [],
      pendingApprovals: {},
      materials: [],
      notices: [
        { id: 'n-1', tag: 'Instruction', title: 'Welcome to Learn to Lead', body: 'Register first. Approval requests go to afifc5821@gmail.com.' }
      ]
    };
    fs.writeFileSync(DB_PATH, JSON.stringify(initial, null, 2));
    return initial;
  }
  return JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
}

function saveDb(db) {
  fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2));
}

function signToken(payload) {
  const data = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const [data, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(data).digest('base64url');
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  return JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
}

function createMailer() {
  if (!process.env.GMAIL_USER || !process.env.GMAIL_APP_PASSWORD) return null;
  return nodemailer.createTransport({
    service: 'gmail',
    auth: { user: process.env.GMAIL_USER, pass: process.env.GMAIL_APP_PASSWORD }
  });
}

async function sendApprovalEmail({ user, approveUrl, declineUrl }) {
  const transporter = createMailer();
  if (!transporter) {
    console.log('[MAIL NOT CONFIGURED - SET GMAIL_USER & GMAIL_APP_PASSWORD]', { userId: user.id, approveUrl });
    return;
  }
  await transporter.sendMail({
    from: `"Learn to Lead" <${process.env.GMAIL_USER}>`,
    to: ADMIN_EMAIL,
    subject: `Registration Approval Needed: ${user.name} (${user.role})`,
    html: `
      <p><strong>Name:</strong> ${user.name}<br/>
      <strong>Role:</strong> ${user.role}<br/>
      <strong>Class / Section:</strong> ${user.className} - ${user.section}<br/>
      <strong>User ID:</strong> ${user.id}<br/>
      <strong>User Gmail:</strong> ${user.email}</p>
      <p><a href="${approveUrl}">Allow Registration</a> | <a href="${declineUrl}">Decline</a></p>
    `
  });
}

async function sendUserConfirmationEmail(user) {
  const transporter = createMailer();
  if (!transporter || !user.email) return;
  await transporter.sendMail({
    from: `"Learn to Lead" <${process.env.GMAIL_USER}>`,
    to: user.email,
    subject: 'Learn to Lead — Registration Approved',
    html: `<p>Hi ${user.name},</p><p>Your <strong>${user.role}</strong> account (<code>${user.id}</code>) is now approved. You can log in at <a href="${APP_BASE_URL}">${APP_BASE_URL}</a>.</p>`
  });
}

function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const queryToken = req.query.token ? String(req.query.token) : '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : queryToken;
  const decoded = verifyToken(token);
  if (!decoded) return res.status(401).json({ error: 'Unauthorized' });
  const db = loadDb();
  const user = db.users.find(u => u.id === decoded.userId);
  if (!user || user.activeSessionToken !== token) return res.status(401).json({ error: 'Session moved or expired' });
  req.db = db;
  req.user = user;
  next();
}

function requireAdmin(req, res, next) {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin access required' });
  next();
}

const upload = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => cb(null, UPLOAD_DIR),
    filename: (req, file, cb) => {
      const safe = file.originalname.replace(/[^a-zA-Z0-9._-]/g, '_');
      cb(null, `${Date.now()}-${safe}`);
    }
  }),
  limits: { fileSize: 25 * 1024 * 1024 }
});

app.post('/api/register', async (req, res) => {
  const { name, className, section, email, userId, password, role } = req.body || {};
  if (!name || !className || !section || !email || !userId || !password) {
    return res.status(400).json({ error: 'All fields are required' });
  }
  const db = loadDb();
  if (db.users.some(u => u.id === userId)) return res.status(409).json({ error: 'User ID already exists' });
  const regRole = role === 'admin' ? 'admin' : 'member';
  const newUser = {
    id: userId,
    name,
    className,
    section,
    email,
    role: regRole,
    passwordHash: hashPassword(password),
    approved: false,
    activeSessionToken: null,
    activeDevice: null
  };
  db.users.push(newUser);
  const key = crypto.randomBytes(24).toString('hex');
  db.pendingApprovals[key] = { userId, createdAt: Date.now() };
  saveDb(db);

  const approveUrl = `${APP_BASE_URL}/api/approvals/${key}?decision=approve`;
  const declineUrl = `${APP_BASE_URL}/api/approvals/${key}?decision=decline`;
  await sendApprovalEmail({ user: newUser, approveUrl, declineUrl });
  res.status(201).json({ message: `Registration sent to ${ADMIN_EMAIL} for approval.` });
});

app.get('/api/approvals/:key', async (req, res) => {
  const db = loadDb();
  const entry = db.pendingApprovals[req.params.key];
  if (!entry) return res.status(404).send('Approval link expired or already used.');
  const user = db.users.find(u => u.id === entry.userId);
  const allow = req.query.decision === 'approve';
  if (user && allow) {
    user.approved = true;
    await sendUserConfirmationEmail(user);
  }
  delete db.pendingApprovals[req.params.key];
  saveDb(db);
  res.send(allow ? `Approved ${entry.userId}. Confirmation email sent.` : `Declined ${entry.userId}.`);
});

app.post('/api/login', (req, res) => {
  const { userId, password, role, device } = req.body || {};
  const db = loadDb();
  const user = db.users.find(u => u.id === userId && (!role || u.role === role));
  if (!user || !verifyPassword(password || '', user.passwordHash)) return res.status(401).json({ error: 'Invalid User ID or Password' });
  if (!user.approved) return res.status(403).json({ error: 'Account pending Gmail approval' });

  const deviceLabel = device || 'Browser Session';
  if (user.activeSessionToken && user.activeDevice && user.activeDevice !== deviceLabel) {
    return res.status(409).json({ error: `Account already active on ${user.activeDevice}. Sign out there first.` });
  }

  const token = signToken({ userId: user.id, role: user.role, iat: Date.now() });
  user.activeSessionToken = token;
  user.activeDevice = deviceLabel;
  saveDb(db);

  res.json({
    token,
    user: { id: user.id, name: user.name, role: user.role, className: user.className, section: user.section, device: deviceLabel }
  });
});

app.post('/api/logout', requireAuth, (req, res) => {
  req.user.activeSessionToken = null;
  req.user.activeDevice = null;
  saveDb(req.db);
  res.json({ ok: true });
});

app.get('/api/portal', requireAuth, (req, res) => {
  const safeUsers = req.user.role === 'admin'
    ? req.db.users.map(u => ({ id: u.id, name: u.name, role: u.role, email: u.email, approved: u.approved, activeDevice: u.activeDevice }))
    : [];
  res.json({
    user: { id: req.user.id, name: req.user.name, role: req.user.role, className: req.user.className, section: req.user.section, device: req.user.activeDevice },
    materials: req.db.materials,
    notices: req.db.notices,
    users: safeUsers
  });
});

app.get('/api/materials/:id/download', requireAuth, (req, res) => {
  const mat = req.db.materials.find(m => m.id === req.params.id);
  if (!mat) return res.status(404).json({ error: 'Not found' });
  const filePath = path.join(UPLOAD_DIR, mat.storedName);
  if (!fs.existsSync(filePath)) return res.status(404).json({ error: 'File missing' });
  res.sendFile(filePath);
});

app.post('/api/admin/members/:id/reset-lock', requireAuth, requireAdmin, (req, res) => {
  const user = req.db.users.find(u => u.id === req.params.id);
  if (!user) return res.status(404).json({ error: 'User not found' });
  user.activeSessionToken = null;
  user.activeDevice = null;
  saveDb(req.db);
  res.json({ ok: true });
});

app.post('/api/admin/notices', requireAuth, requireAdmin, (req, res) => {
  const notice = { id: `n-${Date.now()}`, tag: req.body.tag || 'Notice', title: req.body.title, body: `${req.body.body} — ${req.user.name}` };
  req.db.notices.unshift(notice);
  saveDb(req.db);
  res.status(201).json(notice);
});

app.post('/api/admin/materials', requireAuth, requireAdmin, upload.single('pdf'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'File required' });
  const item = {
    id: `m-${Date.now()}`,
    title: req.body.title || req.file.originalname,
    subject: req.body.subject || '',
    summary: req.body.summary || '',
    fileName: req.file.originalname,
    storedName: req.file.filename
  };
  req.db.materials.unshift(item);
  saveDb(req.db);
  res.status(201).json(item);
});

app.listen(PORT, () => console.log(`Learn to Lead running on ${APP_BASE_URL}`));
