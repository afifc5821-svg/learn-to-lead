const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const multer = require('multer');
const nodemailer = require('nodemailer');

const app = express();
const PORT = process.env.PORT || 3000;
const APP_BASE_URL = process.env.APP_BASE_URL || `http://localhost:${PORT}`;
const SESSION_SECRET = process.env.SESSION_SECRET || 'dev-secret-change-me';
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
  const publicIndex = path.join(__dirname, '..', 'public', 'index.html');
  const rootIndex = path.join(__dirname, 'index.html');
  if (fs.existsSync(publicIndex)) return res.sendFile(publicIndex);
  if (fs.existsSync(rootIndex)) return res.sendFile(rootIndex);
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
      users: [
        { id: 'admin', name: 'Main Admin (Afif)', role: 'admin', passwordHash: hashPassword('admin123'), approved: false, activeSessionToken: null, activeDevice: null },
        { id: 'std-101', name: 'Sample Student', role: 'member', passwordHash: hashPassword('pass101'), approved: false, activeSessionToken: null, activeDevice: null }
      ],
      pendingApprovals: {},
      materials: [],
      notices: [{ id: 'n-1', tag: 'Instruction', title: 'Single-Device Session Policy', body: 'Only one active device can stay signed in per member ID.' }]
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

async function sendApprovalEmail({ user, device, approveUrl, declineUrl }) {
  if (!process.env.GMAIL_USER || !process.env.GMAIL_APP_PASSWORD || !ADMIN_EMAIL) {
    console.log('[APPROVAL LINK - DEV]', { userId: user.id, device, approveUrl, declineUrl });
    return;
  }
  const transporter = nodemailer.createTransport({
    service: 'gmail',
    auth: { user: process.env.GMAIL_USER, pass: process.env.GMAIL_APP_PASSWORD }
  });
  await transporter.sendMail({
    from: `"Learn to Lead" <${process.env.GMAIL_USER}>`,
    to: ADMIN_EMAIL,
    subject: `First-Time Login Request: ${user.name} (${user.id})`,
    html: `<p><strong>${user.name}</strong> (<code>${user.id}</code>) requested first-time login from <strong>${device}</strong>.</p><p><a href="${approveUrl}">Allow Login</a> | <a href="${declineUrl}">Decline</a></p>`
  });
}

function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : '';
  const decoded = verifyToken(token);
  if (!decoded) return res.status(401).json({ error: 'Unauthorized' });
  const db = loadDb();
  const user = db.users.find(u => u.id === decoded.userId);
  if (!user || user.activeSessionToken !== token) return res.status(401).json({ error: 'Session moved or expired' });
  req.db = db; req.user = user; next();
}

function requireAdmin(req, res, next) {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin access required' });
  next();
}

const upload = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => cb(null, UPLOAD_DIR),
    filename: (req, file, cb) => cb(null, `${Date.now()}-${file.originalname.replace(/[^a-zA-Z0-9._-]/g, '_')}`)
  }),
  limits: { fileSize: 25 * 1024 * 1024 }
});

app.post('/api/register', async (req, res) => {
  const { name, className, section, email, userId, password, role } = req.body || {};
  if (!name || !className || !section || !email || !userId || !password) {
    return res.status(400).json({ error: 'All registration fields are required' });
  }
  const db = loadDb();
  if (db.users.some(u => u.id === userId)) {
    return res.status(409).json({ error: 'User ID already exists' });
  }
  const regRole = role === 'admin' ? 'admin' : 'member';
  db.users.push({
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
  });
  const key = crypto.randomBytes(24).toString('hex');
  db.pendingApprovals[key] = { type: 'register', userId, name, className, section, email, role: regRole, createdAt: Date.now() };
  saveDb(db);
  await sendApprovalEmail({
    user: { id: userId, name: `${name} (${regRole}, ${className}-${section}, ${email})` },
    device: 'Registration Request',
    approveUrl: `${APP_BASE_URL}/api/approvals/${key}?decision=approve`,
    declineUrl: `${APP_BASE_URL}/api/approvals/${key}?decision=decline`
  });
  res.status(201).json({ message: 'Registration sent to afifc5821@gmail.com for approval' });
});

app.post('/api/login', async (req, res) => {
  const { userId, password, role, device } = req.body || {};
  const db = loadDb();
  const user = db.users.find(u => u.id === userId && (!role || u.role === role));
  if (!user || !verifyPassword(password || '', user.passwordHash)) return res.status(401).json({ error: 'Invalid credentials' });
  if (!user.approved) {
    const key = crypto.randomBytes(24).toString('hex');
    db.pendingApprovals[key] = { userId: user.id, device: device || 'Unknown Device', createdAt: Date.now() };
    saveDb(db);
    await sendApprovalEmail({
      user,
      device: device || 'Unknown Device',
      approveUrl: `${APP_BASE_URL}/api/approvals/${key}?decision=approve`,
      declineUrl: `${APP_BASE_URL}/api/approvals/${key}?decision=decline`
    });
    return res.status(403).json({ code: 'APPROVAL_REQUIRED', message: 'First-time approval email sent to Gmail.' });
  }
  const deviceLabel = device || 'Browser Session';
  if (user.activeSessionToken && user.activeDevice && user.activeDevice !== deviceLabel) {
    return res.status(409).json({ code: 'DEVICE_LOCKED', message: `Already active on ${user.activeDevice}.` });
  }
  const token = signToken({ userId: user.id, role: user.role, iat: Date.now() });
  user.activeSessionToken = token;
  user.activeDevice = deviceLabel;
  saveDb(db);
  res.json({ token, user: { id: user.id, name: user.name, role: user.role, device: deviceLabel } });
});

app.get('/api/approvals/:key', (req, res) => {
  const db = loadDb();
  const entry = db.pendingApprovals[req.params.key];
  if (!entry) return res.status(404).send('Approval link expired or already used.');
  const user = db.users.find(u => u.id === entry.userId);
  if (user && req.query.decision === 'approve') user.approved = true;
  delete db.pendingApprovals[req.params.key];
  saveDb(db);
  res.send(req.query.decision === 'approve' ? `Approved ${entry.userId}.` : `Declined ${entry.userId}.`);
});

app.post('/api/logout', requireAuth, (req, res) => {
  req.user.activeSessionToken = null;
  req.user.activeDevice = null;
  saveDb(req.db);
  res.json({ ok: true });
});

app.get('/api/portal', requireAuth, (req, res) => {
  res.json({ user: { id: req.user.id, name: req.user.name, role: req.user.role, device: req.user.activeDevice }, materials: req.db.materials, notices: req.db.notices });
});

app.get('/api/materials/:id/download', requireAuth, (req, res) => {
  const mat = req.db.materials.find(m => m.id === req.params.id);
  if (!mat) return res.status(404).json({ error: 'Not found' });
  res.download(path.join(UPLOAD_DIR, mat.storedName), mat.fileName);
});

app.post('/api/admin/members', requireAuth, requireAdmin, (req, res) => {
  const { id, name, password } = req.body || {};
  if (!id || !name || !password) return res.status(400).json({ error: 'id, name, password required' });
  if (req.db.users.some(u => u.id === id)) return res.status(409).json({ error: 'User ID exists' });
  req.db.users.push({ id, name, role: 'member', passwordHash: hashPassword(password), approved: false, activeSessionToken: null, activeDevice: null });
  saveDb(req.db);
  res.status(201).json({ ok: true, id });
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
  const notice = { id: `n-${Date.now()}`, tag: req.body.tag || 'Notice', title: req.body.title, body: req.body.body };
  req.db.notices.unshift(notice);
  saveDb(req.db);
  res.status(201).json(notice);
});

app.post('/api/admin/materials', requireAuth, requireAdmin, upload.single('pdf'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'PDF file required' });
  const item = { id: `m-${Date.now()}`, title: req.body.title || req.file.originalname, subject: req.body.subject || 'General', summary: req.body.summary || '', fileName: req.file.originalname, storedName: req.file.filename };
  req.db.materials.unshift(item);
  saveDb(req.db);
  res.status(201).json(item);
});

app.listen(PORT, () => console.log(`Learn to Lead server running on ${APP_BASE_URL}`));
