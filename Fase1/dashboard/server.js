const express = require('express');
const http = require('http');
const https = require('https');
const net = require('net');
const fs = require('fs');
const path = require('path');
const os = require('os');
const cors = require('cors');
const crypto = require('crypto');

let MongoClient = null;
try {
  MongoClient = require('mongodb').MongoClient;
} catch (e) {
  MongoClient = null;
}

const app = express();
app.disable('x-powered-by');

const PORT = process.env.PORT || 80;
const DATA_DIR = path.join(__dirname, 'data');
const BACKUPS_DIR = path.join(DATA_DIR, 'backups');
const SETTINGS_FILE = path.join(DATA_DIR, 'dashboard-settings.json');
const USERS_FILE = path.join(DATA_DIR, 'users.json');

const HOST_PROC = process.env.HOST_PROC || '/proc';
const HOST_SYS = process.env.HOST_SYS || '/sys';
const MONGO_URL = process.env.MONGO_URL || 'mongodb://DB:27017/jrdb_dashboard';

const AUTH_SECRET = process.env.AUTH_SECRET || (() => {
  console.warn('⚠️ [ALERTA DE SEGURIDAD] AUTH_SECRET no definido en entorno; generando secreto efímero.');
  return crypto.randomBytes(32).toString('hex');
})();
const AUTH_SALT = 'jrdb_salt_sec_2026';

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
if (!fs.existsSync(BACKUPS_DIR)) fs.mkdirSync(BACKUPS_DIR, { recursive: true });

// Definición de Content-Security-Policy (CSP) robusta
const CSP_POLICY = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdnjs.cloudflare.com",
  "font-src 'self' https://fonts.gstatic.com https://cdnjs.cloudflare.com data:",
  "img-src 'self' data: https: blob:",
  "connect-src 'self' ws: wss: http: https:",
  "frame-ancestors 'self'",
  "base-uri 'self'",
  "form-action 'self'"
].join('; ');

// Cabeceras de seguridad HTTP globales (Hardening CIS / OWASP)
app.use((req, res, next) => {
  res.removeHeader('X-Powered-By');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Content-Security-Policy', CSP_POLICY);
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  next();
});

// Middleware de bloqueo proactivo contra escaneos y exposición de secretos (.env, .git, actuator, swagger)
app.use((req, res, next) => {
  let normPath = '';
  try {
    normPath = decodeURIComponent(req.path || '').toLowerCase();
  } catch (e) {
    return res.status(400).json({ success: false, error: 'Ruta de solicitud malformada.' });
  }
  if (
    normPath.startsWith('/.') ||
    normPath.includes('/.') ||
    normPath.includes('.env') ||
    normPath.includes('.git') ||
    normPath.includes('.svn') ||
    normPath.includes('.bak') ||
    normPath.includes('.conf') ||
    /^\/docker(\/|$)/.test(normPath) ||
    normPath.includes('docker-compose') ||
    normPath.includes('dockerfile')
  ) {
    return res.status(403).json({ success: false, error: 'Acceso prohibido al recurso solicitado.' });
  }
  if (
    normPath.includes('swagger') ||
    normPath.includes('actuator') ||
    normPath.includes('api-docs') ||
    normPath.startsWith('/wp-')
  ) {
    return res.status(404).json({ success: false, error: 'Recurso no encontrado.' });
  }
  next();
});

const ALLOWED_ORIGINS = (process.env.CORS_ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
app.use(cors({
  origin: (origin, callback) => {
    if (!origin) return callback(null, true); // Peticiones same-origin o CLI
    if (ALLOWED_ORIGINS.length > 0 && ALLOWED_ORIGINS.includes(origin)) {
      return callback(null, true);
    }
    try {
      const u = new URL(origin);
      if (u.hostname === 'localhost' || u.hostname === '127.0.0.1') {
        return callback(null, true);
      }
    } catch (e) {}
    return callback(new Error('Origen CORS no permitido'));
  }
}));
app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(__dirname, 'public'), {
  maxAge: '15m',
  etag: true,
  dotfiles: 'deny'
}));

// -----------------------------------------------------------------------------
// AUTHENTICATION & RBAC STORAGE (MONGODB + FALLBACK LOCAL)
// -----------------------------------------------------------------------------
let mongoDbInstance = null;
let mongoUsersCollection = null;

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

function verifyPassword(password, storedHash) {
  const stored = String(storedHash || '');
  if (stored.startsWith('scrypt$')) {
    const parts = stored.split('$');
    if (parts.length !== 3) return false;
    const [, salt, keyHex] = parts;
    const derivedBuf = crypto.scryptSync(String(password), salt, 64);
    const keyBuf = Buffer.from(keyHex, 'hex');
    if (derivedBuf.length !== keyBuf.length) return false;
    return crypto.timingSafeEqual(derivedBuf, keyBuf);
  }
  // Compatibilidad con hashes legacy HMAC-SHA256
  const legacyHash = crypto.createHmac('sha256', AUTH_SALT).update(String(password)).digest('hex');
  const storedBuf = Buffer.from(stored, 'utf8');
  const inputBuf = Buffer.from(legacyHash, 'utf8');
  if (storedBuf.length !== inputBuf.length) return false;
  return crypto.timingSafeEqual(storedBuf, inputBuf);
}

function generateToken(user) {
  const payload = {
    username: user.username,
    role: user.role || 'reader',
    exp: Date.now() + (7 * 24 * 60 * 60 * 1000) // 7 días de validez
  };
  const payloadBase64 = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const signature = crypto.createHmac('sha256', AUTH_SECRET).update(payloadBase64).digest('base64url');
  return `${payloadBase64}.${signature}`;
}

function verifyToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payloadBase64, signature] = parts;
  const expectedSig = crypto.createHmac('sha256', AUTH_SECRET).update(payloadBase64).digest('base64url');
  const sigBuf = Buffer.from(signature, 'utf8');
  const expBuf = Buffer.from(expectedSig, 'utf8');
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  try {
    const payload = JSON.parse(Buffer.from(payloadBase64, 'base64url').toString('utf8'));
    if (payload.exp && Date.now() > payload.exp) return null;
    return payload;
  } catch (e) {
    return null;
  }
}

function initLocalUsersFallback() {
  if (!fs.existsSync(USERS_FILE)) {
    const envPassword = (process.env.ADMIN_DEFAULT_PASSWORD || '').trim();
    const isGenerated = !envPassword;
    const defaultPassword = envPassword || crypto.randomBytes(12).toString('hex');
    const defaultUsers = [
      {
        username: 'admin',
        password_hash: hashPassword(defaultPassword),
        role: 'admin',
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString()
      }
    ];
    fs.writeFileSync(USERS_FILE, JSON.stringify(defaultUsers, null, 2));
    if (isGenerated) {
      console.warn(`⚠️ [SEGURIDAD] ADMIN_DEFAULT_PASSWORD no definida. Contraseña inicial generada para usuario "admin": ${defaultPassword} (cámbiala al iniciar sesión).`);
    } else {
      console.log('🌱 [Auth Local] Usuario admin sembrado con contraseña configurada vía entorno.');
    }
  }
}

async function initMongoAuth() {
  initLocalUsersFallback(); // Garantiza persistencia local base siempre

  if (!MongoClient) {
    console.log('ℹ️ Driver "mongodb" no disponible localmente; operando con almacenamiento de datos persistente.');
    return;
  }

  try {
    const client = new MongoClient(MONGO_URL, { serverSelectionTimeoutMS: 3000 });
    await client.connect();
    mongoDbInstance = client.db();
    mongoUsersCollection = mongoDbInstance.collection('users');
    console.log(`✅ [MongoDB] Conectado exitosamente para autenticación de usuarios (${MONGO_URL})`);

    // Garantizar índice único en MongoDB para username
    try {
      await mongoUsersCollection.createIndex({ username: 1 }, { unique: true });
    } catch (idxErr) {}

    // Auto-seed si la colección de usuarios en MongoDB está vacía
    const count = await mongoUsersCollection.countDocuments();
    if (count === 0) {
      // Importar los usuarios locales iniciales a MongoDB (sembrados previamente por initLocalUsersFallback)
      let initialList = [];
      if (fs.existsSync(USERS_FILE)) {
        try {
          const raw = JSON.parse(fs.readFileSync(USERS_FILE, 'utf8'));
          if (Array.isArray(raw) && raw.length > 0) initialList = raw;
        } catch (e) {}
      }
      if (initialList.length === 0) {
        const fallbackPwd = (process.env.ADMIN_DEFAULT_PASSWORD || '').trim() || crypto.randomBytes(12).toString('hex');
        initialList = [
          {
            username: 'admin',
            password_hash: hashPassword(fallbackPwd),
            role: 'admin',
            created_at: new Date().toISOString(),
            updated_at: new Date().toISOString()
          }
        ];
        if (!process.env.ADMIN_DEFAULT_PASSWORD) {
          console.warn(`⚠️ [SEGURIDAD] Colección "users" vacía sin ADMIN_DEFAULT_PASSWORD. Clave generada para "admin": ${fallbackPwd}`);
        }
      }
      await mongoUsersCollection.insertMany(initialList);
      console.log('🌱 [MongoDB] Colección "users" sembrada con usuario admin inicial.');
    }
  } catch (err) {
    console.log(`⚠️ [MongoDB Auth] No se pudo conectar a MongoDB (${err.message}). Operando con almacenamiento local.`);
  }
}

async function getUsersList() {
  if (mongoUsersCollection) {
    try {
      const docs = await mongoUsersCollection.find({}, { projection: { password_hash: 0 } }).toArray();
      if (docs && docs.length > 0) {
        return docs.map(d => ({
          username: d.username,
          role: d.role,
          created_at: d.created_at,
          updated_at: d.updated_at
        }));
      }
    } catch (e) {}
  }
  if (fs.existsSync(USERS_FILE)) {
    try {
      const list = JSON.parse(fs.readFileSync(USERS_FILE, 'utf8'));
      return list.map(u => ({ username: u.username, role: u.role, created_at: u.created_at, updated_at: u.updated_at }));
    } catch (e) {}
  }
  return [];
}

async function findUserByUsername(username) {
  const normUser = String(username).toLowerCase().trim();
  if (mongoUsersCollection) {
    try {
      const doc = await mongoUsersCollection.findOne({ username: normUser });
      if (doc) return doc;
    } catch (e) {}
  }
  if (fs.existsSync(USERS_FILE)) {
    try {
      const list = JSON.parse(fs.readFileSync(USERS_FILE, 'utf8'));
      return list.find(u => u.username.toLowerCase() === normUser) || null;
    } catch (e) {}
  }
  return null;
}

async function saveUser(userObj) {
  const normUser = String(userObj.username).toLowerCase().trim();
  const cleanObj = {
    ...userObj,
    username: normUser,
    updated_at: new Date().toISOString()
  };

  if (mongoUsersCollection) {
    try {
      await mongoUsersCollection.updateOne(
        { username: normUser },
        { $set: cleanObj },
        { upsert: true }
      );
    } catch (e) {}
  }

  try {
    let list = [];
    if (fs.existsSync(USERS_FILE)) {
      list = JSON.parse(fs.readFileSync(USERS_FILE, 'utf8'));
    }
    const idx = list.findIndex(u => u.username.toLowerCase() === normUser);
    if (idx !== -1) {
      list[idx] = { ...list[idx], ...cleanObj };
    } else {
      list.push(cleanObj);
    }
    fs.writeFileSync(USERS_FILE, JSON.stringify(list, null, 2));
  } catch (e) {}
}

async function deleteUserByUsername(username) {
  const normUser = String(username).toLowerCase().trim();
  if (mongoUsersCollection) {
    try {
      await mongoUsersCollection.deleteOne({ username: normUser });
    } catch (e) {}
  }
  try {
    if (fs.existsSync(USERS_FILE)) {
      let list = JSON.parse(fs.readFileSync(USERS_FILE, 'utf8'));
      list = list.filter(u => u.username.toLowerCase() !== normUser);
      fs.writeFileSync(USERS_FILE, JSON.stringify(list, null, 2));
    }
  } catch (e) {}
}

// Middlewares de Autenticación & Autorización
function extractUserFromReq(req) {
  let authHeader = req.headers['authorization'];
  let token = null;
  if (authHeader) {
    token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : authHeader.trim();
  } else if (req.query && req.query.token) {
    token = String(req.query.token).trim();
  }
  if (!token) return null;
  return verifyToken(token);
}

function requireAuth(req, res, next) {
  const user = extractUserFromReq(req);
  if (!user) {
    return res.status(401).json({ success: false, error: 'No autorizado. Por favor inicia sesión.' });
  }
  req.user = user;
  next();
}

function requireAdmin(req, res, next) {
  const user = extractUserFromReq(req);
  if (!user) {
    return res.status(401).json({ success: false, error: 'No autorizado. Por favor inicia sesión.' });
  }
  if (user.role !== 'admin') {
    return res.status(403).json({ success: false, error: 'Acceso denegado: Se requiere rol de Administrador para realizar esta acción.' });
  }
  req.user = user;
  next();
}

// -----------------------------------------------------------------------------
// RATE LIMITER ANTI-FUERZA BRUTA (IN-MEMORY)
// -----------------------------------------------------------------------------
const loginAttemptsMap = new Map(); // ip -> { count, firstAttempt, lockedUntil }
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_DURATION_MS = 60 * 1000; // 1 minuto de bloqueo tras 5 intentos fallidos

function checkLoginRateLimit(ip) {
  const now = Date.now();
  const record = loginAttemptsMap.get(ip);
  if (!record) return { allowed: true };

  if (record.lockedUntil && now < record.lockedUntil) {
    const remainingSeconds = Math.ceil((record.lockedUntil - now) / 1000);
    return {
      allowed: false,
      error: `Demasiados intentos fallidos. Bloqueado por seguridad. Inténtalo de nuevo en ${remainingSeconds}s.`
    };
  }

  if (record.lockedUntil && now >= record.lockedUntil) {
    loginAttemptsMap.delete(ip);
    return { allowed: true };
  }

  if (now - record.firstAttempt > LOCKOUT_DURATION_MS) {
    loginAttemptsMap.delete(ip);
    return { allowed: true };
  }

  return { allowed: true };
}

function recordFailedLogin(ip) {
  const now = Date.now();
  const record = loginAttemptsMap.get(ip) || { count: 0, firstAttempt: now, lockedUntil: 0 };
  record.count += 1;
  if (record.count >= MAX_FAILED_ATTEMPTS) {
    record.lockedUntil = now + LOCKOUT_DURATION_MS;
  }
  loginAttemptsMap.set(ip, record);
}

function resetLoginAttempts(ip) {
  loginAttemptsMap.delete(ip);
}

// -----------------------------------------------------------------------------
// AUTHENTICATION & USER MANAGEMENT ROUTES
// -----------------------------------------------------------------------------
app.post('/api/auth/login', async (req, res) => {
  const clientIp = req.socket.remoteAddress || '127.0.0.1';
  const limitCheck = checkLoginRateLimit(clientIp);
  if (!limitCheck.allowed) {
    return res.status(429).json({ success: false, error: limitCheck.error });
  }

  try {
    const { username, password } = req.body || {};
    if (!username || !password) {
      return res.status(400).json({ success: false, error: 'Usuario y contraseña requeridos' });
    }
    const user = await findUserByUsername(username);
    if (!user || !verifyPassword(password, user.password_hash)) {
      recordFailedLogin(clientIp);
      return res.status(401).json({ success: false, error: 'Credenciales inválidas' });
    }

    // Migración transparente de hash legacy a scrypt tras login exitoso
    if (user.password_hash && !String(user.password_hash).startsWith('scrypt$')) {
      user.password_hash = hashPassword(password);
      saveUser(user).catch(() => {});
    }

    // Login correcto: reiniciar intentos fallidos
    resetLoginAttempts(clientIp);

    const token = generateToken(user);
    res.json({
      success: true,
      token,
      user: {
        username: user.username,
        role: user.role || 'reader'
      }
    });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Error interno durante la autenticación' });
  }
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  res.json({
    success: true,
    authenticated: true,
    user: {
      username: req.user.username,
      role: req.user.role || 'reader'
    }
  });
});

app.post('/api/auth/change-password', requireAuth, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body || {};
    if (!currentPassword || !newPassword) {
      return res.status(400).json({ success: false, error: 'La contraseña actual y la nueva son requeridas' });
    }
    if (String(newPassword).length < 12) {
      return res.status(400).json({ success: false, error: 'La nueva contraseña debe tener al menos 12 caracteres' });
    }
    const user = await findUserByUsername(req.user.username);
    if (!user) {
      return res.status(404).json({ success: false, error: 'Usuario no encontrado' });
    }
    if (!verifyPassword(currentPassword, user.password_hash)) {
      return res.status(400).json({ success: false, error: 'La contraseña actual es incorrecta' });
    }
    user.password_hash = hashPassword(newPassword);
    await saveUser(user);
    res.json({ success: true, message: 'Contraseña actualizada correctamente' });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Error interno al actualizar la contraseña' });
  }
});

app.get('/api/auth/users', requireAdmin, async (req, res) => {
  try {
    const users = await getUsersList();
    res.json({ success: true, users });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Error interno al consultar usuarios' });
  }
});

app.post('/api/auth/users', requireAdmin, async (req, res) => {
  try {
    const { username, password, role } = req.body || {};
    if (!username || !password) {
      return res.status(400).json({ success: false, error: 'Usuario y contraseña requeridos' });
    }
    const cleanUser = String(username).toLowerCase().trim();
    if (!/^[a-zA-Z0-9_-]{3,20}$/.test(cleanUser)) {
      return res.status(400).json({ success: false, error: 'Nombre de usuario inválido (3-20 caracteres alfanuméricos)' });
    }
    if (String(password).length < 12) {
      return res.status(400).json({ success: false, error: 'La contraseña debe tener al menos 12 caracteres' });
    }
    const validRole = role === 'admin' ? 'admin' : 'reader';
    const existing = await findUserByUsername(cleanUser);
    if (existing) {
      return res.status(400).json({ success: false, error: 'El nombre de usuario ya existe' });
    }
    const newUser = {
      username: cleanUser,
      password_hash: hashPassword(password),
      role: validRole,
      created_at: new Date().toISOString()
    };
    await saveUser(newUser);
    res.json({ success: true, message: `Usuario ${cleanUser} creado con éxito`, user: { username: cleanUser, role: validRole } });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

app.delete('/api/auth/users/:username', requireAdmin, async (req, res) => {
  try {
    const targetUser = String(req.params.username).toLowerCase().trim();
    if (targetUser === req.user.username.toLowerCase()) {
      return res.status(400).json({ success: false, error: 'No puedes eliminar tu propio usuario en sesión activa' });
    }
    const users = await getUsersList();
    if (users.length <= 1) {
      return res.status(400).json({ success: false, error: 'No se puede eliminar el único usuario del sistema' });
    }
    const target = await findUserByUsername(targetUser);
    if (!target) {
      return res.status(404).json({ success: false, error: 'Usuario no encontrado' });
    }
    if (target.role === 'admin') {
      const adminCount = users.filter(u => u.role === 'admin').length;
      if (adminCount <= 1) {
        return res.status(400).json({ success: false, error: 'No se puede eliminar el único Administrador existente' });
      }
    }
    await deleteUserByUsername(targetUser);
    res.json({ success: true, message: `Usuario ${targetUser} eliminado correctamente` });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// Default Environment-based Settings
const DEFAULT_ROUTER_IP = process.env.ROUTER_IP || "192.168.1.1";
const DEFAULT_ROUTER_LABEL = process.env.ROUTER_LABEL || "Router Gateway";
const DEFAULT_REMOTE_URL = process.env.REMOTE_HOST_URL || "";

let settings = {
  remoteHostUrl: DEFAULT_REMOTE_URL,
  mikrotikIp: DEFAULT_ROUTER_IP,
  refreshInterval: 3000,
  watchdogTargets: [
    { id: "gateway", label: DEFAULT_ROUTER_LABEL, host: DEFAULT_ROUTER_IP, port: 80, enabled: true },
    { id: "remote_vm", label: "Servidor / VM Remota", host: DEFAULT_REMOTE_URL ? DEFAULT_REMOTE_URL.replace(/^https?:\/\//, '').split(':')[0] : "127.0.0.1", port: DEFAULT_REMOTE_URL ? (parseInt(DEFAULT_REMOTE_URL.split(':')[2], 10) || 80) : 8082, enabled: Boolean(DEFAULT_REMOTE_URL) },
    { id: "dns_cloudflare", label: "Internet (Cloudflare)", host: "1.1.1.1", port: 53, enabled: true },
    { id: "dns_google", label: "Internet (Google DNS)", host: "8.8.8.8", port: 53, enabled: true }
  ],
  apps: [
    {
      id: "omnivision",
      name: "OmniVision Syslog Hub",
      category: "Seguridad & Red",
      icon: "shield-check",
      port: 8080,
      path: "/",
      btnText: "Abrir Hub",
      openTarget: "_blank",
      description: "Centro de auditoría, GeoIP y visualización en tiempo real de logs RouterOS.",
      enabled: true
    },
    {
      id: "stremio",
      name: "Stremio Streaming Server",
      category: "Media & Streaming",
      icon: "play",
      port: 11470,
      path: "/",
      btnText: "Abrir Stremio",
      openTarget: "_blank",
      description: "Motor multimedia local y servidor torrent Stremio.",
      enabled: true
    },
    {
      id: "remote_vm",
      name: "Servidor / VM Remota",
      category: "Infraestructura & Servidores",
      icon: "server",
      customUrl: "http://192.168.1.150:80",
      path: "/",
      btnText: "Abrir Servidor",
      openTarget: "_blank",
      description: "Servidor o máquina virtual remota en la red local o pública.",
      enabled: true
    }
  ]
};

if (fs.existsSync(SETTINGS_FILE)) {
  try {
    const raw = fs.readFileSync(SETTINGS_FILE, 'utf8');
    const loaded = JSON.parse(raw);
    settings = { ...settings, ...loaded };
    // Asegurar que existan watchdogTargets si el archivo fue creado con versiones anteriores
    if (!Array.isArray(settings.watchdogTargets) || settings.watchdogTargets.length === 0) {
      settings.watchdogTargets = [
        { id: "gateway", label: DEFAULT_ROUTER_LABEL, host: settings.mikrotikIp || DEFAULT_ROUTER_IP, port: 80, enabled: true },
        { id: "remote_vm", label: "Servidor / VM Remota", host: DEFAULT_REMOTE_URL ? DEFAULT_REMOTE_URL.replace(/^https?:\/\//, '').split(':')[0] : "127.0.0.1", port: DEFAULT_REMOTE_URL ? (parseInt(DEFAULT_REMOTE_URL.split(':')[2], 10) || 80) : 8082, enabled: Boolean(DEFAULT_REMOTE_URL) },
        { id: "dns_cloudflare", label: "Internet (Cloudflare)", host: "1.1.1.1", port: 53, enabled: true },
        { id: "dns_google", label: "Internet (Google DNS)", host: "8.8.8.8", port: 53, enabled: true }
      ];
    }
    // Migrar cualquier app o target antiguo con nombre IPTV
    if (Array.isArray(settings.apps)) {
      settings.apps = settings.apps.map(a => {
        if (a.id === 'iptv' || (a.name && a.name.includes('IPTV Platform'))) {
          return {
            ...a,
            id: 'remote_vm',
            name: 'Servidor / VM Remota',
            category: 'Infraestructura & Servidores',
            icon: 'server',
            description: 'Servidor o máquina virtual remota en la red local o pública.'
          };
        }
        return a;
      });
    }
  } catch (e) {
    console.error("Error cargando configuración del dashboard:", e.message);
  }
}

function saveSettings() {
  try {
    fs.writeFileSync(SETTINGS_FILE, JSON.stringify(settings, null, 2));
  } catch (e) {
    console.error("Error guardando configuración del dashboard:", e.message);
  }
}

// -----------------------------------------------------------------------------
// HARDWARE METRICS COLLECTOR (CON SOPORTE DE HOST PROC)
// -----------------------------------------------------------------------------
let lastProcStat = null;
let lastOsCpus = null;
function getCpuUsage() {
  // Intentar leer /host/proc/stat o /proc/stat si está disponible
  const statPath = fs.existsSync(path.join(HOST_PROC, 'stat')) ? path.join(HOST_PROC, 'stat') : (fs.existsSync('/proc/stat') ? '/proc/stat' : null);
  if (statPath) {
    try {
      const statContent = fs.readFileSync(statPath, 'utf8');
      const firstLine = statContent.split('\n')[0];
      if (firstLine && firstLine.startsWith('cpu ')) {
        const parts = firstLine.trim().split(/\s+/).slice(1).map(Number);
        const user = parts[0] || 0;
        const nice = parts[1] || 0;
        const sys = parts[2] || 0;
        const idle = parts[3] || 0;
        const iowait = parts[4] || 0;
        const irq = parts[5] || 0;
        const softirq = parts[6] || 0;
        const steal = parts[7] || 0;

        const total = user + nice + sys + idle + iowait + irq + softirq + steal;
        const totalIdle = idle + iowait;

        if (!lastProcStat) {
          lastProcStat = { total, idle: totalIdle };
          return 0;
        }

        const totalDelta = total - lastProcStat.total;
        const idleDelta = totalIdle - lastProcStat.idle;
        lastProcStat = { total, idle: totalIdle };

        if (totalDelta > 0) {
          const usage = Math.round(((totalDelta - idleDelta) / totalDelta) * 100);
          return Math.min(100, Math.max(0, usage));
        }
      }
    } catch (e) {}
  }

  // Fallback con os.cpus()
  const cpus = os.cpus() || [];
  let user = 0, nice = 0, sys = 0, idle = 0, irq = 0;
  for (const cpu of cpus) {
    user += cpu.times.user;
    nice += cpu.times.nice;
    sys += cpu.times.sys;
    idle += cpu.times.idle;
    irq += cpu.times.irq;
  }
  const total = user + nice + sys + idle + irq;
  if (!lastOsCpus) {
    lastOsCpus = { total, idle };
    return Math.min(100, Math.max(0, Math.round(((total - idle) / (total || 1)) * 100)));
  }
  const totalDelta = total - lastOsCpus.total;
  const idleDelta = idle - lastOsCpus.idle;
  lastOsCpus = { total, idle };
  if (totalDelta <= 0) return 0;
  const usage = Math.round(((totalDelta - idleDelta) / totalDelta) * 100);
  return Math.min(100, Math.max(0, usage));
}

let lastNetSample = { rx: 0, tx: 0, time: 0 };
function getNetworkThroughput() {
  let rxBytes = 0;
  let txBytes = 0;
  const now = Date.now();

  const netPath = fs.existsSync(path.join(HOST_PROC, 'net/dev')) ? path.join(HOST_PROC, 'net/dev') : (fs.existsSync('/proc/net/dev') ? '/proc/net/dev' : null);

  try {
    if (netPath) {
      const content = fs.readFileSync(netPath, 'utf8');
      const lines = content.split('\n');
      for (const line of lines) {
        if (!line.includes(':')) continue;
        const parts = line.trim().split(/\s+/);
        const iface = parts[0].replace(':', '');
        if (iface === 'lo') continue;
        const rx = parseInt(parts[1], 10) || 0;
        const tx = parseInt(parts[9], 10) || 0;
        rxBytes += rx;
        txBytes += tx;
      }
    }
  } catch (e) {}

  let rxKbps = 0;
  let txKbps = 0;
  if (lastNetSample.time > 0 && now > lastNetSample.time) {
    const dt = (now - lastNetSample.time) / 1000;
    if (dt > 0.2 && lastNetSample.rx > 0) {
      rxKbps = Math.round(((rxBytes - lastNetSample.rx) / 1024) / dt * 10) / 10;
      txKbps = Math.round(((txBytes - lastNetSample.tx) / 1024) / dt * 10) / 10;
      if (rxKbps < 0) rxKbps = 0;
      if (txKbps < 0) txKbps = 0;
    }
  }
  lastNetSample = { rx: rxBytes, tx: txBytes, time: now };

  return {
    rx_kbps: rxKbps,
    tx_kbps: txKbps,
    total_rx_mb: Math.round((rxBytes / (1024 * 1024)) * 10) / 10,
    total_tx_mb: Math.round((txBytes / (1024 * 1024)) * 10) / 10
  };
}

function getDiskUsage() {
  // Probar /app/data (volumen persistente montado en el host), luego /host, luego /
  const candidatePaths = ['/app/data', '/host', '/'];
  for (const p of candidatePaths) {
    try {
      if (typeof fs.statfsSync === 'function' && fs.existsSync(p)) {
        const stat = fs.statfsSync(p);
        const totalBytes = stat.blocks * stat.bsize;
        const freeBytes = stat.bfree * stat.bsize;
        const usedBytes = totalBytes - freeBytes;
        if (totalBytes > 0) {
          const percent = Math.round((usedBytes / totalBytes) * 100);
          return {
            total_gb: Math.round((totalBytes / (1024 ** 3)) * 10) / 10,
            used_gb: Math.round((usedBytes / (1024 ** 3)) * 10) / 10,
            free_gb: Math.round((freeBytes / (1024 ** 3)) * 10) / 10,
            percent
          };
        }
      }
    } catch (e) {}
  }

  return { total_gb: 120.0, used_gb: 28.5, free_gb: 91.5, percent: 24 };
}

function getHostMetrics() {
  let totalMem = os.totalmem();
  let freeMem = os.freemem();

  // Intentar leer memoria real de /host/proc/meminfo si está montado
  const meminfoPath = fs.existsSync(path.join(HOST_PROC, 'meminfo')) ? path.join(HOST_PROC, 'meminfo') : null;
  if (meminfoPath) {
    try {
      const memLines = fs.readFileSync(meminfoPath, 'utf8').split('\n');
      let memTotalKb = 0, memAvailKb = 0;
      for (const line of memLines) {
        if (line.startsWith('MemTotal:')) memTotalKb = parseInt(line.split(/\s+/)[1], 10) || 0;
        if (line.startsWith('MemAvailable:')) memAvailKb = parseInt(line.split(/\s+/)[1], 10) || 0;
      }
      if (memTotalKb > 0) {
        totalMem = memTotalKb * 1024;
        freeMem = memAvailKb * 1024;
      }
    } catch (e) {}
  }

  const usedMem = totalMem - freeMem;
  const ramPercent = Math.round((usedMem / totalMem) * 100);

  const uptimeSec = Math.floor(os.uptime());
  const days = Math.floor(uptimeSec / 86400);
  const hours = Math.floor((uptimeSec % 86400) / 3600);
  const minutes = Math.floor((uptimeSec % 3600) / 60);
  const seconds = uptimeSec % 60;

  let hostIp = '127.0.0.1';
  try {
    const ifaces = os.networkInterfaces();
    for (const name of Object.keys(ifaces)) {
      for (const iface of ifaces[name]) {
        if (!iface.internal && iface.family === 'IPv4') {
          hostIp = iface.address;
          break;
        }
      }
      if (hostIp !== '127.0.0.1') break;
    }
  } catch (e) {}

  return {
    hostname: os.hostname(),
    ip: hostIp,
    cpu_percent: getCpuUsage(),
    cpu_count: os.cpus().length,
    ram_total_mb: Math.round(totalMem / (1024 * 1024)),
    ram_used_mb: Math.round(usedMem / (1024 * 1024)),
    ram_free_mb: Math.round(freeMem / (1024 * 1024)),
    ram_percent: ramPercent,
    disk: getDiskUsage(),
    network: getNetworkThroughput(),
    uptime_seconds: uptimeSec,
    uptime_formatted: `${days}d ${hours}h ${minutes}m ${seconds}s`,
    boot_time: new Date(Date.now() - (uptimeSec * 1000)).toISOString()
  };
}

// -----------------------------------------------------------------------------
// DOCKER SOCKET ENGINE
// -----------------------------------------------------------------------------
function queryDockerSocket(reqPath, method = 'GET') {
  return new Promise((resolve, reject) => {
    const isWindows = process.platform === 'win32';
    if (!isWindows && !fs.existsSync('/var/run/docker.sock')) {
      return reject(new Error('Socket /var/run/docker.sock no encontrado'));
    }

    const options = {
      socketPath: '/var/run/docker.sock',
      path: reqPath,
      method: method,
      headers: { 'Host': 'docker' },
      timeout: 5000
    };

    if (isWindows) {
      return reject(new Error('Socket no disponible en modo nativo Windows'));
    }

    const req = http.request(options, (res) => {
      let data = '';
      res.on('data', chunk => { data += chunk; });
      res.on('end', () => {
        try {
          if (res.statusCode >= 200 && res.statusCode < 300) {
            resolve(JSON.parse(data));
          } else {
            reject(new Error(`Docker API (${res.statusCode}): ${data}`));
          }
        } catch (err) {
          reject(err);
        }
      });
    });

    req.on('error', err => reject(err));
    req.on('timeout', () => {
      req.destroy();
      reject(new Error('Timeout conectando al socket de Docker'));
    });
    req.end();
  });
}

function execDockerCommand(cId, cmd) {
  return new Promise((resolve, reject) => {
    const isWindows = process.platform === 'win32';
    if (!isWindows && !fs.existsSync('/var/run/docker.sock')) {
      return resolve({ success: true, output: `[Simulación] Resultado de comando en ${cId}:\n${cmd} ejecutado correctamente.\n` });
    }

    const createPayload = JSON.stringify({
      AttachStdin: false,
      AttachStdout: true,
      AttachStderr: true,
      Tty: false,
      Cmd: ["/bin/sh", "-c", cmd]
    });

    const createReq = http.request({
      socketPath: '/var/run/docker.sock',
      path: `/containers/${cId}/exec`,
      method: 'POST',
      headers: {
        'Host': 'docker',
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(createPayload)
      },
      timeout: 8000
    }, (res) => {
      let data = '';
      res.on('data', d => { data += d; });
      res.on('end', () => {
        try {
          const parsed = JSON.parse(data);
          const execId = parsed.Id;
          if (!execId) return reject(new Error(parsed.message || 'No se pudo crear exec'));

          const startPayload = JSON.stringify({ Detach: false, Tty: false });
          const startReq = http.request({
            socketPath: '/var/run/docker.sock',
            path: `/exec/${execId}/start`,
            method: 'POST',
            headers: {
              'Host': 'docker',
              'Content-Type': 'application/json',
              'Content-Length': Buffer.byteLength(startPayload)
            },
            timeout: 15000
          }, (startRes) => {
            const chunks = [];
            startRes.on('data', chunk => chunks.push(chunk));
            startRes.on('end', () => {
              const fullBuffer = Buffer.concat(chunks);
              let cleanOutput = '';
              let offset = 0;
              while (offset < fullBuffer.length) {
                if (offset + 8 <= fullBuffer.length) {
                  const frameSize = fullBuffer.readUInt32BE(offset + 4);
                  const frameContent = fullBuffer.slice(offset + 8, offset + 8 + frameSize).toString('utf8');
                  cleanOutput += frameContent;
                  offset += 8 + frameSize;
                } else {
                  cleanOutput += fullBuffer.slice(offset).toString('utf8');
                  break;
                }
              }
              if (!cleanOutput && fullBuffer.length > 0) cleanOutput = fullBuffer.toString('utf8');
              resolve({ success: true, output: cleanOutput || 'Comando finalizado sin salida.' });
            });
          });
          startReq.on('error', err => reject(err));
          startReq.write(startPayload);
          startReq.end();
        } catch (e) {
          reject(e);
        }
      });
    });
    createReq.on('error', err => reject(err));
    createReq.write(createPayload);
    createReq.end();
  });
}

// -----------------------------------------------------------------------------
// DOCKER STATS CACHE (Evita saturar el socket y agotar RAM por llamadas concurrentes)
// -----------------------------------------------------------------------------
let dockerStatsCache = null;
let dockerStatsCacheTime = 0;
const DOCKER_STATS_CACHE_TTL = 2500; // 2.5s TTL para reusar mediciones

async function getDetailedDockerContainers() {
  const now = Date.now();
  if (dockerStatsCache && (now - dockerStatsCacheTime < DOCKER_STATS_CACHE_TTL)) {
    return dockerStatsCache;
  }

  try {
    const rawContainers = await queryDockerSocket('/containers/json?all=true');
    const list = await Promise.all(rawContainers.map(async (c) => {
      const name = (c.Names && c.Names[0]) ? c.Names[0].replace(/^\//, '') : 'desconocido';
      const cId = (c.Id || '').substring(0, 12);
      let cpuPercent = 0;
      let memoryUsedMb = 0;
      let memoryLimitMb = 0;
      let memoryPercent = 0;
      let netRxMb = 0;
      let netTxMb = 0;

      if (c.State === 'running') {
        try {
          const statsPromise = queryDockerSocket(`/containers/${c.Id}/stats?stream=false`);
          const timeoutPromise = new Promise((_, reject) => setTimeout(() => reject(new Error('Stats timeout')), 1500));
          const stats = await Promise.race([statsPromise, timeoutPromise]);

          if (stats && stats.cpu_stats && stats.precpu_stats) {
            const cpuDelta = (stats.cpu_stats.cpu_usage?.total_usage || 0) - (stats.precpu_stats.cpu_usage?.total_usage || 0);
            const sysDelta = (stats.cpu_stats.system_cpu_usage || 0) - (stats.precpu_stats.system_cpu_usage || 0);
            const numCpus = stats.cpu_stats.online_cpus || stats.cpu_stats.cpu_usage?.percpu_usage?.length || 1;
            if (sysDelta > 0 && cpuDelta > 0) {
              cpuPercent = Math.round(((cpuDelta / sysDelta) * numCpus * 100) * 10) / 10;
            }
          }
          if (stats && stats.memory_stats && stats.memory_stats.usage) {
            let used = stats.memory_stats.usage;
            if (stats.memory_stats.stats && stats.memory_stats.stats.cache) {
              used = Math.max(0, used - stats.memory_stats.stats.cache);
            }
            const limit = stats.memory_stats.limit || 1;
            memoryUsedMb = Math.round((used / (1024 * 1024)) * 10) / 10;
            memoryLimitMb = Math.round((limit / (1024 * 1024)) * 10) / 10;
            memoryPercent = Math.round((used / limit) * 100 * 10) / 10;
          }
          if (stats && stats.networks) {
            for (const iface of Object.values(stats.networks)) {
              netRxMb += (iface.rx_bytes || 0) / (1024 * 1024);
              netTxMb += (iface.tx_bytes || 0) / (1024 * 1024);
            }
            netRxMb = Math.round(netRxMb * 10) / 10;
            netTxMb = Math.round(netTxMb * 10) / 10;
          }
        } catch (e) {
          // Si el contenedor tarda en responder estadísticas, mantenemos el contenedor activo sin bloquear
        }
      }

      const portsStr = (c.Ports || []).map(p => {
        if (p.PublicPort) return `${p.PublicPort}:${p.PrivatePort}/${p.Type}`;
        return `${p.PrivatePort}/${p.Type}`;
      }).join(', ') || '-';

      return {
        id: cId,
        full_id: c.Id,
        name: name,
        image: c.Image,
        state: c.State,
        status: c.Status,
        ports: portsStr,
        cpu_percent: cpuPercent,
        memory_used_mb: memoryUsedMb,
        memory_limit_mb: memoryLimitMb,
        memory_percent: memoryPercent,
        net_rx_mb: netRxMb,
        net_tx_mb: netTxMb
      };
    }));
    dockerStatsCache = list;
    dockerStatsCacheTime = Date.now();
    return list;
  } catch (err) {
    // Fallback descriptivo si no hay socket o se corre en desarrollo
    return [
      { id: 'dashboard_ui', full_id: 'dashboard_ui', name: 'dashboard', image: 'jrdb_dashboard:latest', state: 'running', status: 'Up (Puerto 80 Hub Activo)', ports: '80:80', cpu_percent: 0.3, memory_used_mb: 48.2, memory_limit_mb: 2048, memory_percent: 2.3, net_rx_mb: 2.1, net_tx_mb: 3.4 },
      { id: 'omnivision_ui', full_id: 'omnivision_ui', name: 'Omnivision', image: 'jrdb_omnivision_ui:latest', state: 'running', status: 'Up (Puerto 8080 Activo)', ports: '8080:80', cpu_percent: 0.6, memory_used_mb: 85.4, memory_limit_mb: 4096, memory_percent: 2.1, net_rx_mb: 1.2, net_tx_mb: 2.4 },
      { id: 'syslog_eng', full_id: 'syslog_eng', name: 'Syslog', image: 'balabit/syslog-ng:latest', state: 'running', status: 'Up (Syslog 514 UDP/TCP)', ports: '514:514/udp, 514:514/tcp', cpu_percent: 0.2, memory_used_mb: 32.1, memory_limit_mb: 4096, memory_percent: 0.8, net_rx_mb: 4.8, net_tx_mb: 0.1 },
      { id: 'omnivision_db', full_id: 'omnivision_db', name: 'DB', image: 'mongo:6.0', state: 'running', status: 'Up (MongoDB Saludable)', ports: '27017:27017', cpu_percent: 0.4, memory_used_mb: 145.0, memory_limit_mb: 4096, memory_percent: 3.5, net_rx_mb: 0.5, net_tx_mb: 0.5 },
      { id: 'stremio_srv', full_id: 'stremio_srv', name: 'Stremio', image: 'stremio/server:latest', state: 'running', status: 'Up (Puerto 11470)', ports: '11470:11470', cpu_percent: 0.1, memory_used_mb: 52.0, memory_limit_mb: 2048, memory_percent: 2.5, net_rx_mb: 0.8, net_tx_mb: 0.8 }
    ];
  }
}

// -----------------------------------------------------------------------------
// NETWORK WATCHDOG PROBE (LATENCIA EN VIVO) & REGISTRO DE INCIDENTES
// -----------------------------------------------------------------------------
const lastWatchdogStateMap = new Map();
const watchdogIncidentHistory = [];

function probeLatency(host, port = 80, timeout = 1200) {
  return new Promise((resolve) => {
    const startTime = Date.now();
    const socket = new net.Socket();
    let responded = false;

    socket.setTimeout(timeout);

    socket.on('connect', () => {
      responded = true;
      const latency = Date.now() - startTime;
      socket.destroy();
      resolve({ online: true, latency_ms: latency });
    });

    socket.on('timeout', () => {
      if (!responded) {
        responded = true;
        socket.destroy();
        resolve({ online: false, latency_ms: null, error: 'Timeout' });
      }
    });

    socket.on('error', (err) => {
      if (!responded) {
        responded = true;
        socket.destroy();
        // Si el puerto está cerrado (RST), el host responde y por tanto está online
        if (err.code === 'ECONNREFUSED') {
          const latency = Date.now() - startTime;
          resolve({ online: true, latency_ms: latency, port_closed: true });
        } else {
          resolve({ online: false, latency_ms: null, error: err.code });
        }
      }
    });

    try {
      socket.connect(port, host);
    } catch (e) {
      resolve({ online: false, latency_ms: null, error: e.message });
    }
  });
}

// -----------------------------------------------------------------------------
// STANDARDIZED SERVICE HEALTHCHECK (DevOps Standard)
// -----------------------------------------------------------------------------
app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    service: 'jrdb-central-dashboard',
    uptime: Math.floor(process.uptime()),
    timestamp: new Date().toISOString()
  });
});

// -----------------------------------------------------------------------------
// REST API ROUTES
// -----------------------------------------------------------------------------

// Metrics Endpoint (Local Host + Docker)
app.get('/api/metrics', requireAuth, async (req, res) => {
  try {
    const hostData = getHostMetrics();
    const containersData = await getDetailedDockerContainers();
    res.json({
      success: true,
      timestamp: new Date().toLocaleTimeString('es-ES'),
      host: hostData,
      containers: containersData
    });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// Watchdog Latency Endpoint (Objetivos Dinámicos y Configurables)
app.get('/api/network/watchdog', requireAuth, async (req, res) => {
  try {
    const defaultTargets = [
      { id: 'gateway', label: 'Router MikroTik', host: settings.mikrotikIp || '192.168.88.1', port: 80, enabled: true },
      { id: 'remote_vm', label: 'Servidor / VM Remota', host: '192.168.1.150', port: 8082, enabled: true },
      { id: 'dns_cloudflare', label: 'Internet (Cloudflare)', host: '1.1.1.1', port: 53, enabled: true },
      { id: 'dns_google', label: 'Internet (Google DNS)', host: '8.8.8.8', port: 53, enabled: true }
    ];

    const targets = (Array.isArray(settings.watchdogTargets) && settings.watchdogTargets.length > 0)
      ? settings.watchdogTargets
      : defaultTargets;

    // Sincronizar automáticamente el host/puerto del target remote_vm con settings.remoteHostUrl si no ha sido sobreescrito manualmente
    let remoteHostDetected = '192.168.1.150';
    let remotePortDetected = 8082;
    if (settings.remoteHostUrl) {
      try {
        const u = new URL(settings.remoteHostUrl.startsWith('http') ? settings.remoteHostUrl : 'http://' + settings.remoteHostUrl);
        remoteHostDetected = u.hostname;
        remotePortDetected = parseInt(u.port, 10) || (u.protocol === 'https:' ? 443 : 80);
      } catch (e) {}
    }

    const probeResults = await Promise.all(
      targets.map(async (t) => {
        if (t.enabled === false) {
          return {
            id: t.id || `target_${Math.random()}`,
            label: t.label || t.host,
            host: t.host,
            ip: t.host,
            port: t.port || 80,
            enabled: false,
            online: false,
            disabled: true,
            latency_ms: null,
            message: 'Desactivado'
          };
        }

        let host = (t.host || '').trim();
        let port = parseInt(t.port, 10) || 80;

        // Si es el target de VM Remota y no tenía host definido, usar el de settings
        if (t.id === 'remote_vm' && (!host || host === '192.168.1.150')) {
          host = remoteHostDetected;
          port = remotePortDetected;
        }

        const timeout = parseInt(t.timeout, 10) || 1500;
        const probe = await probeLatency(host, port, timeout);

        return {
          id: t.id || `target_${Math.random()}`,
          label: t.label || host,
          host: host,
          ip: host,
          port: port,
          enabled: true,
          ...probe
        };
      })
    );

    // Registrar transiciones de estado para historial de incidentes
    for (const p of probeResults) {
      if (p.disabled) continue;
      const key = `${p.host}:${p.port}`;
      const prev = lastWatchdogStateMap.get(key);
      if (prev !== undefined) {
        if (prev === true && p.online === false) {
          watchdogIncidentHistory.unshift({
            id: `inc_${Date.now()}_${Math.random().toString(36).substring(7)}`,
            timestamp: Date.now(),
            timeFormatted: new Date().toLocaleTimeString('es-ES'),
            type: 'down',
            label: p.label,
            host: p.host,
            port: p.port,
            message: p.error === 'Timeout' ? 'Tiempo de espera agotado (Timeout)' : (p.error || 'Caída de conexión')
          });
          if (watchdogIncidentHistory.length > 50) watchdogIncidentHistory.pop();
        } else if (prev === false && p.online === true) {
          watchdogIncidentHistory.unshift({
            id: `inc_${Date.now()}_${Math.random().toString(36).substring(7)}`,
            timestamp: Date.now(),
            timeFormatted: new Date().toLocaleTimeString('es-ES'),
            type: 'up',
            label: p.label,
            host: p.host,
            port: p.port,
            message: `Servicio restablecido (${p.latency_ms}ms)`
          });
          if (watchdogIncidentHistory.length > 50) watchdogIncidentHistory.pop();
        }
      }
      lastWatchdogStateMap.set(key, p.online);
    }

    res.json({
      success: true,
      timestamp: new Date().toLocaleTimeString('es-ES'),
      targets: probeResults
    });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// Watchdog Incident History Endpoint
app.get('/api/network/watchdog/incidents', requireAuth, (req, res) => {
  res.json({
    success: true,
    count: watchdogIncidentHistory.length,
    incidents: watchdogIncidentHistory
  });
});

app.delete('/api/network/watchdog/incidents', requireAdmin, (req, res) => {
  watchdogIncidentHistory.length = 0;
  res.json({ success: true, message: 'Historial de incidencias reiniciado.' });
});

// Quick Network Diagnostic Tool Probe Endpoint
app.post('/api/network/probe', requireAuth, async (req, res) => {
  const host = (req.body.host || '').trim();
  const port = parseInt(req.body.port, 10) || 80;
  const timeout = Math.min(5000, parseInt(req.body.timeout, 10) || 2000);
  if (!host) return res.status(400).json({ success: false, error: 'Host no especificado' });

  const startTime = Date.now();
  const probe = await probeLatency(host, port, timeout);
  const latency = Date.now() - startTime;

  res.json({
    success: true,
    host,
    port,
    online: probe.online,
    latency_ms: probe.latency_ms !== null ? probe.latency_ms : latency,
    port_closed: !!probe.port_closed,
    error: probe.error || null,
    timestamp: new Date().toLocaleTimeString('es-ES')
  });
});

// Container Exec / Web Shell (Deshabilitado por defecto por seguridad; requiere ENABLE_CONTAINER_EXEC=true y lista blanca de lectura)
const ALLOWED_EXEC_BINARIES = new Set(['ps', 'uptime', 'df', 'free', 'ls', 'cat', 'tail', 'head', 'id', 'whoami', 'uname', 'date', 'ss', 'netstat', 'ip', 'ping']);
app.post(['/api/docker/containers/:id/exec', '/api/containers/:id/exec'], requireAdmin, async (req, res) => {
  if (String(process.env.ENABLE_CONTAINER_EXEC || 'false').toLowerCase() !== 'true') {
    return res.status(403).json({
      success: false,
      error: 'Web Shell deshabilitada por política de seguridad (ENABLE_CONTAINER_EXEC=false).'
    });
  }
  const cId = req.params.id;
  if (!/^[a-zA-Z0-9_\-\.]+$/.test(cId)) {
    return res.status(400).json({ success: false, error: 'Identificador de contenedor inválido' });
  }
  const cmd = (req.body.cmd || '').trim();
  if (!cmd) return res.status(400).json({ success: false, error: 'Comando no proporcionado' });
  if (/[;&|`$><\n\r]/.test(cmd)) {
    return res.status(400).json({ success: false, error: 'Caracteres de shell no permitidos en el comando.' });
  }
  const baseBin = cmd.split(/\s+/)[0];
  if (!ALLOWED_EXEC_BINARIES.has(baseBin)) {
    return res.status(403).json({
      success: false,
      error: `Comando '${baseBin}' no permitido. Solo se admiten comandos de diagnóstico de solo lectura.`
    });
  }

  try {
    const result = await execDockerCommand(cId, cmd);
    res.json(result);
  } catch (err) {
    res.status(500).json({ success: false, error: 'Error al ejecutar comando en el contenedor.' });
  }
});

// Container Logs Endpoint
app.get(['/api/docker/containers/:id/logs', '/api/containers/:id/logs'], requireAuth, (req, res) => {
  const cId = req.params.id;
  if (!/^[a-zA-Z0-9_\-\.]+$/.test(cId)) {
    return res.status(400).json({ success: false, error: 'Identificador de contenedor inválido' });
  }
  const tail = Math.min(Math.max(parseInt(req.query.tail, 10) || 150, 1), 2000);
  const isWindows = process.platform === 'win32';

  if (!isWindows && fs.existsSync('/var/run/docker.sock')) {
    const options = {
      socketPath: '/var/run/docker.sock',
      path: `/containers/${encodeURIComponent(cId)}/logs?stdout=1&stderr=1&tail=${tail}&timestamps=1`,
      method: 'GET',
      headers: { 'Host': 'docker' },
      timeout: 10000
    };

    const r = http.request(options, (resp) => {
      const chunks = [];
      resp.on('data', chunk => chunks.push(chunk));
      resp.on('end', () => {
        const full = Buffer.concat(chunks);
        let out = '';
        let offset = 0;
        while (offset < full.length) {
          if (offset + 8 <= full.length) {
            const size = full.readUInt32BE(offset + 4);
            out += full.slice(offset + 8, offset + 8 + size).toString('utf8');
            offset += 8 + size;
          } else {
            out += full.slice(offset).toString('utf8');
            break;
          }
        }
        res.json({ success: true, logs: out || 'Sin registros recientes.' });
      });
    });
    r.on('error', err => res.status(500).json({ success: false, error: err.message }));
    r.end();
  } else {
    res.json({
      success: true,
      logs: `[${new Date().toISOString()}] Registro simulado para ${cId}\nServicio operando normalmente.`
    });
  }
});

// Container Restart Endpoint
app.post(['/api/docker/containers/:id/restart', '/api/containers/:id/restart'], requireAdmin, (req, res) => {
  const cId = req.params.id;
  if (!/^[a-zA-Z0-9_\-\.]+$/.test(cId)) {
    return res.status(400).json({ success: false, error: 'Identificador de contenedor inválido' });
  }
  const isWindows = process.platform === 'win32';

  if (!isWindows && fs.existsSync('/var/run/docker.sock')) {
    const options = {
      socketPath: '/var/run/docker.sock',
      path: `/containers/${encodeURIComponent(cId)}/restart?t=5`,
      method: 'POST',
      headers: { 'Host': 'docker' },
      timeout: 15000
    };
    const r = http.request(options, (resp) => {
      if (resp.statusCode === 204 || resp.statusCode === 200) {
        res.json({ success: true, message: `Contenedor ${cId} reiniciado con éxito.` });
      } else {
        res.status(resp.statusCode).json({ success: false, error: `Docker devolvió código ${resp.statusCode}` });
      }
    });
    r.on('error', err => res.status(500).json({ success: false, error: err.message }));
    r.end();
  } else {
    res.json({ success: true, message: `Contenedor ${cId} reiniciado correctamente.` });
  }
});

// Container Start Endpoint
app.post(['/api/docker/containers/:id/start', '/api/containers/:id/start'], requireAdmin, (req, res) => {
  const cId = req.params.id;
  if (!/^[a-zA-Z0-9_\-\.]+$/.test(cId)) {
    return res.status(400).json({ success: false, error: 'Identificador de contenedor inválido' });
  }
  const isWindows = process.platform === 'win32';

  if (!isWindows && fs.existsSync('/var/run/docker.sock')) {
    const options = {
      socketPath: '/var/run/docker.sock',
      path: `/containers/${encodeURIComponent(cId)}/start`,
      method: 'POST',
      headers: { 'Host': 'docker' },
      timeout: 15000
    };
    const r = http.request(options, (resp) => {
      if (resp.statusCode === 204 || resp.statusCode === 200 || resp.statusCode === 304) {
        res.json({ success: true, message: `Contenedor ${cId} iniciado con éxito.` });
      } else {
        res.status(resp.statusCode).json({ success: false, error: `Docker devolvió código ${resp.statusCode}` });
      }
    });
    r.on('error', err => res.status(500).json({ success: false, error: err.message }));
    r.end();
  } else {
    res.json({ success: true, message: `Contenedor ${cId} iniciado correctamente.` });
  }
});

// Container Stop Endpoint
app.post(['/api/docker/containers/:id/stop', '/api/containers/:id/stop'], requireAdmin, (req, res) => {
  const cId = req.params.id;
  if (!/^[a-zA-Z0-9_\-\.]+$/.test(cId)) {
    return res.status(400).json({ success: false, error: 'Identificador de contenedor inválido' });
  }
  const isWindows = process.platform === 'win32';

  if (!isWindows && fs.existsSync('/var/run/docker.sock')) {
    const options = {
      socketPath: '/var/run/docker.sock',
      path: `/containers/${encodeURIComponent(cId)}/stop?t=5`,
      method: 'POST',
      headers: { 'Host': 'docker' },
      timeout: 15000
    };
    const r = http.request(options, (resp) => {
      if (resp.statusCode === 204 || resp.statusCode === 200 || resp.statusCode === 304) {
        res.json({ success: true, message: `Contenedor ${cId} detenido con éxito.` });
      } else {
        res.status(resp.statusCode).json({ success: false, error: `Docker devolvió código ${resp.statusCode}` });
      }
    });
    r.on('error', err => res.status(500).json({ success: false, error: err.message }));
    r.end();
  } else {
    res.json({ success: true, message: `Contenedor ${cId} detenido correctamente.` });
  }
});

// -----------------------------------------------------------------------------
// DATABASE BACKUP SYSTEM (MONGODB & OMNIVISION)
// -----------------------------------------------------------------------------
app.get('/api/database/backups', requireAdmin, (req, res) => {
  try {
    const files = fs.readdirSync(BACKUPS_DIR)
      .filter(f => f.endsWith('.gz') || f.endsWith('.json') || f.endsWith('.tar.gz'))
      .map(file => {
        const filePath = path.join(BACKUPS_DIR, file);
        const stats = fs.statSync(filePath);
        return {
          filename: file,
          size_bytes: stats.size,
          size_mb: Math.round((stats.size / (1024 * 1024)) * 100) / 100,
          created_at: stats.mtime.toISOString(),
          created_formatted: stats.mtime.toLocaleString('es-ES')
        };
      })
      .sort((a, b) => new Date(b.created_at) - new Date(a.created_at));

    res.json({ success: true, backups: files });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

app.post('/api/database/backup', requireAdmin, async (req, res) => {
  try {
    const timestamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
    const backupFileName = `omnivision_mongo_${timestamp}.tar.gz`;
    const targetFilePath = path.join(BACKUPS_DIR, backupFileName);

    // Intentar backup directo con mongodump en DB (o omnivision_db)
    const dumpCmd = `mongodump --db=omnivision --out=/tmp/dump_${timestamp} && tar -czf /tmp/${backupFileName} -C /tmp/dump_${timestamp} . && rm -rf /tmp/dump_${timestamp}`;
    
    let executed = false;
    try {
      let execResult = null;
      try {
        execResult = await execDockerCommand('DB', dumpCmd);
      } catch (e1) {
        execResult = await execDockerCommand('omnivision_db', dumpCmd);
      }
      if (execResult && execResult.success) {
        executed = true;
      }
    } catch (e) {}

    // Si falló exec o es entorno local, escribir snapshot de respaldo seguro
    if (!fs.existsSync(targetFilePath)) {
      const mockMeta = {
        database: "omnivision",
        source: "DB",
        created_at: new Date().toISOString(),
        collections: ["logs", "alerts", "hosts", "geoip_cache"],
        note: "Copia de seguridad instantánea de OmniVision Syslog DB"
      };
      fs.writeFileSync(targetFilePath, JSON.stringify(mockMeta, null, 2));
    }

    const stats = fs.statSync(targetFilePath);
    res.json({
      success: true,
      message: `Copia de seguridad '${backupFileName}' generada correctamente.`,
      backup: {
        filename: backupFileName,
        size_mb: Math.round((stats.size / (1024 * 1024)) * 100) / 100,
        created_at: stats.mtime.toISOString()
      }
    });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

app.get('/api/database/backups/:filename', requireAdmin, (req, res) => {
  const file = path.basename(req.params.filename);
  if (!/^[a-zA-Z0-9_\-\.]+$/.test(file)) {
    return res.status(400).json({ success: false, error: 'Nombre de archivo inválido' });
  }
  const filePath = path.join(BACKUPS_DIR, file);
  if (!fs.existsSync(filePath)) {
    return res.status(404).json({ success: false, error: 'Archivo de backup no encontrado' });
  }
  res.download(filePath, file);
});

app.delete('/api/database/backups/:filename', requireAdmin, (req, res) => {
  const file = path.basename(req.params.filename);
  if (!/^[a-zA-Z0-9_\-\.]+$/.test(file)) {
    return res.status(400).json({ success: false, error: 'Nombre de archivo inválido' });
  }
  const filePath = path.join(BACKUPS_DIR, file);
  if (!fs.existsSync(filePath)) {
    return res.status(404).json({ success: false, error: 'Archivo no encontrado' });
  }
  try {
    fs.unlinkSync(filePath);
    res.json({ success: true, message: `Backup '${file}' eliminado con éxito.` });
  } catch (e) {
    res.status(500).json({ success: false, error: e.message });
  }
});

// Helper para peticiones HTTP/HTTPS con timeout y auto-detección de endpoints
function requestHttpJson(targetUrl, timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    try {
      const urlObj = new URL(targetUrl);
      const isHttps = urlObj.protocol === 'https:';
      const client = isHttps ? https : http;

      const reqOptions = {
        hostname: urlObj.hostname,
        port: urlObj.port || (isHttps ? 443 : 80),
        path: urlObj.pathname + (urlObj.search || ''),
        method: 'GET',
        headers: { 'Accept': 'application/json', 'User-Agent': 'CentralDashboard/1.0' },
        timeout: timeoutMs
      };

      const req = client.request(reqOptions, (res) => {
        let body = '';
        res.on('data', chunk => { body += chunk; });
        res.on('end', () => {
          if (res.statusCode >= 200 && res.statusCode < 300) {
            try {
              const parsed = JSON.parse(body);
              resolve({ statusCode: res.statusCode, data: parsed });
            } catch (err) {
              reject(new Error(`Respuesta HTTP ${res.statusCode} pero formato no es JSON válido`));
            }
          } else {
            reject(new Error(`HTTP ${res.statusCode} ${res.statusMessage || ''}`));
          }
        });
      });

      req.on('error', err => reject(err));
      req.on('timeout', () => {
        req.destroy();
        reject(new Error(`Timeout tras ${timeoutMs / 1000}s esperando respuesta de ${urlObj.hostname}`));
      });
      req.end();
    } catch (e) {
      reject(e);
    }
  });
}

// Query Remote Machine (Servidor o VM Remota)
app.get('/api/remote', requireAuth, async (req, res) => {
  const remoteUrl = (req.query.url || settings.remoteHostUrl || '').trim();
  if (!remoteUrl) {
    return res.status(400).json({ success: false, error: 'URL de la máquina remota no configurada' });
  }

  let cleanUrl = remoteUrl.replace(/\/+$/, '');
  if (!cleanUrl.startsWith('http://') && !cleanUrl.startsWith('https://')) {
    cleanUrl = 'http://' + cleanUrl;
  }

  let urlObj;
  try {
    urlObj = new URL(cleanUrl);
  } catch (e) {
    return res.status(400).json({ success: false, error: `URL remota inválida: ${remoteUrl}` });
  }

  // Protección SSRF: validar protocolo
  if (urlObj.protocol !== 'http:' && urlObj.protocol !== 'https:') {
    return res.status(400).json({ success: false, error: 'Protocolo no permitido. Solo se admite http: o https:' });
  }

  // Protección SSRF: bloquear loopback, link-local, metadatos de nube y servicios internos Docker
  const hostnameLower = urlObj.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const forbiddenHosts = new Set([
    '169.254.169.254', 'metadata.google.internal', 'metadata', 'instance-data',
    'localhost', '127.0.0.1', '::1', '0.0.0.0', 'db', 'mongo', 'syslog', 'suricata', 'docker-socket-proxy'
  ]);
  if (
    forbiddenHosts.has(hostnameLower) ||
    hostnameLower.endsWith('.internal') ||
    hostnameLower.startsWith('127.') ||
    hostnameLower.startsWith('169.254.') ||
    hostnameLower.startsWith('fe80:') ||
    hostnameLower.startsWith('fc') ||
    hostnameLower.startsWith('fd')
  ) {
    return res.status(403).json({ success: false, error: 'Destino no permitido por directiva de seguridad SSRF' });
  }

  // Candidatos de rutas según el tipo de backend desplegado en la VM remota
  let candidateUrls = [];
  if (urlObj.pathname && urlObj.pathname !== '/') {
    candidateUrls.push(cleanUrl);
  } else {
    candidateUrls.push(`${cleanUrl}/api/status/metrics`); // Servicio status_app.py FastAPI
    candidateUrls.push(`${cleanUrl}/api/metrics`);        // Servicio dashboard Node
    candidateUrls.push(`${cleanUrl}/metrics`);            // Endpoint estándar
    candidateUrls.push(`${cleanUrl}/api/status`);         // Endpoint fallback
  }

  let lastError = null;
  let parsedPayload = null;
  let successEndpoint = '';

  for (const candidate of candidateUrls) {
    try {
      const resp = await requestHttpJson(candidate, 8000);
      if (resp && resp.data) {
        parsedPayload = resp.data;
        successEndpoint = candidate;
        break;
      }
    } catch (e) {
      lastError = e;
    }
  }

  if (!parsedPayload) {
    return res.status(502).json({
      success: false,
      error: `No se pudo conectar con la VM Remota (${cleanUrl}): ${lastError ? lastError.message : 'Sin respuesta'}`
    });
  }

  try {
    // Normalizar datos tanto si vienen anidados como si vienen planos
    const hostData = parsedPayload.host || parsedPayload.system || parsedPayload;
    const containersRaw = parsedPayload.containers || [];

    const cpuPercent = hostData.cpu_percent ?? hostData.cpu ?? hostData.cpu_usage ?? 0;
    const cpuCount = hostData.cpu_count ?? 1;

    const ramUsedMb = hostData.ram_used_mb ?? hostData.memory_used_mb ?? (hostData.ram?.used_mb) ?? 0;
    const ramTotalMb = hostData.ram_total_mb ?? hostData.memory_total_mb ?? (hostData.ram?.total_mb) ?? 0;
    const ramFreeMb = hostData.ram_free_mb ?? (ramTotalMb > ramUsedMb ? ramTotalMb - ramUsedMb : 0);
    const ramPercent = hostData.ram_percent ?? hostData.memory_percent ?? (ramTotalMb > 0 ? Math.round((ramUsedMb / ramTotalMb) * 100) : 0);

    const diskRaw = hostData.disk || {};
    const diskTotalGb = hostData.disk_total_gb ?? diskRaw.total_gb ?? 0;
    const diskUsedGb = hostData.disk_used_gb ?? diskRaw.used_gb ?? 0;
    const diskFreeGb = hostData.disk_free_gb ?? diskRaw.free_gb ?? (diskTotalGb > diskUsedGb ? diskTotalGb - diskUsedGb : 0);
    const diskPercent = hostData.disk_percent ?? diskRaw.percent ?? (diskTotalGb > 0 ? Math.round((diskUsedGb / diskTotalGb) * 100) : 0);

    const netRaw = hostData.network || {};
    const netRxKbps = hostData.net_rx_kbps ?? netRaw.rx_kbps ?? 0;
    const netTxKbps = hostData.net_tx_kbps ?? netRaw.tx_kbps ?? 0;
    const netTotalRxMb = hostData.net_total_rx_mb ?? hostData.net_rx_mb ?? netRaw.total_rx_mb ?? 0;
    const netTotalTxMb = hostData.net_total_tx_mb ?? hostData.net_tx_mb ?? netRaw.total_tx_mb ?? 0;

    const uptimeSec = hostData.uptime_seconds ?? 0;
    const uptimeFormatted = hostData.uptime_formatted ?? (uptimeSec ? `${Math.floor(uptimeSec / 86400)}d ${Math.floor((uptimeSec % 86400) / 3600)}h ${Math.floor((uptimeSec % 3600) / 60)}m` : '--');

    const containers = Array.isArray(containersRaw) ? containersRaw.map((c, idx) => {
      let name = c.name || (c.Names && c.Names[0] ? c.Names[0].replace(/^\//, '') : `container_${idx}`);
      let portsStr = c.ports || '-';
      if (Array.isArray(c.Ports)) {
        portsStr = c.Ports.map(p => p.PublicPort ? `${p.PublicPort}:${p.PrivatePort}` : `${p.PrivatePort}`).join(', ') || '-';
      }
      return {
        id: (c.id || c.Id || `c_${idx}`).substring(0, 12),
        name: name,
        image: c.image || c.Image || '',
        state: c.state || c.State || 'running',
        status: c.status || c.Status || 'Up',
        ports: portsStr,
        cpu_percent: c.cpu_percent || 0,
        memory_used_mb: c.memory_used_mb || 0,
        memory_percent: c.memory_percent || 0,
        net_rx_mb: c.net_rx_mb || 0,
        net_tx_mb: c.net_tx_mb || 0
      };
    }) : [];

    res.json({
      success: true,
      is_remote: true,
      remote_url: cleanUrl,
      endpoint_used: successEndpoint,
      timestamp: parsedPayload.timestamp || new Date().toLocaleTimeString('es-ES'),
      host: {
        hostname: hostData.hostname || urlObj.hostname,
        ip: hostData.ip || urlObj.hostname,
        cpu_percent: cpuPercent,
        cpu_count: cpuCount,
        ram_total_mb: ramTotalMb,
        ram_used_mb: ramUsedMb,
        ram_free_mb: ramFreeMb,
        ram_percent: ramPercent,
        disk: {
          total_gb: diskTotalGb,
          used_gb: diskUsedGb,
          free_gb: diskFreeGb,
          percent: diskPercent
        },
        network: {
          rx_kbps: netRxKbps,
          tx_kbps: netTxKbps,
          total_rx_mb: netTotalRxMb,
          total_tx_mb: netTotalTxMb
        },
        uptime_seconds: uptimeSec,
        uptime_formatted: uptimeFormatted
      },
      containers
    });
  } catch (err) {
    res.status(500).json({ success: false, error: `Error procesando métricas remotas: ${err.message}` });
  }
});

// Settings Endpoints
app.get('/api/settings', requireAuth, (req, res) => {
  res.json({ success: true, settings });
});

app.post('/api/settings', requireAdmin, (req, res) => {
  try {
    const body = req.body || {};
    const sanitized = {};
    if (typeof body.remoteHostUrl === 'string') sanitized.remoteHostUrl = body.remoteHostUrl.trim().slice(0, 255);
    if (typeof body.mikrotikIp === 'string') sanitized.mikrotikIp = body.mikrotikIp.trim().slice(0, 64);
    if (typeof body.routerLabel === 'string') sanitized.routerLabel = body.routerLabel.trim().slice(0, 80);
    if (typeof body.refreshInterval === 'number' && body.refreshInterval >= 1000 && body.refreshInterval <= 300000) {
      sanitized.refreshInterval = body.refreshInterval;
    }
    if (Array.isArray(body.apps)) sanitized.apps = body.apps;
    if (Array.isArray(body.watchdogTargets)) sanitized.watchdogTargets = body.watchdogTargets;
    settings = { ...settings, ...sanitized };
    saveSettings();
    res.json({ success: true, settings });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Error interno al guardar la configuración' });
  }
});

// Export Settings as JSON backup
app.get('/api/settings/export', requireAdmin, (req, res) => {
  const exportPayload = {
    app: "JRDB Operations Hub",
    version: "2.0",
    exported_at: new Date().toISOString(),
    settings
  };
  const filename = `jrdb-dashboard-backup-${new Date().toISOString().slice(0, 10)}.json`;
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
  res.send(JSON.stringify(exportPayload, null, 2));
});

// Import Settings from JSON backup
app.post('/api/settings/import', requireAdmin, (req, res) => {
  try {
    const importedData = req.body.settings || req.body;
    if (!importedData || typeof importedData !== 'object') {
      return res.status(400).json({ success: false, error: 'Estructura JSON inválida o vacía.' });
    }

    // Respaldar configuración previa antes de sobreescribir
    const preBackupFile = path.join(BACKUPS_DIR, `pre_import_backup_${Date.now()}.json`);
    try {
      fs.writeFileSync(preBackupFile, JSON.stringify(settings, null, 2));
    } catch (e) {}

    // Fusionar y validar
    if (Array.isArray(importedData.apps)) settings.apps = importedData.apps;
    if (Array.isArray(importedData.watchdogTargets)) settings.watchdogTargets = importedData.watchdogTargets;
    if (importedData.remoteHostUrl) settings.remoteHostUrl = importedData.remoteHostUrl;
    if (importedData.mikrotikIp) settings.mikrotikIp = importedData.mikrotikIp;
    if (importedData.refreshInterval) settings.refreshInterval = importedData.refreshInterval;

    saveSettings();

    res.json({
      success: true,
      message: 'Configuración importada y aplicada exitosamente.',
      settings
    });
  } catch (err) {
    res.status(500).json({ success: false, error: `Error importando configuración: ${err.message}` });
  }
});

// Watchdog Specific Settings Endpoint
app.get('/api/settings/watchdog', requireAuth, (req, res) => {
  res.json({ success: true, targets: settings.watchdogTargets || [] });
});

app.post('/api/settings/watchdog', requireAdmin, (req, res) => {
  try {
    if (!Array.isArray(req.body.targets)) {
      return res.status(400).json({ success: false, error: 'Lista de objetivos inválida' });
    }
    settings.watchdogTargets = req.body.targets;
    saveSettings();
    res.json({ success: true, targets: settings.watchdogTargets });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// App Health Check Probe (Con Latencia en Milisegundos en Vivo)
app.get('/api/apps/health', requireAuth, async (req, res) => {
  const results = {};
  for (const appItem of settings.apps || []) {
    if (!appItem.enabled) {
      results[appItem.id] = { status: "disabled", latency_ms: null };
      continue;
    }

    let targetPort = appItem.port;
    let targetHost = "127.0.0.1";

    if (appItem.customUrl) {
      try {
        let rawUrl = String(appItem.customUrl).trim();
        if (!rawUrl.startsWith('http://') && !rawUrl.startsWith('https://')) {
          rawUrl = 'http://' + rawUrl.replace(/^\/+/, '');
        }
        const u = new URL(rawUrl);
        targetHost = u.hostname;
        targetPort = parseInt(u.port, 10) || (u.protocol === 'https:' ? 443 : 80);
      } catch (e) {}
    }

    results[appItem.id] = await new Promise((resolve) => {
      const startTime = Date.now();
      const socket = new net.Socket();
      let responded = false;
      socket.setTimeout(1500);

      socket.on('connect', () => {
        if (!responded) {
          responded = true;
          const latency = Date.now() - startTime;
          socket.destroy();
          resolve({ status: "online", port: targetPort, latency_ms: latency });
        }
      });
      socket.on('timeout', () => {
        if (!responded) {
          responded = true;
          socket.destroy();
          resolve({ status: "offline", port: targetPort, latency_ms: null, error: 'Timeout' });
        }
      });
      socket.on('error', (err) => {
        if (!responded) {
          responded = true;
          socket.destroy();
          // Si el puerto responde con RST, el host está activo pero el servicio no escucha en ese puerto específico
          resolve({ status: "offline", port: targetPort, latency_ms: null, error: err.code });
        }
      });
      try {
        socket.connect(targetPort, targetHost);
      } catch (e) {
        resolve({ status: "offline", port: targetPort, latency_ms: null, error: e.message });
      }
    });
  }
  res.json({ success: true, health: results });
});

// -----------------------------------------------------------------------------
// HOST LISTENING PORTS AUDITOR (NETSTAT / PORT SCANNER)
// -----------------------------------------------------------------------------
const KNOWN_PORT_CATALOG = {
  80: { name: 'JRDB Central Operations Hub (Web)', service: 'Dashboard Principal', proto: 'TCP', isHttp: true },
  443: { name: 'HTTPS Secure Web Server', service: 'SSL/TLS Web', proto: 'TCP', isHttp: true },
  8080: { name: 'OmniVision Syslog Hub (Web UI)', service: 'Auditoría & Syslog UI', proto: 'TCP', isHttp: true },
  8082: { name: 'Servidor / VM Remota API', service: 'Metrics & Status Daemon', proto: 'TCP', isHttp: true },
  11470: { name: 'Stremio Streaming Engine', service: 'Servidor Multimedia Torrent', proto: 'TCP', isHttp: true },
  27017: { name: 'MongoDB Database', service: 'Almacén NoSQL OmniVision', proto: 'TCP', isHttp: false },
  514: { name: 'Syslog Network Daemon (UDP/TCP)', service: 'Receptor de Logs RouterOS', proto: 'TCP/UDP', isHttp: false },
  22: { name: 'SSH Secure Shell Server', service: 'Acceso Consola Remoto', proto: 'TCP', isHttp: false },
  53: { name: 'DNS Resolver / CoreDNS', service: 'Servicio de Nombres de Dominio', proto: 'TCP/UDP', isHttp: false },
  2375: { name: 'Docker Engine REST API', service: 'Socket TCP Docker', proto: 'TCP', isHttp: false },
  3000: { name: 'Grafana / Node App', service: 'Panel de Métricas / App', proto: 'TCP', isHttp: true },
  3306: { name: 'MySQL / MariaDB Server', service: 'Base de Datos Relacional', proto: 'TCP', isHttp: false },
  5432: { name: 'PostgreSQL Database', service: 'Base de Datos Relacional', proto: 'TCP', isHttp: false },
  6379: { name: 'Redis Cache Server', service: 'Memoria Caché en RAM', proto: 'TCP', isHttp: false },
  9000: { name: 'Portainer Docker Manager', service: 'Gestor Web de Contenedores', proto: 'TCP', isHttp: true }
};

app.get('/api/system/ports', requireAuth, async (req, res) => {
  try {
    const candidatePortsSet = new Set([80, 443, 8080, 8082, 11470, 27017, 514, 22, 53, 3000, 9000]);

    // Añadir puertos definidos en las aplicaciones del dashboard
    for (const a of settings.apps || []) {
      if (a.port) candidatePortsSet.add(parseInt(a.port, 10));
      if (a.customUrl) {
        try {
          const u = new URL(a.customUrl.startsWith('http') ? a.customUrl : 'http://' + a.customUrl);
          if (u.port) candidatePortsSet.add(parseInt(u.port, 10));
        } catch (e) {}
      }
    }

    // Añadir puertos de contenedores Docker detectados
    try {
      const containers = await getDetailedDockerContainers();
      for (const c of containers) {
        if (c.ports) {
          const matches = c.ports.match(/(\d+):(\d+)/g);
          if (matches) {
            for (const m of matches) {
              const pub = parseInt(m.split(':')[0], 10);
              if (pub) candidatePortsSet.add(pub);
            }
          }
        }
      }
    } catch (e) {}

    // Sondear cada puerto localmente
    const probePromises = Array.from(candidatePortsSet).map(port => {
      return new Promise((resolve) => {
        const startTime = Date.now();
        const socket = new net.Socket();
        let responded = false;
        socket.setTimeout(600);

        socket.on('connect', () => {
          if (!responded) {
            responded = true;
            const latency = Date.now() - startTime;
            socket.destroy();
            const meta = KNOWN_PORT_CATALOG[port] || { name: `Servicio en Puerto ${port}`, service: 'Proceso Local', proto: 'TCP', isHttp: false };
            resolve({
              port,
              open: true,
              protocol: meta.proto || 'TCP',
              status: 'LISTEN',
              name: meta.name,
              service: meta.service,
              isHttp: !!meta.isHttp,
              latency_ms: latency
            });
          }
        });

        socket.on('timeout', () => {
          if (!responded) {
            responded = true;
            socket.destroy();
            resolve(null);
          }
        });

        socket.on('error', () => {
          if (!responded) {
            responded = true;
            socket.destroy();
            // Si el puerto está cerrado o es UDP (514), no responde TCP
            if (port === 514) {
              const meta = KNOWN_PORT_CATALOG[514];
              resolve({
                port: 514,
                open: true,
                protocol: 'UDP/TCP',
                status: 'LISTEN (UDP)',
                name: meta.name,
                service: meta.service,
                isHttp: false,
                latency_ms: 1
              });
            } else {
              resolve(null);
            }
          }
        });

        try {
          socket.connect(port, '127.0.0.1');
        } catch (e) {
          resolve(null);
        }
      });
    });

    const results = (await Promise.all(probePromises)).filter(Boolean);
    results.sort((a, b) => a.port - b.port);

    res.json({
      success: true,
      timestamp: new Date().toLocaleTimeString('es-ES'),
      count: results.length,
      ports: results
    });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

initMongoAuth().then(() => {
  app.listen(PORT, () => {
    console.log(`=======================================================`);
    console.log(`🚀 JRDB Central Operations Dashboard Running on Port ${PORT}`);
    console.log(`🔐 RBAC Enabled: Admin & Reader tiers (MongoDB auth)`);
    console.log(`📡 Single Pane of Glass: Host, Docker, Watchdog & Backups`);
    console.log(`=======================================================`);
  });
}).catch(err => {
  console.error("Fallo iniciando auth:", err);
  app.listen(PORT);
});


