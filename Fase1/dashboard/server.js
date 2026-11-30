const express = require('express');
const http = require('http');
const https = require('https');
const net = require('net');
const fs = require('fs');
const path = require('path');
const os = require('os');
const zlib = require('zlib');
const cors = require('cors');
const crypto = require('crypto');

const sharedDir = fs.existsSync(path.join(__dirname, 'shared'))
  ? path.join(__dirname, 'shared')
  : path.join(__dirname, '..', 'shared');

const {
  parseCookies,
  setSessionCookie,
  clearSessionCookie,
  createSecurityHeadersMiddleware,
  createCorsOptions,
  createAntiScanMiddleware,
  createLoginRateLimiter,
  createTicketStore,
  sendSafeError
} = require(path.join(sharedDir, 'security'));
const {
  isSafeHttpUrl,
  classifyIp,
  parseAllowedHosts,
  validateRemoteUrl
} = require(path.join(sharedDir, 'ssrf-guard'));
const {
  DockerUnavailableError,
  isValidContainerId,
  dockerRequest
} = require(path.join(sharedDir, 'docker-client'));
const {
  validateAppItem,
  validateWatchdogTarget
} = require(path.join(sharedDir, 'validation'));

let MongoClient = null;
try {
  MongoClient = require('mongodb').MongoClient;
} catch (e) {
  MongoClient = null;
}

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

const PORT = process.env.PORT || 3000;
const DATA_DIR = path.join(__dirname, 'data');
const BACKUPS_DIR = path.join(DATA_DIR, 'backups');
const SETTINGS_FILE = path.join(DATA_DIR, 'dashboard-settings.json');
const USERS_FILE = path.join(DATA_DIR, 'users.json');

const HOST_PROC = process.env.HOST_PROC || '/proc';
const HOST_SYS = process.env.HOST_SYS || '/sys';
const MONGO_URL = process.env.MONGO_URL || 'mongodb://DB:27017/jrdb_dashboard';
const MONGO_OMNIVISION_URL = process.env.MONGO_OMNIVISION_URL || 'mongodb://DB:27017/omnivision';
const SESSION_COOKIE_NAME = 'jrdb_session';

const AUTH_SECRET = process.env.AUTH_SECRET || (() => {
  console.warn('⚠️ [ALERTA DE SEGURIDAD] AUTH_SECRET no definido en entorno; generando secreto efímero.');
  return crypto.randomBytes(32).toString('hex');
})();
const AUTH_SALT = 'jrdb_salt_sec_2026';

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
if (!fs.existsSync(BACKUPS_DIR)) fs.mkdirSync(BACKUPS_DIR, { recursive: true });

// Cabeceras de seguridad HTTP globales (CSP endurecida sin 'unsafe-inline' en scripts)
app.use(createSecurityHeadersMiddleware({
  extraScriptSrc: ['https://cdnjs.cloudflare.com']
}));

// Middleware de bloqueo proactivo contra escaneos y exposición de secretos
app.use(createAntiScanMiddleware());

// CORS estricto: respeta CORS_ALLOWED_ORIGINS y soporta cookies HttpOnly
app.use(cors(createCorsOptions(process.env.CORS_ALLOWED_ORIGINS || '')));
app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(__dirname, 'public'), {
  maxAge: '15m',
  etag: true,
  dotfiles: 'deny'
}));

const ticketStore = createTicketStore({ ttlMs: 30 * 1000, maxTickets: 500 });
const loginLimiter = createLoginRateLimiter({ windowMs: 60 * 1000, maxAttempts: 5, maxEntries: 2000 });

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
    tv: Number(user.tokenVersion || 1),
    exp: Date.now() + (7 * 24 * 60 * 60 * 1000)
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

function getRequiredInitialAdminPassword() {
  const envPassword = (process.env.ADMIN_DEFAULT_PASSWORD || '').trim();
  if (!envPassword || envPassword.length < 12) {
    console.error('❌ [SEGURIDAD] ADMIN_DEFAULT_PASSWORD es obligatoria en el primer arranque y debe tener al menos 12 caracteres.');
    process.exit(1);
  }
  return envPassword;
}

function initLocalUsersFallback() {
  if (!fs.existsSync(USERS_FILE)) {
    const defaultPassword = getRequiredInitialAdminPassword();
    const defaultUsers = [
      {
        username: 'admin',
        password_hash: hashPassword(defaultPassword),
        role: 'admin',
        tokenVersion: 1,
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString()
      }
    ];
    fs.writeFileSync(USERS_FILE, JSON.stringify(defaultUsers, null, 2), { mode: 0o600 });
    console.log('🌱 [Auth Local] Usuario admin sembrado con contraseña configurada vía entorno.');
  }
}

async function initMongoAuth() {
  initLocalUsersFallback();

  if (!MongoClient) {
    console.log('ℹ️ Driver "mongodb" no disponible localmente; operando con almacenamiento local.');
    return;
  }

  try {
    const client = new MongoClient(MONGO_URL, { serverSelectionTimeoutMS: 3000 });
    await client.connect();
    mongoDbInstance = client.db();
    mongoUsersCollection = mongoDbInstance.collection('users');
    console.log('✅ [MongoDB] Conectado exitosamente para autenticación de usuarios.');

    try {
      await mongoUsersCollection.createIndex({ username: 1 }, { unique: true });
    } catch (idxErr) {}

    const count = await mongoUsersCollection.countDocuments();
    if (count === 0) {
      let initialList = [];
      if (fs.existsSync(USERS_FILE)) {
        try {
          const raw = JSON.parse(fs.readFileSync(USERS_FILE, 'utf8'));
          if (Array.isArray(raw) && raw.length > 0) initialList = raw;
        } catch (e) {}
      }
      if (initialList.length === 0) {
        const defaultPassword = getRequiredInitialAdminPassword();
        initialList = [
          {
            username: 'admin',
            password_hash: hashPassword(defaultPassword),
            role: 'admin',
            tokenVersion: 1,
            created_at: new Date().toISOString(),
            updated_at: new Date().toISOString()
          }
        ];
      }
      await mongoUsersCollection.insertMany(initialList);
      console.log('🌱 [MongoDB] Colección "users" sembrada con usuario admin inicial.');
    }
  } catch (err) {
    console.warn('⚠️ [MongoDB Auth] No se pudo conectar a MongoDB; operando con almacenamiento local.');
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

// Middlewares de Autenticación & Autorización (Cookie HttpOnly + Bearer + revocación tokenVersion)
async function extractUserFromReq(req) {
  const cookies = parseCookies(req);
  let token = cookies[SESSION_COOKIE_NAME] || null;

  if (!token) {
    const authHeader = req.headers['authorization'];
    if (authHeader) {
      token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : authHeader.trim();
    }
  }
  if (!token) return null;

  const payload = verifyToken(token);
  if (!payload || !payload.username) return null;

  // Verificar que el usuario sigue existiendo y que su tokenVersion coincide (revocación real)
  const dbUser = await findUserByUsername(payload.username);
  if (!dbUser) return null;
  const currentTv = Number(dbUser.tokenVersion || 1);
  const tokenTv = Number(payload.tv || 1);
  if (currentTv !== tokenTv) return null;

  return {
    username: dbUser.username,
    role: dbUser.role || 'reader',
    tokenVersion: currentTv
  };
}

async function requireAuth(req, res, next) {
  try {
    const user = await extractUserFromReq(req);
    if (!user) {
      return res.status(401).json({ success: false, error: 'No autorizado. Por favor inicia sesión.' });
    }
    req.user = user;
    next();
  } catch (err) {
    return sendSafeError(res, 500, 'Error interno de autenticación.', err, 'requireAuth');
  }
}

async function requireAdmin(req, res, next) {
  try {
    const user = await extractUserFromReq(req);
    if (!user) {
      return res.status(401).json({ success: false, error: 'No autorizado. Por favor inicia sesión.' });
    }
    if (user.role !== 'admin') {
      return res.status(403).json({ success: false, error: 'Acceso denegado: Se requiere rol de Administrador para realizar esta acción.' });
    }
    req.user = user;
    next();
  } catch (err) {
    return sendSafeError(res, 500, 'Error interno de autorización.', err, 'requireAdmin');
  }
}

// Middleware para descargas autorizadas por Cookie HttpOnly o ticket efímero de un solo uso
async function requireAdminOrTicket(req, res, next) {
  if (req.query && req.query.ticket) {
    const ticketData = ticketStore.consume(String(req.query.ticket));
    if (ticketData && ticketData.role === 'admin') {
      req.user = ticketData;
      return next();
    }
    return res.status(401).json({ success: false, error: 'Ticket de descarga inválido o expirado.' });
  }
  return requireAdmin(req, res, next);
}

// -----------------------------------------------------------------------------
// AUTHENTICATION & USER MANAGEMENT ROUTES
// -----------------------------------------------------------------------------
app.post('/api/auth/login', async (req, res) => {
  const clientIp = req.socket.remoteAddress || '127.0.0.1';
  const limitCheck = loginLimiter.check(clientIp);
  if (limitCheck.blocked) {
    return res.status(429).json({
      success: false,
      error: `Demasiados intentos fallidos. Bloqueado por seguridad. Inténtalo de nuevo en ${limitCheck.retryAfterSeconds}s.`
    });
  }

  try {
    const { username, password } = req.body || {};
    if (!username || !password) {
      return res.status(400).json({ success: false, error: 'Usuario y contraseña requeridos' });
    }
    const user = await findUserByUsername(username);
    if (!user || !verifyPassword(password, user.password_hash)) {
      loginLimiter.recordFailure(clientIp);
      return res.status(401).json({ success: false, error: 'Credenciales inválidas' });
    }

    if (user.password_hash && !String(user.password_hash).startsWith('scrypt$')) {
      user.password_hash = hashPassword(password);
      saveUser(user).catch(() => {});
    }

    loginLimiter.reset(clientIp);

    const token = generateToken(user);
    setSessionCookie(req, res, SESSION_COOKIE_NAME, token, { maxAgeSeconds: 7 * 24 * 60 * 60 });
    res.json({
      success: true,
      user: {
        username: user.username,
        role: user.role || 'reader'
      }
    });
  } catch (err) {
    sendSafeError(res, 500, 'Error interno durante la autenticación', err, 'auth/login');
  }
});

app.post('/api/auth/logout', (req, res) => {
  clearSessionCookie(req, res, SESSION_COOKIE_NAME);
  res.json({ success: true, message: 'Sesión cerrada correctamente.' });
});

app.post('/api/auth/ticket', requireAuth, (req, res) => {
  const ticket = ticketStore.issue({
    username: req.user.username,
    role: req.user.role
  });
  res.json({ success: true, ticket, expires_in_seconds: 30 });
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
    user.tokenVersion = Number(user.tokenVersion || 1) + 1;
    await saveUser(user);

    // Emitir nueva cookie de sesión con el nuevo tokenVersion; revoca todas las sesiones anteriores
    const freshToken = generateToken(user);
    setSessionCookie(req, res, SESSION_COOKIE_NAME, freshToken, { maxAgeSeconds: 7 * 24 * 60 * 60 });
    res.json({ success: true, message: 'Contraseña actualizada correctamente. Sesiones previas revocadas.' });
  } catch (err) {
    sendSafeError(res, 500, 'Error interno al actualizar la contraseña', err, 'auth/change-password');
  }
});

app.get('/api/auth/users', requireAdmin, async (req, res) => {
  try {
    const users = await getUsersList();
    res.json({ success: true, users });
  } catch (err) {
    sendSafeError(res, 500, 'Error interno al consultar usuarios', err, 'auth/users');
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
      tokenVersion: 1,
      created_at: new Date().toISOString()
    };
    await saveUser(newUser);
    res.json({ success: true, message: `Usuario ${cleanUser} creado con éxito`, user: { username: cleanUser, role: validRole } });
  } catch (err) {
    sendSafeError(res, 500, 'Error interno al crear el usuario', err, 'auth/users:create');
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
    sendSafeError(res, 500, 'Error interno al eliminar el usuario', err, 'auth/users:delete');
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
      port: 8443,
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
      customUrl: DEFAULT_REMOTE_URL || "http://192.168.1.100:8082",
      path: "/",
      btnText: "Abrir Servidor",
      openTarget: "_blank",
      description: "Servidor o máquina virtual remota en la red local o pública.",
      enabled: Boolean(DEFAULT_REMOTE_URL)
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

  return { total_gb: null, used_gb: null, free_gb: null, percent: null, degraded: true };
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
// DOCKER PROXY ENGINE (SIN MONTAJE DIRECTO DE /var/run/docker.sock NI EXEC)
// -----------------------------------------------------------------------------
function queryDockerSocket(reqPath, method = 'GET') {
  return dockerRequest(reqPath, method, null, 5000);
}

// -----------------------------------------------------------------------------
// DOCKER STATS CACHE (Evita saturar el proxy y agotar RAM por llamadas concurrentes)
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
        } catch (e) {}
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
    dockerStatsCache = { containers: list, degraded: false };
    dockerStatsCacheTime = Date.now();
    return dockerStatsCache;
  } catch (err) {
    console.warn('[Docker Proxy] No se pudo consultar contenedores:', err.message);
    return { containers: [], degraded: true, error: 'Docker Proxy no disponible' };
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
    const dockerResult = await getDetailedDockerContainers();
    res.json({
      success: true,
      timestamp: new Date().toLocaleTimeString('es-ES'),
      host: hostData,
      containers: dockerResult.containers,
      docker_degraded: Boolean(dockerResult.degraded)
    });
  } catch (err) {
    sendSafeError(res, 500, 'Error interno recopilando métricas', err, 'metrics');
  }
});

// Watchdog Latency Endpoint (Restringido a Admin por realizar sondeos TCP internos)
app.get('/api/network/watchdog', requireAdmin, async (req, res) => {
  try {
    const defaultTargets = [
      { id: 'gateway', label: DEFAULT_ROUTER_LABEL, host: settings.mikrotikIp || DEFAULT_ROUTER_IP, port: 80, enabled: true },
      { id: 'dns_cloudflare', label: 'Internet (Cloudflare)', host: '1.1.1.1', port: 53, enabled: true },
      { id: 'dns_google', label: 'Internet (Google DNS)', host: '8.8.8.8', port: 53, enabled: true }
    ];

    const targets = (Array.isArray(settings.watchdogTargets) && settings.watchdogTargets.length > 0)
      ? settings.watchdogTargets
      : defaultTargets;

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

        const host = (t.host || '').trim();
        const port = parseInt(t.port, 10) || 80;
        const cls = classifyIp(host);
        if (cls === 'loopback' || cls === 'link-local' || cls === 'unspecified') {
          return {
            id: t.id || `target_${Math.random()}`,
            label: t.label || host,
            host,
            ip: host,
            port,
            enabled: true,
            online: false,
            latency_ms: null,
            error: 'Destino bloqueado por política SSRF'
          };
        }

        const timeout = Math.min(5000, parseInt(t.timeout, 10) || 1500);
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
    sendSafeError(res, 500, 'Error interno ejecutando watchdog', err, 'network/watchdog');
  }
});

// Watchdog Incident History Endpoint (Admin)
app.get('/api/network/watchdog/incidents', requireAdmin, (req, res) => {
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

// Quick Network Diagnostic Tool Probe Endpoint (Restringido a Admin + filtro SSRF)
app.post('/api/network/probe', requireAdmin, async (req, res) => {
  const host = (req.body && req.body.host ? String(req.body.host) : '').trim();
  const port = parseInt(req.body && req.body.port, 10) || 80;
  const timeout = Math.min(5000, Math.max(200, parseInt(req.body && req.body.timeout, 10) || 2000));
  if (!host || !/^[a-zA-Z0-9._:-]{1,128}$/.test(host)) {
    return res.status(400).json({ success: false, error: 'Host inválido o no especificado' });
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return res.status(400).json({ success: false, error: 'Puerto inválido (1-65535)' });
  }

  const allowedHosts = parseAllowedHosts(process.env.REMOTE_ALLOWED_HOSTS || '');
  const ssrfCheck = await validateRemoteUrl(`http://${host}:${port}`, { allowedHosts });
  if (!ssrfCheck.valid) {
    return res.status(403).json({ success: false, error: ssrfCheck.reason });
  }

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

// Container Exec / Web Shell (Deshabilitado por política de seguridad: docker-socket-proxy EXEC=0)
app.post(['/api/docker/containers/:id/exec', '/api/containers/:id/exec'], requireAdmin, (req, res) => {
  return res.status(403).json({
    success: false,
    error: 'Web Shell deshabilitada por política de seguridad (docker-socket-proxy EXEC=0).'
  });
});

// Container Logs Endpoint (vía Docker Socket Proxy, sin mocks)
app.get(['/api/docker/containers/:id/logs', '/api/containers/:id/logs'], requireAuth, async (req, res) => {
  const cId = req.params.id;
  if (!isValidContainerId(cId)) {
    return res.status(400).json({ success: false, error: 'Identificador de contenedor inválido' });
  }
  const tail = Math.min(Math.max(parseInt(req.query.tail, 10) || 150, 1), 2000);
  try {
    const rawLogs = await dockerRequest(
      `/containers/${encodeURIComponent(cId)}/logs?stdout=1&stderr=1&tail=${tail}&timestamps=1`,
      'GET',
      null,
      10000
    );
    const out = typeof rawLogs === 'string'
      ? rawLogs.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, '')
      : JSON.stringify(rawLogs);
    res.json({ success: true, logs: out || 'Sin registros recientes.' });
  } catch (err) {
    const status = err instanceof DockerUnavailableError ? err.statusCode : 503;
    sendSafeError(res, status, 'No se pudieron obtener los logs del contenedor desde Docker Proxy.', err, 'docker/logs');
  }
});

// Container Restart Endpoint (vía Docker Socket Proxy, sin mocks)
app.post(['/api/docker/containers/:id/restart', '/api/containers/:id/restart'], requireAdmin, async (req, res) => {
  const cId = req.params.id;
  if (!isValidContainerId(cId)) {
    return res.status(400).json({ success: false, error: 'Identificador de contenedor inválido' });
  }
  try {
    await dockerRequest(`/containers/${encodeURIComponent(cId)}/restart?t=5`, 'POST', null, 15000);
    dockerStatsCache = null;
    res.json({ success: true, message: `Contenedor ${cId} reiniciado con éxito.` });
  } catch (err) {
    const status = err instanceof DockerUnavailableError ? err.statusCode : 503;
    const msg = status === 403
      ? 'Operación mutante bloqueada por Docker Socket Proxy (DOCKER_PROXY_ALLOW_POST=0).'
      : 'No se pudo reiniciar el contenedor vía Docker Proxy.';
    sendSafeError(res, status, msg, err, 'docker/restart');
  }
});

// Container Start Endpoint (vía Docker Socket Proxy, sin mocks)
app.post(['/api/docker/containers/:id/start', '/api/containers/:id/start'], requireAdmin, async (req, res) => {
  const cId = req.params.id;
  if (!isValidContainerId(cId)) {
    return res.status(400).json({ success: false, error: 'Identificador de contenedor inválido' });
  }
  try {
    await dockerRequest(`/containers/${encodeURIComponent(cId)}/start`, 'POST', null, 15000);
    dockerStatsCache = null;
    res.json({ success: true, message: `Contenedor ${cId} iniciado con éxito.` });
  } catch (err) {
    const status = err instanceof DockerUnavailableError ? err.statusCode : 503;
    const msg = status === 403
      ? 'Operación mutante bloqueada por Docker Socket Proxy (DOCKER_PROXY_ALLOW_POST=0).'
      : 'No se pudo iniciar el contenedor vía Docker Proxy.';
    sendSafeError(res, status, msg, err, 'docker/start');
  }
});

// Container Stop Endpoint (vía Docker Socket Proxy, sin mocks)
app.post(['/api/docker/containers/:id/stop', '/api/containers/:id/stop'], requireAdmin, async (req, res) => {
  const cId = req.params.id;
  if (!isValidContainerId(cId)) {
    return res.status(400).json({ success: false, error: 'Identificador de contenedor inválido' });
  }
  try {
    await dockerRequest(`/containers/${encodeURIComponent(cId)}/stop?t=5`, 'POST', null, 15000);
    dockerStatsCache = null;
    res.json({ success: true, message: `Contenedor ${cId} detenido con éxito.` });
  } catch (err) {
    const status = err instanceof DockerUnavailableError ? err.statusCode : 503;
    const msg = status === 403
      ? 'Operación mutante bloqueada por Docker Socket Proxy (DOCKER_PROXY_ALLOW_POST=0).'
      : 'No se pudo detener el contenedor vía Docker Proxy.';
    sendSafeError(res, status, msg, err, 'docker/stop');
  }
});

// -----------------------------------------------------------------------------
// DATABASE BACKUP SYSTEM (DUMP REAL DE MONGODB EN TAR.GZ CON VALIDACIÓN GZIP)
// -----------------------------------------------------------------------------
function createUstarTarBuffer(entries) {
  const blocks = [];
  for (const entry of entries) {
    const contentBuf = Buffer.isBuffer(entry.content) ? entry.content : Buffer.from(String(entry.content), 'utf8');
    const header = Buffer.alloc(512, 0);
    header.write(entry.name.slice(0, 100), 0, 'utf8');
    header.write('0000644\0', 100, 'ascii');
    header.write('0001750\0', 108, 'ascii');
    header.write('0001750\0', 116, 'ascii');
    header.write(contentBuf.length.toString(8).padStart(11, '0') + '\0', 124, 'ascii');
    header.write(Math.floor(Date.now() / 1000).toString(8).padStart(11, '0') + '\0', 136, 'ascii');
    header.fill(0x20, 148, 156); // checksum placeholder
    header.write('0', 156, 'ascii');
    header.write('ustar\0', 257, 'ascii');
    header.write('00', 263, 'ascii');

    let sum = 0;
    for (let i = 0; i < 512; i++) sum += header[i];
    header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 'ascii');

    blocks.push(header);
    blocks.push(contentBuf);
    const pad = (512 - (contentBuf.length % 512)) % 512;
    if (pad > 0) blocks.push(Buffer.alloc(pad, 0));
  }
  blocks.push(Buffer.alloc(1024, 0)); // EOF marker
  return Buffer.concat(blocks);
}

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
    sendSafeError(res, 500, 'Error listando copias de seguridad.', err, 'database/backups:list');
  }
});

app.post('/api/database/backup', requireAdmin, async (req, res) => {
  if (!MongoClient) {
    return res.status(503).json({ success: false, error: 'Driver MongoDB no disponible para generar el respaldo.' });
  }

  let backupClient = null;
  try {
    const timestamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
    const backupFileName = `omnivision_mongo_${timestamp}.tar.gz`;
    const targetFilePath = path.join(BACKUPS_DIR, backupFileName);

    backupClient = new MongoClient(MONGO_OMNIVISION_URL, { serverSelectionTimeoutMS: 5000 });
    await backupClient.connect();
    const db = backupClient.db();
    const collections = await db.listCollections({}, { nameOnly: true }).toArray();

    const tarEntries = [];
    const manifest = {
      database: db.databaseName,
      created_at: new Date().toISOString(),
      format: 'tar.gz-json-dump',
      collections: []
    };

    for (const colInfo of collections) {
      const colName = colInfo.name;
      if (!colName || colName.startsWith('system.')) continue;
      const docs = await db.collection(colName).find({}).toArray();
      manifest.collections.push({ name: colName, count: docs.length });
      tarEntries.push({
        name: `${colName}.json`,
        content: Buffer.from(JSON.stringify(docs), 'utf8')
      });
    }

    tarEntries.unshift({
      name: 'manifest.json',
      content: Buffer.from(JSON.stringify(manifest, null, 2), 'utf8')
    });

    const tarBuffer = createUstarTarBuffer(tarEntries);
    const gzBuffer = zlib.gzipSync(tarBuffer, { level: 6 });

    // Verificar cabecera mágica gzip (1f 8b) y tamaño > 0 antes de responder éxito
    if (!gzBuffer || gzBuffer.length < 18 || gzBuffer[0] !== 0x1f || gzBuffer[1] !== 0x8b) {
      throw new Error('Fallo de integridad: el archivo generado no posee cabecera gzip válida.');
    }

    await fs.promises.writeFile(targetFilePath, gzBuffer, { mode: 0o600 });
    const stats = await fs.promises.stat(targetFilePath);

    res.json({
      success: true,
      message: `Copia de seguridad real '${backupFileName}' generada y verificada (gzip).`,
      backup: {
        filename: backupFileName,
        size_bytes: stats.size,
        size_mb: Math.round((stats.size / (1024 * 1024)) * 100) / 100,
        collections_count: manifest.collections.length,
        created_at: stats.mtime.toISOString()
      }
    });
  } catch (err) {
    sendSafeError(res, 503, 'No se pudo generar la copia de seguridad real de MongoDB.', err, 'database/backup');
  } finally {
    if (backupClient) {
      try { await backupClient.close(); } catch (_) {}
    }
  }
});

app.get('/api/database/backups/:filename', requireAdminOrTicket, (req, res) => {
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
    sendSafeError(res, 500, 'No se pudo eliminar el archivo de respaldo.', e, 'database/backups:delete');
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

// Query Remote Machine (Servidor o VM Remota - Restringido a Admin + SSRF DNS Guard)
app.get('/api/remote', requireAdmin, async (req, res) => {
  const remoteUrl = (req.query.url || settings.remoteHostUrl || '').trim();
  if (!remoteUrl) {
    return res.status(400).json({ success: false, error: 'URL de la máquina remota no configurada' });
  }

  let cleanUrl = remoteUrl.replace(/\/+$/, '');
  if (!cleanUrl.startsWith('http://') && !cleanUrl.startsWith('https://')) {
    cleanUrl = 'http://' + cleanUrl;
  }

  const allowedHosts = parseAllowedHosts(process.env.REMOTE_ALLOWED_HOSTS || '');
  // Si hay REMOTE_HOST_URL configurado por el administrador en entorno, añadir su host a la allowlist efectiva
  if (DEFAULT_REMOTE_URL) {
    try {
      const defHost = new URL(DEFAULT_REMOTE_URL).hostname.toLowerCase();
      if (defHost && !allowedHosts.includes(defHost)) allowedHosts.push(defHost);
    } catch (_) {}
  }

  const ssrfResult = await validateRemoteUrl(cleanUrl, { allowedHosts });
  if (!ssrfResult.valid) {
    return res.status(403).json({ success: false, error: ssrfResult.reason });
  }

  const urlObj = new URL(cleanUrl);
  let candidateUrls = [];
  if (urlObj.pathname && urlObj.pathname !== '/') {
    candidateUrls.push(cleanUrl);
  } else {
    candidateUrls.push(`${cleanUrl}/api/status/metrics`);
    candidateUrls.push(`${cleanUrl}/api/metrics`);
    candidateUrls.push(`${cleanUrl}/metrics`);
    candidateUrls.push(`${cleanUrl}/api/status`);
  }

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
    } catch (e) {}
  }

  if (!parsedPayload) {
    return res.status(502).json({
      success: false,
      error: 'No se pudo conectar con el nodo remoto configurado.'
    });
  }

  try {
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
    sendSafeError(res, 500, 'Error procesando métricas remotas.', err, 'remote');
  }
});

// Helper de validación estricta para settings (apps, watchdogTargets, URLs)
function validateSettingsPatch(body) {
  const sanitized = {};
  if (typeof body.remoteHostUrl === 'string') {
    const trimmed = body.remoteHostUrl.trim().slice(0, 255);
    if (trimmed && !isSafeHttpUrl(trimmed)) {
      return { error: 'remoteHostUrl inválida: solo se permiten esquemas http:// o https://' };
    }
    sanitized.remoteHostUrl = trimmed;
  }
  if (typeof body.mikrotikIp === 'string') {
    const ipStr = body.mikrotikIp.trim().slice(0, 64);
    if (ipStr && !/^[a-zA-Z0-9._:-]+$/.test(ipStr)) {
      return { error: 'mikrotikIp contiene caracteres inválidos' };
    }
    sanitized.mikrotikIp = ipStr;
  }
  if (typeof body.routerLabel === 'string') {
    sanitized.routerLabel = body.routerLabel.trim().slice(0, 80);
  }
  if (typeof body.refreshInterval === 'number' && Number.isFinite(body.refreshInterval) && body.refreshInterval >= 1000 && body.refreshInterval <= 300000) {
    sanitized.refreshInterval = Math.floor(body.refreshInterval);
  }
  if (Array.isArray(body.apps)) {
    if (body.apps.length > 50) return { error: 'Demasiadas aplicaciones configuradas (máximo 50)' };
    const cleanApps = [];
    for (const rawApp of body.apps) {
      const checked = validateAppItem(rawApp);
      if (!checked) return { error: 'Elemento inválido en apps' };
      if (checked.error) return { error: checked.error };
      cleanApps.push({
        ...checked.value,
        btnText: typeof rawApp.btnText === 'string' ? rawApp.btnText.trim().slice(0, 40) : 'Abrir',
        openTarget: rawApp.openTarget === '_self' ? '_self' : '_blank',
        description: typeof rawApp.description === 'string' ? rawApp.description.trim().slice(0, 220) : checked.value.desc,
        enabled: rawApp.enabled !== false
      });
    }
    sanitized.apps = cleanApps;
  }
  if (Array.isArray(body.watchdogTargets)) {
    if (body.watchdogTargets.length > 30) return { error: 'Demasiados objetivos en watchdogTargets (máximo 30)' };
    const cleanTargets = [];
    for (const rawTarget of body.watchdogTargets) {
      const valid = validateWatchdogTarget({
        ...rawTarget,
        name: rawTarget && (rawTarget.label || rawTarget.name)
      });
      if (!valid) return { error: 'Objetivo inválido en watchdogTargets' };
      cleanTargets.push({
        id: valid.id,
        label: valid.name,
        host: valid.host,
        port: valid.port,
        enabled: rawTarget.enabled !== false
      });
    }
    sanitized.watchdogTargets = cleanTargets;
  }
  return { value: sanitized };
}

// Settings Endpoints
app.get('/api/settings', requireAuth, (req, res) => {
  res.json({ success: true, settings });
});

app.post('/api/settings', requireAdmin, (req, res) => {
  try {
    const validated = validateSettingsPatch(req.body || {});
    if (validated.error) {
      return res.status(400).json({ success: false, error: validated.error });
    }
    settings = { ...settings, ...validated.value };
    saveSettings();
    res.json({ success: true, settings });
  } catch (err) {
    sendSafeError(res, 500, 'Error interno al guardar la configuración', err, 'settings:save');
  }
});

// Export Settings as JSON backup (Cookie HttpOnly o ticket efímero, sin ?token=)
app.get('/api/settings/export', requireAdminOrTicket, (req, res) => {
  const exportPayload = {
    app: "JRDB Operations Hub",
    version: "2.1",
    exported_at: new Date().toISOString(),
    settings
  };
  const filename = `jrdb-dashboard-backup-${new Date().toISOString().slice(0, 10)}.json`;
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
  res.send(JSON.stringify(exportPayload, null, 2));
});

// Import Settings from JSON backup (Validación estricta de esquema)
app.post('/api/settings/import', requireAdmin, (req, res) => {
  try {
    const importedData = (req.body && req.body.settings) || req.body;
    if (!importedData || typeof importedData !== 'object' || Array.isArray(importedData)) {
      return res.status(400).json({ success: false, error: 'Estructura JSON inválida o vacía.' });
    }

    const validated = validateSettingsPatch(importedData);
    if (validated.error) {
      return res.status(400).json({ success: false, error: validated.error });
    }

    const preBackupFile = path.join(BACKUPS_DIR, `pre_import_backup_${Date.now()}.json`);
    try {
      fs.writeFileSync(preBackupFile, JSON.stringify(settings, null, 2), { mode: 0o600 });
    } catch (e) {}

    settings = { ...settings, ...validated.value };
    saveSettings();

    res.json({
      success: true,
      message: 'Configuración importada y aplicada exitosamente.',
      settings
    });
  } catch (err) {
    sendSafeError(res, 500, 'Error interno importando configuración.', err, 'settings/import');
  }
});

// Watchdog Specific Settings Endpoint
app.get('/api/settings/watchdog', requireAdmin, (req, res) => {
  res.json({ success: true, targets: settings.watchdogTargets || [] });
});

app.post('/api/settings/watchdog', requireAdmin, (req, res) => {
  try {
    if (!req.body || !Array.isArray(req.body.targets)) {
      return res.status(400).json({ success: false, error: 'Lista de objetivos inválida' });
    }
    const validated = validateSettingsPatch({ watchdogTargets: req.body.targets });
    if (validated.error) {
      return res.status(400).json({ success: false, error: validated.error });
    }
    settings.watchdogTargets = validated.value.watchdogTargets;
    saveSettings();
    res.json({ success: true, targets: settings.watchdogTargets });
  } catch (err) {
    sendSafeError(res, 500, 'Error interno guardando objetivos del watchdog.', err, 'settings/watchdog');
  }
});

// App Health Check Probe (Sondeo a servicios Docker reales y validación SSRF en customUrl)
const INTERNAL_APP_TARGETS = {
  omnivision: { host: 'omnivision-ui', port: 8080 },
  stremio: { host: 'stremio-server', port: 11470 }
};

app.get('/api/apps/health', requireAuth, async (req, res) => {
  const results = {};
  const allowedHosts = parseAllowedHosts(process.env.REMOTE_ALLOWED_HOSTS || '');
  for (const appItem of settings.apps || []) {
    if (!appItem.enabled) {
      results[appItem.id] = { status: "disabled", latency_ms: null };
      continue;
    }

    let targetHost = null;
    let targetPort = appItem.port;

    if (INTERNAL_APP_TARGETS[appItem.id] && !appItem.customUrl) {
      targetHost = INTERNAL_APP_TARGETS[appItem.id].host;
      targetPort = INTERNAL_APP_TARGETS[appItem.id].port;
    } else if (appItem.customUrl) {
      const ssrfCheck = await validateRemoteUrl(appItem.customUrl, { allowedHosts });
      if (!ssrfCheck.valid) {
        results[appItem.id] = { status: "blocked", latency_ms: null, error: 'Bloqueado por política SSRF' };
        continue;
      }
      try {
        const u = new URL(appItem.customUrl);
        targetHost = u.hostname;
        targetPort = parseInt(u.port, 10) || (u.protocol === 'https:' ? 443 : 80);
      } catch (_) {}
    }

    if (!targetHost || !targetPort) {
      results[appItem.id] = { status: "unknown", latency_ms: null };
      continue;
    }

    const probe = await probeLatency(targetHost, targetPort, 1500);
    results[appItem.id] = {
      status: probe.online && !probe.port_closed ? "online" : "offline",
      port: targetPort,
      latency_ms: probe.latency_ms
    };
  }
  res.json({ success: true, health: results });
});

// -----------------------------------------------------------------------------
// DOCKER NETWORK SERVICE PORTS AUDITOR (Restringido a Admin, sin loopback falso ni UDP 514 simulado)
// -----------------------------------------------------------------------------
const DOCKER_SERVICE_PROBES = [
  { host: 'reverse-proxy', port: 443, name: 'Reverse Proxy TLS (Caddy)', service: 'HTTPS Gateway', proto: 'TCP', isHttp: true },
  { host: 'dashboard', port: Number(PORT), name: 'JRDB Central Operations Hub', service: 'Dashboard Interno', proto: 'TCP', isHttp: true },
  { host: 'omnivision-ui', port: 8080, name: 'OmniVision SIEM Hub', service: 'Auditoría & Syslog UI', proto: 'TCP', isHttp: true },
  { host: 'syslog-engine', port: 514, name: 'Syslog Network Daemon', service: 'Receptor Syslog TCP/514', proto: 'TCP', isHttp: false },
  { host: 'db', port: 27017, name: 'MongoDB Database', service: 'Almacén NoSQL OmniVision', proto: 'TCP', isHttp: false },
  { host: 'stremio-server', port: 11470, name: 'Stremio Streaming Engine', service: 'Servidor Multimedia', proto: 'TCP', isHttp: true }
];

app.get('/api/system/ports', requireAdmin, async (req, res) => {
  try {
    const probePromises = DOCKER_SERVICE_PROBES.map(async (target) => {
      const probe = await probeLatency(target.host, target.port, 800);
      if (probe.online && !probe.port_closed) {
        return {
          port: target.port,
          host: target.host,
          open: true,
          protocol: target.proto,
          status: 'LISTEN',
          name: target.name,
          service: target.service,
          isHttp: target.isHttp,
          latency_ms: probe.latency_ms
        };
      }
      return null;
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
    sendSafeError(res, 500, 'Error interno auditando puertos de servicios.', err, 'system/ports');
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


