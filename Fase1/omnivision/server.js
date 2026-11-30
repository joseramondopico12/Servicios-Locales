const express = require('express');
const http = require('http');
const https = require('https');
const WebSocket = require('ws');
const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const os = require('os');
const cors = require('cors');
const crypto = require('crypto');
const { MongoClient } = require('mongodb');

const sharedDir = fs.existsSync(path.join(__dirname, 'shared'))
  ? path.join(__dirname, 'shared')
  : path.join(__dirname, '..', 'shared');

const {
  parseCookies,
  setSessionCookie,
  clearSessionCookie,
  createSecurityHeadersMiddleware,
  createCorsOptions,
  isOriginAllowed,
  createAntiScanMiddleware,
  createLoginRateLimiter,
  createTicketStore,
  sendSafeError
} = require(path.join(sharedDir, 'security'));
const {
  isSafeHttpUrl,
  parseAllowedHosts,
  validateRemoteUrl
} = require(path.join(sharedDir, 'ssrf-guard'));
const {
  DockerUnavailableError,
  isValidContainerId,
  dockerRequest
} = require(path.join(sharedDir, 'docker-client'));
const {
  validatePortAliases,
  parseSuricataTimestamp
} = require(path.join(sharedDir, 'validation'));

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
const server = http.createServer(app);
const wss = new WebSocket.Server({ server, path: '/ws/logs' });

const PORT = process.env.PORT || 8080;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const LOG_FILE = process.env.LOG_FILE || '/var/log/syslog/router.log';
const SURICATA_LOG_FILE = process.env.SURICATA_LOG_FILE || '/var/log/suricata/fast.log';
const MONGO_URL = process.env.MONGO_URL || 'mongodb://DB:27017/omnivision';
const SETTINGS_FILE = path.join(DATA_DIR, 'omnivision-settings.json');
const SESSION_COOKIE_NAME = 'omnivision_session';
const DEFAULT_REMOTE_URL = (process.env.REMOTE_HOST_URL || '').trim();
const DASHBOARD_PUBLIC_URL = (process.env.DASHBOARD_PUBLIC_URL || '').trim();

if (!fs.existsSync(DATA_DIR)) {
  try { fs.mkdirSync(DATA_DIR, { recursive: true }); } catch (_) {}
}

// MongoDB Connection
let db, logsCollection, geoipCollection;
MongoClient.connect(MONGO_URL)
  .then(client => {
    const dbName = MONGO_URL.split('/').pop().split('?')[0] || 'omnivision';
    db = client.db(dbName);
    logsCollection = db.collection('logs');
    geoipCollection = db.collection('geoip_cache');
    console.log('✅ Connected to MongoDB');

    logsCollection.createIndex({ "createdAt": 1 }, { expireAfterSeconds: 7776000 })
      .then(() => console.log('✅ TTL Index verified (90 days retention)'))
      .catch(err => console.error('Error creating TTL index', err.message));

    geoipCollection.createIndex({ "updatedAt": 1 }, { expireAfterSeconds: 604800 }).catch(() => {});
    geoipCollection.createIndex({ "ip": 1 }, { unique: true }).catch(() => {});
  })
  .catch(err => {
    console.error('❌ MongoDB Connection Error:', err.message);
  });

// Cabeceras de seguridad HTTP globales (CSP endurecida sin 'unsafe-inline' en scripts)
app.use(createSecurityHeadersMiddleware({
  extraScriptSrc: ['https://cdn.jsdelivr.net', 'https://unpkg.com']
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

// Standardized Healthcheck Endpoint
app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    service: 'jrdb_omnivision_ui',
    uptime: Math.floor(process.uptime()),
    timestamp: new Date().toISOString()
  });
});

// Public minimal UI config (URL de retorno al Dashboard sin hardcodear :80)
app.get('/api/ui-config', (req, res) => {
  res.json({
    success: true,
    dashboardUrl: isSafeHttpUrl(DASHBOARD_PUBLIC_URL) ? DASHBOARD_PUBLIC_URL : ''
  });
});

const AUTH_SECRET = process.env.AUTH_SECRET || (() => {
  console.warn('⚠️ [ALERTA DE SEGURIDAD] AUTH_SECRET no definido en entorno; generando secreto efímero.');
  return crypto.randomBytes(32).toString('hex');
})();

const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || (() => {
  console.error('❌ [SEGURIDAD] ADMIN_PASSWORD (OMNIVISION_ADMIN_PASSWORD) es obligatoria.');
  process.exit(1);
})();

const TOKEN_TTL_MS = 24 * 60 * 60 * 1000;
const wsTicketStore = createTicketStore({ ttlMs: 30 * 1000, maxTickets: 500 });
const loginLimiter = createLoginRateLimiter({ windowMs: 60 * 1000, maxAttempts: 5, maxEntries: 2000 });

function verifyAdminPassword(inputPassword) {
  if (typeof inputPassword !== 'string') return false;
  const inputHash = crypto.createHash('sha256').update(inputPassword, 'utf8').digest();
  const adminHash = crypto.createHash('sha256').update(ADMIN_PASSWORD, 'utf8').digest();
  return crypto.timingSafeEqual(inputHash, adminHash);
}

function generateSessionToken() {
  const payload = {
    role: 'admin',
    sv: Number(appSettings.sessionVersion || 1),
    exp: Date.now() + TOKEN_TTL_MS
  };
  const payloadB64 = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', AUTH_SECRET).update(payloadB64).digest('base64url');
  return `${payloadB64}.${sig}`;
}

function isValidToken(token) {
  if (!token || typeof token !== 'string') return false;
  const parts = token.split('.');
  if (parts.length !== 2) return false;
  const [payloadB64, sig] = parts;
  const expected = crypto.createHmac('sha256', AUTH_SECRET).update(payloadB64).digest('base64url');
  const sigBuf = Buffer.from(sig, 'utf8');
  const expBuf = Buffer.from(expected, 'utf8');
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return false;
  try {
    const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    if (!payload || !payload.exp || Date.now() > payload.exp) return false;
    if (Number(payload.sv || 1) !== Number(appSettings.sessionVersion || 1)) return false;
    return true;
  } catch (_) {
    return false;
  }
}

function extractAuthToken(req) {
  const cookies = parseCookies(req);
  if (cookies[SESSION_COOKIE_NAME]) {
    return cookies[SESSION_COOKIE_NAME];
  }
  const authHeader = req.headers['authorization'];
  if (authHeader) {
    return authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : authHeader.trim();
  }
  if (req.headers['x-auth-token']) {
    return String(req.headers['x-auth-token']).trim();
  }
  return null;
}

function requireAdminAuth(req, res, next) {
  const token = extractAuthToken(req);
  if (!isValidToken(token)) {
    return res.status(401).json({ success: false, error: 'Autenticación requerida para realizar esta acción' });
  }
  next();
}

// Verificación de sesión activa sin consumir intentos de login
app.get('/api/auth/me', requireAdminAuth, (req, res) => {
  res.json({ success: true, authenticated: true });
});

app.post('/api/auth/ws-ticket', requireAdminAuth, (req, res) => {
  const ticket = wsTicketStore.issue({ role: 'admin' });
  res.json({ success: true, ticket, expires_in_seconds: 30 });
});

app.post('/api/logout', (req, res) => {
  clearSessionCookie(req, res, SESSION_COOKIE_NAME);
  res.json({ success: true, message: 'Sesión cerrada correctamente' });
});

// Login Endpoint protegido con Rate Limiting + Cookie HttpOnly
app.post('/api/login', (req, res) => {
  const clientIp = req.socket.remoteAddress || '127.0.0.1';
  const limit = loginLimiter.check(clientIp);
  if (limit.blocked) {
    return res.status(429).json({
      success: false,
      error: `Demasiados intentos fallidos. Bloqueado temporalmente. Inténtalo en ${limit.retryAfterSeconds}s.`
    });
  }

  const { password } = req.body || {};
  if (verifyAdminPassword(password)) {
    loginLimiter.reset(clientIp);
    const sessionToken = generateSessionToken();
    setSessionCookie(req, res, SESSION_COOKIE_NAME, sessionToken, { maxAgeSeconds: Math.floor(TOKEN_TTL_MS / 1000) });
    res.json({ success: true });
  } else {
    loginLimiter.recordFailure(clientIp);
    res.status(401).json({ success: false, error: 'Contraseña incorrecta' });
  }
});

// GeoIP Cache Endpoint (Backend-cached in Memory + MongoDB TTL 7d, anti-SSRF)
const geoIpMemCache = new Map();

function isValidPublicIpv4(ip) {
  if (typeof ip !== 'string') return false;
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  const nums = parts.map(p => (/^\d{1,3}$/.test(p) ? Number(p) : -1));
  if (nums.some(n => n < 0 || n > 255)) return false;
  const [a, b] = nums;
  if (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) ||
    a >= 224
  ) {
    return false;
  }
  return true;
}

app.get('/api/geoip/:ip', requireAdminAuth, async (req, res) => {
  const ip = String(req.params.ip || '').trim();
  if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(ip)) {
    return res.status(400).json({ success: false, error: 'Dirección IPv4 inválida' });
  }
  if (!isValidPublicIpv4(ip)) {
    return res.json({
      success: true,
      private: true,
      ip,
      country: 'LAN',
      country_name: 'Red Local',
      city: 'LAN',
      org: 'Private Network',
      latitude: null,
      longitude: null
    });
  }

  // 1. Check in-memory cache
  if (geoIpMemCache.has(ip)) {
    return res.json({ success: true, cached: 'memory', ...geoIpMemCache.get(ip) });
  }

  // 2. Check MongoDB cache
  try {
    if (geoipCollection) {
      const cachedDoc = await geoipCollection.findOne({ ip });
      if (cachedDoc && cachedDoc.latitude !== undefined) {
        const result = {
          ip,
          country: cachedDoc.country || 'UNK',
          country_name: cachedDoc.country_name || 'Desconocido',
          city: cachedDoc.city || '',
          org: cachedDoc.org || '',
          latitude: cachedDoc.latitude,
          longitude: cachedDoc.longitude
        };
        geoIpMemCache.set(ip, result);
        return res.json({ success: true, cached: 'db', ...result });
      }
    }
  } catch (e) {
    console.error('GeoIP DB cache read error:', e.message);
  }

  // 3. Query external GeoJS API with timeout
  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 5000);
    const upstream = await fetch(`https://get.geojs.io/v1/ip/geo/${encodeURIComponent(ip)}.json`, {
      signal: controller.signal,
      headers: { 'User-Agent': 'OmniVision-SOC/1.0' }
    });
    clearTimeout(timeoutId);

    if (!upstream.ok) {
      return res.status(502).json({ success: false, error: 'Servicio GeoIP no disponible' });
    }
    const raw = await upstream.json();
    const lat = parseFloat(raw.latitude);
    const lon = parseFloat(raw.longitude);
    const result = {
      ip,
      country: raw.country_code || 'UNK',
      country_name: raw.country || 'Desconocido',
      city: raw.city || '',
      org: raw.organization_name || raw.organization || '',
      latitude: Number.isFinite(lat) ? lat : null,
      longitude: Number.isFinite(lon) ? lon : null
    };

    if (geoIpMemCache.size > 2000) {
      const firstKey = geoIpMemCache.keys().next().value;
      geoIpMemCache.delete(firstKey);
    }
    geoIpMemCache.set(ip, result);

    if (geoipCollection) {
      geoipCollection.updateOne(
        { ip },
        { $set: { ...result, updatedAt: new Date() } },
        { upsert: true }
      ).catch(() => {});
    }

    return res.json({ success: true, cached: 'upstream', ...result });
  } catch (err) {
    return res.status(504).json({ success: false, error: 'Timeout consultando GeoIP' });
  }
});

// Test IDS Alert Endpoint (allows instant validation of IDS notifications & UI rendering)
app.post('/api/test-alert', requireAdminAuth, (req, res) => {
  const alerts = [
    `[1:2010935:3] [IDS ALERT] ☣️ ET SCAN Suspicious inbound to MSSQL port 1433 [Classification: Misc Attack] [Priority: 2] {TCP} 198.51.100.25:54321 -> 192.168.88.1:1433`,
    `[1:2034647:2] [IDS ALERT] ☣️ ET EXPLOIT Apache log4j RCE Attempt (CVE-2021-44228) [Classification: Attempted Administrator Privilege Gain] [Priority: 1] {TCP} 45.146.164.110:53210 -> 192.168.88.10:80`,
    `[1:1000001:1] [IDS ALERT] ☣️ ICMP Ping (Echo Request) detectado [Classification: misc-activity] [Priority: 2] {ICMP} 198.51.100.5:0 -> 192.168.88.1:0`
  ];
  const chosen = alerts[Math.floor(Math.random() * alerts.length)];
  const parsed = parseSyslogLine(chosen);
  if (parsed) {
    broadcastLog(parsed);
    if (logsCollection) {
      parsed.createdAt = new Date();
      const { id, ...doc } = parsed;
      logsCollection.insertOne(doc).catch(() => {});
    }
    try {
      if (fs.existsSync(path.dirname(SURICATA_LOG_FILE))) {
        fs.appendFileSync(SURICATA_LOG_FILE, chosen + '\n');
      }
    } catch (e) {}
  }
  res.json({ success: true, log: parsed });
});

// Test MikroTik Telemetry Endpoint (validates Fase 5 syslog producers in UI)
app.post('/api/test-telemetry', requireAdminAuth, (req, res) => {
  const nowStr = new Date().toISOString();
  const sampleLines = [
    `${nowStr} MikroTik firewall,info IIOT-BLOCK forward: in:vlan11-IIoT out:bridge-LAN, proto TCP (SYN), 192.168.11.45:51234->192.168.1.10:445, len 60`,
    `${nowStr} MikroTik firewall,warning MGMT-DENIED input: in:vlan11-IIoT out:(unknown 0), proto TCP (SYN), 192.168.11.45:52890->192.168.11.1:8291, len 60`,
    `${nowStr} MikroTik script,info NETWATCH-WAN: status=up host=1.1.1.1`,
    `${nowStr} MikroTik script,info MK-HEALTH: cpu=14% mem_free=312MiB hdd_free=84MiB uptime=12d04:32:10 bl_total=148`,
    `${nowStr} MikroTik script,warning WAN-IP-CHANGE: iface=pppoe-out-DIGI old=88.24.112.10 new=88.24.119.42`
  ];
  const injected = [];
  for (const line of sampleLines) {
    const parsed = parseSyslogLine(line);
    if (parsed) {
      broadcastLog(parsed);
      injected.push(parsed);
    }
  }
  res.json({ success: true, count: injected.length, logs: injected });
});

// Protect all other /api routes (mismo criterio unificado que requireAdminAuth)
app.use('/api', (req, res, next) => {
  const token = extractAuthToken(req);
  if (isValidToken(token)) {
    return next();
  }
  res.status(401).json({ success: false, error: 'No autorizado' });
});

// Protect WebSocket Connections (valida Host/Origin, Cookie HttpOnly o ticket efímero, sin ?token=)
wss.on('connection', (ws, req) => {
  try {
    const reqHost = String((req.headers && (req.headers['x-forwarded-host'] || req.headers.host)) || '').split(',')[0].trim();
    if (!reqHost || !/^[a-zA-Z0-9._:\-\[\]]+$/.test(reqHost)) {
      ws.close(4000, 'Invalid Host');
      return;
    }

    const origin = req.headers && req.headers.origin;
    if (origin && !isOriginAllowed(origin, reqHost, process.env.CORS_ALLOWED_ORIGINS || '')) {
      ws.close(4003, 'Forbidden Origin');
      return;
    }

    const url = new URL(req.url || '/', `http://${reqHost}`);
    const cookies = parseCookies(req);
    const cookieToken = cookies[SESSION_COOKIE_NAME];
    const ticket = url.searchParams.get('ticket');

    const authorizedByCookie = isValidToken(cookieToken);
    const authorizedByTicket = ticket ? Boolean(wsTicketStore.consume(ticket)) : false;

    if (!authorizedByCookie && !authorizedByTicket) {
      ws.send(JSON.stringify({ type: 'auth_error', message: 'No autorizado' }));
      ws.close(4001, 'Unauthorized');
      return;
    }
  } catch (err) {
    try {
      ws.close(4000, 'Bad Request');
    } catch (_) {}
    return;
  }
});

// Ensure log directory exists (without failing if volume is read-only)
const logDir = path.dirname(LOG_FILE);
if (!fs.existsSync(logDir)) {
  try { fs.mkdirSync(logDir, { recursive: true }); } catch (_) {}
}

let clearOffset = 0;

// Default Settings
let appSettings = {
  enableRotation: true,
  rotationTime: "23:59",
  remoteHostUrl: DEFAULT_REMOTE_URL,
  sessionVersion: 1,
  portAliases: {
    "22": "SSH",
    "23": "Telnet",
    "80": "HTTP",
    "443": "HTTPS",
    "8291": "Winbox",
    "3389": "RDP"
  },
  suricataUpdateIntervalDays: 30,
  suricataLastUpdate: null,
  suricataLastStatus: "Actualización aislada vía sidecar suricata-updater",
  suricataRuleCount: 0
};

// Load settings from DATA_DIR (propiedad de USER node, fuera de /var/log/syslog)
if (fs.existsSync(SETTINGS_FILE)) {
  try {
    const raw = fs.readFileSync(SETTINGS_FILE, 'utf8');
    appSettings = { ...appSettings, ...JSON.parse(raw) };
  } catch (e) {
    console.error("Error loading settings:", e.message);
  }
}

async function saveAppSettings() {
  await fsp.writeFile(SETTINGS_FILE, JSON.stringify(appSettings, null, 2), { mode: 0o600 });
}

// REST Endpoint: Settings
app.get('/api/settings', (req, res) => {
  res.json({ success: true, settings: appSettings });
});

app.post('/api/settings', requireAdminAuth, async (req, res) => {
  try {
    const body = req.body || {};
    const sanitized = {};
    if (typeof body.enableRotation === 'boolean') sanitized.enableRotation = body.enableRotation;
    if (typeof body.rotationTime === 'string' && /^\d{2}:\d{2}$/.test(body.rotationTime)) sanitized.rotationTime = body.rotationTime;
    if (typeof body.remoteHostUrl === 'string') {
      const trimmedUrl = body.remoteHostUrl.trim().slice(0, 255);
      if (trimmedUrl) {
        const allowedHosts = parseAllowedHosts(process.env.REMOTE_ALLOWED_HOSTS || '');
        if (DEFAULT_REMOTE_URL) {
          try {
            const defHost = new URL(DEFAULT_REMOTE_URL).hostname.toLowerCase();
            if (defHost && !allowedHosts.includes(defHost)) allowedHosts.push(defHost);
          } catch (_) {}
        }
        const ssrf = await validateRemoteUrl(trimmedUrl, { allowedHosts });
        if (!ssrf.valid) {
          return res.status(400).json({ success: false, error: ssrf.reason });
        }
      }
      sanitized.remoteHostUrl = trimmedUrl;
    }
    if (body.portAliases !== undefined) {
      const checkedAliases = validatePortAliases(body.portAliases);
      if (checkedAliases.error) {
        return res.status(400).json({ success: false, error: checkedAliases.error });
      }
      sanitized.portAliases = checkedAliases.value;
    }
    if (typeof body.suricataUpdateIntervalDays === 'number' && Number.isFinite(body.suricataUpdateIntervalDays) && body.suricataUpdateIntervalDays >= 0 && body.suricataUpdateIntervalDays <= 365) {
      sanitized.suricataUpdateIntervalDays = Math.floor(body.suricataUpdateIntervalDays);
    }
    appSettings = { ...appSettings, ...sanitized };
    await saveAppSettings();

    lastRotatedDate = null;
    res.json({ success: true, settings: appSettings });
  } catch (err) {
    sendSafeError(res, 500, 'Error interno al guardar ajustes', err, 'settings:save');
  }
});

// -----------------------------------------------------------------------------
// SURICATA IDS RULES STATUS (E/S ASÍNCRONA EN CACHÉ, SIN DOCKER EXEC DESDE UI)
// -----------------------------------------------------------------------------
let cachedSuricataRuleCount = 0;
let cachedSuricataRuleTime = 0;
const SURICATA_RULE_CACHE_TTL = 5 * 60 * 1000;

async function getSuricataRuleCountAsync(forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh && cachedSuricataRuleTime > 0 && (now - cachedSuricataRuleTime < SURICATA_RULE_CACHE_TTL)) {
    return cachedSuricataRuleCount;
  }

  let count = 0;
  const pathsToCheck = [
    '/var/lib/suricata/rules/suricata.rules',
    '/var/lib/suricata/rules/local.rules',
    path.join(__dirname, 'suricata', 'rules', 'suricata.rules'),
    path.join(__dirname, 'suricata', 'rules', 'local.rules')
  ];
  for (const p of pathsToCheck) {
    try {
      const content = await fsp.readFile(p, 'utf8');
      const matches = content.match(/^alert\s+/gm);
      if (matches) count += matches.length;
    } catch (_) {}
  }
  cachedSuricataRuleCount = count;
  cachedSuricataRuleTime = now;
  appSettings.suricataRuleCount = count;
  return count;
}

// Precargar conteo de reglas al iniciar
getSuricataRuleCountAsync(true).catch(() => {});

// Endpoint GET: Estado de las reglas
app.get('/api/suricata/rules-status', async (req, res) => {
  const count = await getSuricataRuleCountAsync(false);
  res.json({
    success: true,
    isUpdating: false,
    intervalDays: Number(appSettings.suricataUpdateIntervalDays !== undefined ? appSettings.suricataUpdateIntervalDays : 30),
    lastUpdate: appSettings.suricataLastUpdate,
    lastStatus: appSettings.suricataLastStatus,
    ruleCount: count
  });
});

// Endpoint POST: Recuento y guía de actualización segura vía sidecar (sin docker exec)
app.post('/api/suricata/update-rules', requireAdminAuth, async (req, res) => {
  try {
    const ruleCount = await getSuricataRuleCountAsync(true);
    appSettings.suricataRuleCount = ruleCount;
    appSettings.suricataLastStatus = 'Actualización ejecutada desde sidecar aislado suricata-updater (docker exec deshabilitado en UI).';
    await saveAppSettings();
    res.json({
      success: true,
      ruleCount,
      timestamp: appSettings.suricataLastUpdate,
      status: appSettings.suricataLastStatus,
      message: 'Por política de seguridad (docker-socket-proxy EXEC=0), ejecute en el host: docker compose --profile ids-updater run --rm suricata-updater. Recuento local actualizado.'
    });
  } catch (err) {
    sendSafeError(res, 500, 'No se pudo refrescar el estado de reglas Suricata.', err, 'suricata/update-rules');
  }
});

// -----------------------------------------------------------------------------
// HOST HARDWARE & DOCKER SYSTEM MONITORING
// -----------------------------------------------------------------------------
let lastCpuInfo = null;
function getHostCpuUsage() {
  const cpus = os.cpus();
  let user = 0, nice = 0, sys = 0, idle = 0, irq = 0;
  for (const cpu of cpus) {
    user += cpu.times.user;
    nice += cpu.times.nice;
    sys += cpu.times.sys;
    idle += cpu.times.idle;
    irq += cpu.times.irq;
  }
  const total = user + nice + sys + idle + irq;
  if (!lastCpuInfo) {
    lastCpuInfo = { total, idle };
    return Math.min(100, Math.max(0, Math.round(((total - idle) / total) * 100)));
  }
  const totalDelta = total - lastCpuInfo.total;
  const idleDelta = idle - lastCpuInfo.idle;
  lastCpuInfo = { total, idle };
  if (totalDelta <= 0) return 0;
  const usage = Math.round(((totalDelta - idleDelta) / totalDelta) * 100);
  return Math.min(100, Math.max(0, usage));
}

let lastNetSample = { rx: 0, tx: 0, time: 0 };
function getHostNetworkThroughput() {
  let rxBytes = 0;
  let txBytes = 0;
  const now = Date.now();

  try {
    if (fs.existsSync('/proc/net/dev')) {
      const content = fs.readFileSync('/proc/net/dev', 'utf8');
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
    if (dt > 0.2) {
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

function getHostDiskUsage() {
  try {
    if (typeof fs.statfsSync === 'function') {
      const stat = fs.statfsSync('/');
      const totalBytes = stat.blocks * stat.bsize;
      const freeBytes = stat.bfree * stat.bsize;
      const usedBytes = totalBytes - freeBytes;
      const percent = totalBytes > 0 ? Math.round((usedBytes / totalBytes) * 100) : 0;
      return {
        total_gb: Math.round((totalBytes / (1024 ** 3)) * 10) / 10,
        used_gb: Math.round((usedBytes / (1024 ** 3)) * 10) / 10,
        free_gb: Math.round((freeBytes / (1024 ** 3)) * 10) / 10,
        percent
      };
    }
  } catch (e) {}

  return {
    total_gb: null,
    used_gb: null,
    free_gb: null,
    percent: null,
    degraded: true
  };
}

function getHostMetrics() {
  const totalMem = os.totalmem();
  const freeMem = os.freemem();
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
    cpu_percent: getHostCpuUsage(),
    cpu_count: os.cpus().length,
    ram_total_mb: Math.round(totalMem / (1024 * 1024)),
    ram_used_mb: Math.round(usedMem / (1024 * 1024)),
    ram_free_mb: Math.round(freeMem / (1024 * 1024)),
    ram_percent: ramPercent,
    disk: getHostDiskUsage(),
    network: getHostNetworkThroughput(),
    uptime_seconds: uptimeSec,
    uptime_formatted: `${days}d ${hours}h ${minutes}m ${seconds}s`,
    boot_time: new Date(Date.now() - (uptimeSec * 1000)).toISOString()
  };
}

function queryDockerSocket(reqPath, method = 'GET') {
  return dockerRequest(reqPath, method, null, 5000);
}

let omniDockerStatsCache = null;
let omniDockerStatsCacheTime = 0;
const OMNI_DOCKER_STATS_CACHE_TTL = 3000;

async function getDockerContainersDetailed() {
  const now = Date.now();
  if (omniDockerStatsCache && (now - omniDockerStatsCacheTime < OMNI_DOCKER_STATS_CACHE_TTL)) {
    return omniDockerStatsCache;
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
          const stats = await queryDockerSocket(`/containers/${c.Id}/stats?stream=false`);
          if (stats.cpu_stats && stats.precpu_stats) {
            const cpuDelta = stats.cpu_stats.cpu_usage.total_usage - stats.precpu_stats.cpu_usage.total_usage;
            const sysDelta = (stats.cpu_stats.system_cpu_usage || 0) - (stats.precpu_stats.system_cpu_usage || 0);
            const numCpus = stats.cpu_stats.online_cpus || stats.cpu_stats.cpu_usage.percpu_usage?.length || 1;
            if (sysDelta > 0 && cpuDelta > 0) {
              cpuPercent = Math.round(((cpuDelta / sysDelta) * numCpus * 100) * 10) / 10;
            }
          }
          if (stats.memory_stats && stats.memory_stats.usage) {
            let used = stats.memory_stats.usage;
            if (stats.memory_stats.stats && stats.memory_stats.stats.cache) {
              used = Math.max(0, used - stats.memory_stats.stats.cache);
            }
            const limit = stats.memory_stats.limit || 1;
            memoryUsedMb = Math.round((used / (1024 * 1024)) * 10) / 10;
            memoryLimitMb = Math.round((limit / (1024 * 1024)) * 10) / 10;
            memoryPercent = Math.round((used / limit) * 100 * 10) / 10;
          }
          if (stats.networks) {
            for (const iface of Object.values(stats.networks)) {
              netRxMb += (iface.rx_bytes || 0) / (1024 * 1024);
              netTxMb += (iface.tx_bytes || 0) / (1024 * 1024);
            }
            netRxMb = Math.round(netRxMb * 10) / 10;
            netTxMb = Math.round(netTxMb * 10) / 10;
          }
        } catch (e) {}
      }

      const ports = (c.Ports || []).map(p => {
        if (p.PublicPort && p.PrivatePort) return `${p.PublicPort}:${p.PrivatePort}/${p.Type || 'tcp'}`;
        if (p.PrivatePort) return `${p.PrivatePort}/${p.Type || 'tcp'}`;
        return '';
      }).filter(Boolean).join(', ');

      return {
        id: cId,
        full_id: c.Id,
        name,
        image: c.Image,
        state: c.State,
        status: c.Status,
        ports: ports || '-',
        cpu_percent: cpuPercent,
        memory_used_mb: memoryUsedMb,
        memory_limit_mb: memoryLimitMb,
        memory_percent: memoryPercent,
        net_rx_mb: netRxMb,
        net_tx_mb: netTxMb
      };
    }));

    omniDockerStatsCache = { containers: list, degraded: false };
    omniDockerStatsCacheTime = Date.now();
    return omniDockerStatsCache;
  } catch (err) {
    console.warn('[Docker Proxy] No se pudo consultar contenedores:', err.message);
    return { containers: [], degraded: true };
  }
}

// System Metrics Endpoint (Local Host)
app.get('/api/system/metrics', async (req, res) => {
  try {
    const host = getHostMetrics();
    const dockerRes = await getDockerContainersDetailed();
    res.json({
      success: true,
      timestamp: new Date().toLocaleTimeString('es-ES'),
      host,
      containers: dockerRes.containers,
      docker_degraded: Boolean(dockerRes.degraded),
      remote_host_url: appSettings.remoteHostUrl || ''
    });
  } catch (err) {
    sendSafeError(res, 500, 'Error recopilando métricas del sistema.', err, 'system/metrics');
  }
});

function requestRemoteJson(targetUrl, timeoutMs = 6000) {
  return new Promise((resolve, reject) => {
    try {
      const urlObj = new URL(targetUrl);
      const clientLib = urlObj.protocol === 'https:' ? https : http;
      const req = clientLib.request({
        hostname: urlObj.hostname,
        port: urlObj.port || (urlObj.protocol === 'https:' ? 443 : 80),
        path: urlObj.pathname + (urlObj.search || ''),
        method: 'GET',
        headers: { 'Accept': 'application/json' },
        timeout: timeoutMs
      }, (remoteRes) => {
        let body = '';
        remoteRes.on('data', chunk => { body += chunk; });
        remoteRes.on('end', () => {
          if (remoteRes.statusCode >= 200 && remoteRes.statusCode < 300) {
            try { return resolve(JSON.parse(body)); } catch (e) { return reject(e); }
          }
          reject(new Error(`HTTP ${remoteRes.statusCode}`));
        });
      });
      req.on('error', reject);
      req.on('timeout', () => { req.destroy(); reject(new Error('Timeout')); });
      req.end();
    } catch (e) {
      reject(e);
    }
  });
}

// Remote Host Query Endpoint (Contrato unificado con Dashboard + SSRF DNS Guard)
app.get('/api/system/remote', requireAdminAuth, async (req, res) => {
  const remoteUrl = String(req.query.url || appSettings.remoteHostUrl || '').trim();
  if (!remoteUrl) {
    return res.status(400).json({ success: false, error: 'URL del host remoto no configurada' });
  }

  let cleanUrl = remoteUrl.replace(/\/+$/, '');
  if (!cleanUrl.startsWith('http://') && !cleanUrl.startsWith('https://')) {
    cleanUrl = 'http://' + cleanUrl;
  }

  const allowedHosts = parseAllowedHosts(process.env.REMOTE_ALLOWED_HOSTS || '');
  if (DEFAULT_REMOTE_URL) {
    try {
      const defHost = new URL(DEFAULT_REMOTE_URL).hostname.toLowerCase();
      if (defHost && !allowedHosts.includes(defHost)) allowedHosts.push(defHost);
    } catch (_) {}
  }

  const ssrfCheck = await validateRemoteUrl(cleanUrl, { allowedHosts });
  if (!ssrfCheck.valid) {
    return res.status(403).json({ success: false, error: ssrfCheck.reason });
  }

  const urlObj = new URL(cleanUrl);
  const candidates = (urlObj.pathname && urlObj.pathname !== '/')
    ? [cleanUrl]
    : [
        `${cleanUrl}/api/status/metrics`,
        `${cleanUrl}/api/metrics`,
        `${cleanUrl}/metrics`,
        `${cleanUrl}/api/status`
      ];

  let parsed = null;
  for (const candidate of candidates) {
    try {
      const data = await requestRemoteJson(candidate, 6000);
      if (data && typeof data === 'object') {
        parsed = data;
        break;
      }
    } catch (_) {}
  }

  if (!parsed) {
    return res.status(502).json({ success: false, error: 'No se pudo conectar con el nodo remoto configurado.' });
  }

  try {
    const hostData = parsed.host || parsed.system || parsed;
    const containers = Array.isArray(parsed.containers) ? parsed.containers : [];

    res.json({
      success: true,
      is_remote: true,
      remote_url: cleanUrl,
      timestamp: parsed.timestamp || new Date().toLocaleTimeString('es-ES'),
      host: {
        hostname: hostData.hostname || urlObj.hostname,
        ip: hostData.ip || urlObj.hostname,
        cpu_percent: hostData.cpu_percent || 0,
        cpu_count: hostData.cpu_count || 1,
        ram_total_mb: hostData.ram_total_mb || 0,
        ram_used_mb: hostData.ram_used_mb || 0,
        ram_free_mb: hostData.ram_free_mb || 0,
        ram_percent: hostData.ram_percent || 0,
        disk: {
          total_gb: hostData.disk_total_gb ?? hostData.disk?.total_gb ?? 0,
          used_gb: hostData.disk_used_gb ?? hostData.disk?.used_gb ?? 0,
          free_gb: hostData.disk_free_gb ?? hostData.disk?.free_gb ?? 0,
          percent: hostData.disk_percent ?? hostData.disk?.percent ?? 0
        },
        network: {
          rx_kbps: hostData.net_rx_kbps ?? hostData.network?.rx_kbps ?? 0,
          tx_kbps: hostData.net_tx_kbps ?? hostData.network?.tx_kbps ?? 0,
          total_rx_mb: hostData.net_total_rx_mb ?? hostData.net_rx_mb ?? hostData.network?.total_rx_mb ?? 0,
          total_tx_mb: hostData.net_total_tx_mb ?? hostData.net_tx_mb ?? hostData.network?.total_tx_mb ?? 0
        },
        uptime_seconds: hostData.uptime_seconds || 0,
        uptime_formatted: hostData.uptime_formatted || (hostData.uptime_seconds ? `${Math.floor(hostData.uptime_seconds / 86400)}d ${Math.floor((hostData.uptime_seconds % 86400) / 3600)}h ${Math.floor((hostData.uptime_seconds % 3600) / 60)}m` : '--')
      },
      containers: containers.map(c => ({
        id: c.id,
        name: c.name,
        image: c.image,
        state: c.state || 'running',
        status: c.status || 'Up',
        ports: c.ports || '-',
        cpu_percent: c.cpu_percent || 0,
        memory_used_mb: c.memory_used_mb || 0,
        memory_percent: c.memory_percent || 0,
        net_rx_mb: c.net_rx_mb || 0,
        net_tx_mb: c.net_tx_mb || 0
      }))
    });
  } catch (err) {
    sendSafeError(res, 500, 'Error procesando métricas remotas.', err, 'system/remote');
  }
});

// Remote Host Configuration Endpoint (Validación SSRF obligatoria)
app.post('/api/system/remote-host', requireAdminAuth, async (req, res) => {
  const remoteHostUrl = req.body && typeof req.body.remoteHostUrl === 'string' ? req.body.remoteHostUrl.trim() : '';
  if (!remoteHostUrl) {
    return res.status(400).json({ success: false, error: 'URL requerida' });
  }
  const allowedHosts = parseAllowedHosts(process.env.REMOTE_ALLOWED_HOSTS || '');
  if (DEFAULT_REMOTE_URL) {
    try {
      const defHost = new URL(DEFAULT_REMOTE_URL).hostname.toLowerCase();
      if (defHost && !allowedHosts.includes(defHost)) allowedHosts.push(defHost);
    } catch (_) {}
  }
  const ssrf = await validateRemoteUrl(remoteHostUrl, { allowedHosts });
  if (!ssrf.valid) {
    return res.status(403).json({ success: false, error: ssrf.reason });
  }
  try {
    appSettings.remoteHostUrl = remoteHostUrl;
    await saveAppSettings();
    res.json({ success: true, remoteHostUrl: appSettings.remoteHostUrl });
  } catch (err) {
    sendSafeError(res, 500, 'No se pudo guardar la URL del nodo remoto.', err, 'system/remote-host');
  }
});

// Container Management Endpoints (vía Docker Socket Proxy, sin mocks ni err.message)
app.get(['/api/containers/:id/logs', '/api/docker/containers/:id/logs'], requireAdminAuth, async (req, res) => {
  const cId = req.params.id;
  if (!isValidContainerId(cId)) {
    return res.status(400).json({ success: false, error: 'Identificador de contenedor inválido' });
  }
  const tail = Math.min(Math.max(parseInt(req.query.tail, 10) || 100, 1), 2000);
  try {
    const rawLogs = await dockerRequest(
      `/containers/${encodeURIComponent(cId)}/logs?stdout=true&stderr=true&tail=${tail}`,
      'GET',
      null,
      6000
    );
    const data = typeof rawLogs === 'string' ? rawLogs : JSON.stringify(rawLogs);
    const cleanLines = data.split('\n').map(l => l.replace(/[\x00-\x1F\x7F-\x9F]/g, '')).filter(Boolean);
    res.json({ success: true, logs: cleanLines.join('\n') || 'Sin logs disponibles' });
  } catch (err) {
    const status = err instanceof DockerUnavailableError ? err.statusCode : 503;
    sendSafeError(res, status, 'No se pudieron obtener logs del contenedor vía Docker Proxy.', err, 'containers/logs');
  }
});

app.post(['/api/containers/:id/restart', '/api/docker/containers/:id/restart'], requireAdminAuth, async (req, res) => {
  const cId = req.params.id;
  if (!isValidContainerId(cId)) {
    return res.status(400).json({ success: false, error: 'Identificador de contenedor inválido' });
  }
  try {
    await dockerRequest(`/containers/${encodeURIComponent(cId)}/restart`, 'POST', null, 15000);
    omniDockerStatsCache = null;
    res.json({ success: true, message: `Contenedor ${cId} reiniciado correctamente.` });
  } catch (err) {
    const status = err instanceof DockerUnavailableError ? err.statusCode : 503;
    const msg = status === 403
      ? 'Reinicio bloqueado por Docker Socket Proxy (DOCKER_PROXY_ALLOW_POST=0).'
      : 'No se pudo reiniciar el contenedor vía Docker Proxy.';
    sendSafeError(res, status, msg, err, 'containers/restart');
  }
});

// Helper to parse Suricata Fast Log (supports all variants: with/without date, [**], priority, classification)
function tryParseSuricataFastLog(line, id) {
  if (!line || (!line.includes('[Priority:') && !line.includes('[Classification:') && !line.match(/\[\d+:\d+:\d+\]/))) {
    return null;
  }
  
  const sidMatch = line.match(/\[(\d+:\d+:\d+)\]/);
  const prioMatch = line.match(/\[Priority:\s*(\d+)\]/i);
  const classMatch = line.match(/\[Classification:\s*([^\]]+)\]/i);
  const protoMatch = line.match(/\{([A-Za-z0-9]+)\}/);
  const ipMatch = line.match(/(\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?)\s*->\s*(\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?)/);
  
  let signature = 'Amenaza detectada';
  if (sidMatch) {
    const afterSid = line.substring(line.indexOf(sidMatch[0]) + sidMatch[0].length);
    const endIdx = afterSid.search(/\[\*\*\]|\[Classification:/);
    if (endIdx !== -1) {
      signature = afterSid.substring(0, endIdx).trim();
    } else {
      signature = afterSid.trim();
    }
    signature = signature.replace(/^\[IDS ALERT\]\s*/i, '').replace(/\[\*\*\]/g, '').trim();
  }
  
  const priority = prioMatch ? parseInt(prioMatch[1], 10) : 2;
  const classification = classMatch ? classMatch[1].trim() : 'General Attack';
  const proto = protoMatch ? protoMatch[1].toUpperCase() : 'IP';
  const src = ipMatch ? ipMatch[1] : '0.0.0.0';
  const dst = ipMatch ? ipMatch[2] : '0.0.0.0';
  
  const severity = priority === 1 ? 'critical' : (priority === 2 ? 'warning' : 'info');
  
  let timestamp = new Date().toISOString();
  const dateMatch = line.match(/^(\d{2}\/\d{2}\/\d{4}-\d{2}:\d{2}:\d{2}(?:\.\d+)?)/);
  if (dateMatch) {
    timestamp = dateMatch[1];
  } else {
    const isoMatch = line.match(/^(\d{4}-\d{2}-\d{2}T\S+)/);
    if (isoMatch) timestamp = isoMatch[1];
  }
  
  return {
    id: id || `log-${Date.now()}-${Math.random().toString(36).substr(2, 5)}`,
    raw: line,
    timestamp,
    host: 'Suricata-Probe',
    vendor: 'Suricata IDS',
    topics: `ids,${classification.toLowerCase().replace(/[\s\W]+/g, '_')}`,
    severity: severity,
    message: `[IDS ALERT] ☣️ ${signature} | proto ${proto}, ${src}->${dst}, cat:[${classification}]`
  };
}

// Async function to read last N lines from files safely (combines router.log and suricata fast.log)
async function getLastLogLinesAsync(maxLines = 10000) {
  const resultLines = [];

  // 1. Read Suricata fast.log if exists (async)
  try {
    const sData = await fsp.readFile(SURICATA_LOG_FILE, 'utf8');
    const sLines = sData.split(/\r?\n/).filter(l => l.trim().length > 0);
    resultLines.push(...sLines.slice(-1000));
  } catch (e) {
    if (e.code !== 'ENOENT') {
      console.error('Error reading suricata log:', e.message);
    }
  }

  // 2. Read router.log (async)
  let fh = null;
  try {
    const stats = await fsp.stat(LOG_FILE);
    if (clearOffset < stats.size) {
      const sizeToRead = stats.size - clearOffset;
      const actualReadSize = Math.min(sizeToRead, 10 * 1024 * 1024);
      const readOffset = stats.size - actualReadSize;

      const buffer = Buffer.alloc(actualReadSize);
      fh = await fsp.open(LOG_FILE, 'r');
      await fh.read(buffer, 0, actualReadSize, readOffset);
      await fh.close();
      fh = null;

      const data = buffer.toString('utf8').replace(/\0/g, '');
      const lines = data.split(/\r?\n/).filter(line => line.trim().length > 0);
      resultLines.push(...lines.slice(-maxLines));
    }
  } catch (err) {
    if (err.code !== 'ENOENT') {
      console.error('Error reading log file:', err.message);
    }
  } finally {
    if (fh) {
      try { await fh.close(); } catch (_) {}
    }
  }

  return resultLines.slice(-maxLines);
}

// Parse raw Syslog line into structured JSON
function parseSyslogLine(rawLine, id) {
  const cleanedLine = String(rawLine || '').replace(/\0/g, '').trim();
  if (cleanedLine.length === 0) return null;

  // 1. Suricata Fast Log direct detection (evaluated BEFORE syslog regex)
  const suriFastObj = tryParseSuricataFastLog(cleanedLine, id);
  if (suriFastObj) {
    return suriFastObj;
  }

  // 2. Suricata EVE JSON direct detection
  if (cleanedLine.startsWith('{') && cleanedLine.endsWith('}') && (cleanedLine.includes('"event_type"') || cleanedLine.includes('"alert"'))) {
    try {
      const eve = JSON.parse(cleanedLine);
      const ts = eve.timestamp || new Date().toISOString();
      const hostName = eve.host || 'Suricata-Probe';
      const proto = eve.proto || 'IP';
      const srcStr = eve.src_ip ? `${eve.src_ip}${eve.src_port ? ':' + eve.src_port : ''}` : '';
      const dstStr = eve.dest_ip ? `${eve.dest_ip}${eve.dest_port ? ':' + eve.dest_port : ''}` : '';
      
      let sig = 'Amenaza detectada';
      let cat = 'Ciberataque';
      let prio = 2;
      let action = 'alerta';
      
      if (eve.alert) {
        sig = eve.alert.signature || sig;
        cat = eve.alert.category || cat;
        prio = eve.alert.severity || 2;
        action = eve.alert.action || action;
      }
      
      const sev = prio === 1 ? 'critical' : (prio === 2 ? 'warning' : 'info');
      const msg = `[IDS ALERT] ☣️ ${sig} | proto ${proto}, ${srcStr}->${dstStr}, cat:[${cat}], action:${action}`;
      
      return {
        id: id || `log-${Date.now()}-${Math.random().toString(36).substr(2, 5)}`,
        raw: cleanedLine,
        timestamp: ts,
        host: hostName,
        vendor: 'Suricata IDS',
        topics: `ids,${cat.toLowerCase().replace(/[\s\W]+/g, '_')}`,
        severity: sev,
        message: msg
      };
    } catch (e) {
      // Fallback a parser regex
    }
  }

  // Generic Syslog Regex (allows brackets for pfSense filterlog[123])
  const syslogRegex = /^(\S+)\s+(\S+)\s+(?:([a-zA-Z0-9_,\-\[\]]+):\s+)?(.*)$/;
  const match = cleanedLine.match(syslogRegex);

  let timestamp = new Date().toISOString();
  let host = 'MikroTik';
  let topics = 'info';
  let message = cleanedLine;
  let vendor = 'MikroTik';
  let severity = 'info';

  if (match) {
    timestamp = match[1];
    host = match[2];
    topics = match[3] || 'info';
    message = match[4] || cleanedLine;
  }

  // Detect Vendor
  const isSuricataHost = host.toLowerCase().includes('suricata') || cleanedLine.toLowerCase().includes('suricata');
  const isSuricataTopic = topics.startsWith('suricata') || topics.startsWith('ids');
  const isPfSenseHost = host.toLowerCase().includes('pfsense') || cleanedLine.toLowerCase().includes('pfsense');
  const isPfSenseTopic = topics.startsWith('filterlog') || topics.startsWith('snort') || topics.startsWith('nginx');
  
  if (isSuricataHost || isSuricataTopic) {
    vendor = 'Suricata IDS';
    if (!isSuricataHost) {
      host = `Suricata (${host})`;
    } else {
      host = 'Suricata';
    }
    severity = 'warning';
  } else if (isPfSenseHost || isPfSenseTopic) {
    vendor = 'pfSense';
    if (!isPfSenseHost) {
      host = `pfSense (${host})`;
    } else {
      host = 'pfSense';
    }
  }

  // Extract topic prefix if present in message (e.g. "firewall,info input: ...")
  if (topics === 'info' && message) {
    const topicPrefixMatch = message.match(/^([a-zA-Z0-9_,\-\[\]]+)[:\s]+(.*)$/);
    if (topicPrefixMatch) {
      const possibleTopics = topicPrefixMatch[1];
      if (possibleTopics.includes(',') || ['firewall','dhcp','account','system','interface','ipsec','l2tp','wireguard','manager','raw'].some(t => possibleTopics.toLowerCase().includes(t))) {
        topics = possibleTopics;
        message = topicPrefixMatch[2];
      }
    }
  }

  // --- pfSense filterlog Parser ---
  if (vendor === 'pfSense' && topics.startsWith('filterlog')) {
    const csvArgs = message.split(',');
    if (csvArgs.length >= 19) {
      const interfaceStr = csvArgs[4];
      const action = csvArgs[6];  // block, pass
      const protocol = csvArgs[16]; // tcp, udp, icmp
      const ipv = csvArgs[8];
      
      let srcIp = '', dstIp = '', srcPort = '', dstPort = '';
      
      if (ipv === '4' || ipv === '6') {
        srcIp = csvArgs[18];
        dstIp = csvArgs[19];
        if (protocol === 'tcp' || protocol === 'udp') {
          srcPort = csvArgs[20];
          dstPort = csvArgs[21];
        }
      }
      
      // Convert to MikroTik-like firewall message
      message = `in:${interfaceStr} out:(unknown), proto ${protocol}, ${srcIp}${srcPort ? ':'+srcPort : ''}->${dstIp}${dstPort ? ':'+dstPort : ''}, action:${action}`;
      severity = action === 'block' ? 'firewall' : 'info';
      topics = 'firewall';
    }
  } else if (vendor !== 'Suricata IDS') {
    // --- MikroTik fallback parser ---
    const fullText = `${topics} ${message} ${cleanedLine}`.toLowerCase();
    if (fullText.includes('firewall')) {
      severity = 'firewall';
    } else if (fullText.includes('dhcp')) {
      severity = 'dhcp';
    } else if (fullText.includes('vpn') || fullText.includes('l2tp') || fullText.includes('wireguard') || fullText.includes('ipsec') || fullText.includes('ovpn') || fullText.includes('sstp')) {
      severity = 'vpn';
    } else if (fullText.includes('error') || fullText.includes('failed') || fullText.includes('denied') || fullText.includes('timeout')) {
      severity = 'error';
    } else if (fullText.includes('warning')) {
      severity = 'warning';
    } else if (fullText.includes('critical')) {
      severity = 'critical';
    }
  }

  // --- MikroTik Fase 5 Telemetry Parser ---
  let telemetry = null;
  if (vendor !== 'Suricata IDS') {
    const rawMsg = message || cleanedLine;
    const upperMsg = rawMsg.toUpperCase();

    if (upperMsg.includes('IIOT-BLOCK')) {
      telemetry = {
        type: 'iiot_block',
        label: 'IIOT-BLOCK',
        vlan: 'vlan11-IIoT',
        priority: 'high'
      };
      severity = 'firewall';
      topics = 'firewall,iiot-block';
    } else if (upperMsg.includes('MGMT-DENIED')) {
      telemetry = {
        type: 'mgmt_denied',
        label: 'MGMT-DENIED',
        vlan: 'vlan11-IIoT',
        priority: 'critical'
      };
      severity = 'firewall';
      topics = 'firewall,mgmt-denied';
    } else if (upperMsg.includes('NETWATCH-WAN')) {
      const statusMatch = rawMsg.match(/status\s*=\s*(up|down)/i) || rawMsg.match(/\b(up|down)\b/i);
      const hostMatch = rawMsg.match(/(?:host|target)\s*=\s*([a-zA-Z0-9.\-:]+)/i);
      const status = statusMatch ? statusMatch[1].toLowerCase() : 'unknown';
      telemetry = {
        type: 'netwatch_wan',
        label: 'NETWATCH-WAN',
        status,
        target: hostMatch ? hostMatch[1] : '1.1.1.1'
      };
      severity = status === 'down' ? 'error' : 'info';
      topics = 'netwatch,wan';
    } else if (upperMsg.includes('MK-HEALTH')) {
      const cpuMatch = rawMsg.match(/(?:cpu|cpu_load|cpu-load)\s*[=:]\s*([0-9]+%?)/i);
      const memMatch = rawMsg.match(/(?:mem_free|free_mem|free-memory|ram_free|ram|mem)\s*[=:]\s*([0-9.,]+\s*[a-zA-Z%]*)/i);
      const diskMatch = rawMsg.match(/(?:hdd_free|free_hdd|free-hdd|disk_free|disk|hdd)\s*[=:]\s*([0-9.,]+\s*[a-zA-Z%]*)/i);
      const uptimeMatch = rawMsg.match(/uptime\s*[=:]\s*([0-9a-zA-Z:.\-_]+)/i);
      const blMatch = rawMsg.match(/(?:bl_total|blacklist|blacklists|bl_count|blocked_ips|list_count|bl)\s*[=:]\s*([0-9]+)/i);
      const cpuVal = cpuMatch ? parseInt(cpuMatch[1], 10) : null;

      telemetry = {
        type: 'mk_health',
        label: 'MK-HEALTH',
        cpu: cpuMatch ? (cpuMatch[1].endsWith('%') ? cpuMatch[1] : `${cpuMatch[1]}%`) : '--',
        cpuNum: Number.isFinite(cpuVal) ? cpuVal : null,
        freeMem: memMatch ? memMatch[1].trim() : '--',
        freeDisk: diskMatch ? diskMatch[1].trim() : '--',
        uptime: uptimeMatch ? uptimeMatch[1].trim() : '--',
        blacklistCount: blMatch ? parseInt(blMatch[1], 10) : null
      };
      severity = (Number.isFinite(cpuVal) && cpuVal >= 85) ? 'warning' : 'info';
      topics = 'system,mk-health';
    } else if (upperMsg.includes('WAN-IP-CHANGE')) {
      const oldMatch = rawMsg.match(/(?:old|prev|from|old_ip)\s*[=:]\s*(\d{1,3}(?:\.\d{1,3}){3})/i);
      const newMatch = rawMsg.match(/(?:new|curr|to|ip|new_ip)\s*[=:]\s*(\d{1,3}(?:\.\d{1,3}){3})/i);
      const arrowMatch = rawMsg.match(/(\d{1,3}(?:\.\d{1,3}){3})\s*(?:->|=>|to)\s*(\d{1,3}(?:\.\d{1,3}){3})/i);
      const allIps = rawMsg.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) || [];
      const ifaceMatch = rawMsg.match(/(?:iface|interface)\s*[=:]\s*([a-zA-Z0-9._\-]+)/i);

      const oldIp = oldMatch ? oldMatch[1] : (arrowMatch ? arrowMatch[1] : (allIps.length >= 2 ? allIps[0] : null));
      const newIp = newMatch ? newMatch[1] : (arrowMatch ? arrowMatch[2] : (allIps.length >= 2 ? allIps[1] : (allIps[0] || null)));

      telemetry = {
        type: 'wan_ip_change',
        label: 'WAN-IP-CHANGE',
        oldIp: oldIp || '--',
        newIp: newIp || '--',
        iface: ifaceMatch ? ifaceMatch[1] : 'pppoe-out-DIGI'
      };
      severity = 'warning';
      topics = 'wan,ip-change';
    }
  }

  return {
    id: id || `log-${Date.now()}-${Math.random().toString(36).substr(2, 5)}`,
    raw: cleanedLine,
    timestamp,
    host,
    vendor,
    topics,
    severity,
    message,
    ...(telemetry ? { telemetry } : {})
  };
}

// REST Endpoint: Recent logs (async I/O)
app.get('/api/logs', async (req, meRes) => {
  try {
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 1000, 1), 10000);
    const rawLines = await getLastLogLinesAsync(limit);
    const parsed = rawLines.map((line, idx) => parseSyslogLine(line, idx + 1)).filter(Boolean);
    meRes.json({ success: true, count: parsed.length, logs: parsed });
  } catch (err) {
    sendSafeError(meRes, 500, 'Error leyendo registros recientes.', err, 'api/logs');
  }
});

// REST Endpoint: Stats summary (async I/O)
app.get('/api/stats', async (req, meRes) => {
  try {
    const rawLines = await getLastLogLinesAsync(1000);
    const parsed = rawLines.map((line, idx) => parseSyslogLine(line, idx + 1)).filter(Boolean);

    const stats = {
      total: parsed.length,
      firewall: parsed.filter(l => l.severity === 'firewall').length,
      dhcp: parsed.filter(l => l.severity === 'dhcp').length,
      warning: parsed.filter(l => l.severity === 'warning').length,
      error: parsed.filter(l => l.severity === 'error' || l.severity === 'critical').length,
      hosts: [...new Set(parsed.map(l => l.host))]
    };

    meRes.json({ success: true, stats });
  } catch (err) {
    sendSafeError(meRes, 500, 'Error calculando estadísticas.', err, 'api/stats');
  }
});

// REST Endpoint: Historical Search (MongoDB)
app.get('/api/history', async (req, res) => {
  if (!logsCollection) {
    return res.status(503).json({ success: false, error: 'MongoDB no conectado' });
  }
  try {
    const { from, to, q } = req.query;
    let filter = {};

    if (from || to) {
      filter.createdAt = {};
      if (from) filter.createdAt.$gte = new Date(from);
      if (to) filter.createdAt.$lte = new Date(to);
    }

    if (q) {
      const safeQ = String(q).replace(/[.*+?^${}()|[\]\\]/g, '\\$&').trim().slice(0, 100);
      if (safeQ) {
        filter.$or = [
          { raw: { $regex: safeQ, $options: 'i' } },
          { host: { $regex: safeQ, $options: 'i' } },
          { severity: { $regex: safeQ, $options: 'i' } }
        ];
      }
    }

    const results = await logsCollection.find(filter).sort({ createdAt: -1 }).limit(1000).toArray();
    res.json({ success: true, count: results.length, logs: results });
  } catch (err) {
    sendSafeError(res, 500, 'Error consultando el histórico en MongoDB.', err, 'api/history');
  }
});

// REST Endpoint: Clear active log file (async)
app.post('/api/logs/clear', requireAdminAuth, async (req, meRes) => {
  try {
    try {
      await fsp.truncate(LOG_FILE, 0);
    } catch (e) {
      if (e.code !== 'ENOENT') throw e;
    }
    filePosition = 0;
    clearOffset = 0;

    const clearMsg = JSON.stringify({ type: 'sys_clear_panel' });
    wss.clients.forEach(client => {
      if (client.readyState === WebSocket.OPEN) {
        client.send(clearMsg);
      }
    });

    meRes.json({ success: true, message: 'Logs cleared successfully' });
  } catch (err) {
    sendSafeError(meRes, 500, 'No se pudo vaciar el archivo de logs.', err, 'api/logs/clear');
  }
});

// Broadcast log item to all WebSocket clients
function broadcastLog(logObj) {
  const payload = JSON.stringify(logObj);
  wss.clients.forEach(client => {
    if (client.readyState === WebSocket.OPEN) {
      client.send(payload);
    }
  });
}

// Deduplicador de ventana corta (1.5s) para evitar eventos duplicados por reglas solapadas en MikroTik
const recentLogFingerprints = new Map();
const DEDUP_WINDOW_MS = 1500;

function isDuplicateSyslogEvent(parsed) {
  if (!parsed || !parsed.message) return false;
  const now = Date.now();
  const key = `${parsed.host}|${parsed.message}`;
  const lastSeen = recentLogFingerprints.get(key);
  if (lastSeen && (now - lastSeen) < DEDUP_WINDOW_MS) {
    return true;
  }
  recentLogFingerprints.set(key, now);
  if (recentLogFingerprints.size > 500) {
    for (const [k, ts] of recentLogFingerprints.entries()) {
      if (now - ts >= DEDUP_WINDOW_MS) recentLogFingerprints.delete(k);
    }
  }
  return false;
}

// Async file tailing logic for router.log
let filePosition = 0;
let isTailingRouter = false;
fsp.stat(LOG_FILE).then(st => { filePosition = st.size; }).catch(() => {});

setInterval(async () => {
  if (isTailingRouter) return;
  isTailingRouter = true;
  let fh = null;
  try {
    const stats = await fsp.stat(LOG_FILE);

    if (stats.size < filePosition) {
      filePosition = 0;
      clearOffset = 0;
    }

    if (stats.size > filePosition) {
      let bufferSize = Math.min(stats.size - filePosition, 65536);
      const buffer = Buffer.alloc(bufferSize);
      fh = await fsp.open(LOG_FILE, 'r');
      const { bytesRead } = await fh.read(buffer, 0, bufferSize, filePosition);
      await fh.close();
      fh = null;

      if (bytesRead > 0) {
        filePosition += bytesRead;
        const cleanChunk = buffer.toString('utf8', 0, bytesRead).replace(/\0/g, '');
        if (cleanChunk.length > 0) {
          const lines = cleanChunk.split(/\r?\n/);
          for (const line of lines) {
            const trimmed = line.trim();
            if (trimmed.length > 0) {
              const parsed = parseSyslogLine(trimmed);
              if (parsed && !isDuplicateSyslogEvent(parsed)) {
                broadcastLog(parsed);
                if (logsCollection) {
                  parsed.createdAt = parseSuricataTimestamp(parsed.timestamp);
                  const { id, ...mongoDoc } = parsed;
                  logsCollection.insertOne(mongoDoc).catch(err => console.error('DB Insert Error:', err.message));
                }
              }
            }
          }
        }
      }
    }
  } catch (err) {
    if (err.code !== 'ENOENT') {
      console.error('File tailing check error:', err.message);
    }
  } finally {
    if (fh) { try { await fh.close(); } catch (_) {} }
    isTailingRouter = false;
  }
}, 500);

// Async Suricata IDS fast.log tailing logic (con parseo válido de fecha para índice TTL)
let suriFilePosition = 0;
let isTailingSuricata = false;
fsp.stat(SURICATA_LOG_FILE).then(st => { suriFilePosition = Math.max(0, st.size - 65536); }).catch(() => {});

setInterval(async () => {
  if (isTailingSuricata) return;
  isTailingSuricata = true;
  let fh = null;
  try {
    const stats = await fsp.stat(SURICATA_LOG_FILE);

    if (stats.size < suriFilePosition) {
      suriFilePosition = 0;
    }

    if (stats.size > suriFilePosition) {
      const bufferSize = Math.min(stats.size - suriFilePosition, 65536);
      const buffer = Buffer.alloc(bufferSize);
      fh = await fsp.open(SURICATA_LOG_FILE, 'r');
      const { bytesRead } = await fh.read(buffer, 0, bufferSize, suriFilePosition);
      await fh.close();
      fh = null;

      if (bytesRead > 0) {
        suriFilePosition += bytesRead;
        const chunk = buffer.toString('utf8', 0, bytesRead).replace(/\0/g, '');
        const lines = chunk.split(/\r?\n/);
        for (const line of lines) {
          const trimmed = line.trim();
          if (trimmed.length > 0) {
            const parsed = parseSyslogLine(trimmed);
            if (parsed) {
              broadcastLog(parsed);
              if (logsCollection) {
                parsed.createdAt = parseSuricataTimestamp(parsed.timestamp);
                const { id, ...mongoDoc } = parsed;
                logsCollection.insertOne(mongoDoc).catch(err => console.error('DB Insert Error (Suricata):', err.message));
              }
            }
          }
        }
      }
    }
  } catch (err) {
    // Silent catch for missing / rotating suricata log
  } finally {
    if (fh) { try { await fh.close(); } catch (_) {} }
    isTailingSuricata = false;
  }
}, 500);

// Daily Log Rotation Logic based on Settings (async I/O)
let lastRotatedDate = null;
let isRotatingLogs = false;

setInterval(async () => {
  if (isRotatingLogs || !appSettings.enableRotation || !appSettings.rotationTime) return;

  const now = new Date();
  const [rotHour, rotMin] = appSettings.rotationTime.split(':').map(Number);
  const currentDateStr = now.toISOString().split('T')[0];
  const currentMinutes = now.getHours() * 60 + now.getMinutes();
  const targetMinutes = rotHour * 60 + rotMin;

  if (currentMinutes >= targetMinutes && lastRotatedDate !== currentDateStr) {
    isRotatingLogs = true;
    try {
      await fsp.access(LOG_FILE);
      const archivePath = path.join(path.dirname(LOG_FILE), `router-${currentDateStr}.log`);
      await fsp.copyFile(LOG_FILE, archivePath);
      await fsp.truncate(LOG_FILE, 0);
      filePosition = 0;
      clearOffset = 0;
      lastRotatedDate = currentDateStr;

      const clearMsg = JSON.stringify({ type: 'sys_clear_panel' });
      wss.clients.forEach(client => {
        if (client.readyState === WebSocket.OPEN) {
          client.send(clearMsg);
        }
      });

      console.log(`[Rotation] Logs archived to ${archivePath} and panel reset.`);
    } catch (err) {
      if (err.code !== 'ENOENT') {
        console.error('[Rotation] Failed to rotate logs:', err.message);
      }
    } finally {
      isRotatingLogs = false;
    }
  }
}, 5000);

server.listen(PORT, () => {
  console.log(`=======================================================`);
  console.log(`🚀 MikroVision Syslog Visualizer Running on Port ${PORT}`);
  console.log(`📁 Log target: ${LOG_FILE}`);
  console.log(`=======================================================`);
});
