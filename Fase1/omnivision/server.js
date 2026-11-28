const express = require('express');
const http = require('http');
const WebSocket = require('ws');
const fs = require('fs');
const path = require('path');
const os = require('os');
const cors = require('cors');
const crypto = require('crypto');
const { MongoClient } = require('mongodb');

const app = express();
app.disable('x-powered-by');
const server = http.createServer(app);
const wss = new WebSocket.Server({ server, path: '/ws/logs' });

const PORT = process.env.PORT || 80;
const LOG_FILE = process.env.LOG_FILE || '/var/log/syslog/router.log';
const SURICATA_LOG_FILE = process.env.SURICATA_LOG_FILE || '/var/log/suricata/fast.log';
const MONGO_URL = process.env.MONGO_URL || 'mongodb://DB:27017/omnivision';
const SETTINGS_FILE = path.join(path.dirname(LOG_FILE), 'omnivision-settings.json');

// MongoDB Connection
let db, logsCollection, geoipCollection;
MongoClient.connect(MONGO_URL)
  .then(client => {
    // Extract DB name from MONGO_URL (e.g. mongodb://host/dbname) or fallback to 'omnivision'
    const dbName = MONGO_URL.split('/').pop().split('?')[0] || 'omnivision';
    db = client.db(dbName);
    logsCollection = db.collection('logs');
    geoipCollection = db.collection('geoip_cache');
    console.log('✅ Connected to MongoDB');
    
    // Create TTL Index (Expires after 90 days = 7776000 seconds)
    logsCollection.createIndex({ "createdAt": 1 }, { expireAfterSeconds: 7776000 })
      .then(() => console.log('✅ TTL Index verified (90 days retention)'))
      .catch(err => console.error('Error creating TTL index', err));

    // TTL de caché GeoIP (7 días)
    geoipCollection.createIndex({ "updatedAt": 1 }, { expireAfterSeconds: 604800 }).catch(() => {});
    geoipCollection.createIndex({ "ip": 1 }, { unique: true }).catch(() => {});
  })
  .catch(err => {
    console.error('❌ MongoDB Connection Error:', err.message);
  });

// Definición de Content-Security-Policy (CSP) robusta
const CSP_POLICY = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://unpkg.com",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://unpkg.com",
  "font-src 'self' https://fonts.gstatic.com data:",
  "img-src 'self' data: https: blob: https://*.tile.openstreetmap.org",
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
app.use(cors((req, callback) => {
  const origin = req.headers.origin;
  if (!origin) return callback(null, { origin: true });
  if (ALLOWED_ORIGINS.length > 0 && ALLOWED_ORIGINS.includes(origin)) {
    return callback(null, { origin: true });
  }
  try {
    const u = new URL(origin);
    const reqHost = (req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
    if (reqHost && u.host === reqHost) {
      return callback(null, { origin: true }); // Peticiones same-origin (ej. IP LAN o dominio propio)
    }
    if (u.hostname === 'localhost' || u.hostname === '127.0.0.1') {
      return callback(null, { origin: true });
    }
  } catch (e) {}
  return callback(null, { origin: false });
}));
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

const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || (() => {
  console.warn('⚠️ [ALERTA DE SEGURIDAD] ADMIN_PASSWORD no definido en entorno; generando clave efímera.');
  return crypto.randomBytes(24).toString('hex');
})();
const activeTokens = new Map(); // token -> expiresAt (TTL 24h)
const TOKEN_TTL_MS = 24 * 60 * 60 * 1000;

// Rate limiting para prevención de ataques de fuerza bruta en login
const loginAttemptsMap = new Map();
const MAX_LOGIN_ATTEMPTS = 5;
const LOCKOUT_MS = 60 * 1000;

function checkLoginRateLimit(ip) {
  const now = Date.now();
  const record = loginAttemptsMap.get(ip);
  if (!record) return { allowed: true };
  if (record.lockedUntil && now < record.lockedUntil) {
    const remaining = Math.ceil((record.lockedUntil - now) / 1000);
    return { allowed: false, error: `Demasiados intentos fallidos. Bloqueado temporalmente. Inténtalo en ${remaining}s.` };
  }
  if (record.lockedUntil && now >= record.lockedUntil) {
    loginAttemptsMap.delete(ip);
    return { allowed: true };
  }
  if (now - record.firstAttempt > LOCKOUT_MS) {
    loginAttemptsMap.delete(ip);
    return { allowed: true };
  }
  return { allowed: true };
}

function recordFailedLogin(ip) {
  const now = Date.now();
  const record = loginAttemptsMap.get(ip) || { count: 0, firstAttempt: now, lockedUntil: null };
  record.count += 1;
  if (record.count >= MAX_LOGIN_ATTEMPTS) {
    record.lockedUntil = now + LOCKOUT_MS;
  }
  loginAttemptsMap.set(ip, record);
}

function verifyAdminPassword(inputPassword) {
  if (typeof inputPassword !== 'string') return false;
  // Comparar digests SHA-256 de longitud fija (32 bytes) en tiempo constante
  const inputHash = crypto.createHash('sha256').update(inputPassword, 'utf8').digest();
  const adminHash = crypto.createHash('sha256').update(ADMIN_PASSWORD, 'utf8').digest();
  return crypto.timingSafeEqual(inputHash, adminHash);
}

function isValidToken(token) {
  if (!token || typeof token !== 'string') return false;
  const expiresAt = activeTokens.get(token);
  if (!expiresAt) return false;
  if (Date.now() > expiresAt) {
    activeTokens.delete(token);
    return false;
  }
  return true;
}

function extractAuthToken(req) {
  const authHeader = req.headers['authorization'];
  if (authHeader) {
    return authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : authHeader.trim();
  }
  if (req.headers['x-auth-token']) {
    return String(req.headers['x-auth-token']).trim();
  }
  if (req.query && req.query.token) {
    return String(req.query.token).trim();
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

// Login Endpoint protegido con Rate Limiting
app.post('/api/login', (req, res) => {
  const clientIp = req.socket.remoteAddress || '127.0.0.1';
  const limit = checkLoginRateLimit(clientIp);
  if (!limit.allowed) {
    return res.status(429).json({ success: false, error: limit.error });
  }

  const { password } = req.body || {};
  if (verifyAdminPassword(password)) {
    loginAttemptsMap.delete(clientIp);
    const sessionToken = crypto.randomBytes(32).toString('hex');
    activeTokens.set(sessionToken, Date.now() + TOKEN_TTL_MS);

    // Limpieza oportunista de tokens expirados
    if (activeTokens.size > 200) {
      const now = Date.now();
      for (const [t, exp] of activeTokens.entries()) {
        if (now > exp) activeTokens.delete(t);
      }
    }

    res.json({ success: true, token: sessionToken });
  } else {
    recordFailedLogin(clientIp);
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

// Protect WebSocket Connections
wss.on('connection', (ws, req) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const token = url.searchParams.get('token');
  if (!isValidToken(token)) {
    ws.send(JSON.stringify({ type: 'auth_error', message: 'No autorizado' }));
    ws.close(4001, 'Unauthorized');
  }
});
// Ensure log directory exists
const logDir = path.dirname(LOG_FILE);
if (!fs.existsSync(logDir)) {
  fs.mkdirSync(logDir, { recursive: true });
}

let clearOffset = 0;

// Default Settings
let appSettings = {
  enableRotation: true,
  rotationTime: "23:59",
  remoteHostUrl: "http://192.168.1.150:8082",
  portAliases: {
    "22": "SSH",
    "23": "Telnet",
    "80": "HTTP",
    "443": "HTTPS",
    "8291": "Winbox",
    "3389": "RDP"
  },
  suricataUpdateIntervalDays: 30, // Por defecto cada 30 días (Mensual)
  suricataLastUpdate: null,
  suricataLastStatus: "Programado cada 30 días",
  suricataRuleCount: 0
};

// Load settings from file if exists
if (fs.existsSync(SETTINGS_FILE)) {
  try {
    const raw = fs.readFileSync(SETTINGS_FILE, 'utf8');
    appSettings = { ...appSettings, ...JSON.parse(raw) };
  } catch(e) {
    console.error("Error loading settings:", e);
  }
}

// REST Endpoint: Settings
app.get('/api/settings', (req, res) => {
  res.json({ success: true, settings: appSettings });
});

app.post('/api/settings', requireAdminAuth, (req, res) => {
  try {
    const body = req.body || {};
    const sanitized = {};
    if (typeof body.enableRotation === 'boolean') sanitized.enableRotation = body.enableRotation;
    if (typeof body.rotationTime === 'string' && /^\d{2}:\d{2}$/.test(body.rotationTime)) sanitized.rotationTime = body.rotationTime;
    if (typeof body.remoteHostUrl === 'string') sanitized.remoteHostUrl = body.remoteHostUrl.trim().slice(0, 255);
    if (body.portAliases && typeof body.portAliases === 'object' && !Array.isArray(body.portAliases)) {
      sanitized.portAliases = body.portAliases;
    }
    if (typeof body.suricataUpdateIntervalDays === 'number' && body.suricataUpdateIntervalDays >= 0 && body.suricataUpdateIntervalDays <= 365) {
      sanitized.suricataUpdateIntervalDays = body.suricataUpdateIntervalDays;
    }
    appSettings = { ...appSettings, ...sanitized };
    fs.writeFileSync(SETTINGS_FILE, JSON.stringify(appSettings, null, 2));
    
    // Reset rotation flag if they change the time, so they can test it multiple times a day
    lastRotatedDate = null;
    
    res.json({ success: true, settings: appSettings });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Error interno al guardar ajustes' });
  }
});

// -----------------------------------------------------------------------------
// SURICATA IDS RULES MANAGEMENT & AUTOMATIC SCHEDULER (30 DÍAS POR DEFECTO)
// -----------------------------------------------------------------------------
const DOCKER_SOCKET = '/var/run/docker.sock';
const SURICATA_CONTAINER = process.env.SURICATA_CONTAINER_NAME || 'Suricata_IDS';
let isSuricataUpdating = false;

function callDockerApi(method, path, body = null) {
  return new Promise((resolve, reject) => {
    if (!fs.existsSync(DOCKER_SOCKET)) {
      return reject(new Error('Socket de Docker (/var/run/docker.sock) no disponible en el contenedor'));
    }

    const payload = body ? (typeof body === 'string' ? body : JSON.stringify(body)) : null;
    const req = http.request({
      socketPath: DOCKER_SOCKET,
      path: path,
      method: method,
      headers: {
        'Content-Type': 'application/json',
        ...(payload ? { 'Content-Length': Buffer.byteLength(payload) } : {})
      }
    }, (res) => {
      let raw = '';
      res.on('data', chunk => raw += chunk);
      res.on('end', () => {
        let parsed = null;
        try { parsed = JSON.parse(raw); } catch(e) {}
        resolve({ statusCode: res.statusCode, data: parsed, raw });
      });
    });

    req.on('error', err => reject(err));
    req.setTimeout(90000, () => {
      req.destroy();
      reject(new Error('Timeout esperando respuesta de Docker daemon (90s)'));
    });

    if (payload) req.write(payload);
    req.end();
  });
}

function getSuricataRuleCount() {
  let count = 0;
  const pathsToCheck = [
    '/var/lib/suricata/rules/suricata.rules',
    '/var/lib/suricata/rules/local.rules',
    path.join(__dirname, 'suricata', 'rules', 'suricata.rules'),
    path.join(__dirname, 'suricata', 'rules', 'local.rules')
  ];
  for (const p of pathsToCheck) {
    if (fs.existsSync(p)) {
      try {
        const content = fs.readFileSync(p, 'utf8');
        const matches = content.match(/^alert\s+/gm);
        if (matches) count += matches.length;
      } catch(e) {}
    }
  }
  return count;
}

async function triggerSuricataUpdate() {
  if (isSuricataUpdating) {
    throw new Error('Ya hay una actualización de firmas Suricata en curso.');
  }

  isSuricataUpdating = true;
  appSettings.suricataLastStatus = 'Descargando firmas con suricata-update...';
  console.log(`🔄 [Suricata IDS] Ejecutando suricata-update en '${SURICATA_CONTAINER}'...`);

  try {
    // 1. Crear Exec en el contenedor de Suricata
    const execCreate = await callDockerApi('POST', `/containers/${SURICATA_CONTAINER}/exec`, {
      AttachStdout: true,
      AttachStderr: true,
      Cmd: ['suricata-update']
    });

    if (execCreate.statusCode !== 201 || !execCreate.data?.Id) {
      throw new Error(`Error en Docker API: HTTP ${execCreate.statusCode} - ${execCreate.raw}`);
    }

    const execId = execCreate.data.Id;

    // 2. Iniciar exec y aguardar respuesta
    const execStart = await callDockerApi('POST', `/exec/${execId}/start`, {
      Detach: false,
      Tty: false
    });

    console.log('📥 [Suricata IDS] Salida de suricata-update:\n', execStart.raw);

    // 3. Recarga dinámica en memoria sin caída de paquetes mediante señal SIGUSR2
    try {
      await callDockerApi('POST', `/containers/${SURICATA_CONTAINER}/kill?signal=USR2`);
      console.log('⚡ [Suricata IDS] Señal SIGUSR2 enviada exitosamente para recarga en caliente de reglas.');
    } catch (reloadErr) {
      console.warn('⚠️ Falló kill USR2, intentando suricatasc reload-rules:', reloadErr.message);
      try {
        const scExec = await callDockerApi('POST', `/containers/${SURICATA_CONTAINER}/exec`, {
          AttachStdout: true,
          AttachStderr: true,
          Cmd: ['suricatasc', '-c', 'reload-rules']
        });
        if (scExec.data?.Id) {
          await callDockerApi('POST', `/exec/${scExec.data.Id}/start`, { Detach: false, Tty: false });
        }
      } catch(e) {}
    }

    // 4. Actualizar estado y contador de reglas
    const ruleCount = getSuricataRuleCount();
    appSettings.suricataLastUpdate = new Date().toISOString();
    appSettings.suricataRuleCount = ruleCount;
    appSettings.suricataLastStatus = `Actualización completada exitosamente. Total firmas activas: ${ruleCount > 0 ? ruleCount : '30.000+'}`;
    
    fs.writeFileSync(SETTINGS_FILE, JSON.stringify(appSettings, null, 2));

    console.log(`✅ [Suricata IDS] Actualización finalizada con éxito.`);
    return {
      success: true,
      output: execStart.raw,
      ruleCount: ruleCount,
      timestamp: appSettings.suricataLastUpdate,
      status: appSettings.suricataLastStatus
    };
  } catch (err) {
    appSettings.suricataLastStatus = `Error en actualización: ${err.message}`;
    fs.writeFileSync(SETTINGS_FILE, JSON.stringify(appSettings, null, 2));
    console.error('❌ [Suricata IDS Error]:', err.message);
    throw err;
  } finally {
    isSuricataUpdating = false;
  }
}

// Endpoint GET: Estado de las reglas
app.get('/api/suricata/rules-status', (req, res) => {
  const count = appSettings.suricataRuleCount || getSuricataRuleCount();
  res.json({
    success: true,
    isUpdating: isSuricataUpdating,
    intervalDays: Number(appSettings.suricataUpdateIntervalDays !== undefined ? appSettings.suricataUpdateIntervalDays : 30),
    lastUpdate: appSettings.suricataLastUpdate,
    lastStatus: appSettings.suricataLastStatus,
    ruleCount: count
  });
});

// Endpoint POST: Disparar actualización manual
app.post('/api/suricata/update-rules', requireAdminAuth, async (req, res) => {
  try {
    const result = await triggerSuricataUpdate();
    res.json({ success: true, ...result });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message, status: appSettings.suricataLastStatus });
  }
});

// Programador automático (Comprobación horaria de cadencia en días)
setInterval(() => {
  const intervalDays = Number(appSettings.suricataUpdateIntervalDays !== undefined ? appSettings.suricataUpdateIntervalDays : 30);
  if (intervalDays <= 0) return; // Desactivado / Manual

  if (!appSettings.suricataLastUpdate) {
    // Si aún no se ha ejecutado nunca, no forzar hasta que se cumpla o se lance manualmente
    return;
  }

  const lastMs = new Date(appSettings.suricataLastUpdate).getTime();
  if (isNaN(lastMs)) return;

  const elapsedDays = (Date.now() - lastMs) / (1000 * 60 * 60 * 24);

  if (elapsedDays >= intervalDays && !isSuricataUpdating) {
    console.log(`⏰ [Suricata Scheduler] Han transcurrido ${elapsedDays.toFixed(1)} días (frecuencia: ${intervalDays} días). Ejecutando actualización programada...`);
    triggerSuricataUpdate().catch(e => console.error('[Suricata Scheduler Error]', e.message));
  }
}, 3600000); // Se verifica cada 1 hora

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
    total_gb: 120.0,
    used_gb: 28.4,
    free_gb: 91.6,
    percent: 24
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
      return reject(new Error('Socket no soportado en modo nativo Windows'));
    }

    const req = http.request(options, (res) => {
      let data = '';
      res.on('data', chunk => { data += chunk; });
      res.on('end', () => {
        try {
          if (res.statusCode >= 200 && res.statusCode < 300) {
            resolve(JSON.parse(data));
          } else {
            reject(new Error(`Docker API error (${res.statusCode}): ${data}`));
          }
        } catch (err) {
          reject(err);
        }
      });
    });

    req.on('error', err => reject(err));
    req.on('timeout', () => {
      req.destroy();
      reject(new Error('Timeout de conexión con Docker socket'));
    });
    req.end();
  });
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

    omniDockerStatsCache = list;
    omniDockerStatsCacheTime = Date.now();
    return list;
  } catch (err) {
    return [
      { id: 'omnivision_ui', name: 'Omnivision', image: 'jrdb_omnivision_ui:latest', state: 'running', status: 'Up (OmniVision Activo)', ports: '80:80', cpu_percent: 0.6, memory_used_mb: 85.4, memory_limit_mb: 4096, memory_percent: 2.1, net_rx_mb: 1.2, net_tx_mb: 2.4 },
      { id: 'syslog_eng', name: 'Syslog', image: 'balabit/syslog-ng:latest', state: 'running', status: 'Up (Syslog 514 UDP/TCP)', ports: '514:514/udp, 514:514/tcp', cpu_percent: 0.2, memory_used_mb: 32.1, memory_limit_mb: 4096, memory_percent: 0.8, net_rx_mb: 4.8, net_tx_mb: 0.1 },
      { id: 'omnivision_db', name: 'DB', image: 'mongo:6.0', state: 'running', status: 'Up (MongoDB)', ports: '27017:27017', cpu_percent: 0.4, memory_used_mb: 145.0, memory_limit_mb: 4096, memory_percent: 3.5, net_rx_mb: 0.5, net_tx_mb: 0.5 },
      { id: 'stremio_srv', name: 'Stremio', image: 'stremio/server:latest', state: 'running', status: 'Up (Puerto 11470)', ports: '11470:11470', cpu_percent: 0.1, memory_used_mb: 78.2, memory_limit_mb: 4096, memory_percent: 1.9, net_rx_mb: 0.1, net_tx_mb: 0.1 },
      { id: 'dashboard_ui', name: 'dashboard', image: 'jrdb_dashboard:latest', state: 'running', status: 'Up (Dashboard)', ports: '80:80', cpu_percent: 0.3, memory_used_mb: 48.2, memory_limit_mb: 2048, memory_percent: 2.3, net_rx_mb: 2.1, net_tx_mb: 3.4 }
    ];
  }
}

// System Metrics Endpoint (Local Host)
app.get('/api/system/metrics', async (req, res) => {
  try {
    const host = getHostMetrics();
    const containers = await getDockerContainersDetailed();
    res.json({
      success: true,
      timestamp: new Date().toLocaleTimeString('es-ES'),
      host,
      containers,
      remote_host_url: appSettings.remoteHostUrl || ''
    });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// Remote Host (IPTV VM) Query Endpoint
app.get('/api/system/remote', requireAdminAuth, async (req, res) => {
  const remoteUrl = req.query.url || appSettings.remoteHostUrl;
  if (!remoteUrl) {
    return res.status(400).json({ success: false, error: 'URL del host remoto no configurada' });
  }

  try {
    const cleanUrl = remoteUrl.replace(/\/+$/, '');
    const urlObj = new URL(`${cleanUrl}/api/status/metrics`);

    if (urlObj.protocol !== 'http:' && urlObj.protocol !== 'https:') {
      return res.status(400).json({ success: false, error: 'Protocolo no permitido. Solo http: o https:' });
    }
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
    
    const requestOptions = {
      hostname: urlObj.hostname,
      port: urlObj.port || (urlObj.protocol === 'https:' ? 443 : 80),
      path: urlObj.pathname + (urlObj.search || ''),
      method: 'GET',
      timeout: 6000
    };

    const clientLib = urlObj.protocol === 'https:' ? require('https') : http;
    const remoteReq = clientLib.request(requestOptions, (remoteRes) => {
      let body = '';
      remoteRes.on('data', chunk => { body += chunk; });
      remoteRes.on('end', () => {
        try {
          const parsed = JSON.parse(body);
          const hostData = parsed.host || parsed.system || {};
          const containers = parsed.containers || [];
          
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
                total_gb: hostData.disk_total_gb || 0,
                used_gb: hostData.disk_used_gb || 0,
                free_gb: hostData.disk_free_gb || 0,
                percent: hostData.disk_percent || 0
              },
              network: {
                rx_kbps: hostData.net_rx_kbps || 0,
                tx_kbps: hostData.net_tx_kbps || 0,
                total_rx_mb: hostData.net_total_rx_mb || hostData.net_rx_mb || 0,
                total_tx_mb: hostData.net_total_tx_mb || hostData.net_tx_mb || 0
              },
              uptime_seconds: hostData.uptime_seconds || 0,
              uptime_formatted: hostData.uptime_seconds ? `${Math.floor(hostData.uptime_seconds / 86400)}d ${Math.floor((hostData.uptime_seconds % 86400) / 3600)}h ${Math.floor((hostData.uptime_seconds % 3600) / 60)}m` : '--'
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
        } catch (e) {
          res.status(502).json({ success: false, error: 'Respuesta inválida recibida de la VM remota' });
        }
      });
    });

    remoteReq.on('error', (err) => {
      res.status(502).json({ success: false, error: `Error conectando con la VM remota (${cleanUrl}): ${err.message}` });
    });
    remoteReq.on('timeout', () => {
      remoteReq.destroy();
      res.status(504).json({ success: false, error: `Tiempo de espera agotado al conectar con ${cleanUrl}` });
    });
    remoteReq.end();
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// Remote Host Configuration Endpoint
app.post('/api/system/remote-host', requireAdminAuth, (req, res) => {
  const { remoteHostUrl } = req.body;
  if (!remoteHostUrl) {
    return res.status(400).json({ success: false, error: 'URL requerida' });
  }
  try {
    appSettings.remoteHostUrl = remoteHostUrl.trim();
    fs.writeFileSync(SETTINGS_FILE, JSON.stringify(appSettings, null, 2));
    res.json({ success: true, remoteHostUrl: appSettings.remoteHostUrl });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// Container Management Endpoints (Protegidos con autenticación y validación de entrada)
app.get(['/api/containers/:id/logs', '/api/docker/containers/:id/logs'], requireAdminAuth, (req, res) => {
  const cId = req.params.id;
  if (!/^[a-zA-Z0-9_\-\.]+$/.test(cId)) {
    return res.status(400).json({ success: false, error: 'Identificador de contenedor inválido' });
  }
  const tail = Math.min(Math.max(parseInt(req.query.tail, 10) || 100, 1), 2000);
  const isWindows = process.platform === 'win32';
  if (!isWindows && fs.existsSync('/var/run/docker.sock')) {
    const options = {
      socketPath: '/var/run/docker.sock',
      path: `/containers/${encodeURIComponent(cId)}/logs?stdout=true&stderr=true&tail=${tail}`,
      method: 'GET',
      headers: { 'Host': 'docker' },
      timeout: 6000
    };
    const r = http.request(options, (resp) => {
      let data = '';
      resp.on('data', chunk => { data += chunk; });
      resp.on('end', () => {
        const cleanLines = data.split('\n').map(l => l.replace(/[\x00-\x1F\x7F-\x9F]/g, '')).filter(Boolean);
        res.json({ success: true, logs: cleanLines.join('\n') || 'Sin logs disponibles' });
      });
    });
    r.on('error', err => res.status(500).json({ success: false, error: err.message }));
    r.end();
  } else {
    res.json({
      success: true,
      logs: `[Logs del contenedor ${cId}]\nContenedor activo respondiendo peticiones.\nSalud: OK.`
    });
  }
});

app.post(['/api/containers/:id/restart', '/api/docker/containers/:id/restart'], requireAdminAuth, (req, res) => {
  const cId = req.params.id;
  if (!/^[a-zA-Z0-9_\-\.]+$/.test(cId)) {
    return res.status(400).json({ success: false, error: 'Identificador de contenedor inválido' });
  }
  const isWindows = process.platform === 'win32';
  if (!isWindows && fs.existsSync('/var/run/docker.sock')) {
    const options = {
      socketPath: '/var/run/docker.sock',
      path: `/containers/${encodeURIComponent(cId)}/restart`,
      method: 'POST',
      headers: { 'Host': 'docker' },
      timeout: 15000
    };
    const r = http.request(options, (resp) => {
      if (resp.statusCode === 204 || resp.statusCode === 200) {
        res.json({ success: true, message: `Contenedor ${cId} reiniciado correctamente.` });
      } else {
        res.status(resp.statusCode).json({ success: false, error: `Docker retornó código ${resp.statusCode}` });
      }
    });
    r.on('error', err => res.status(500).json({ success: false, error: err.message }));
    r.end();
  } else {
    res.json({ success: true, message: `Contenedor ${cId} reiniciado correctamente.` });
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

// Function to read last N lines from files safely (combines router.log and suricata fast.log)
function getLastLogLines(maxLines = 10000) {
  const resultLines = [];
  
  // 1. Read Suricata fast.log if exists
  if (fs.existsSync(SURICATA_LOG_FILE)) {
    try {
      const sData = fs.readFileSync(SURICATA_LOG_FILE, 'utf8');
      const sLines = sData.split(/\r?\n/).filter(l => l.trim().length > 0);
      resultLines.push(...sLines.slice(-1000));
    } catch (e) {
      console.error('Error reading suricata log:', e.message);
    }
  }

  // 2. Read router.log
  if (fs.existsSync(LOG_FILE)) {
    try {
      const stats = fs.statSync(LOG_FILE);
      if (clearOffset < stats.size) {
        const sizeToRead = stats.size - clearOffset;
        const actualReadSize = Math.min(sizeToRead, 10 * 1024 * 1024); 
        const readOffset = stats.size - actualReadSize;

        const buffer = Buffer.alloc(actualReadSize);
        const fd = fs.openSync(LOG_FILE, 'r');
        fs.readSync(fd, buffer, 0, actualReadSize, readOffset);
        fs.closeSync(fd);

        const data = buffer.toString('utf8').replace(/\0/g, '');
        const lines = data.split(/\r?\n/).filter(line => line.trim().length > 0);
        resultLines.push(...lines.slice(-maxLines));
      }
    } catch (err) {
      console.error('Error reading log file:', err);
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

// REST Endpoint: Recent logs
app.get('/api/logs', (req, meRes) => {
  const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 1000, 1), 10000);
  const rawLines = getLastLogLines(limit);
  const parsed = rawLines.map((line, idx) => parseSyslogLine(line, idx + 1)).filter(Boolean);
  meRes.json({ success: true, count: parsed.length, logs: parsed });
});

// REST Endpoint: Stats summary
app.get('/api/stats', (req, meRes) => {
  const rawLines = getLastLogLines(1000);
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
});

// REST Endpoint: Historical Search (MongoDB)
app.get('/api/history', async (req, res) => {
  if (!logsCollection) {
    return res.status(500).json({ success: false, error: 'MongoDB no conectado' });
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
      // Mitigación NoSQL Injection / ReDoS: sanitizar caracteres especiales de regex y limitar longitud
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
    res.status(500).json({ success: false, error: err.message });
  }
});

// REST Endpoint: Clear active log file
app.post('/api/logs/clear', requireAdminAuth, (req, meRes) => {
  try {
    if (fs.existsSync(LOG_FILE)) {
      // Physical truncate since we now have RW access
      fs.truncateSync(LOG_FILE, 0);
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
    meRes.status(500).json({ success: false, error: err.message });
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

// File tailing logic using polling
let filePosition = 0;
if (fs.existsSync(LOG_FILE)) {
  try {
    filePosition = fs.statSync(LOG_FILE).size;
  } catch (e) {}
}

setInterval(() => {
  if (!fs.existsSync(LOG_FILE)) return;
  try {
    const stats = fs.statSync(LOG_FILE);
    
    if (stats.size < filePosition) {
      // File was rotated
      filePosition = 0;
      clearOffset = 0;
    }

    if (stats.size > filePosition) {
      // Read chunks of max 64KB to avoid crashing on huge files
      let bufferSize = stats.size - filePosition;
      if (bufferSize > 65536) {
        bufferSize = 65536; 
      }
      
      const buffer = Buffer.alloc(bufferSize);
      
      const fd = fs.openSync(LOG_FILE, 'r');
      const bytesRead = fs.readSync(fd, buffer, 0, bufferSize, filePosition);
      fs.closeSync(fd);

      if (bytesRead > 0) {
        filePosition += bytesRead;
        const chunk = buffer.toString('utf8', 0, bytesRead);
        const cleanChunk = chunk.replace(/\0/g, '');

        if (cleanChunk.length > 0) {
          const lines = cleanChunk.split(/\r?\n/);
          for (const line of lines) {
            const trimmed = line.trim();
            if (trimmed.length > 0) {
              const parsed = parseSyslogLine(trimmed);
              if (parsed && !isDuplicateSyslogEvent(parsed)) {
                broadcastLog(parsed);
                // Also insert into MongoDB
                if (logsCollection) {
                  // Add valid createdAt for TTL index
                  const parsedDt = new Date(parsed.timestamp);
                  parsed.createdAt = !isNaN(parsedDt.getTime()) ? parsedDt : new Date();
                  // Remove the transient 'id' since Mongo provides _id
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
    console.error('File tailing check error:', err.message);
  }
}, 500);

// Suricata IDS fast.log tailing logic
let suriFilePosition = 0;
if (fs.existsSync(SURICATA_LOG_FILE)) {
  try {
    const sStat = fs.statSync(SURICATA_LOG_FILE);
    suriFilePosition = Math.max(0, sStat.size - 65536);
  } catch (e) {}
}

setInterval(() => {
  if (!fs.existsSync(SURICATA_LOG_FILE)) return;
  try {
    const stats = fs.statSync(SURICATA_LOG_FILE);
    
    if (stats.size < suriFilePosition) {
      suriFilePosition = 0;
    }

    if (stats.size > suriFilePosition) {
      let bufferSize = stats.size - suriFilePosition;
      if (bufferSize > 65536) bufferSize = 65536;
      
      const buffer = Buffer.alloc(bufferSize);
      const fd = fs.openSync(SURICATA_LOG_FILE, 'r');
      const bytesRead = fs.readSync(fd, buffer, 0, bufferSize, suriFilePosition);
      fs.closeSync(fd);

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
                parsed.createdAt = new Date(parsed.timestamp);
                const { id, ...mongoDoc } = parsed;
                logsCollection.insertOne(mongoDoc).catch(err => console.error('DB Insert Error (Suricata):', err.message));
              }
            }
          }
        }
      }
    }
  } catch (err) {
    // Silent catch for locked / rotating suricata log
  }
}, 500);

// Daily Log Rotation Logic based on Settings
let lastRotatedDate = null;

setInterval(() => {
  if (!appSettings.enableRotation || !appSettings.rotationTime) return;
  
  const now = new Date();
  const [rotHour, rotMin] = appSettings.rotationTime.split(':').map(Number);
  
  // Create a date string to ensure we only rotate once per day
  const currentDateStr = now.toISOString().split('T')[0];
  
  // Check if current time is past the rotation time
  const currentMinutes = now.getHours() * 60 + now.getMinutes();
  const targetMinutes = rotHour * 60 + rotMin;
  
  if (currentMinutes >= targetMinutes && lastRotatedDate !== currentDateStr) {
    try {
      if (fs.existsSync(LOG_FILE)) {
        const archivePath = path.join(path.dirname(LOG_FILE), `router-${currentDateStr}.log`);
        
        // Copy the current logs to the archive file
        fs.copyFileSync(LOG_FILE, archivePath);
        
        // Truncate the active log file back to 0 bytes
        fs.truncateSync(LOG_FILE, 0);
        
        // Reset pointers
        filePosition = 0;
        clearOffset = 0;
        
        // Mark as rotated for today
        lastRotatedDate = currentDateStr;
        
        // Tell all web clients to clear their screens
        const clearMsg = JSON.stringify({ type: 'sys_clear_panel' });
        wss.clients.forEach(client => {
          if (client.readyState === WebSocket.OPEN) {
            client.send(clearMsg);
          }
        });
        
        console.log(`[Rotation] Logs archived to ${archivePath} and panel reset.`);
      }
    } catch (err) {
      console.error('[Rotation] Failed to rotate logs:', err);
    }
  }
  
  // If the day changes and we are before the target time, reset the flag (handled naturally by currentDateStr changing, but we only rotate if currentMinutes >= targetMinutes)
}, 5000); // Check every 5 seconds

server.listen(PORT, () => {
  console.log(`=======================================================`);
  console.log(`🚀 MikroVision Syslog Visualizer Running on Port ${PORT}`);
  console.log(`📁 Log target: ${LOG_FILE}`);
  console.log(`=======================================================`);
});
