const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');

let tapoDriver = null;
try {
  tapoDriver = require('./tapo-client');
} catch (err) {
  console.warn('[DomoHub] Error al cargar ./tapo-client:', err.message);
}

let tapoConnect = null;
try {
  tapoConnect = require('tp-link-tapo-connect');
} catch (_) {}

const app = express();
app.disable('x-powered-by');
const PORT = process.env.PORT || 80;

const DATA_DIR = path.join(__dirname, 'data');
const DEVICES_FILE = path.join(DATA_DIR, 'devices.json');
const CONFIG_FILE = path.join(DATA_DIR, 'config.json');

if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

// Configuración por defecto
let appConfig = {
  tapoEmail: process.env.TAPO_EMAIL || '',
  tapoPassword: process.env.TAPO_PASSWORD || ''
};

// Cargar config si existe en disco
if (fs.existsSync(CONFIG_FILE)) {
  try {
    const raw = fs.readFileSync(CONFIG_FILE, 'utf-8');
    appConfig = { ...appConfig, ...JSON.parse(raw) };
  } catch (e) {
    console.error('[DomoHub] Error al leer config.json:', e.message);
  }
}

// Dispositivos por defecto si no existe archivo
const DEFAULT_DEVICES = [
  {
    id: 'l530-1',
    name: 'Luz Techo Salón',
    type: 'L530',
    room: 'Salón',
    ip: '192.168.88.101',
    powerEstimateW: 9
  },
  {
    id: 'l530-2',
    name: 'Lámpara Salón',
    type: 'L530',
    room: 'Salón',
    ip: '192.168.88.102',
    powerEstimateW: 9
  },
  {
    id: 'l530-3',
    name: 'Luz Despacho',
    type: 'L530',
    room: 'Despacho',
    ip: '192.168.88.103',
    powerEstimateW: 9
  },
  {
    id: 'p100-1',
    name: 'Enchufe TV / Audio',
    type: 'P100',
    room: 'Salón',
    ip: '192.168.88.104',
    powerEstimateW: 85
  },
  {
    id: 'p100-2',
    name: 'Enchufe Despacho / PC',
    type: 'P100',
    room: 'Despacho',
    ip: '192.168.88.105',
    powerEstimateW: 120
  }
];

let devices = [];
if (fs.existsSync(DEVICES_FILE)) {
  try {
    const raw = fs.readFileSync(DEVICES_FILE, 'utf-8');
    devices = JSON.parse(raw);
  } catch (e) {
    console.error('[DomoHub] Error leyendo devices.json:', e.message);
    devices = [...DEFAULT_DEVICES];
  }
} else {
  devices = [...DEFAULT_DEVICES];
  fs.writeFileSync(DEVICES_FILE, JSON.stringify(devices, null, 2), 'utf-8');
}

function saveDevices() {
  try {
    fs.writeFileSync(DEVICES_FILE, JSON.stringify(devices, null, 2), 'utf-8');
  } catch (err) {
    console.error('[DomoHub] Error guardando devices.json:', err.message);
  }
}

function saveConfig() {
  try {
    fs.writeFileSync(CONFIG_FILE, JSON.stringify(appConfig, null, 2), 'utf-8');
  } catch (err) {
    console.error('[DomoHub] Error guardando config.json:', err.message);
  }
}

// -----------------------------------------------------------------------------
// CACHÉ DE CONEXIONES Y CONTROL TAPO
// -----------------------------------------------------------------------------
const deviceSessions = new Map(); // ip -> { client, expiresAt }

async function getTapoClient(ip) {
  if (!appConfig.tapoEmail || !appConfig.tapoPassword) {
    throw new Error('Credenciales de Tapo no configuradas. Configura tu email y contraseña en Ajustes.');
  }

  const now = Date.now();
  if (deviceSessions.has(ip)) {
    const cached = deviceSessions.get(ip);
    if (cached.expiresAt > now && cached.client) {
      return cached.client;
    }
  }

  if (!tapoDriver || !tapoDriver.createTapoClient) {
    throw new Error('Módulo tapo-client no disponible en el servidor');
  }

  // Crear cliente unificado con soporte para protocolo KLAP (L530, P100 y firmwares recientes)
  const client = tapoDriver.createTapoClient(
    appConfig.tapoEmail,
    appConfig.tapoPassword,
    ip
  );

  // Guardar en sesión por 15 minutos
  deviceSessions.set(ip, {
    client,
    expiresAt: now + (15 * 60 * 1000)
  });

  return client;
}

function invalidateSession(ip) {
  if (deviceSessions.has(ip)) {
    const cached = deviceSessions.get(ip);
    if (cached && cached.client && typeof cached.client.reset === 'function') {
      try {
        cached.client.reset();
      } catch (_) {}
    }
    deviceSessions.delete(ip);
  }
}

// Conversor de Hexadecimal a HSV (Hue 0-360, Saturation 0-100)
function hexToHsv(hex) {
  let c = hex.replace('#', '');
  if (c.length === 3) c = c.split('').map(x => x + x).join('');
  const r = parseInt(c.substring(0, 2), 16) / 255;
  const g = parseInt(c.substring(2, 4), 16) / 255;
  const b = parseInt(c.substring(4, 6), 16) / 255;

  const max = Math.max(r, g, b);
  const min = Math.min(r, g, b);
  const diff = max - min;

  let h = 0;
  let s = max === 0 ? 0 : diff / max;
  let v = max;

  if (diff !== 0) {
    if (max === r) h = ((g - b) / diff) % 6;
    else if (max === g) h = (b - r) / diff + 2;
    else h = (r - g) / diff + 4;
    h = Math.round(h * 60);
    if (h < 0) h += 360;
  }

  return {
    hue: Math.round(h),
    saturation: Math.round(s * 100),
    value: Math.round(v * 100)
  };
}

// -----------------------------------------------------------------------------
// MIDDLEWARES & CABECERAS DE SEGURIDAD HTTP (Hardening CIS / OWASP)
// -----------------------------------------------------------------------------
const CSP_POLICY = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdnjs.cloudflare.com",
  "font-src 'self' https://fonts.gstatic.com https://cdnjs.cloudflare.com data:",
  "img-src 'self' data: https: blob:",
  "connect-src 'self' http: https:",
  "frame-ancestors 'self'",
  "base-uri 'self'",
  "form-action 'self'"
].join('; ');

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

// Middleware de bloqueo proactivo contra escaneos y exposición de secretos (.env, .git, actuator, swagger, admin)
app.use((req, res, next) => {
  const normPath = decodeURIComponent(req.path || '').toLowerCase();
  if (
    normPath.startsWith('/.') ||
    normPath.includes('/.') ||
    normPath.includes('.env') ||
    normPath.includes('.git') ||
    normPath.includes('.svn') ||
    normPath.includes('.bak') ||
    normPath.includes('.conf') ||
    normPath.includes('docker')
  ) {
    return res.status(403).json({ success: false, error: 'Acceso prohibido al recurso solicitado.' });
  }
  if (
    normPath.includes('swagger') ||
    normPath.includes('actuator') ||
    normPath.includes('api-docs') ||
    normPath.startsWith('/wp-') ||
    normPath.startsWith('/admin') ||
    normPath.startsWith('/dashboard')
  ) {
    return res.status(404).json({ success: false, error: 'Recurso no encontrado.' });
  }
  next();
});

app.use(cors());
app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public'), {
  dotfiles: 'deny'
}));

// Standardized Healthcheck Endpoint
app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    service: 'domo-hub',
    uptime: Math.floor(process.uptime()),
    devicesCount: devices.length,
    credentialsConfigured: Boolean(appConfig.tapoEmail && appConfig.tapoPassword),
    timestamp: new Date().toISOString()
  });
});

// -----------------------------------------------------------------------------
// ENDPOINTS DE CONFIGURACIÓN Y ESTADO GENERAL
// -----------------------------------------------------------------------------

// Estado del sistema y métricas generales
app.get('/api/status', (req, res) => {
  res.json({
    status: 'online',
    version: '1.0.0',
    totalDevices: devices.length,
    timestamp: new Date().toISOString()
  });
});

// Obtener configuración (ocultando contraseña)
app.get('/api/config', (req, res) => {
  res.json({
    tapoEmail: appConfig.tapoEmail || '',
    hasPassword: Boolean(appConfig.tapoPassword)
  });
});

// Guardar credenciales de Tapo
app.post('/api/config', (req, res) => {
  const { tapoEmail, tapoPassword } = req.body;
  if (!tapoEmail) {
    return res.status(400).json({ error: 'El email de la cuenta Tapo es obligatorio' });
  }

  appConfig.tapoEmail = tapoEmail.trim();
  if (tapoPassword) {
    appConfig.tapoPassword = tapoPassword.trim();
  }

  saveConfig();
  // Limpiar sesiones activas para usar las nuevas credenciales
  deviceSessions.clear();

  res.json({ success: true, message: 'Credenciales guardadas correctamente' });
});

// -----------------------------------------------------------------------------
// CRUD DE DISPOSITIVOS
// -----------------------------------------------------------------------------

// Listar dispositivos con estado en vivo
app.get('/api/devices', async (req, res) => {
  const refresh = req.query.refresh === 'true';

  // Si no hay credenciales, devolver lista básica con aviso
  if (!appConfig.tapoEmail || !appConfig.tapoPassword) {
    return res.json({
      credentialsRequired: true,
      devices: devices.map(d => ({
        ...d,
        online: false,
        device_on: false,
        statusMessage: 'Configura las credenciales de Tapo para conectar'
      }))
    });
  }

  // Consultar estado de cada dispositivo en paralelo con timeout de 3.5 segundos
  const promises = devices.map(async (dev) => {
    try {
      const client = await Promise.race([
        getTapoClient(dev.ip),
        new Promise((_, reject) => setTimeout(() => reject(new Error('Timeout de conexión')), 3500))
      ]);

      const info = await Promise.race([
        client.getDeviceInfo(),
        new Promise((_, reject) => setTimeout(() => reject(new Error('Timeout leyendo info')), 3500))
      ]);

      return {
        ...dev,
        online: true,
        device_on: Boolean(info.device_on),
        brightness: info.brightness || 100,
        hue: info.hue || 0,
        saturation: info.saturation || 0,
        color_temp: info.color_temp || 0,
        signal_level: info.rssi || info.signal_level || null,
        overheated: Boolean(info.overheated),
        raw: {
          model: info.model,
          hw_ver: info.hw_ver,
          fw_ver: info.fw_ver,
          on_time: info.on_time || 0
        }
      };
    } catch (err) {
      invalidateSession(dev.ip);
      return {
        ...dev,
        online: false,
        device_on: false,
        error: err.message
      };
    }
  });

  const results = await Promise.all(promises);
  res.json({
    credentialsRequired: false,
    devices: results
  });
});

// Añadir nuevo dispositivo
app.post('/api/devices', (req, res) => {
  const { name, type, room, ip, powerEstimateW } = req.body;
  if (!name || !ip) {
    return res.status(400).json({ error: 'Nombre e IP son obligatorios' });
  }

  const cleanIp = ip.trim();
  const id = `dev-${Date.now()}`;
  const newDev = {
    id,
    name: name.trim(),
    type: type || 'L530',
    room: room ? room.trim() : 'General',
    ip: cleanIp,
    powerEstimateW: Number(powerEstimateW) || (type === 'P100' ? 50 : 9)
  };

  devices.push(newDev);
  saveDevices();
  res.status(201).json({ success: true, device: newDev });
});

// Editar dispositivo
app.put('/api/devices/:id', (req, res) => {
  const { id } = req.params;
  const index = devices.findIndex(d => d.id === id);
  if (index === -1) {
    return res.status(404).json({ error: 'Dispositivo no encontrado' });
  }

  const { name, type, room, ip, powerEstimateW } = req.body;
  const oldIp = devices[index].ip;

  devices[index] = {
    ...devices[index],
    name: name ? name.trim() : devices[index].name,
    type: type || devices[index].type,
    room: room ? room.trim() : devices[index].room,
    ip: ip ? ip.trim() : devices[index].ip,
    powerEstimateW: powerEstimateW !== undefined ? Number(powerEstimateW) : devices[index].powerEstimateW
  };

  if (oldIp !== devices[index].ip) {
    invalidateSession(oldIp);
    invalidateSession(devices[index].ip);
  }

  saveDevices();
  res.json({ success: true, device: devices[index] });
});

// Eliminar dispositivo
app.delete('/api/devices/:id', (req, res) => {
  const { id } = req.params;
  const dev = devices.find(d => d.id === id);
  if (dev) {
    invalidateSession(dev.ip);
  }

  devices = devices.filter(d => d.id !== id);
  saveDevices();
  res.json({ success: true, message: 'Dispositivo eliminado' });
});

// -----------------------------------------------------------------------------
// CONTROL DE DISPOSITIVOS (ON/OFF, BRILLO, COLOR)
// -----------------------------------------------------------------------------

// Toggle On/Off
app.post('/api/devices/:id/toggle', async (req, res) => {
  const { id } = req.params;
  const dev = devices.find(d => d.id === id);
  if (!dev) return res.status(404).json({ error: 'Dispositivo no encontrado' });

  try {
    const client = await getTapoClient(dev.ip);
    const info = await client.getDeviceInfo();
    const targetState = !info.device_on;

    if (targetState) {
      await client.turnOn();
    } else {
      await client.turnOff();
    }

    res.json({ success: true, id, device_on: targetState });
  } catch (err) {
    invalidateSession(dev.ip);
    res.status(500).json({ error: `Error al alternar estado: ${err.message}` });
  }
});

// Establecer estado On/Off explícito
app.post('/api/devices/:id/state', async (req, res) => {
  const { id } = req.params;
  const { on } = req.body;
  const dev = devices.find(d => d.id === id);
  if (!dev) return res.status(404).json({ error: 'Dispositivo no encontrado' });

  try {
    const client = await getTapoClient(dev.ip);
    if (on) {
      await client.turnOn();
    } else {
      await client.turnOff();
    }
    res.json({ success: true, id, device_on: Boolean(on) });
  } catch (err) {
    invalidateSession(dev.ip);
    res.status(500).json({ error: `Error al cambiar estado: ${err.message}` });
  }
});

// Establecer brillo (1 - 100)
app.post('/api/devices/:id/brightness', async (req, res) => {
  const { id } = req.params;
  const { brightness } = req.body;
  const dev = devices.find(d => d.id === id);
  if (!dev) return res.status(404).json({ error: 'Dispositivo no encontrado' });

  const val = Math.min(100, Math.max(1, Number(brightness) || 100));

  try {
    const client = await getTapoClient(dev.ip);
    await client.setBrightness(val);
    res.json({ success: true, id, brightness: val });
  } catch (err) {
    invalidateSession(dev.ip);
    res.status(500).json({ error: `Error al ajustar brillo: ${err.message}` });
  }
});

// Establecer temperatura de blanco (2500K - 6500K)
app.post('/api/devices/:id/color-temp', async (req, res) => {
  const { id } = req.params;
  const { colorTemp } = req.body;
  const dev = devices.find(d => d.id === id);
  if (!dev) return res.status(404).json({ error: 'Dispositivo no encontrado' });

  const val = Math.min(6500, Math.max(2500, Number(colorTemp) || 3000));

  try {
    const client = await getTapoClient(dev.ip);
    if (typeof client.setColorTemp === 'function') {
      await client.setColorTemp(val);
    } else if (typeof client.setColourTemperature === 'function') {
      await client.setColourTemperature(val);
    } else {
      throw new Error('El dispositivo no soporta ajuste de temperatura de color');
    }
    res.json({ success: true, id, color_temp: val });
  } catch (err) {
    invalidateSession(dev.ip);
    res.status(500).json({ error: `Error al ajustar temperatura: ${err.message}` });
  }
});

// Establecer color (hex o hue/saturation)
app.post('/api/devices/:id/color', async (req, res) => {
  const { id } = req.params;
  const { hex, hue, saturation } = req.body;
  const dev = devices.find(d => d.id === id);
  if (!dev) return res.status(404).json({ error: 'Dispositivo no encontrado' });

  let h = hue;
  let s = saturation;

  if (hex) {
    const converted = hexToHsv(hex);
    h = converted.hue;
    s = converted.saturation;
  }

  h = Math.min(360, Math.max(0, Number(h) || 0));
  s = Math.min(100, Math.max(0, Number(s) || 100));

  try {
    const client = await getTapoClient(dev.ip);
    if (typeof client.setColour === 'function') {
      await client.setColour(h, s);
    } else if (typeof client.setColor === 'function') {
      await client.setColor(h, s);
    } else {
      throw new Error('El dispositivo no soporta ajuste de color');
    }
    res.json({ success: true, id, hue: h, saturation: s });
  } catch (err) {
    invalidateSession(dev.ip);
    res.status(500).json({ error: `Error al ajustar color: ${err.message}` });
  }
});

// Test de conexión instantáneo por ID de dispositivo registrado
app.post('/api/devices/:id/test', async (req, res) => {
  const { id } = req.params;
  const dev = devices.find(d => d.id === id);
  if (!dev) return res.status(404).json({ error: 'Dispositivo no encontrado' });

  const start = Date.now();
  try {
    const client = await Promise.race([
      getTapoClient(dev.ip),
      new Promise((_, reject) => setTimeout(() => reject(new Error('Timeout de handshake local')), 4500))
    ]);

    const info = await client.getDeviceInfo();
    const elapsed = Date.now() - start;

    res.json({
      success: true,
      pingMs: elapsed,
      info: {
        device_on: info.device_on,
        model: info.model,
        hw_ver: info.hw_ver,
        fw_ver: info.fw_ver,
        rssi: info.rssi || info.signal_level || null,
        nickname: info.nickname
      }
    });
  } catch (err) {
    invalidateSession(dev.ip);
    res.status(502).json({
      success: false,
      error: err.message
    });
  }
});

// Test directo por IP (útil para verificar conectividad antes de guardar)
app.post('/api/test-ip', async (req, res) => {
  const { ip } = req.body;
  if (!ip) return res.status(400).json({ error: 'La dirección IP es obligatoria' });

  const cleanIp = String(ip).trim();
  const start = Date.now();
  try {
    const client = await Promise.race([
      getTapoClient(cleanIp),
      new Promise((_, reject) => setTimeout(() => reject(new Error('Timeout de handshake local')), 4500))
    ]);

    const info = await client.getDeviceInfo();
    const elapsed = Date.now() - start;

    res.json({
      success: true,
      pingMs: elapsed,
      info: {
        device_on: info.device_on,
        model: info.model,
        hw_ver: info.hw_ver,
        fw_ver: info.fw_ver,
        rssi: info.rssi || info.signal_level || null,
        nickname: info.nickname
      }
    });
  } catch (err) {
    invalidateSession(cleanIp);
    res.status(502).json({
      success: false,
      error: err.message
    });
  }
});

// Control maestro: Apagar todo
app.post('/api/master/all-off', async (req, res) => {
  const results = [];
  for (const dev of devices) {
    try {
      const client = await getTapoClient(dev.ip);
      await client.turnOff();
      results.push({ id: dev.id, success: true });
    } catch (e) {
      results.push({ id: dev.id, success: false, error: e.message });
    }
  }
  res.json({ success: true, results });
});

// Control maestro: Encender todo
app.post('/api/master/all-on', async (req, res) => {
  const results = [];
  for (const dev of devices) {
    try {
      const client = await getTapoClient(dev.ip);
      await client.turnOn();
      results.push({ id: dev.id, success: true });
    } catch (e) {
      results.push({ id: dev.id, success: false, error: e.message });
    }
  }
  res.json({ success: true, results });
});

// Servir la interfaz SPA en la raíz
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Manejador 404 para cualquier ruta no mapeada (evita falsos 200 en escaneos de seguridad)
app.use((req, res) => {
  res.status(404).json({ success: false, error: 'Ruta no encontrada' });
});

// Arrancar servidor
app.listen(PORT, '0.0.0.0', () => {
  console.log(`[DomoHub] Servidor domótico activo y escuchando en el puerto ${PORT}`);
  console.log(`[DomoHub] Dispositivos registrados: ${devices.length}`);
  console.log(`[DomoHub] Credenciales configuradas: ${Boolean(appConfig.tapoEmail && appConfig.tapoPassword)}`);
});
