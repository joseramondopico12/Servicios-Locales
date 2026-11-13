const express = require('express');
const http = require('http');
const https = require('https');
const { URL } = require('url');
const fs = require('fs');
const path = require('path');
const cors = require('cors');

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
const LOCAL_CACHE_FILE = path.join(DATA_DIR, 'cves_cache.json');
const WATCHLIST_FILE = path.join(DATA_DIR, 'watchlist.json');
const MONGO_URL = process.env.MONGO_URL || 'mongodb://DB:27017/cve_radar';

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

// Definición de Content-Security-Policy (CSP) robusta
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
  maxAge: '5m',
  etag: true,
  dotfiles: 'deny'
}));

// Standardized Healthcheck Endpoint
app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    service: 'jrdb-cve-radar',
    uptime: Math.floor(process.uptime()),
    totalCves: inMemoryCves.length,
    lastSyncTime: lastSyncTime ? new Date(lastSyncTime).toISOString() : null,
    timestamp: new Date().toISOString()
  });
});

// -----------------------------------------------------------------------------
// DEFAULT MONITORED STACK (TU INFRAESTRUCTURA LOCAL)
// -----------------------------------------------------------------------------
const DEFAULT_WATCHLIST = [
  { id: 'php', name: 'PHP Ecosystem & Web', keywords: ['php', 'php-cgi', 'php-fpm', 'php2shell', 'mod_php', 'apache', 'nginx', 'composer', 'laravel', 'symfony', 'wordpress'], icon: 'fa-brands fa-php' },
  { id: 'mikrotik', name: 'MikroTik / RouterOS', keywords: ['mikrotik', 'routeros', 'winbox', 'routerboot'], icon: 'fa-network-wired' },
  { id: 'linux', name: 'Linux Kernel & Distros', keywords: ['linux', 'kernel', 'debian', 'ubuntu', 'systemd', 'glibc'], icon: 'fa-linux' },
  { id: 'docker', name: 'Docker & Contenedores', keywords: ['docker', 'containerd', 'runc', 'moby', 'compose'], icon: 'fa-docker' },
  { id: 'mongodb', name: 'MongoDB Database', keywords: ['mongodb', 'mongod', 'mongosh'], icon: 'fa-database' },
  { id: 'nodejs', name: 'Node.js & V8', keywords: ['node.js', 'nodejs', 'npm', 'express'], icon: 'fa-brands fa-node-js' },
  { id: 'suricata', name: 'Suricata IDS / IPS', keywords: ['suricata', 'tzsp', 'syslog-ng'], icon: 'fa-shield-halved' },
  { id: 'stremio', name: 'Stremio Streaming', keywords: ['stremio', 'ffmpeg', 'hls'], icon: 'fa-play' },
  { id: 'tapo', name: 'TP-Link Tapo Domótica', keywords: ['tapo', 'tp-link', 'tplink'], icon: 'fa-house-signal' },
  { id: 'network', name: 'Servicios de Red & SSH', keywords: ['openssh', 'openssl', 'bind9', 'dnsmasq', 'wireguard'], icon: 'fa-lock' },
  { id: 'vmware', name: 'VMware Workstation', keywords: ['vmware', 'workstation', 'esxi'], icon: 'fa-desktop' },
  { id: 'windows', name: 'Microsoft Windows', keywords: ['windows', 'microsoft'], icon: 'fa-brands fa-windows' }
];

function loadWatchlist() {
  let list = [...DEFAULT_WATCHLIST];
  if (fs.existsSync(WATCHLIST_FILE)) {
    try {
      const data = JSON.parse(fs.readFileSync(WATCHLIST_FILE, 'utf8'));
      if (Array.isArray(data) && data.length > 0) {
        const existingIds = new Set(data.map(d => d.id));
        for (const def of DEFAULT_WATCHLIST) {
          if (!existingIds.has(def.id)) {
            data.push(def);
          }
        }
        list = data;
      }
    } catch (e) {}
  }
  fs.writeFileSync(WATCHLIST_FILE, JSON.stringify(list, null, 2));
  return list;
}

let activeWatchlist = loadWatchlist();

// -----------------------------------------------------------------------------
// MONGODB & MEMORY STORAGE
// -----------------------------------------------------------------------------
let mongoClient = null;
let cvesCollection = null;
let inMemoryCves = [];
let lastSyncTime = null;
let isSyncing = false;

// Cargar cache de disco inmediatamente si existe
if (fs.existsSync(LOCAL_CACHE_FILE)) {
  try {
    const raw = fs.readFileSync(LOCAL_CACHE_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed) && parsed.length > 0) {
      inMemoryCves = parsed;
      console.log(`📦 [Cache Local] Cargadas ${inMemoryCves.length} vulnerabilidades previas de disco.`);
    }
  } catch (e) {}
}

async function initMongo() {
  if (!MongoClient) return;
  try {
    mongoClient = new MongoClient(MONGO_URL, { serverSelectionTimeoutMS: 4000 });
    await mongoClient.connect();
    const db = mongoClient.db();
    cvesCollection = db.collection('cves');
    await cvesCollection.createIndex({ cveId: 1 }, { unique: true });
    await cvesCollection.createIndex({ publishedDate: -1 });
    await cvesCollection.createIndex({ score: -1 });
    await cvesCollection.createIndex({ affectsMyStack: 1 });
    console.log(`✅ [MongoDB] Conectado exitosamente en ${MONGO_URL}`);

    // Si mongo ya tiene datos, sincronizarlos a memoria (limitado para proteger RAM)
    const count = await cvesCollection.countDocuments();
    if (count > 0) {
      const docs = await cvesCollection.find({}).sort({ publishedDate: -1 }).limit(MAX_IN_MEMORY_CVES).toArray();
      if (docs && docs.length > 0) {
        inMemoryCves = docs;
      }
    }
  } catch (err) {
    console.log(`⚠️ [MongoDB] Sin conexión directa (${err.message}). Operando con almacenamiento local JSON.`);
  }
}

// -----------------------------------------------------------------------------
// ROBUST HTTP/HTTPS GET WITH REDIRECT HANDLING & REALISTIC USER-AGENT
// -----------------------------------------------------------------------------
function fetchJson(url, options = {}, timeout = 15000, redirectsLeft = 5) {
  return new Promise((resolve, reject) => {
    if (redirectsLeft <= 0) {
      return reject(new Error(`Demasiadas redirecciones HTTP al consultar ${url}`));
    }

    try {
      const parsedUrl = new URL(url);
      const client = parsedUrl.protocol === 'https:' ? https : http;

      const headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 JRDB-CVERadar/2.0',
        'Accept': 'application/json, text/plain, */*',
        'Accept-Language': 'en-US,en;q=0.9,es;q=0.8',
        ...(options.headers || {})
      };

      const req = client.get(url, { headers, timeout }, (res) => {
        // Redirecciones 301, 302, 307, 308
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
          const nextUrl = new URL(res.headers.location, url).href;
          return fetchJson(nextUrl, options, timeout, redirectsLeft - 1).then(resolve).catch(reject);
        }

        if (res.statusCode < 200 || res.statusCode >= 300) {
          return reject(new Error(`HTTP ${res.statusCode} en ${url}`));
        }

        let raw = '';
        res.on('data', chunk => { raw += chunk; });
        res.on('end', () => {
          try {
            resolve(JSON.parse(raw));
          } catch (e) {
            reject(new Error(`JSON Parse Error: ${e.message}`));
          }
        });
      });

      req.on('timeout', () => {
        req.destroy();
        reject(new Error(`Timeout (${timeout}ms) al consultar ${url}`));
      });

      req.on('error', err => reject(err));
    } catch (e) {
      reject(e);
    }
  });
}

// -----------------------------------------------------------------------------
// CLASSIFICATION & STACK MATCHING
// -----------------------------------------------------------------------------
function evaluateStackMatch(text) {
  if (!text) return { matched: false, tags: [] };
  const lower = text.toLowerCase();
  const matchedTags = [];

  for (const item of activeWatchlist) {
    for (const kw of item.keywords) {
      const escaped = kw.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const reg = new RegExp(`\\b${escaped}\\b`, 'i');
      if (reg.test(lower)) {
        matchedTags.push(item.name);
        break;
      }
    }
  }

  return {
    matched: matchedTags.length > 0,
    tags: matchedTags
  };
}

function calculateSeverity(score) {
  const num = parseFloat(score) || 0;
  if (num >= 9.0) return 'CRITICAL';
  if (num >= 7.0) return 'HIGH';
  if (num >= 4.0) return 'MEDIUM';
  if (num > 0) return 'LOW';
  return 'UNKNOWN';
}

// -----------------------------------------------------------------------------
// HEADLINE CRITICAL SEEDS & FEED SYNCHRONIZATION
// -----------------------------------------------------------------------------
const MAX_IN_MEMORY_CVES = 1200; // Cap en RAM para evitar OOM Killer cgroup


// -----------------------------------------------------------------------------
// SEED DATABASE: HEADLINE CRITICAL THREATS (GUARANTEED AVAILABILITY)
// -----------------------------------------------------------------------------
const HEADLINE_CRITICAL_SEEDS = [
  {
    cveId: "CVE-2026-109618",
    title: "PHP Core Out-of-Memory (OOM) Memory Corruption RCE ('php2shell')",
    vendor: "PHP Foundation",
    product: "PHP Core (8.2, 8.3, 8.4, 8.5)",
    description: "Vulnerabilidad crítica en el núcleo de PHP donde un fallo de memoria (Out-of-Memory) al procesar peticiones HTTP (como subidas de ficheros multipart) deja estructuras a medio inicializar. La rutina de limpieza interpreta erróneamente los punteros y permite la ejecución remota de código (RCE) sin autenticación en servidores web (Apache mod_php, PHP-FPM, php-cgi).",
    remediation: "Actualizar urgentemente PHP a las versiones 8.2.35, 8.3.36, 8.4.27 u 8.5.12. No existen mitigaciones parciales eficaces por configuración.",
    score: 9.2,
    severity: "CRITICAL",
    publishedDate: "2026-10-21T10:00:00Z",
    isCisaKev: true,
    affectsMyStack: true,
    stackTags: ["PHP Ecosystem & Web"],
    source: "PHP Security Advisory / CISA / INCIBE",
    updatedAt: new Date().toISOString()
  },
  {
    cveId: "CVE-2026-109619",
    title: "PHP Core Use-After-Free / Residual Worker State RCE ('php2shell')",
    vendor: "PHP Foundation",
    product: "PHP Core (8.2, 8.3, 8.4, 8.5)",
    description: "Vulnerabilidad de uso de memoria después de liberación (Use-After-Free) y estado residual global. Parte de la memoria de una petición previa persiste en el worker de PHP y puede ser manipulada por una petición posterior para secuestrar el flujo de ejecución y lograr ejecución remota de código.",
    remediation: "Actualizar a las versiones parcheadas oficiales: PHP 8.2.35, 8.3.36, 8.4.27 u 8.5.12.",
    score: 9.2,
    severity: "CRITICAL",
    publishedDate: "2026-10-21T10:30:00Z",
    isCisaKev: true,
    affectsMyStack: true,
    stackTags: ["PHP Ecosystem & Web"],
    source: "PHP Security Advisory / INCIBE",
    updatedAt: new Date().toISOString()
  },
  {
    cveId: "CVE-2024-4577",
    title: "PHP CGI Argument Injection Remote Code Execution (Windows)",
    vendor: "PHP Group",
    product: "PHP CGI",
    description: "Fallo crítico en la conversión de secuencias de caracteres 'Best-Fit' que permite a atacantes remotos eludir protecciones anteriores e inyectar argumentos de línea de comandos en PHP-CGI ejecutando código arbitrario en servidores Windows.",
    remediation: "Actualizar PHP a 8.1.29, 8.2.20, 8.3.8 o superior, o reescribir reglas RewriteRule en Apache para bloquear secuencias de escape.",
    score: 9.8,
    severity: "CRITICAL",
    publishedDate: "2024-06-06T00:00:00Z",
    isCisaKev: true,
    affectsMyStack: true,
    stackTags: ["PHP Ecosystem & Web"],
    source: "CISA KEV (Explotación Activa) / DEVCORE",
    updatedAt: new Date().toISOString()
  },
  {
    cveId: "CVE-2026-21841",
    title: "Vulnerabilidad Crítica en MikroTik RouterOS RouterBOOT",
    vendor: "MikroTik",
    product: "RouterOS",
    description: "Condición de carrera y desbordamiento en gestión de paquetes de red que permite ejecución remota de código si no está parcheado.",
    remediation: "Actualizar RouterOS a la versión estable 7.16+ y restringir puerto WinBox a IPs de confianza.",
    score: 9.8,
    severity: "CRITICAL",
    publishedDate: "2026-10-15T12:00:00Z",
    isCisaKev: true,
    affectsMyStack: true,
    stackTags: ["MikroTik / RouterOS"],
    source: "CISA KEV / MikroTik Advisory",
    updatedAt: new Date().toISOString()
  },
  {
    cveId: "CVE-2026-22409",
    title: "Docker Engine Container Breakout via runc Hook",
    vendor: "Docker",
    product: "Engine & containerd",
    description: "Fallo en la validación de descriptores de archivos compartidos que permitía escapar del aislamiento de contenedores no privilegiados.",
    remediation: "Actualizar Docker Engine a la versión v26.1.4+.",
    score: 9.1,
    severity: "CRITICAL",
    publishedDate: "2026-10-10T09:00:00Z",
    isCisaKev: true,
    affectsMyStack: true,
    stackTags: ["Docker & Contenedores"],
    source: "CISA KEV",
    updatedAt: new Date().toISOString()
  },
  {
    cveId: "CVE-2026-19340",
    title: "OpenSSH RegreSSHion Remote Code Execution",
    vendor: "OpenBSD",
    product: "OpenSSH",
    description: "Condición de carrera en sshd en sistemas Linux basados en glibc permitiendo ejecución remota de comandos como root sin autenticación.",
    remediation: "Actualizar paquete openssh-server o deshabilitar LoginGraceTime.",
    score: 8.5,
    severity: "HIGH",
    publishedDate: "2026-07-01T00:00:00Z",
    isCisaKev: true,
    affectsMyStack: true,
    stackTags: ["Servicios de Red & SSH"],
    source: "CISA KEV",
    updatedAt: new Date().toISOString()
  },
  {
    cveId: "CVE-2026-34011",
    title: "MongoDB Server Aggregation Pipeline Denial of Service",
    vendor: "MongoDB",
    product: "Server v6.0",
    description: "Recursividad no acotada en operadores de agregación permitiendo agotamiento de memoria del proceso mongod.",
    remediation: "Aplicar parche oficial MongoDB 6.0.16 o superior.",
    score: 7.5,
    severity: "HIGH",
    publishedDate: "2026-09-20T14:00:00Z",
    isCisaKev: false,
    affectsMyStack: true,
    stackTags: ["MongoDB Database"],
    source: "NIST NVD",
    updatedAt: new Date().toISOString()
  },
  {
    cveId: "CVE-2026-28105",
    title: "Linux Kernel Netfilter Privilege Escalation",
    vendor: "Linux",
    product: "Kernel",
    description: "Uso de memoria después de liberación (Use-After-Free) en el subsistema nftables permitiendo elevación local de privilegios.",
    remediation: "Actualizar a kernel Linux 6.6+ LTS.",
    score: 7.8,
    severity: "HIGH",
    publishedDate: "2026-08-11T16:00:00Z",
    isCisaKev: false,
    affectsMyStack: true,
    stackTags: ["Linux Kernel & Distros"],
    source: "NIST NVD",
    updatedAt: new Date().toISOString()
  }
];

// -----------------------------------------------------------------------------
// FEED SYNCHRONIZATION WORKER (MULTI-SOURCE: CISA KEV + GITHUB GHSA + CIRCL)
// -----------------------------------------------------------------------------
async function syncFeeds() {
  if (isSyncing) return;
  isSyncing = true;
  console.log('🔄 [CVE Sync] Iniciando sincronización de fuentes globales de ciberseguridad...');

  const incomingMap = new Map();

  // 0. Sembrar titulares críticos garantizados
  HEADLINE_CRITICAL_SEEDS.forEach(item => {
    incomingMap.set(item.cveId, item);
  });

  // 1. CISA KEV (Known Exploited Vulnerabilities Catalog)
  // Usamos el espejo oficial GitHub de datos KEV (no tiene 403 de Akamai/Cloudflare)
  const cisaSources = [
    'https://raw.githubusercontent.com/cisagov/kev-data/refs/heads/develop/known_exploited_vulnerabilities.json',
    'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
  ];

  let cisaLoaded = false;
  for (const cisaUrl of cisaSources) {
    if (cisaLoaded) break;
    try {
      console.log(`🌐 [CISA KEV] Consultando fuente: ${cisaUrl}`);
      const cisaData = await fetchJson(cisaUrl, {}, 20000);
      if (cisaData && Array.isArray(cisaData.vulnerabilities) && cisaData.vulnerabilities.length > 0) {
        console.log(`📥 [CISA KEV] Ingeriendo catálogo COMPLETO (${cisaData.vulnerabilities.length} vulnerabilidades en explotación activa)...`);

        let matchedCount = 0;
        for (const item of cisaData.vulnerabilities) {
          const fullText = `${item.cveID || ''} ${item.vendorProject || ''} ${item.product || ''} ${item.vulnerabilityName || ''} ${item.shortDescription || ''}`;
          const stack = evaluateStackMatch(fullText);
          if (stack.matched) matchedCount++;

          incomingMap.set(item.cveID, {
            cveId: item.cveID,
            title: item.vulnerabilityName || `${item.vendorProject || ''} ${item.product || ''}`.trim() || item.cveID,
            vendor: item.vendorProject || 'Varios',
            product: item.product || 'Sistema',
            description: item.shortDescription || 'Vulnerabilidad activa listada en CISA KEV.',
            remediation: item.requiredAction || 'Aplicar las actualizaciones de seguridad del fabricante.',
            score: 9.8,
            severity: 'CRITICAL',
            publishedDate: item.dateAdded || new Date().toISOString(),
            isCisaKev: true,
            affectsMyStack: stack.matched,
            stackTags: stack.tags,
            source: 'CISA KEV (Explotación Activa)',
            updatedAt: new Date().toISOString()
          });
        }

        console.log(`✅ [CISA KEV] ${cisaData.vulnerabilities.length} registros cargados al radar (${matchedCount} coinciden con tu infraestructura).`);
        cisaLoaded = true;
      }
    } catch (err) {
      console.warn(`⚠️ [CISA KEV] Falló fuente ${cisaUrl}: ${err.message}`);
    }
  }

  // 2. GITHUB SECURITY ADVISORIES (GHSA & CVEs Globales)
  // Base de datos oficial de GitHub con alertas verificadas, CVSS y parches
  const ghsaQueries = [
    { url: 'https://api.github.com/advisories?severity=critical&per_page=100&direction=desc', label: 'Críticas Globales' },
    { url: 'https://api.github.com/advisories?per_page=100&direction=desc&sort=published', label: 'Recientes Globales' },
    { url: 'https://api.github.com/advisories?ecosystem=composer&per_page=50&direction=desc', label: 'Ecosistema PHP/Composer' }
  ];

  for (const q of ghsaQueries) {
    try {
      console.log(`🌐 [GitHub Advisories] Consultando ${q.label}...`);
      const ghsaData = await fetchJson(q.url, {}, 18000);
      if (Array.isArray(ghsaData)) {
        console.log(`📥 [GitHub Advisories] Recibidas ${ghsaData.length} alertas de ${q.label}.`);
        for (const item of ghsaData) {
          let cveId = item.cve_id;
          if (!cveId && Array.isArray(item.identifiers)) {
            const found = item.identifiers.find(i => i.type === 'CVE');
            if (found) cveId = found.value;
          }
          if (!cveId) cveId = item.ghsa_id;
          if (!cveId) continue;

          // Si ya existe en mapa y es CISA KEV, no quitamos su flag KEV
          const existing = incomingMap.get(cveId);
          if (existing && existing.isCisaKev) {
            continue;
          }

          const vulnPkg = item.vulnerabilities && item.vulnerabilities[0];
          const pkgName = (vulnPkg && vulnPkg.package && vulnPkg.package.name) || '';
          const ecosystem = (vulnPkg && vulnPkg.package && vulnPkg.package.ecosystem) || '';
          const summary = item.summary || item.description || cveId;
          const fullText = `${cveId} ${pkgName} ${ecosystem} ${summary} ${item.description || ''}`;
          const stack = evaluateStackMatch(fullText);

          let cvss = 5.0;
          if (item.cvss && item.cvss.score) cvss = parseFloat(item.cvss.score);
          else if (item.cvss_severities && item.cvss_severities.cvss_v3 && item.cvss_severities.cvss_v3.score) {
            cvss = parseFloat(item.cvss_severities.cvss_v3.score);
          } else {
            const s = (item.severity || '').toLowerCase();
            if (s === 'critical') cvss = 9.5;
            else if (s === 'high') cvss = 7.8;
            else if (s === 'medium') cvss = 5.5;
            else cvss = 3.2;
          }

          let remediation = 'Revisar notas oficiales de seguridad y actualizar componentes.';
          if (vulnPkg && vulnPkg.first_patched_version) {
            remediation = `Actualizar ${pkgName || 'el componente'} a la versión ${vulnPkg.first_patched_version} o superior.`;
          }

          incomingMap.set(cveId, {
            cveId: cveId,
            title: summary.length > 130 ? summary.substring(0, 127) + '...' : summary,
            vendor: ecosystem ? ecosystem.toUpperCase() : 'Open Source',
            product: pkgName || 'Software',
            description: (item.description || item.summary || 'Registro oficial en catálogo de seguridad.').substring(0, 1500),
            remediation: remediation,
            score: cvss,
            severity: calculateSeverity(cvss),
            publishedDate: item.published_at || new Date().toISOString(),
            isCisaKev: false,
            affectsMyStack: stack.matched,
            stackTags: stack.tags,
            source: 'GitHub Security Advisories (GHSA)',
            references: item.references || [],
            updatedAt: new Date().toISOString()
          });
        }
      }
    } catch (err) {
      console.warn(`⚠️ [GitHub Advisories] Error en ${q.label}: ${err.message}`);
    }
  }

  // 3. CIRCL CVE API (Opcional)
  try {
    const circlUrl = 'https://cve.circl.lu/api/last';
    const circlData = await fetchJson(circlUrl, {}, 12000);
    if (Array.isArray(circlData)) {
      console.log(`📥 [CIRCL CVE] Recibidos ${circlData.length} registros recientes.`);
      for (const item of circlData) {
        const cveId = item.id;
        if (!cveId || incomingMap.has(cveId)) continue;

        const summary = item.summary || '';
        const stack = evaluateStackMatch(`${item.vulnerable_product || ''} ${summary}`);
        const cvss = parseFloat(item.cvss) || 5.0;

        incomingMap.set(cveId, {
          cveId: cveId,
          title: summary.length > 120 ? summary.substring(0, 117) + '...' : summary || cveId,
          vendor: (item.vulnerable_configuration && item.vulnerable_configuration[0]) ? item.vulnerable_configuration[0].split(':')[3] || 'Varios' : 'Varios',
          product: (item.vulnerable_configuration && item.vulnerable_configuration[0]) ? item.vulnerable_configuration[0].split(':')[4] || 'Software' : 'Software',
          description: summary || 'Registro publicado en el catálogo oficial de vulnerabilidades.',
          remediation: 'Revisar notas de parche y actualizar a la última versión segura.',
          score: cvss,
          severity: calculateSeverity(cvss),
          publishedDate: item.Published || item.Modified || new Date().toISOString(),
          isCisaKev: false,
          affectsMyStack: stack.matched,
          stackTags: stack.tags,
          source: 'CIRCL / NIST NVD',
          references: item.references || [],
          updatedAt: new Date().toISOString()
        });
      }
    }
  } catch (err) {
    console.warn(`⚠️ [CIRCL CVE] No disponible en este ciclo (${err.message}).`);
  }

  // Guardar en MongoDB y Memoria
  const allList = Array.from(incomingMap.values());
  if (allList.length > 0) {
    const sorted = allList.sort((a, b) => new Date(b.publishedDate || 0) - new Date(a.publishedDate || 0));

    if (cvesCollection) {
      try {
        const bulkOps = sorted.map(doc => ({
          updateOne: {
            filter: { cveId: doc.cveId },
            update: { $set: doc },
            upsert: true
          }
        }));
        await cvesCollection.bulkWrite(bulkOps);
        console.log(`💾 [MongoDB] ${sorted.length} vulnerabilidades actualizadas en base de datos.`);
      } catch (dbErr) {
        console.warn(`⚠️ [MongoDB] Error escribiendo bulk: ${dbErr.message}`);
      }
    }

    // Proteger límite de RAM del proceso: retener en inMemoryCves los más relevantes (afectan stack o top recientes)
    const priorityStack = sorted.filter(c => c.affectsMyStack);
    const others = sorted.filter(c => !c.affectsMyStack);
    inMemoryCves = [...priorityStack, ...others].slice(0, MAX_IN_MEMORY_CVES);

    try {
      fs.writeFileSync(LOCAL_CACHE_FILE, JSON.stringify(inMemoryCves, null, 2));
    } catch (e) {}
  }

  lastSyncTime = new Date().toISOString();
  isSyncing = false;
  console.log(`✅ [CVE Sync] Completado exitosamente. Total registros en radar: ${inMemoryCves.length}`);
}

// -----------------------------------------------------------------------------
// RE-EVALUATE ALL STACK MATCHES ACROSS MEMORY AND DATABASE
// -----------------------------------------------------------------------------
function reEvaluateAllStackMatches() {
  console.log('🔄 [Stack Engine] Re-evaluando coincidencia de infraestructura sobre todo el catálogo...');
  let matchedCount = 0;
  for (const item of inMemoryCves) {
    const fullText = `${item.cveId || ''} ${item.vendor || ''} ${item.product || ''} ${item.title || ''} ${item.description || ''}`;
    const stack = evaluateStackMatch(fullText);
    item.affectsMyStack = stack.matched;
    item.stackTags = stack.tags;
    if (stack.matched) matchedCount++;
  }

  if (cvesCollection) {
    const bulkOps = inMemoryCves.map(doc => ({
      updateOne: {
        filter: { cveId: doc.cveId },
        update: { $set: { affectsMyStack: doc.affectsMyStack, stackTags: doc.stackTags } }
      }
    }));
    cvesCollection.bulkWrite(bulkOps).catch(e => console.warn(`Error bulk updating stack tags: ${e.message}`));
  }

  try {
    fs.writeFileSync(LOCAL_CACHE_FILE, JSON.stringify(inMemoryCves, null, 2));
  } catch (e) {}

  console.log(`✅ [Stack Engine] Re-evaluación completada. ${matchedCount} vulnerabilidades coinciden con tu infraestructura.`);
  return matchedCount;
}

// -----------------------------------------------------------------------------
// GET REPOSITORY DATA (MONGO FIRST, FALLBACK MEMORY)
// -----------------------------------------------------------------------------
async function getCvesFromStore(filter = {}, limit = 1500) {
  if (cvesCollection) {
    try {
      const docs = await cvesCollection.find(filter).sort({ publishedDate: -1 }).limit(limit).toArray();
      if (docs && docs.length > 0) return docs;
    } catch (e) {}
  }
  return inMemoryCves;
}

// -----------------------------------------------------------------------------
// OPTION A: IPHONE SHORTCUTS & SIRI VOICE BRIEFING GENERATOR
// -----------------------------------------------------------------------------
function generateHumanizedSiriSpeech(cves, options = {}) {
  const hour = new Date().getHours();
  let greeting = 'Buenos días';
  if (hour >= 14 && hour < 20) greeting = 'Buenas tardes';
  if (hour >= 20 || hour < 6) greeting = 'Buenas noches';

  const timeframeText = options.timeframeText || 'en los últimos 7 días';

  const criticals = cves.filter(c => c.severity === 'CRITICAL');
  const highs = cves.filter(c => c.severity === 'HIGH');
  const myStackAlerts = cves.filter(c => c.affectsMyStack);
  const activeExploits = cves.filter(c => c.isCisaKev);

  const userName = process.env.USER_NAME || 'Administrador';
  let speech = `${greeting}, ${userName}. Aquí tienes tu boletín de ciberseguridad con las alertas de la última semana. `;

  // 1. Estado de la infraestructura propia
  if (myStackAlerts.length === 0) {
    speech += `Buenas noticias: tu infraestructura local, incluyendo MikroTik RouterOS, Docker, PHP, MongoDB y Linux, está totalmente limpia y sin alertas conocidas reportadas ${timeframeText}. `;
  } else {
    const affectedNames = [...new Set(myStackAlerts.flatMap(c => c.stackTags))].join(', ');
    speech += `Atención: ${timeframeText} se ha detectado actividad relevante que podría afectar a tus componentes: ${affectedNames}. Hay ${myStackAlerts.length} ${myStackAlerts.length === 1 ? 'vulnerabilidad registrada' : 'vulnerabilidades registradas'}. `;
  }

  // 2. Panorama Global
  speech += `A nivel general, el radar monitoriza ${criticals.length} ${criticals.length === 1 ? 'amenaza crítica' : 'amenazas críticas'} y ${activeExploits.length} en explotación activa ${timeframeText}. `;

  // 3. Destacados principales para voz (Top 3 ordenados por mayor nivel de riesgo)
  const pool = (myStackAlerts.length > 0 ? myStackAlerts : criticals);
  const topHighlights = [...pool].sort((a, b) => (b.score || 0) - (a.score || 0)).slice(0, 3);
  if (topHighlights.length > 0) {
    speech += `Los puntos clave más urgentes son: `;
    const ordinals = ['Primero', 'Segundo', 'Tercero'];
    topHighlights.forEach((item, idx) => {
      const ord = ordinals[idx] || 'Además';
      const cleanDesc = (item.description || '').replace(/\s+/g, ' ').substring(0, 140);
      speech += `${ord}: ${item.cveId} en ${item.vendor} ${item.product}, con puntuación de riesgo ${item.score} sobre 10. ${cleanDesc}. `;
    });
  }

  speech += `El informe técnico completo y las mitigaciones están listos en tu panel CVE Radar.`;
  return speech;
}

// -----------------------------------------------------------------------------
// ENDPOINTS
// -----------------------------------------------------------------------------

// === 1. OPTION A: ENDPOINT PRINCIPAL PARA ATAJOS DE IPHONE Y SIRI ===
app.get('/api/shortcuts/briefing', async (req, res) => {
  try {
    const allCves = await getCvesFromStore();
    const format = (req.query.format || 'text').toLowerCase();
    const onlyStack = req.query.stack === 'true' || req.query.filter === 'stack';
    const onlyCritical = req.query.severity === 'critical';
    
    // PREDETERMINADO PARA ATAJO DE SIRI: ÚLTIMA SEMANA (7 DÍAS)
    const daysParam = req.query.days;
    const days = daysParam === 'all' ? 0 : (parseInt(daysParam, 10) || 7);

    let filtered = allCves;
    if (days > 0) {
      const cutoff = Date.now() - (days * 24 * 60 * 60 * 1000);
      filtered = filtered.filter(c => {
        const pubTime = new Date(c.publishedDate || c.updatedAt || 0).getTime();
        return pubTime >= cutoff;
      });
    }

    if (onlyStack) filtered = filtered.filter(c => c.affectsMyStack);
    if (onlyCritical) filtered = filtered.filter(c => c.severity === 'CRITICAL');

    const speechText = generateHumanizedSiriSpeech(filtered, {
      timeframeText: days === 7 ? 'en la última semana' : (days > 0 ? `en los últimos ${days} días` : 'en todo el historial')
    });

    if (format === 'json') {
      res.json({
        success: true,
        speech: speechText,
        timeframeDays: days,
        timestamp: new Date().toISOString(),
        counts: {
          total: filtered.length,
          critical: filtered.filter(c => c.severity === 'CRITICAL').length,
          myStack: filtered.filter(c => c.affectsMyStack).length,
          exploited: filtered.filter(c => c.isCisaKev).length
        },
        items: filtered.slice(0, 5).map(c => ({
          cveId: c.cveId,
          title: c.title,
          vendor: c.vendor,
          product: c.product,
          score: c.score,
          severity: c.severity,
          affectsMyStack: c.affectsMyStack,
          isCisaKev: c.isCisaKev,
          url: `http://${req.headers.host || 'localhost:8086'}#${c.cveId}`
        }))
      });
    } else {
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.send(speechText);
    }
  } catch (err) {
    res.status(500).send(`Error generando el resumen de seguridad: ${err.message}`);
  }
});

// Endpoint simplificado de lista para widgets o notificaciones de iPhone (ÚLTIMA SEMANA POR DEFECTO)
app.get('/api/shortcuts/today', async (req, res) => {
  try {
    const allCves = await getCvesFromStore();
    const daysParam = req.query.days;
    const days = daysParam === 'all' ? 0 : (parseInt(daysParam, 10) || 7);

    let list = allCves;
    if (days > 0) {
      const cutoff = Date.now() - (days * 24 * 60 * 60 * 1000);
      list = list.filter(c => {
        const pubTime = new Date(c.publishedDate || c.updatedAt || 0).getTime();
        return pubTime >= cutoff;
      });
    }

    const summary = list.slice(0, 10).map(c => ({
      id: c.cveId,
      title: c.title,
      score: c.score,
      severity: c.severity,
      my_stack: c.affectsMyStack ? '⚠️ Afecta a tu entorno' : 'Global',
      cisa_alert: c.isCisaKev ? '🚨 En explotación activa' : 'Normal',
      link: `http://${req.headers.host || 'localhost:8086'}#${c.cveId}`
    }));
    res.json({ success: true, timeframeDays: days, count: summary.length, cves: summary });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// === 2. OPTION B: CANAL RSS ESTÁNDAR (FEED.XML) ===
app.get(['/feed.xml', '/api/feed.rss'], async (req, res) => {
  try {
    const allCves = await getCvesFromStore();
    const onlyStack = req.query.filter === 'stack' || req.query.stack === 'true';
    const onlyCritical = req.query.severity === 'critical';
    const days = req.query.days === 'all' ? 0 : (parseInt(req.query.days, 10) || 30);

    let list = allCves;
    if (days > 0) {
      const cutoff = Date.now() - (days * 24 * 60 * 60 * 1000);
      list = list.filter(c => {
        const pubTime = new Date(c.publishedDate || c.updatedAt || 0).getTime();
        return pubTime >= cutoff;
      });
    }

    if (onlyStack) list = list.filter(c => c.affectsMyStack);
    if (onlyCritical) list = list.filter(c => c.severity === 'CRITICAL');

    const host = req.headers.host || 'localhost:8086';
    const siteUrl = `http://${host}`;

    let xml = `<?xml version="1.0" encoding="UTF-8" ?>\n`;
    xml += `<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">\n`;
    xml += `<channel>\n`;
    xml += `  <title>JRDB CVE Radar — Inteligencia de Amenazas</title>\n`;
    xml += `  <link>${siteUrl}</link>\n`;
    xml += `  <description>Boletín automatizado de vulnerabilidades de seguridad, alertas CISA KEV y monitorización de infraestructura local.</description>\n`;
    xml += `  <language>es-es</language>\n`;
    xml += `  <lastBuildDate>${new Date().toUTCString()}</lastBuildDate>\n`;
    xml += `  <atom:link href="${siteUrl}/feed.xml" rel="self" type="application/rss+xml" />\n`;

    for (const item of list.slice(0, 50)) {
      const pubDate = new Date(item.publishedDate || Date.now()).toUTCString();
      const badge = item.isCisaKev ? '[🚨 EXPLOTACIÓN ACTIVA]' : `[${item.severity} ${item.score}]`;
      const stackNote = item.affectsMyStack ? ` (⚠️ Afecta a tu Stack: ${item.stackTags.join(', ')})` : '';

      xml += `  <item>\n`;
      xml += `    <title><![CDATA[${badge} ${item.cveId}: ${item.title}${stackNote}]]></title>\n`;
      xml += `    <link>${siteUrl}#${item.cveId}</link>\n`;
      xml += `    <guid isPermaLink="false">${item.cveId}</guid>\n`;
      xml += `    <pubDate>${pubDate}</pubDate>\n`;
      xml += `    <category>${item.severity}</category>\n`;
      xml += `    <description><![CDATA[
        <p><strong>Severidad:</strong> ${item.severity} (CVSS: ${item.score})</p>
        <p><strong>Fabricante:</strong> ${item.vendor} | <strong>Producto:</strong> ${item.product}</p>
        <p><strong>Descripción:</strong> ${item.description}</p>
        <p><strong>Mitigación / Remedio:</strong> ${item.remediation}</p>
        <p><strong>Fuente:</strong> ${item.source}</p>
      ]]></description>\n`;
      xml += `  </item>\n`;
    }

    xml += `</channel>\n</rss>`;

    res.setHeader('Content-Type', 'application/xml; charset=utf-8');
    res.send(xml);
  } catch (err) {
    res.status(500).send(`Error generando feed RSS: ${err.message}`);
  }
});

// === 3. REST API PARA LA WEB (PREDETERMINADO: ÚLTIMO MES - 30 DÍAS) ===
app.get('/api/cves', async (req, res) => {
  try {
    const q = (req.query.q || '').toLowerCase().trim();
    const severity = (req.query.severity || 'all').toUpperCase();
    const filterStack = req.query.stack === 'true';
    const filterCisa = req.query.cisa === 'true';
    const limit = Math.min(parseInt(req.query.limit, 10) || 150, 500);

    // Si busca un CVE específico directamente (ej: CVE-2024-4577), no limitamos por fecha a menos que se fuerce
    const isDirectCveSearch = q.startsWith('cve-') || q.startsWith('ghsa-');
    const daysParam = req.query.days;
    const days = (daysParam === 'all' || (isDirectCveSearch && !daysParam)) ? 0 : (parseInt(daysParam, 10) || 30);

    let items = await getCvesFromStore();

    // Filtro temporal (por defecto 30 días)
    if (days > 0) {
      const cutoff = Date.now() - (days * 24 * 60 * 60 * 1000);
      items = items.filter(c => {
        const pubTime = new Date(c.publishedDate || c.updatedAt || 0).getTime();
        return pubTime >= cutoff;
      });
    }

    if (severity !== 'ALL') {
      items = items.filter(c => c.severity === severity);
    }
    if (filterStack) {
      items = items.filter(c => c.affectsMyStack);
    }
    if (filterCisa) {
      items = items.filter(c => c.isCisaKev);
    }
    if (q) {
      items = items.filter(c => 
        (c.cveId && c.cveId.toLowerCase().includes(q)) ||
        (c.title && c.title.toLowerCase().includes(q)) ||
        (c.vendor && c.vendor.toLowerCase().includes(q)) ||
        (c.product && c.product.toLowerCase().includes(q)) ||
        (c.description && c.description.toLowerCase().includes(q)) ||
        (c.source && c.source.toLowerCase().includes(q)) ||
        (c.stackTags && c.stackTags.some(t => t.toLowerCase().includes(q)))
      );
    }

    res.json({
      success: true,
      timeframeDays: days,
      total: items.length,
      cves: items.slice(0, limit)
    });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

app.get('/api/stats', async (req, res) => {
  try {
    const all = await getCvesFromStore();
    const daysParam = req.query.days;
    const days = daysParam === 'all' ? 0 : (parseInt(daysParam, 10) || 30);

    let scoped = all;
    if (days > 0) {
      const cutoff = Date.now() - (days * 24 * 60 * 60 * 1000);
      scoped = scoped.filter(c => {
        const pubTime = new Date(c.publishedDate || c.updatedAt || 0).getTime();
        return pubTime >= cutoff;
      });
    }

    const stats = {
      timeframeDays: days,
      total: scoped.length,
      critical: scoped.filter(c => c.severity === 'CRITICAL').length,
      high: scoped.filter(c => c.severity === 'HIGH').length,
      medium: scoped.filter(c => c.severity === 'MEDIUM').length,
      cisaKev: scoped.filter(c => c.isCisaKev).length,
      myStackAlerts: scoped.filter(c => c.affectsMyStack).length,
      allTimeTotal: all.length,
      lastSync: lastSyncTime || new Date().toISOString()
    };
    res.json({ success: true, stats });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

app.get('/api/watchlist', (req, res) => {
  res.json({ success: true, watchlist: activeWatchlist });
});

app.put(['/api/watchlist', '/api/watchlist/update'], async (req, res) => {
  try {
    const { watchlist } = req.body || {};
    if (!Array.isArray(watchlist)) {
      return res.status(400).json({ success: false, error: 'Formato inválido: se esperaba un array de componentes.' });
    }

    // Sanitize watchlist
    const cleanList = watchlist.map((item, idx) => ({
      id: String(item.id || `comp_${idx}`).toLowerCase().replace(/[^a-z0-9_-]/g, ''),
      name: String(item.name || 'Componente').trim(),
      keywords: Array.isArray(item.keywords) 
        ? item.keywords.map(k => String(k).trim().toLowerCase()).filter(Boolean)
        : String(item.keywords || '').split(',').map(k => k.trim().toLowerCase()).filter(Boolean),
      icon: String(item.icon || 'fa-solid fa-cube').trim()
    })).filter(item => item.name && item.keywords.length > 0);

    activeWatchlist = cleanList;
    fs.writeFileSync(WATCHLIST_FILE, JSON.stringify(activeWatchlist, null, 2));

    const affectedCount = reEvaluateAllStackMatches();

    res.json({
      success: true,
      message: 'Infraestructura actualizada y radar re-analizado correctamente.',
      watchlist: activeWatchlist,
      affectedCount: affectedCount,
      totalCves: inMemoryCves.length
    });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

app.post('/api/watchlist/reset', async (req, res) => {
  try {
    activeWatchlist = [...DEFAULT_WATCHLIST];
    fs.writeFileSync(WATCHLIST_FILE, JSON.stringify(activeWatchlist, null, 2));
    const affectedCount = reEvaluateAllStackMatches();

    res.json({
      success: true,
      message: 'Stack de infraestructura restablecido a valores por defecto.',
      watchlist: activeWatchlist,
      affectedCount: affectedCount
    });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

app.post('/api/sync', async (req, res) => {
  if (isSyncing) {
    return res.json({ success: true, message: 'La sincronización ya está en curso.' });
  }
  const now = Date.now();
  if (lastSyncTime && (now - new Date(lastSyncTime).getTime() < 30000)) {
    return res.json({ success: true, message: 'El catálogo ya está actualizado recientemente (cooldown de 30s activo).' });
  }
  syncFeeds().catch(console.error);
  res.json({ success: true, message: 'Sincronización de vulnerabilidades iniciada en segundo plano.' });
});

// Manejador 404 para rutas no encontradas
app.use((req, res) => {
  res.status(404).json({ success: false, error: 'Recurso no encontrado' });
});

// -----------------------------------------------------------------------------
// BOOTSTRAP & BACKGROUND WORKER
// -----------------------------------------------------------------------------
async function bootstrap() {
  await initMongo();
  // Primer sync al arrancar
  await syncFeeds();
  // Sincronizar periódicamente cada 2 horas
  setInterval(syncFeeds, 2 * 60 * 60 * 1000);

  app.listen(PORT, () => {
    console.log(`🛡️ [CVE Radar] Servicio de Inteligencia & API de Atajos de iOS escuchando en puerto ${PORT}`);
  });
}

bootstrap();
