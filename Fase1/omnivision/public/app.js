document.addEventListener('DOMContentLoaded', () => {
  let logsStore = [];
  let isStreamPaused = false;
  let activeFilter = 'all';
  let activeTimeRange = 'all';
  let searchQuery = '';
  let ws = null;
  let activityChartInstance = null;
  let portsChartInstance = null;
  let worldMap = null;
  let mapMarkers = {}; // Store markers by IP

  // DOM Elements
  const logsTbody = document.getElementById('logsTbody');
  const searchInput = document.getElementById('searchInput');
  const timeRangeSelect = document.getElementById('timeRangeSelect');
  const filterBadges = document.getElementById('filterBadges');
  const btnToggleStream = document.getElementById('btnToggleStream');
  const btnClearLogs = document.getElementById('btnClearLogs');
  const connectionStatus = document.getElementById('connectionStatus');
  const topAttackersBody = document.getElementById('topAttackersBody');
  const guideModal = document.getElementById('guideModal');
  const btnGuide = document.getElementById('btnGuide');
  const btnCloseModal = document.getElementById('btnCloseModal');
  const btnCopyScript = document.getElementById('btnCopyScript');
  const scriptSnippet = document.getElementById('scriptSnippet');
  
  // CSV & Alerts & SOC Elements
  const btnMenuToggle = document.getElementById('btnMenuToggle');
  const dropdownMenu = document.getElementById('dropdownMenu');
  const btnExportCsv = document.getElementById('btnExportCsv');
  const btnToggleAlerts = document.getElementById('btnToggleAlerts');
  const btnSocMode = document.getElementById('btnSocMode');
  
  // Settings Modal Elements
  const settingsModal = document.getElementById('settingsModal');
  const btnSettings = document.getElementById('btnSettings');
  const btnCloseSettings = document.getElementById('btnCloseSettings');
  const chkEnableRotation = document.getElementById('chkEnableRotation');
  const timeRotation = document.getElementById('timeRotation');
  const btnSaveSettings = document.getElementById('btnSaveSettings');

  // Alias Modal Elements
  const aliasModal = document.getElementById('aliasModal');
  const btnAlias = document.getElementById('btnAlias');
  const btnCloseAliasModal = document.getElementById('btnCloseAliasModal');
  const btnCancelAlias = document.getElementById('btnCancelAlias');
  const btnSaveAlias = document.getElementById('btnSaveAlias');
  const btnAddAlias = document.getElementById('btnAddAlias');
  const aliasTbody = document.getElementById('aliasTbody');
  const newAliasPort = document.getElementById('newAliasPort');
  const newAliasName = document.getElementById('newAliasName');
  let currentAliases = {};

  // Side Panel Elements
  const sidePanel = document.getElementById('sidePanel');
  const sidePanelOverlay = document.getElementById('sidePanelOverlay');
  const btnCloseSidePanel = document.getElementById('btnCloseSidePanel');
  const sidePanelBody = document.getElementById('sidePanelBody');

  // Stats elements
  const statTotal = document.getElementById('statTotal');
  const statFirewall = document.getElementById('statFirewall');
  const statDhcp = document.getElementById('statDhcp');
  const statWarnings = document.getElementById('statWarnings');

  // Login Elements (Sesión por Cookie HttpOnly, sin tokens en localStorage)
  const loginModal = document.getElementById('loginModal');
  const mainApp = document.getElementById('mainApp');
  const loginForm = document.getElementById('loginForm');
  const loginPassword = document.getElementById('loginPassword');
  const loginError = document.getElementById('loginError');
  let isAuthenticated = false;

  function showToast(message, type = 'info') {
    let container = document.getElementById('omniToastContainer');
    if (!container) {
      container = document.createElement('div');
      container.id = 'omniToastContainer';
      container.style.cssText = 'position:fixed;bottom:20px;right:20px;z-index:9999;display:flex;flex-direction:column;gap:8px;max-width:360px;';
      document.body.appendChild(container);
    }
    const toast = document.createElement('div');
    const bgMap = { error: 'rgba(239,68,68,0.95)', success: 'rgba(16,185,129,0.95)', info: 'rgba(30,41,59,0.95)' };
    toast.style.cssText = `background:${bgMap[type] || bgMap.info};color:#fff;padding:10px 14px;border-radius:8px;font-size:0.82rem;box-shadow:0 8px 24px rgba(0,0,0,0.45);border:1px solid rgba(255,255,255,0.12);`;
    toast.textContent = String(message || '');
    container.appendChild(toast);
    setTimeout(() => toast.remove(), 4200);
  }

  // Enlace dinámico al Dashboard Principal sin forzar puerto :80
  let configuredDashboardUrl = '';
  fetch('/api/ui-config', { credentials: 'same-origin' })
    .then(r => r.ok ? r.json() : null)
    .then(cfg => {
      if (cfg && cfg.dashboardUrl) configuredDashboardUrl = cfg.dashboardUrl;
    })
    .catch(() => {});

  function navigateToDashboard(e) {
    if (e) e.preventDefault();
    const target = configuredDashboardUrl || `${window.location.protocol}//${window.location.hostname}/`;
    window.location.href = target;
  }
  const btnBackDashboard = document.getElementById('btnBackDashboard');
  const btnBackDashboardMenu = document.getElementById('btnBackDashboardMenu');
  if (btnBackDashboard) btnBackDashboard.addEventListener('click', navigateToDashboard);
  if (btnBackDashboardMenu) btnBackDashboardMenu.addEventListener('click', navigateToDashboard);

  // Cerrar modales activos y panel lateral con Escape
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      document.querySelectorAll('.modal-overlay.active').forEach(m => {
        if (m.id !== 'loginModal') m.classList.remove('active');
      });
      if (sidePanel && sidePanel.classList.contains('active')) closeSidePanel();
    }
  });

  // Actualizar banner real #idsAlertBanner ante eventos de Suricata IDS
  function updateIdsAlertBanner(logObj) {
    if (!logObj) return;
    const isIds = logObj.vendor === 'Suricata IDS' || String(logObj.topics || '').startsWith('ids') || String(logObj.message || '').includes('[IDS ALERT]');
    if (!isIds) return;
    const banner = document.getElementById('idsAlertBanner');
    if (!banner) return;
    const tsEl = document.getElementById('idsAlertTimestamp');
    const msgEl = document.getElementById('idsAlertMsg');
    const srcEl = document.getElementById('idsAlertSrc');
    const dstEl = document.getElementById('idsAlertDst');
    const sevEl = document.getElementById('idsAlertSeverity');

    if (tsEl) tsEl.textContent = formatTimestamp(logObj.timestamp);
    if (msgEl) msgEl.textContent = logObj.message || 'Alerta IDS detectada';
    const flowMatch = String(logObj.message || '').match(/(\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?)\s*->\s*(\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?)/);
    if (srcEl) srcEl.textContent = flowMatch ? flowMatch[1] : (logObj.host || '--');
    if (dstEl) dstEl.textContent = flowMatch ? flowMatch[2] : '--';
    if (sevEl) sevEl.textContent = (logObj.severity || 'warning').toUpperCase();
    banner.style.display = 'flex';
  }

  // Verificar sesión activa vía Cookie HttpOnly
  verifyStoredSession();

  loginForm.addEventListener('submit', (e) => {
    e.preventDefault();
    const pwd = loginPassword.value;
    doLogin(pwd);
  });

  function isPrivateIp(ip) {
    if (!ip || typeof ip !== 'string') return true;
    return (
      ip.startsWith('192.168.') ||
      ip.startsWith('10.') ||
      ip.startsWith('127.') ||
      ip.startsWith('169.254.') ||
      /^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(ip) ||
      /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(ip)
    );
  }

  function escapeHtmlSafe(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function isBlockOrSecurityLog(logObj) {
    if (!logObj) return false;
    if (logObj.severity === 'firewall' || logObj.severity === 'critical' || logObj.isIds) return true;
    const topic = String(logObj.topic || '');
    const msg = String(logObj.message || '');
    if (/firewall|ids|suricata/i.test(topic)) return true;
    return /\b(drop|dropped|block|blocked|denied|reject|rejected|blacklist|ids alert|iiot-block|mgmt-denied)\b/i.test(msg);
  }

  function extractNetworkEndpoints(logObj) {
    if (!logObj || !logObj.message || !isBlockOrSecurityLog(logObj)) return;
    const msg = String(logObj.message);
    // Matches both MikroTik (src:p->dst:p) and Suricata (src:p -> dst:p)
    const flowRegex = /\b(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?\s*->\s*(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?\b/;
    const flowMatch = msg.match(flowRegex);
    if (flowMatch) {
      logObj.atkSrcIp = flowMatch[1];
      logObj.atkDestIp = flowMatch[2];
      logObj.atkDestPort = flowMatch[3] ? `:${flowMatch[3]}` : '';
      logObj.atkIsExternal = !isPrivateIp(logObj.atkSrcIp);
      logObj.atkIsIds = Boolean(logObj.isIds || logObj.severity === 'critical' || /IDS ALERT|suricata/i.test(msg));
      if (logObj.atkIsExternal) {
        const isLive = Boolean(logObj._isLiveEvent);
        plotIpOnMap(logObj.atkSrcIp, logObj.atkIsIds ? 'critical' : 'warning', {
          drawArc: isLive,
          eventTimeMs: logObj.timeMs
        });
      }
      return;
    }

    // Fallback for single-IP security / blacklist / IDS logs
    const singleIpMatch = msg.match(/\b((?:\d{1,3}\.){3}\d{1,3})\b/);
    if (singleIpMatch) {
      logObj.atkSrcIp = singleIpMatch[1];
      logObj.atkDestIp = logObj.host || 'Router';
      logObj.atkDestPort = '';
      logObj.atkIsExternal = !isPrivateIp(logObj.atkSrcIp);
      logObj.atkIsIds = Boolean(logObj.isIds || logObj.severity === 'critical' || /IDS ALERT|suricata/i.test(msg));
      if (logObj.atkIsExternal) {
        const isLive = Boolean(logObj._isLiveEvent);
        plotIpOnMap(logObj.atkSrcIp, logObj.atkIsIds ? 'critical' : 'warning', {
          drawArc: isLive,
          eventTimeMs: logObj.timeMs
        });
      }
    }
  }

  function updateRadarThreatCounter() {
    const el = document.getElementById('radarThreatCount');
    if (!el) return;
    const count = Object.keys(mapMarkers).length;
    el.textContent = `${count} ${count === 1 ? 'IP externa' : 'IPs externas'}`;
  }

  const HOME_COORDS = [40.4168, -3.7038]; // Ubicación base del router (España)
  const activeAttackArcs = {}; // ip -> { layers: [baseArc, pulseArc], timer }
  let radarArcTtlMinutes = parseInt(localStorage.getItem('omnivision_radar_arc_ttl') || '10', 10) || 10;

  function removeAttackArc(ip) {
    const entry = activeAttackArcs[ip];
    if (!entry) return;
    if (entry.timer) clearTimeout(entry.timer);
    if (worldMap && entry.layers) {
      entry.layers.forEach(layer => {
        try { worldMap.removeLayer(layer); } catch (e) {}
      });
    }
    delete activeAttackArcs[ip];
  }

  function showActiveAttackArc(ip, fromCoords, isCrit, remainingMs) {
    if (!worldMap || !ip || !fromCoords) return;

    const ttlMs = typeof remainingMs === 'number' ? remainingMs : radarArcTtlMinutes * 60 * 1000;
    if (ttlMs <= 0) {
      removeAttackArc(ip);
      return;
    }

    // If arc already exists for this IP, refresh its expiration timer
    if (activeAttackArcs[ip]) {
      clearTimeout(activeAttackArcs[ip].timer);
      activeAttackArcs[ip].timer = setTimeout(() => removeAttackArc(ip), ttlMs);
      return;
    }

    const arcColor = isCrit ? '#ff4d6d' : '#f06478';
    const arcPoints = buildCurvedArc(fromCoords, HOME_COORDS, 36);

    // 1. Clearly visible smooth fiber-optic guide curve
    const baseArc = L.polyline(arcPoints, {
      color: arcColor,
      weight: isCrit ? 2.0 : 1.6,
      opacity: isCrit ? 0.48 : 0.38,
      lineCap: 'round',
      interactive: false,
      className: 'attack-arc-base'
    }).addTo(worldMap);

    // 2. Sleek traveling comet / data-packet beam along the curve
    const pulseArc = L.polyline(arcPoints, {
      color: isCrit ? '#ff6b81' : '#fb7185',
      weight: isCrit ? 3.4 : 2.8,
      opacity: 0.95,
      lineCap: 'round',
      interactive: false,
      className: isCrit ? 'attack-arc-crit' : 'attack-arc-line'
    }).addTo(worldMap);

    // Normalize SVG path length to 100 so the comet animation is smooth regardless of arc distance
    if (pulseArc._path) {
      pulseArc._path.setAttribute('pathLength', '100');
    }

    activeAttackArcs[ip] = {
      layers: [baseArc, pulseArc],
      timer: setTimeout(() => removeAttackArc(ip), ttlMs)
    };
  }

  function refreshRecentRadarArcs() {
    Object.keys(activeAttackArcs).forEach(ip => removeAttackArc(ip));
    const ttlMs = radarArcTtlMinutes * 60 * 1000;
    const now = Date.now();
    const seen = new Set();

    for (const logObj of logsStore) {
      if (!logObj.atkSrcIp || !logObj.atkIsExternal) continue;
      if (seen.has(logObj.atkSrcIp)) continue;
      const age = now - (logObj.timeMs || 0);
      if (age >= 0 && age < ttlMs) {
        seen.add(logObj.atkSrcIp);
        plotIpOnMap(logObj.atkSrcIp, logObj.atkIsIds ? 'critical' : 'warning', {
          drawArc: true,
          remainingMs: ttlMs - age
        });
      }
    }
  }

  function buildCurvedArc(fromCoords, toCoords, steps = 28) {
    const [lat1, lng1] = fromCoords;
    const [lat2, lng2] = toCoords;
    const midLat = (lat1 + lat2) / 2;
    const midLng = (lng1 + lng2) / 2;
    const dLat = lat2 - lat1;
    const dLng = lng2 - lng1;
    const dist = Math.sqrt(dLat * dLat + dLng * dLng);

    // Perpendicular offset proportional to distance for a natural geodesic-like curve
    const curvature = Math.min(Math.max(dist * 0.22, 2.5), 24);
    const norm = dist || 1;
    let ctrlLat = midLat + (Math.abs(dLng) / norm) * curvature;
    const ctrlLng = midLng - (dLat / norm) * (curvature * 0.35);
    ctrlLat = Math.max(-80, Math.min(82, ctrlLat));

    const points = [];
    for (let i = 0; i <= steps; i++) {
      const t = i / steps;
      const inv = 1 - t;
      const lat = inv * inv * lat1 + 2 * inv * t * ctrlLat + t * t * lat2;
      const lng = inv * inv * lng1 + 2 * inv * t * ctrlLng + t * t * lng2;
      points.push([lat, lng]);
    }
    return points;
  }

  function updateRadarCountriesBar() {
    const bar = document.getElementById('radarTopCountries');
    if (!bar) return;
    const countryCounts = {};
    Object.keys(mapMarkers).forEach(ip => {
      const geo = geoIpCache[ip];
      if (!geo || !geo.country || geo.country === 'LAN' || geo.country === 'UNK') return;
      const code = geo.country;
      if (!countryCounts[code]) {
        countryCounts[code] = { code, name: geo.country_name || code, count: 0 };
      }
      countryCounts[code].count++;
    });

    const topCountries = Object.values(countryCounts).sort((a, b) => b.count - a.count).slice(0, 6);
    if (topCountries.length === 0) {
      bar.innerHTML = '<span class="radar-countries-label">Top Países:</span><span class="radar-countries-empty">Esperando tráfico externo...</span>';
      return;
    }

    const pills = topCountries.map(c => {
      const flag = getFlagEmoji(c.code);
      const safeName = escapeHtmlSafe(c.name);
      const safeCode = escapeHtmlSafe(c.code);
      return `<span class="country-pill" title="${safeName}">${flag} ${safeCode} (${c.count})</span>`;
    }).join('');
    bar.innerHTML = `<span class="radar-countries-label">Top Países:</span>${pills}`;
  }

  function focusIpOnRadar(ip) {
    if (!worldMap || !ip) return;
    const marker = mapMarkers[ip];
    if (marker) {
      const latlng = marker.getLatLng();
      worldMap.flyTo(latlng, 5, { duration: 1.0 });
      marker.openPopup();
      showActiveAttackArc(ip, [latlng.lat, latlng.lng], false);
    } else if (!isPrivateIp(ip)) {
      plotIpOnMap(ip, 'warning', { drawArc: true }).then(() => {
        const m = mapMarkers[ip];
        if (m) {
          worldMap.flyTo(m.getLatLng(), 5, { duration: 1.0 });
          m.openPopup();
        }
      });
    }
  }

  function initMap() {
    if (document.getElementById('worldMap') && !worldMap) {
      worldMap = L.map('worldMap', { zoomControl: true }).setView([25, 10], 2);
      
      // Use OpenStreetMap with a CSS invert filter to get a free Dark map without API keys
      L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
        attribution: '&copy; OpenStreetMap',
        className: 'dark-map-tiles',
        maxZoom: 19
      }).addTo(worldMap);

      // Home Router Marker
      const homeMarker = L.circleMarker(HOME_COORDS, {
        radius: 7,
        fillColor: '#00f2fe',
        color: '#ffffff',
        weight: 2,
        opacity: 1,
        fillOpacity: 0.9
      }).addTo(worldMap);
      homeMarker.bindPopup('<div style="background:#121a2c; color:#fff; border-radius:4px; padding:4px;"><strong style="color:#00f2fe">🛡️ Router MikroTik (Destino)</strong><br>OmniVision SOC</div>');

      const btnResetRadar = document.getElementById('btnResetRadar');
      if (btnResetRadar) {
        btnResetRadar.addEventListener('click', () => {
          if (worldMap) worldMap.setView([25, 10], 2);
        });
      }

      const radarArcTtlSelect = document.getElementById('radarArcTtl');
      if (radarArcTtlSelect) {
        radarArcTtlSelect.value = String(radarArcTtlMinutes);
        radarArcTtlSelect.addEventListener('change', () => {
          const val = parseInt(radarArcTtlSelect.value, 10);
          if (Number.isFinite(val) && val > 0) {
            radarArcTtlMinutes = val;
            localStorage.setItem('omnivision_radar_arc_ttl', String(val));
            refreshRecentRadarArcs();
          }
        });
      }

      setTimeout(() => {
        if (worldMap) worldMap.invalidateSize();
      }, 250);

      window.addEventListener('resize', () => {
        if (worldMap) worldMap.invalidateSize();
      });
    }
  }

  const geoIpCache = {};
  const geoIpInFlight = {};
  let appSettings = {};

  async function fetchBackendGeoIp(ip) {
    if (geoIpCache[ip]) return geoIpCache[ip];
    if (geoIpInFlight[ip]) return geoIpInFlight[ip];
    geoIpInFlight[ip] = (async () => {
      try {
        const res = await fetch(`/api/geoip/${encodeURIComponent(ip)}`, {
          credentials: 'same-origin'
        });
        if (!res.ok) return null;
        const data = await res.json();
        if (data && data.success) {
          geoIpCache[ip] = data;
          return data;
        }
      } catch (e) {}
      return null;
    })().finally(() => {
      delete geoIpInFlight[ip];
    });
    return geoIpInFlight[ip];
  }

  async function plotIpOnMap(ip, severity, options = {}) {
    if (!worldMap || !ip || isPrivateIp(ip)) return;
    const isCrit = severity === 'critical';
    const shouldDrawArc = Boolean(options.drawArc);
    
    // If marker already exists, grow it slightly and optionally update the single active arc
    if (mapMarkers[ip]) {
      const marker = mapMarkers[ip];
      marker.setRadius(Math.min(marker.getRadius() + 1, 15)); // Grow slightly to show repeated attacks
      if (shouldDrawArc) {
        const ll = marker.getLatLng();
        showActiveAttackArc(ip, [ll.lat, ll.lng], isCrit, options.remainingMs);
      }
      return;
    }

    try {
      const geo = await fetchBackendGeoIp(ip);
      if (!geo || geo.private || geo.latitude === null || geo.longitude === null) return;

      const color = isCrit ? '#e05252' : '#d96b6b';
      
      const marker = L.circleMarker([geo.latitude, geo.longitude], {
        radius: isCrit ? 7 : 6,
        fillColor: color,
        color: '#fff',
        weight: 1,
        opacity: 1,
        fillOpacity: 0.8
      }).addTo(worldMap);

      const safeIp = escapeHtmlSafe(ip);
      const safeCity = escapeHtmlSafe(geo.city || '');
      const safeCountry = escapeHtmlSafe(geo.country_name || geo.country || '');
      const safeOrg = escapeHtmlSafe(geo.org || 'N/A');

      marker.bindPopup(`
        <div style="background:#121a2c; color:#fff; border-radius:4px; padding:6px;">
          <strong style="color:#00f2fe">${safeIp}</strong><br>
          ${safeCity ? `${safeCity}, ` : ''}${safeCountry}<br>
          <span style="font-size:0.75rem; color:#94a3b8;">ISP: ${safeOrg}</span>
        </div>
      `);

      // Show curved animated arc for recent external attempts (auto-expires after TTL)
      if (shouldDrawArc) {
        showActiveAttackArc(ip, [geo.latitude, geo.longitude], isCrit, options.remainingMs);
      }

      mapMarkers[ip] = marker;
      updateRadarThreatCounter();
      updateRadarCountriesBar();
      
    } catch (err) {
      console.error('GeoIP Error:', err);
    }
  }

  function startAuthenticatedApp() {
    loginModal.classList.remove('active');
    mainApp.style.display = 'flex';
    initMap();
    fetchSettings();
    fetchInitialLogs();
    fetchSuricataRulesStatus();
    connectWebSocket();
  }

  function verifyStoredSession() {
    fetch('/api/auth/me', {
      credentials: 'same-origin'
    })
    .then(res => res.ok ? res.json() : { success: false })
    .then(data => {
      if (data && data.success) {
        isAuthenticated = true;
        startAuthenticatedApp();
      } else {
        isAuthenticated = false;
      }
    })
    .catch(() => {
      isAuthenticated = false;
    });
  }

  function doLogin(password) {
    const btn = document.getElementById('btnLogin');
    if (btn) btn.textContent = 'Verificando...';

    fetch('/api/login', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password })
    })
    .then(res => res.json())
    .then(data => {
      if (data.success) {
        isAuthenticated = true;
        loginError.textContent = '';
        if (btn) btn.textContent = 'Desbloquear Panel';
        startAuthenticatedApp();
      } else {
        loginError.textContent = data.error || 'Contraseña incorrecta';
        if (btn) btn.textContent = 'Desbloquear Panel';
        loginPassword.value = '';
      }
    })
    .catch(err => {
      loginError.textContent = 'Error de conexión al servidor';
      if (btn) btn.textContent = 'Desbloquear Panel';
    });
  }

  function fetchSettings() {
    fetch('/api/settings', {
      credentials: 'same-origin'
    })
    .then(res => res.json())
    .then(data => {
      if (data.success && data.settings) {
        appSettings = data.settings;
        if (!appSettings.portAliases) appSettings.portAliases = {};
      }
    });
  }

  function fetchInitialLogs() {
    fetch('/api/logs?limit=10000', {
      credentials: 'same-origin'
    })
      .then(res => res.json())
      .then(data => {
        if (data.success && data.logs) {
          logsStore = data.logs.reverse(); // Newest first

          logsStore.forEach(logObj => {
            logObj.timeMs = new Date(logObj.timestamp).getTime();
            extractNetworkEndpoints(logObj);
          });

          const latestIds = logsStore.find(l => l.vendor === 'Suricata IDS' || String(l.topics || '').startsWith('ids'));
          if (latestIds) updateIdsAlertBanner(latestIds);

          refreshRecentRadarArcs();

          if (logsStore.length > 0) {
            lastLogReceivedTime = new Date(logsStore[0].timestamp).getTime();
          }

          updateStats();
          renderLogs();
        }
      })
      .catch(err => console.error('Error fetching logs:', err));
  }

  let lastLogReceivedTime = 0;

  async function connectWebSocket() {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    let wsUrl = `${protocol}//${window.location.host}/ws/logs`;

    try {
      const ticketRes = await fetch('/api/auth/ws-ticket', { method: 'POST', credentials: 'same-origin' });
      if (ticketRes.ok) {
        const tData = await ticketRes.json();
        if (tData && tData.ticket) {
          wsUrl = `${protocol}//${window.location.host}/ws/logs?ticket=${encodeURIComponent(tData.ticket)}`;
        }
      }
    } catch (_) {}

    setConnectionStatus('connecting', 'Conectando WebSocket...');
    ws = new WebSocket(wsUrl);

    ws.onopen = () => {
      setConnectionStatus('idle', 'Conectado (Esperando Tráfico UDP 514)');
    };

    ws.onmessage = (event) => {
      lastLogReceivedTime = Date.now();
      if (isStreamPaused) return;
      try {
        const logObj = JSON.parse(event.data);
        
        // Cache firewall / IDS IPs immediately to save CPU later
        logObj.timeMs = new Date(logObj.timestamp).getTime();
        logObj._isLiveEvent = true;
        extractNetworkEndpoints(logObj);
        // Handle system commands from the server
        if (logObj.type === 'sys_clear_panel') {
          logsStore = [];
          updateStats();
          renderLogs();
          return;
        }

        // Exclude system notification logs from resetting activity timer if desired
        if (logObj.host !== 'System') {
          setConnectionStatus('active', '⚡ Recibiendo Tráfico en Vivo');
        }
        logsStore.unshift(logObj); // Add to top
        
        // Mantener hasta 10,000 logs en memoria para las estadísticas
        if (logsStore.length > 10000) {
          logsStore.pop();
        }
        
        logsDirty = true;
        
        // Trigger visual pulse animation on metrics cards
        if (typeof triggerPulse === 'function') {
          triggerPulse(logObj.severity);
        }

        // Trigger Alert if enabled
        if (alertsEnabled) {
          if (logObj.severity === 'error' || logObj.severity === 'critical' || (logObj.topics && logObj.topics.includes('account'))) {
            updateIdsAlertBanner(logObj);
          triggerAlert(logObj);
          }
        }
      } catch (err) {
        console.error('Error parsing WebSocket message:', err);
      }
    };

    ws.onclose = () => {
      setConnectionStatus('offline', 'Desconectado - Reintentando en 3s...');
      setTimeout(connectWebSocket, 3000);
    };

    ws.onerror = () => {
      setConnectionStatus('offline', 'Error de conexión');
    };
  }

  // Throttle UI Updates to max 4 times per second for performance
  let logsDirty = false;
  setInterval(() => {
    if (logsDirty && !isStreamPaused) {
      updateStats();
      renderLogs();
      logsDirty = false;
    }
  }, 250);

  setInterval(updateTrafficActivityStatus, 2000);

  function updateTrafficActivityStatus() {
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    if (lastLogReceivedTime === 0) {
      setConnectionStatus('idle', 'Conectado (Esperando Tráfico UDP 514)');
      return;
    }
    const elapsedSec = Math.floor((Date.now() - lastLogReceivedTime) / 1000);

    if (elapsedSec <= 5) {
      setConnectionStatus('active', '⚡ Recibiendo Tráfico en Vivo');
    } else if (elapsedSec <= 60) {
      setConnectionStatus('idle', `Conectado (Último log hace ${elapsedSec}s)`);
    } else {
      const mins = Math.floor(elapsedSec / 60);
      if (mins < 60) {
        setConnectionStatus('idle', `Conectado (Último log hace ${mins} min)`);
      } else {
        const hours = Math.floor(mins / 60);
        setConnectionStatus('idle', `Conectado (Último log hace ${hours} h)`);
      }
    }
  }

  function setConnectionStatus(state, text) {
    const dot = connectionStatus.querySelector('.status-dot');
    const label = connectionStatus.querySelector('.status-text');
    label.textContent = text;

    if (state === 'active') {
      dot.style.backgroundColor = '#10b981';
      dot.classList.add('pulsing');
    } else if (state === 'idle') {
      dot.style.backgroundColor = '#38bdf8';
      dot.classList.remove('pulsing');
    } else if (state === 'connecting') {
      dot.style.backgroundColor = '#f59e0b';
      dot.classList.remove('pulsing');
    } else {
      dot.style.backgroundColor = '#ef4444';
      dot.classList.remove('pulsing');
    }
  }

  function updateStats() {
    statTotal.textContent = logsStore.length;
    statFirewall.textContent = logsStore.filter(l => l.severity === 'firewall').length;
    statDhcp.textContent = logsStore.filter(l => l.severity === 'dhcp').length;
    statWarnings.textContent = logsStore.filter(l => l.severity === 'warning' || l.severity === 'error' || l.severity === 'critical').length;
    
    try {
      if (typeof Chart !== 'undefined') {
        updateCharts();
      }
      updateTopAttackers();
      updateMikroTikTelemetry();
    } catch (err) {
      console.error('Charts or Attackers failed to update:', err);
    }
  }

  function formatShortTime(ts) {
    if (!ts) return '--';
    const d = new Date(ts);
    if (isNaN(d.getTime())) return '--';
    return d.toLocaleTimeString('es-ES', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  }

  function updateMikroTikTelemetry() {
    let latestNetwatch = null;
    let netwatchDrops = 0;
    let latestHealth = null;
    let latestWanIp = null;
    let wanIpChanges = 0;
    let iiotBlockCount = 0;
    let mgmtDeniedCount = 0;
    let latestIiotTs = null;

    for (let i = 0; i < logsStore.length; i++) {
      const log = logsStore[i];
      const tel = log.telemetry;
      if (!tel || !tel.type) continue;

      if (tel.type === 'netwatch_wan') {
        if (!latestNetwatch) latestNetwatch = log;
        if (tel.status === 'down') netwatchDrops++;
      } else if (tel.type === 'mk_health') {
        if (!latestHealth) latestHealth = log;
      } else if (tel.type === 'wan_ip_change') {
        if (!latestWanIp) latestWanIp = log;
        wanIpChanges++;
      } else if (tel.type === 'iiot_block') {
        iiotBlockCount++;
        if (!latestIiotTs) latestIiotTs = log.timestamp;
      } else if (tel.type === 'mgmt_denied') {
        mgmtDeniedCount++;
        if (!latestIiotTs) latestIiotTs = log.timestamp;
      }
    }

    // 1. Netwatch DIGI
    const elWanStatus = document.getElementById('telWanStatus');
    const elWanTarget = document.getElementById('telWanTarget');
    const elWanDrops = document.getElementById('telWanDrops');
    const elWanUpdated = document.getElementById('telWanUpdated');
    if (elWanStatus) {
      elWanStatus.classList.remove('up', 'down', 'unknown');
      if (latestNetwatch && latestNetwatch.telemetry) {
        const st = latestNetwatch.telemetry.status;
        if (st === 'up') {
          elWanStatus.textContent = 'ONLINE (UP)';
          elWanStatus.classList.add('up');
        } else if (st === 'down') {
          elWanStatus.textContent = 'CAÍDA (DOWN)';
          elWanStatus.classList.add('down');
        } else {
          elWanStatus.textContent = String(st || 'DESCONOCIDO').toUpperCase();
          elWanStatus.classList.add('unknown');
        }
        if (elWanTarget) elWanTarget.textContent = `Sonda ${latestNetwatch.telemetry.target || '1.1.1.1'} (30s)`;
        if (elWanUpdated) elWanUpdated.textContent = formatShortTime(latestNetwatch.timestamp);
      } else {
        elWanStatus.textContent = 'SIN DATOS';
        elWanStatus.classList.add('unknown');
      }
      if (elWanDrops) elWanDrops.textContent = String(netwatchDrops);
    }

    // 2. MK-HEALTH
    const elCpu = document.getElementById('telHealthCpu');
    const elMem = document.getElementById('telHealthMem');
    const elDisk = document.getElementById('telHealthDisk');
    const elUptime = document.getElementById('telHealthUptime');
    const elBl = document.getElementById('telHealthBlacklist');
    const elHealthUpdated = document.getElementById('telHealthUpdated');
    if (latestHealth && latestHealth.telemetry) {
      const h = latestHealth.telemetry;
      if (elCpu) elCpu.textContent = h.cpu || '--';
      if (elMem) elMem.textContent = h.freeMem || '--';
      if (elDisk) elDisk.textContent = h.freeDisk || '--';
      if (elUptime) elUptime.textContent = h.uptime || '--';
      if (elBl) elBl.textContent = h.blacklistCount !== null && h.blacklistCount !== undefined ? `BL: ${h.blacklistCount} IPs` : 'BL: --';
      if (elHealthUpdated) elHealthUpdated.textContent = formatShortTime(latestHealth.timestamp);
    }

    // 3. WAN-IP-CHANGE
    const elWanCurr = document.getElementById('telWanCurrentIp');
    const elWanOld = document.getElementById('telWanOldIp');
    const elWanChanges = document.getElementById('telWanIpChanges');
    const elWanIpUpdated = document.getElementById('telWanIpUpdated');
    if (elWanChanges) elWanChanges.textContent = `${wanIpChanges} cambio${wanIpChanges === 1 ? '' : 's'}`;
    if (latestWanIp && latestWanIp.telemetry) {
      if (elWanCurr) elWanCurr.textContent = latestWanIp.telemetry.newIp || '--';
      if (elWanOld) elWanOld.textContent = latestWanIp.telemetry.oldIp || '--';
      if (elWanIpUpdated) elWanIpUpdated.textContent = formatShortTime(latestWanIp.timestamp);
    }

    // 4. IIOT-BLOCK & MGMT-DENIED
    const elIiotCount = document.getElementById('telIiotBlockCount');
    const elMgmtCount = document.getElementById('telMgmtDeniedCount');
    const elIiotUpdated = document.getElementById('telIiotUpdated');
    if (elIiotCount) elIiotCount.textContent = String(iiotBlockCount);
    if (elMgmtCount) elMgmtCount.textContent = String(mgmtDeniedCount);
    if (elIiotUpdated && latestIiotTs) elIiotUpdated.textContent = formatShortTime(latestIiotTs);
  }

  function triggerPulse(type) {
    let cardId = '';
    let pulseClass = '';
    
    if (type === 'firewall') { cardId = 'cardFirewall'; pulseClass = 'pulse-firewall'; }
    else if (type === 'dhcp') { cardId = 'cardDhcp'; pulseClass = 'pulse-dhcp'; }
    else if (type === 'error' || type === 'critical' || type === 'warning') { cardId = 'cardWarnings'; pulseClass = 'pulse-warning'; }
    else { cardId = 'cardTotal'; pulseClass = 'pulse-total'; }

    const card = document.getElementById(cardId);
    if (card) {
      card.classList.remove(pulseClass);
      void card.offsetWidth; // trigger reflow
      card.classList.add(pulseClass);
    }
    
    // Always pulse total as well
    if (type !== 'total' && type !== 'info') {
      const cardTot = document.getElementById('cardTotal');
      if (cardTot) {
        cardTot.classList.remove('pulse-total');
        void cardTot.offsetWidth;
        cardTot.classList.add('pulse-total');
      }
    }
  }

  const geoCache = {};

  async function resolveGeoIP(ip) {
    if (isPrivateIp(ip)) {
      geoCache[ip] = { code: 'LAN', emoji: '🏠' };
      return;
    }
    try {
      const data = await fetchBackendGeoIp(ip);
      if (data && data.country && data.country !== 'UNK') {
        geoCache[ip] = { code: data.country, emoji: getFlagEmoji(data.country) };
        return;
      }
    } catch (e) {}
    geoCache[ip] = { code: 'UNK', emoji: '🏴‍☠️' };
  }

  function getFlagEmoji(countryCode) {
    if (!countryCode || countryCode.length !== 2) return '🏴‍☠️';
    const codePoints = countryCode.toUpperCase().split('').map(char => 127397 + char.charCodeAt(0));
    return String.fromCodePoint(...codePoints);
  }

  let currentIpScope = 'all'; // 'all' | 'external' | 'internal'

  const ipScopeTabs = document.getElementById('ipScopeTabs');
  if (ipScopeTabs) {
    ipScopeTabs.addEventListener('click', (e) => {
      const tab = e.target.closest('.ip-tab');
      if (!tab) return;
      currentIpScope = tab.getAttribute('data-ip-scope') || 'all';
      ipScopeTabs.querySelectorAll('.ip-tab').forEach(btn => {
        btn.classList.toggle('active', btn === tab);
      });
      updateTopAttackers();
    });
  }

  function updateTopAttackers() {
    const attackers = {};
    const oneHourAgo = Date.now() - 60 * 60 * 1000;
    const windowBadge = document.getElementById('topIpsWindowBadge');

    // Include firewall, blocked, and Suricata IDS logs with extracted source IP
    let candidateLogs = logsStore.filter(l => l.atkSrcIp && l.timeMs > oneHourAgo);
    let usingFallbackAll = false;
    if (candidateLogs.length === 0) {
      candidateLogs = logsStore.filter(l => l.atkSrcIp);
      usingFallbackAll = candidateLogs.length > 0;
    }

    if (windowBadge) {
      windowBadge.textContent = usingFallbackAll ? 'Historial cargado' : 'Última 1h';
    }

    candidateLogs.forEach(log => {
      const srcIp = log.atkSrcIp;
      const target = `${log.atkDestIp || ''}${log.atkDestPort || ''}` || 'Router';
      const isExternal = typeof log.atkIsExternal === 'boolean' ? log.atkIsExternal : !isPrivateIp(srcIp);
      const isIds = Boolean(log.atkIsIds || log.isIds || log.severity === 'critical');
      const key = `${srcIp}|${target}`;

      if (!attackers[key]) {
        attackers[key] = { srcIp, target, count: 0, isExternal, isIds };
      }
      attackers[key].count++;
      if (isIds) attackers[key].isIds = true;
    });

    const allSorted = Object.values(attackers).sort((a, b) => b.count - a.count);
    const extSorted = allSorted.filter(a => a.isExternal);
    const intSorted = allSorted.filter(a => !a.isExternal);

    const elCountAll = document.getElementById('ipCountAll');
    const elCountExt = document.getElementById('ipCountExt');
    const elCountInt = document.getElementById('ipCountInt');
    if (elCountAll) elCountAll.textContent = allSorted.length;
    if (elCountExt) elCountExt.textContent = extSorted.length;
    if (elCountInt) elCountInt.textContent = intSorted.length;

    let visibleList = allSorted;
    if (currentIpScope === 'external') visibleList = extSorted;
    else if (currentIpScope === 'internal') visibleList = intSorted;

    const sortedAttackers = visibleList.slice(0, 50); // Top 50

    if (sortedAttackers.length === 0) {
      const emptyMsg = currentIpScope === 'external'
        ? 'No se han detectado IPs externas bloqueadas.'
        : currentIpScope === 'internal'
          ? 'No se han detectado IPs internas bloqueadas.'
          : 'No se han detectado bloqueos con IP Origen.';
      topAttackersBody.innerHTML = `<div style="text-align: center; color: var(--text-muted); font-size: 0.8rem; padding-top: 24px;">${emptyMsg}</div>`;
      return;
    }

    const html = sortedAttackers.map(att => {
      let geo = geoCache[att.srcIp];
      if (!geo) {
        geoCache[att.srcIp] = { pending: true, emoji: '⏳' };
        geo = geoCache[att.srcIp];
        resolveGeoIP(att.srcIp).then(() => {
          updateTopAttackers(); // Re-render when done
        });
      }

      const safeIp = escapeHtmlSafe(att.srcIp);
      const safeTarget = escapeHtmlSafe(att.target);
      const safeGeoCode = escapeHtmlSafe(geo.code || 'Buscando...');
      const scopeClass = att.isExternal ? 'is-external' : 'is-internal';
      const scopeBadge = att.isExternal
        ? '<span class="ip-scope-badge ext">EXT</span>'
        : '<span class="ip-scope-badge lan">LAN</span>';
      const idsBadge = att.isIds
        ? '<span class="ip-scope-badge ids">IDS</span>'
        : '';

      const externalActions = att.isExternal
        ? `<div class="attacker-actions">
            <button type="button" class="btn-ip-action btn-locate-ip" data-ip="${safeIp}" title="Enfocar en el Radar Mundial">📍</button>
            <a class="btn-ip-action btn-intel-ip" href="https://www.abuseipdb.com/check/${encodeURIComponent(att.srcIp)}" target="_blank" rel="noopener noreferrer" title="Consultar reputación en AbuseIPDB">🔍</a>
            <button type="button" class="btn-ip-action btn-mk-block" data-ip="${safeIp}" title="Copiar comando MikroTik de bloqueo (blacklist)">🛡️</button>
          </div>`
        : '';

      return `
      <div class="attacker-row ${scopeClass}" data-filter-ip="${safeIp}" title="Clic para filtrar logs por ${safeIp}">
        <div>
          <div class="attacker-ip">
            <span title="${safeGeoCode}">${geo.emoji}</span> ${safeIp}${scopeBadge}${idsBadge}
            <button class="btn-copy-ip" data-ip="${safeIp}" title="Copiar IP" style="background:transparent; border:none; cursor:pointer; margin-left:4px; opacity:0.65; padding:0; color:var(--text-main);">
              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>
            </button>
          </div>
          <div class="attacker-dest">hacia ${safeTarget}</div>
        </div>
        <div class="attacker-right">
          ${externalActions}
          <div class="attacker-count">${att.count} int.</div>
        </div>
      </div>
    `}).join('');

    topAttackersBody.innerHTML = html;
  }

  // Handle Copy IP, Locate on Radar, MikroTik Block, Threat Intel, and Click-to-Filter
  const topAttackersBodyElement = document.getElementById('topAttackersBody');
  topAttackersBodyElement.addEventListener('click', (e) => {
    const intelLink = e.target.closest('.btn-intel-ip');
    if (intelLink) {
      e.stopPropagation();
      return;
    }

    const locateBtn = e.target.closest('.btn-locate-ip');
    if (locateBtn) {
      e.stopPropagation();
      const ip = locateBtn.getAttribute('data-ip');
      focusIpOnRadar(ip);
      return;
    }

    const mkBtn = e.target.closest('.btn-mk-block');
    if (mkBtn) {
      e.stopPropagation();
      const ip = mkBtn.getAttribute('data-ip');
      const cmd = `/ip firewall address-list add list=blacklist address=${ip} comment="OmniVision-Block"`;
      navigator.clipboard.writeText(cmd).then(() => {
        const originalHtml = mkBtn.innerHTML;
        mkBtn.innerHTML = '✅';
        setTimeout(() => {
          mkBtn.innerHTML = originalHtml;
        }, 1500);
      }).catch(err => console.error('Error copying MikroTik rule: ', err));
      return;
    }

    const btn = e.target.closest('.btn-copy-ip');
    if (btn) {
      e.stopPropagation();
      const ip = btn.getAttribute('data-ip');
      navigator.clipboard.writeText(ip).then(() => {
        const originalHtml = btn.innerHTML;
        btn.innerHTML = '✅';
        setTimeout(() => {
          btn.innerHTML = originalHtml;
        }, 1500);
      }).catch(err => console.error('Error copying IP: ', err));
      return;
    }

    const row = e.target.closest('.attacker-row[data-filter-ip]');
    if (row && searchInput) {
      const ip = row.getAttribute('data-filter-ip');
      searchInput.value = ip;
      searchInput.dispatchEvent(new Event('input', { bubbles: true }));
    }
  });

  function updateCharts() {
    // Distribution Chart Data - Single pass for performance
    const counts = logsStore.reduce((acc, l) => {
      if (l.severity === 'firewall') acc.firewall++;
      else if (l.severity === 'dhcp') acc.dhcp++;
      else if (l.severity === 'vpn') acc.vpn++;
      else if (l.severity === 'error' || l.severity === 'critical') acc.error++;
      else if (l.severity === 'warning') acc.warning++;
      else acc.info++;
      return acc;
    }, { firewall: 0, dhcp: 0, vpn: 0, error: 0, warning: 0, info: 0 });

    // Activity Line Chart Data
    // Group logs by hour for the last 24 hours
    const now = Date.now();
    const hoursLabels = [];
    const hoursData = [];
    
    // Initialize 24 buckets (last 24 hours)
    for (let i = 23; i >= 0; i--) {
      const d = new Date(now - i * 60 * 60 * 1000);
      hoursLabels.push(d.getHours().toString().padStart(2, '0') + ':00');
      hoursData.push(0);
    }

    logsStore.forEach(log => {
      const logTime = log.timeMs || new Date(log.timestamp).getTime();
      const diffMs = now - logTime;
      const diffHours = Math.floor(diffMs / (1000 * 60 * 60));
      if (diffHours >= 0 && diffHours < 24) {
        hoursData[23 - diffHours]++;
      }
    });

    // Chart Options
    Chart.defaults.color = '#9ca3af';
    Chart.defaults.font.family = 'Inter';

    // Count top ports
    const portCounts = {};
    logsStore.forEach(log => {
      if (log.severity === 'firewall' && log.atkDestPort) {
        const p = log.atkDestPort.replace(':', '');
        portCounts[p] = (portCounts[p] || 0) + 1;
      }
    });

    // Sort and get top 5
    const topPorts = Object.entries(portCounts).sort((a,b) => b[1] - a[1]).slice(0, 5);
    const portLabels = topPorts.map(p => {
      const pNum = p[0];
      const alias = (appSettings.portAliases && appSettings.portAliases[pNum]) ? appSettings.portAliases[pNum] : '';
      return alias ? `${alias} (${pNum})` : `Puerto ${pNum}`;
    });
    const portData = topPorts.map(p => p[1]);

    if (!portsChartInstance) {
      const ctxPorts = document.getElementById('portsChart').getContext('2d');
      portsChartInstance = new Chart(ctxPorts, {
        type: 'doughnut',
        data: {
          labels: portLabels.length ? portLabels : ['Sin Datos'],
          datasets: [{
            data: portData.length ? portData : [1],
            backgroundColor: [
              'rgba(239, 68, 68, 0.8)',
              'rgba(245, 158, 11, 0.8)',
              'rgba(16, 185, 129, 0.8)',
              'rgba(0, 242, 254, 0.8)',
              'rgba(127, 0, 255, 0.8)'
            ],
            borderColor: '#121a2c',
            borderWidth: 2
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: { position: 'right', labels: { boxWidth: 12 } }
          }
        }
      });
    } else {
      portsChartInstance.data.labels = portLabels.length ? portLabels : ['Sin Datos'];
      portsChartInstance.data.datasets[0].data = portData.length ? portData : [1];
      portsChartInstance.update();
    }

    if (!activityChartInstance) {
      const ctxAct = document.getElementById('activityChart').getContext('2d');
      activityChartInstance = new Chart(ctxAct, {
        type: 'bar',
        data: {
          labels: hoursLabels,
          datasets: [{
            label: 'Eventos por hora (Últimas 24h)',
            data: hoursData,
            backgroundColor: 'rgba(0, 242, 254, 0.5)',
            borderColor: 'rgba(0, 242, 254, 1)',
            borderWidth: 1,
            borderRadius: 4
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          scales: {
            y: { beginAtZero: true, grid: { color: 'rgba(255, 255, 255, 0.05)' } },
            x: { grid: { display: false }, ticks: { maxTicksLimit: 12 } }
          },
          plugins: {
            legend: { display: false }
          }
        }
      });
    } else {
      activityChartInstance.data.labels = hoursLabels;
      activityChartInstance.data.datasets[0].data = hoursData;
      activityChartInstance.update();
    }
  }

  function renderLogs() {
    const filtered = logsStore.filter(log => {
      // Category filter
      if (activeFilter !== 'all') {
        if (activeFilter === 'ids') {
          const isIds = log.severity === 'ids' || 
                        log.severity === 'threat' || 
                        (log.topics && (log.topics.includes('ids') || log.topics.includes('suricata'))) || 
                        (log.vendor && log.vendor.toLowerCase().includes('suricata'));
          if (!isIds) return false;
        } else if (['iiot_block', 'mgmt_denied', 'netwatch_wan', 'mk_health', 'wan_ip_change'].includes(activeFilter)) {
          if (!log.telemetry || log.telemetry.type !== activeFilter) return false;
        } else if (log.severity !== activeFilter) {
          return false;
        }
      }
      // Time range filter
      if (activeTimeRange !== 'all') {
        const logTime = new Date(log.timestamp).getTime();
        const now = Date.now();
        const diffMinutes = (now - logTime) / (1000 * 60);
        if (diffMinutes > parseInt(activeTimeRange, 10)) {
          return false;
        }
      }
      // Search query filter (soporta filtros estructurados clave=valor + texto libre)
      if (searchQuery.trim() !== '') {
        const tokens = searchQuery.trim().match(/(?:[^\s"]+|"[^"]*")+/g) || [];
        const fullText = `${log.timestamp} ${log.host} ${log.vendor || ''} ${log.topics} ${log.severity} ${log.message} ${log.raw}`.toLowerCase();
        for (const rawToken of tokens) {
          const kvMatch = rawToken.match(/^([a-zA-Z_]+)=(.+)$/);
          if (kvMatch) {
            const key = kvMatch[1].toLowerCase();
            const val = kvMatch[2].replace(/^"|"$/g, '').toLowerCase();
            if (!val) continue;
            if (key === 'vendor' && !String(log.vendor || '').toLowerCase().includes(val)) return false;
            else if (key === 'severity' && String(log.severity || '').toLowerCase() !== val) return false;
            else if (key === 'host' && !String(log.host || '').toLowerCase().includes(val)) return false;
            else if (key === 'src_ip' && !String(log.srcIp || log.message || '').toLowerCase().includes(val)) return false;
            else if (key === 'dst_ip' && !String(log.dstIp || log.message || '').toLowerCase().includes(val)) return false;
            else if (key === 'dst_port' && !String(log.dstPort || log.message || '').toLowerCase().includes(val)) return false;
            else if (key === 'proto' && !String(log.message || '').toLowerCase().includes(val)) return false;
            else if (key === 'action' && !fullText.includes(val)) return false;
            else if (!['vendor','severity','host','src_ip','dst_ip','dst_port','proto','action'].includes(key) && !fullText.includes(val)) return false;
          } else {
            const term = rawToken.replace(/^"|"$/g, '').toLowerCase();
            if (term && !fullText.includes(term)) return false;
          }
        }
      }
      return true;
    });

    if (filtered.length === 0) {
      logsTbody.innerHTML = `
        <tr class="empty-row">
          <td colspan="5">No se encontraron eventos con los filtros actuales.</td>
        </tr>
      `;
      return;
    }

    const html = filtered.slice(0, 500).map((log, index) => {
      const timeStr = formatTimestamp(log.timestamp);
      const badgeClass = `badge-${log.severity || 'info'}`;
      
      let vendorBadge = '';
      if (log.vendor === 'Suricata IDS' || log.vendor === 'Suricata') {
        vendorBadge = '<span style="background: rgba(244, 63, 94, 0.2); color: #f43f5e; border: 1px solid rgba(244, 63, 94, 0.4); padding: 2px 6px; border-radius: 4px; font-size: 0.65rem; font-weight: bold; margin-right: 6px;">☣️ Suricata IDS</span>';
      } else if (log.vendor === 'pfSense') {
        vendorBadge = '<span style="background: rgba(239, 68, 68, 0.2); color: #ef4444; border: 1px solid rgba(239, 68, 68, 0.4); padding: 2px 6px; border-radius: 4px; font-size: 0.65rem; font-weight: bold; margin-right: 6px;">🔥 pfSense</span>';
      } else {
        vendorBadge = '<span style="background: rgba(56, 189, 248, 0.2); color: #38bdf8; border: 1px solid rgba(56, 189, 248, 0.4); padding: 2px 6px; border-radius: 4px; font-size: 0.65rem; font-weight: bold; margin-right: 6px;">🌐 MikroTik</span>';
      }
      
      let actionPill = '';
      const lowerMsg = (log.message || log.raw || '').toLowerCase();
      if (lowerMsg.includes('drop') || lowerMsg.includes('reject') || lowerMsg.includes('block') || log.severity === 'firewall') {
        actionPill = '<span class="action-pill deny">DENY</span>';
      } else if (lowerMsg.includes('accept') || lowerMsg.includes('allow') || log.severity === 'dhcp') {
        actionPill = '<span class="action-pill allow">ALLOW</span>';
      }

      // Store index in data attribute to fetch log details on click
      return `
        <tr data-index="${logsStore.indexOf(log)}">
          <td><span style="color:#60a5fa">${timeStr}</span></td>
          <td>${vendorBadge}<strong style="color:#38bdf8">${escapeHtml(log.host || 'MikroTik')}</strong></td>
          <td><span style="color:#9ca3af">${escapeHtml(log.topics || 'info')}</span></td>
          <td><span class="badge ${badgeClass}">${escapeHtml(log.severity || 'info')}</span></td>
          <td>${actionPill}${escapeHtml(log.message || log.raw)}</td>
        </tr>
      `;
    }).join('');

    logsTbody.innerHTML = html;
  }

  // Event Delegation for row clicks
  logsTbody.addEventListener('click', (e) => {
    const tr = e.target.closest('tr');
    if (!tr || tr.classList.contains('empty-row')) return;
    const index = tr.getAttribute('data-index');
    if (index !== null) {
      openSidePanel(logsStore[index]);
    }
  });

  function openSidePanel(log) {
    if (!log) return;
    
    // Parse key-value pairs if it's a firewall log (e.g. "prerouting: in:pppoe-out out:... proto TCP (SYN), 1.2.3.4->5.6.7.8")
    let detailsHtml = '';
    
    detailsHtml += `
      <div class="sp-field">
        <span class="sp-label">Timestamp</span>
        <div class="sp-value highlight">${escapeHtml(log.timestamp)}</div>
      </div>
      <div class="sp-field">
        <span class="sp-label">Router / Host</span>
        <div class="sp-value">${escapeHtml(log.host)}</div>
      </div>
      <div class="sp-field">
        <span class="sp-label">Severity & Topics</span>
        <div class="sp-value">
          <span class="badge badge-${escapeHtml(log.severity)}">${escapeHtml(log.severity)}</span>
          <span style="margin-left:8px; color:var(--text-muted)">${escapeHtml(log.topics)}</span>
        </div>
      </div>
      <div class="sp-field">
        <span class="sp-label">Mensaje Principal</span>
        <div class="sp-value" style="border-left: 3px solid var(--primary-cyan)">${escapeHtml(log.message)}</div>
      </div>
    `;

    // Try to extract IP addresses
    const ipRegex = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
    const ips = log.message.match(ipRegex);
    if (ips && ips.length > 0) {
      // Create distinct IPs without duplicates and exclude typical local IPs
      const distinctIps = [...new Set(ips)].filter(ip => !ip.startsWith('192.168.') && !ip.startsWith('10.') && !ip.match(/^172\.(1[6-9]|2[0-9]|3[0-1])\./));
      
      let ipsHtml = ips.map(ip => escapeHtml(ip)).join(', ');
      
      if (distinctIps.length > 0) {
        ipsHtml += `<div style="margin-top: 10px; display: flex; gap: 8px; flex-wrap: wrap;">`;
        distinctIps.forEach(ip => {
          const safeIpText = escapeHtml(ip);
          const safeIpUrl = encodeURIComponent(ip);
          ipsHtml += `<a href="https://www.abuseipdb.com/check/${safeIpUrl}" target="_blank" rel="noopener noreferrer" style="display:inline-block; padding: 4px 10px; background: rgba(239, 68, 68, 0.2); border: 1px solid var(--accent-red); color: #fff; border-radius: 6px; text-decoration: none; font-size: 0.75rem; font-weight: bold;">🔍 Investigar IP: ${safeIpText}</a>`;
        });
        ipsHtml += `</div>`;
      }

      detailsHtml += `
        <div class="sp-field">
          <span class="sp-label">IPs Detectadas</span>
          <div class="sp-value highlight">${ipsHtml}</div>
        </div>
      `;
    }

    detailsHtml += `
      <div class="sp-field" style="margin-top: 10px;">
        <span class="sp-label">Log Crudo (Raw)</span>
        <div class="sp-value" style="font-size: 0.75rem; color: var(--text-dim)">${escapeHtml(log.raw)}</div>
      </div>
    `;

    sidePanelBody.innerHTML = detailsHtml;
    sidePanel.classList.add('active');
    sidePanelOverlay.classList.add('active');
  }

  // Close Side Panel
  function closeSidePanel() {
    sidePanel.classList.remove('active');
    sidePanelOverlay.classList.remove('active');
  }

  btnCloseSidePanel.addEventListener('click', closeSidePanel);
  sidePanelOverlay.addEventListener('click', closeSidePanel);

  function formatTimestamp(ts) {
    if (!ts) return 'Unknown';
    try {
      const d = new Date(ts);
      if (isNaN(d.getTime())) return ts;
      return d.toLocaleTimeString('es-ES', { hour: '2-digit', minute: '2-digit', second: '2-digit' }) + '.' + String(d.getMilliseconds()).padStart(3, '0');
    } catch (e) {
      return ts;
    }
  }

  function escapeHtml(str) {
    if (!str) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }

  // Event Listeners
  searchInput.addEventListener('input', (e) => {
    searchQuery = e.target.value;
    renderLogs();
  });

  const btnExecuteQuery = document.getElementById('btnExecuteQuery');
  const siemQueryInput = document.getElementById('siemQueryInput');
  if (btnExecuteQuery && siemQueryInput) {
    btnExecuteQuery.addEventListener('click', () => {
      const q = siemQueryInput.value.trim();
      if (searchInput) {
        searchInput.value = q;
        searchQuery = q;
        renderLogs();
      }
    });
    siemQueryInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') btnExecuteQuery.click();
    });
  }

  timeRangeSelect.addEventListener('change', (e) => {
    activeTimeRange = e.target.value;
    renderLogs();
  });

  filterBadges.addEventListener('click', (e) => {
    if (e.target.classList.contains('chip')) {
      filterBadges.querySelectorAll('.chip').forEach(c => c.classList.remove('active'));
      e.target.classList.add('active');
      activeFilter = e.target.getAttribute('data-filter');
      renderLogs();
    }
  });

  btnToggleStream.addEventListener('click', () => {
    isStreamPaused = !isStreamPaused;
    const pauseIcon = btnToggleStream.querySelector('.pause-icon');
    const playIcon = btnToggleStream.querySelector('.play-icon');

    if (isStreamPaused) {
      btnToggleStream.classList.remove('active');
      btnToggleStream.classList.add('paused');
      pauseIcon.style.display = 'none';
      playIcon.style.display = 'inline';
    } else {
      btnToggleStream.classList.add('active');
      btnToggleStream.classList.remove('paused');
      pauseIcon.style.display = 'inline';
      playIcon.style.display = 'none';
    }
  });

  btnClearLogs.addEventListener('click', () => {
    if (confirm('¿Seguro que deseas vaciar el búfer de logs?')) {
      fetch('/api/logs/clear', { method: 'POST' })
        .then(() => {
          logsStore = [];
          updateStats();
          renderLogs();
        })
        .catch(err => console.error(err));
    }
  });

  const btnTestAlert = document.getElementById('btnTestAlert');
  if (btnTestAlert) {
    btnTestAlert.addEventListener('click', () => {
      fetch('/api/test-alert', { method: 'POST' })
        .then(res => res.json())
        .then(data => {
          if (data.success && data.log) {
            // Check if log already added via websocket to avoid duplicates
            if (!logsStore.some(l => l.id === data.log.id)) {
              logsStore.unshift(data.log);
              updateStats();
              renderLogs();
            }
          }
        })
        .catch(err => console.error(err));
    });
  }

  // Modal handlers (Guide)
  btnGuide.addEventListener('click', () => guideModal.classList.add('active'));
  btnCloseModal.addEventListener('click', () => guideModal.classList.remove('active'));
  guideModal.addEventListener('click', (e) => {
    if (e.target === guideModal) guideModal.classList.remove('active');
  });

  btnCopyScript.addEventListener('click', () => {
    navigator.clipboard.writeText(scriptSnippet.textContent).then(() => {
      btnCopyScript.textContent = '¡Copiado!';
      setTimeout(() => btnCopyScript.textContent = 'Copiar Comandos', 2000);
    });
  });

  // Dropdown Menu Logic
  btnMenuToggle.addEventListener('click', (e) => {
    e.stopPropagation();
    dropdownMenu.classList.toggle('active');
  });

  document.addEventListener('click', (e) => {
    if (!dropdownMenu.contains(e.target) && e.target !== btnMenuToggle) {
      dropdownMenu.classList.remove('active');
    }
  });

  // When clicking any item inside dropdown, close it
  dropdownMenu.addEventListener('click', (e) => {
    if (e.target.classList.contains('dropdown-item')) {
      dropdownMenu.classList.remove('active');
    }
  });

  // History Modal Elements
  const btnHistory = document.getElementById('btnHistory');
  const historyModal = document.getElementById('historyModal');
  const btnCloseHistory = document.getElementById('btnCloseHistory');
  const btnHistSearch = document.getElementById('btnHistSearch');
  const histDateFrom = document.getElementById('histDateFrom');
  const histDateTo = document.getElementById('histDateTo');
  const histSearch = document.getElementById('histSearch');
  const histLogsTbody = document.getElementById('histLogsTbody');

  btnHistory.addEventListener('click', () => {
    historyModal.classList.add('active');
  });

  btnCloseHistory.addEventListener('click', () => {
    historyModal.classList.remove('active');
  });

  btnHistSearch.addEventListener('click', async () => {
    const from = histDateFrom.value;
    const to = histDateTo.value;
    const q = histSearch.value.trim();

    histLogsTbody.innerHTML = '<tr><td colspan="5" style="text-align:center; padding:40px;">Buscando en la base de datos... ⏳</td></tr>';

    try {
      let url = '/api/history?';
      if (from) url += `from=${encodeURIComponent(from)}&`;
      if (to) url += `to=${encodeURIComponent(to)}&`;
      if (q) url += `q=${encodeURIComponent(q)}&`;

      const res = await fetch(url, {
        credentials: 'same-origin'
      });
      const data = await res.json();
      
      if (!data.success) {
        throw new Error(data.error);
      }

      if (data.logs.length === 0) {
        histLogsTbody.innerHTML = '<tr class="empty-row"><td colspan="5" style="padding:40px;">No se encontraron resultados en el histórico.</td></tr>';
        return;
      }

      histLogsTbody.innerHTML = data.logs.map(log => {
        const timeStr = formatTimestamp(log.timestamp);
        const badgeClass = `badge-${log.severity || 'info'}`;
        return `
          <tr>
            <td><span style="color:#60a5fa">${timeStr}</span></td>
            <td><strong style="color:#38bdf8">${escapeHtml(log.host || 'MikroTik')}</strong></td>
            <td><span style="color:#9ca3af">${escapeHtml(log.topics || 'info')}</span></td>
            <td><span class="badge ${badgeClass}">${escapeHtml(log.severity || 'info')}</span></td>
            <td>${escapeHtml(log.message || log.raw)}</td>
          </tr>
        `;
      }).join('');
    } catch (err) {
      histLogsTbody.innerHTML = `<tr class="empty-row"><td colspan="5" style="padding:40px; color:#ef4444;">Error buscando en DB: ${escapeHtml(err.message)}</td></tr>`;
    }
  });

  // Modal handlers (Settings & Suricata IDS Rules)
  const selSuricataInterval = document.getElementById('selSuricataInterval');
  const lblSuricataLastUpdate = document.getElementById('lblSuricataLastUpdate');
  const lblSuricataNextUpdate = document.getElementById('lblSuricataNextUpdate');
  const lblSuricataStatus = document.getElementById('lblSuricataStatus');
  const btnTriggerSuricataUpdate = document.getElementById('btnTriggerSuricataUpdate');
  const suricataRuleBadge = document.getElementById('suricataRuleBadge');
  const suricataSpinner = document.getElementById('suricataSpinner');
  const btnSuricataText = document.getElementById('btnSuricataText');

  function formatTimeAgo(isoString) {
    if (!isoString) return 'Nunca';
    const d = new Date(isoString);
    if (isNaN(d.getTime())) return isoString;
    const diffMs = Date.now() - d.getTime();
    const diffMins = Math.floor(diffMs / (1000 * 60));
    const diffHours = Math.floor(diffMins / 60);
    const diffDays = Math.floor(diffHours / 24);

    if (diffDays > 0) return `Hace ${diffDays} día${diffDays > 1 ? 's' : ''} (${d.toLocaleDateString()})`;
    if (diffHours > 0) return `Hace ${diffHours} hora${diffHours > 1 ? 's' : ''}`;
    if (diffMins > 0) return `Hace ${diffMins} minuto${diffMins > 1 ? 's' : ''}`;
    return 'Hace unos instantes';
  }

  function updateSuricataUI(statusData) {
    if (!statusData) return;
    if (selSuricataInterval && statusData.intervalDays !== undefined) {
      selSuricataInterval.value = String(statusData.intervalDays);
    }
    if (suricataRuleBadge) {
      const c = Number(statusData.ruleCount || 0);
      suricataRuleBadge.textContent = c > 0 ? `${c.toLocaleString()} firmas` : 'Reglas base';
    }
    if (lblSuricataLastUpdate) {
      lblSuricataLastUpdate.textContent = formatTimeAgo(statusData.lastUpdate);
    }
    if (lblSuricataNextUpdate) {
      const days = Number(statusData.intervalDays !== undefined ? statusData.intervalDays : 30);
      if (days <= 0) {
        lblSuricataNextUpdate.textContent = 'Desactivada (Solo Manual)';
      } else if (statusData.lastUpdate) {
        const nextDate = new Date(new Date(statusData.lastUpdate).getTime() + (days * 24 * 3600 * 1000));
        const remDays = Math.max(0, Math.ceil((nextDate.getTime() - Date.now()) / (1000 * 3600 * 24)));
        lblSuricataNextUpdate.textContent = `${nextDate.toLocaleDateString()} (en ~${remDays} días)`;
      } else {
        lblSuricataNextUpdate.textContent = `En ${days} días`;
      }
    }
    if (lblSuricataStatus && statusData.lastStatus) {
      lblSuricataStatus.textContent = statusData.lastStatus;
    }
  }

  function fetchSuricataRulesStatus() {
    if (!isAuthenticated) return;
    fetch('/api/suricata/rules-status', {
      credentials: 'same-origin'
    })
      .then(res => res.json())
      .then(data => {
        if (data.success) {
          updateSuricataUI(data);
        }
      })
      .catch(e => console.warn('No se pudo obtener estado de Suricata:', e));
  }

  btnSettings.addEventListener('click', () => {
    fetch('/api/settings', {
      credentials: 'same-origin'
    })
      .then(res => res.json())
      .then(data => {
        if (data.success && data.settings) {
          chkEnableRotation.checked = data.settings.enableRotation;
          timeRotation.value = data.settings.rotationTime || "23:59";
          if (selSuricataInterval) {
            selSuricataInterval.value = String(data.settings.suricataUpdateIntervalDays !== undefined ? data.settings.suricataUpdateIntervalDays : 30);
          }
        }
        fetchSuricataRulesStatus();
        settingsModal.classList.add('active');
      })
      .catch(err => console.error('Error fetching settings', err));
  });

  btnCloseSettings.addEventListener('click', () => settingsModal.classList.remove('active'));
  settingsModal.addEventListener('click', (e) => {
    if (e.target === settingsModal) settingsModal.classList.remove('active');
  });

  btnSaveSettings.addEventListener('click', () => {
    const newSettings = {
      enableRotation: chkEnableRotation.checked,
      rotationTime: timeRotation.value,
      suricataUpdateIntervalDays: selSuricataInterval ? Number(selSuricataInterval.value) : 30
    };

    btnSaveSettings.textContent = 'Guardando...';
    
    fetch('/api/settings', {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify(newSettings)
    })
    .then(res => res.json())
    .then(data => {
      if (data.success) {
        appSettings = data.settings;
        btnSaveSettings.textContent = '¡Guardado!';
        fetchSuricataRulesStatus();
        setTimeout(() => {
          btnSaveSettings.textContent = 'Guardar Ajustes';
          settingsModal.classList.remove('active');
        }, 1000);
      } else {
        btnSaveSettings.textContent = 'Error al guardar';
        setTimeout(() => btnSaveSettings.textContent = 'Guardar Ajustes', 2000);
      }
    })
    .catch(err => {
      console.error('Error saving settings', err);
      btnSaveSettings.textContent = 'Error al guardar';
      setTimeout(() => btnSaveSettings.textContent = 'Guardar Ajustes', 2000);
    });
  });

  if (btnTriggerSuricataUpdate) {
    btnTriggerSuricataUpdate.addEventListener('click', () => {
      btnTriggerSuricataUpdate.disabled = true;
      btnTriggerSuricataUpdate.style.opacity = '0.7';
      if (suricataSpinner) suricataSpinner.style.display = 'inline-block';
      if (btnSuricataText) btnSuricataText.textContent = 'Actualizando firmas (15-30s)...';
      if (lblSuricataStatus) lblSuricataStatus.textContent = 'Conectando con contenedor Suricata IDS y descargando firmas ET Open...';

      fetch('/api/suricata/update-rules', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/json'
        }
      })
      .then(res => res.json())
      .then(data => {
        if (data.success) {
          if (btnSuricataText) btnSuricataText.textContent = '✅ ¡Firmas actualizadas!';
          fetchSuricataRulesStatus();
          setTimeout(() => {
            btnTriggerSuricataUpdate.disabled = false;
            btnTriggerSuricataUpdate.style.opacity = '1';
            if (suricataSpinner) suricataSpinner.style.display = 'none';
            if (btnSuricataText) btnSuricataText.textContent = '🔄 Actualizar Firmas Ahora';
          }, 3000);
        } else {
          if (btnSuricataText) btnSuricataText.textContent = '❌ Error al actualizar';
          if (lblSuricataStatus) lblSuricataStatus.textContent = data.error || 'Error ejecutando suricata-update';
          setTimeout(() => {
            btnTriggerSuricataUpdate.disabled = false;
            btnTriggerSuricataUpdate.style.opacity = '1';
            if (suricataSpinner) suricataSpinner.style.display = 'none';
            if (btnSuricataText) btnSuricataText.textContent = '🔄 Actualizar Firmas Ahora';
          }, 3500);
        }
      })
      .catch(err => {
        if (btnSuricataText) btnSuricataText.textContent = '❌ Error de conexión';
        if (lblSuricataStatus) lblSuricataStatus.textContent = err.message;
        setTimeout(() => {
          btnTriggerSuricataUpdate.disabled = false;
          btnTriggerSuricataUpdate.style.opacity = '1';
          if (suricataSpinner) suricataSpinner.style.display = 'none';
          if (btnSuricataText) btnSuricataText.textContent = '🔄 Actualizar Firmas Ahora';
        }, 3500);
      });
    });
  }

  // Modal handlers (Alias Puertos)
  function renderAliasTable() {
    aliasTbody.innerHTML = '';
    for (const [port, name] of Object.entries(currentAliases)) {
      const safePort = escapeHtml(port);
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td><span class="badge badge-info">${safePort}</span></td>
        <td>${escapeHtml(name)}</td>
        <td><button type="button" class="btn btn-danger" data-action="delete-alias" data-port="${safePort}" style="padding: 4px 8px; font-size: 0.75rem;">Borrar</button></td>
      `;
      aliasTbody.appendChild(tr);
    }
  }

  if (aliasTbody) {
    aliasTbody.addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-action="delete-alias"]');
      if (!btn) return;
      const port = btn.dataset.port;
      if (port) window.deleteAlias(port);
    });
  }

  window.deleteAlias = (port) => {
    delete currentAliases[port];
    renderAliasTable();
  };

  if(btnAlias) btnAlias.addEventListener('click', () => {
    currentAliases = { ...(appSettings.portAliases || {}) };
    renderAliasTable();
    aliasModal.classList.add('active');
  });

  if(btnCloseAliasModal) btnCloseAliasModal.addEventListener('click', () => aliasModal.classList.remove('active'));
  if(btnCancelAlias) btnCancelAlias.addEventListener('click', () => aliasModal.classList.remove('active'));
  
  if(btnAddAlias) btnAddAlias.addEventListener('click', () => {
    const p = newAliasPort.value.trim();
    const n = newAliasName.value.trim();
    if (p && n) {
      currentAliases[p] = n;
      newAliasPort.value = '';
      newAliasName.value = '';
      renderAliasTable();
    }
  });

  if(btnSaveAlias) btnSaveAlias.addEventListener('click', () => {
    appSettings.portAliases = currentAliases;
    btnSaveAlias.textContent = 'Guardando...';
    
    fetch('/api/settings', {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify(appSettings)
    })
    .then(res => res.json())
    .then(data => {
      if (data.success) {
        appSettings = data.settings;
        btnSaveAlias.textContent = '¡Guardado!';
        updateCharts(); // Refresh chart labels
        setTimeout(() => {
          btnSaveAlias.textContent = 'Guardar Cambios';
          aliasModal.classList.remove('active');
        }, 1000);
      } else {
        btnSaveAlias.textContent = 'Error';
        setTimeout(() => btnSaveAlias.textContent = 'Guardar Cambios', 2000);
      }
    });
  });

  // Export to CSV Feature (protegido contra CSV Formula Injection)
  function sanitizeCsvCell(val) {
    let s = String(val == null ? '' : val);
    if (/^[=+\-@\t\r]/.test(s)) {
      s = "'" + s;
    }
    return s.replace(/"/g, '""');
  }

  btnExportCsv.addEventListener('click', () => {
    if (logsStore.length === 0) return;
    
    // Create CSV header
    let csv = 'Fecha/Hora,Host,Categoría,Severidad,Mensaje\n';
    
    // Add all stored logs
    logsStore.forEach(log => {
      csv += `"${sanitizeCsvCell(log.timestamp)}","${sanitizeCsvCell(log.host)}","${sanitizeCsvCell(log.topics)}","${sanitizeCsvCell(log.severity)}","${sanitizeCsvCell(log.message)}"\n`;
    });
    
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `mikrotik-logs-${new Date().toISOString().split('T')[0]}.csv`;
    link.click();
    URL.revokeObjectURL(url);
  });

  // SOC Fullscreen Mode
  document.addEventListener('fullscreenchange', () => {
    const isFs = Boolean(document.fullscreenElement);
    document.body.classList.toggle('soc-mode-active', isFs);
    setTimeout(() => {
      if (worldMap) worldMap.invalidateSize();
    }, 300);
  });

  btnSocMode.addEventListener('click', () => {
    if (!document.fullscreenElement) {
      document.documentElement.requestFullscreen().catch(err => {
        console.error(`Error attempting to enable fullscreen: ${err.message}`);
      });
    } else {
      document.exitFullscreen();
    }
  });

  // Desktop Notifications & Sounds
  let alertsEnabled = false;
  let audioCtx = null;

  function initAudio() {
    if (!audioCtx) {
      audioCtx = new (window.AudioContext || window.webkitAudioContext)();
    }
    if (audioCtx.state === 'suspended') {
      audioCtx.resume();
    }
  }

  function playBeep(frequency, duration) {
    if (!audioCtx) return;
    const oscillator = audioCtx.createOscillator();
    const gainNode = audioCtx.createGain();
    
    oscillator.type = 'sine';
    oscillator.frequency.value = frequency;
    
    gainNode.gain.setValueAtTime(0.1, audioCtx.currentTime); 
    gainNode.gain.exponentialRampToValueAtTime(0.00001, audioCtx.currentTime + duration / 1000);
    
    oscillator.connect(gainNode);
    gainNode.connect(audioCtx.destination);
    
    oscillator.start();
    oscillator.stop(audioCtx.currentTime + duration / 1000);
  }

  function triggerAlert(log) {
    if (!alertsEnabled) return;
    
    // Play dual beep sound
    playBeep(600, 300);
    setTimeout(() => playBeep(800, 400), 150);

    // Show Notification
    if (Notification.permission === 'granted') {
      new Notification(`Alerta MikroTik: ${log.severity.toUpperCase()}`, {
        body: log.message,
        icon: 'https://img.icons8.com/color/48/000000/error--v1.png' // Generic icon
      });
    }
  }

  function enableAlerts() {
    initAudio();
    alertsEnabled = true;
    btnToggleAlerts.classList.add('text-danger');
    btnToggleAlerts.innerHTML = '🔔 Alertas Activadas (Click para silenciar)';
    playBeep(800, 100); // Test beep
  }

  btnToggleAlerts.addEventListener('click', () => {
    if (!alertsEnabled) {
      if (typeof Notification !== 'undefined') {
        if (Notification.permission === 'granted') {
          enableAlerts();
        } else if (Notification.permission !== 'denied') {
          Notification.requestPermission().then(permission => {
            if (permission === 'granted') enableAlerts();
          });
        } else {
          showToast('Las notificaciones están bloqueadas en tu navegador. Por favor, dales permiso desde el candado en la barra de direcciones.', 'error');
        }
      } else {
        // Fallback for browsers without notification support
        enableAlerts();
      }
    } else {
      alertsEnabled = false;
      btnToggleAlerts.classList.remove('text-danger');
      btnToggleAlerts.innerHTML = '🔕 Activar Alertas de Sonido';
    }
  });

  // --- MikroTik Fase 5 Telemetry Card Filters & Test Injection ---
  document.querySelectorAll('[data-filter-target]').forEach(el => {
    el.addEventListener('click', (e) => {
      e.stopPropagation();
      const targetFilter = el.getAttribute('data-filter-target');
      if (!targetFilter) return;
      const chip = filterBadges.querySelector(`.chip[data-filter="${targetFilter}"]`);
      if (chip) {
        chip.click();
      } else {
        activeFilter = targetFilter;
        renderLogs();
      }
      const toolbar = document.querySelector('.toolbar-card');
      if (toolbar) toolbar.scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
  });

  const btnTestTelemetry = document.getElementById('btnTestTelemetry');
  if (btnTestTelemetry) {
    btnTestTelemetry.addEventListener('click', () => {
      dropdownMenu.classList.remove('active');
      fetch('/api/test-telemetry', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/json'
        }
      })
      .then(res => res.json())
      .then(data => {
        if (!data.success) {
          showToast('Error inyectando telemetría de prueba: ' + (data.error || 'Desconocido'), 'error');
        } else {
          showToast(`Telemetría de prueba inyectada (${data.count || 0} eventos).`, 'success');
        }
      })
      .catch(err => showToast('Error inyectando telemetría: ' + err.message, 'error'));
    });
  }
});

