document.addEventListener('DOMContentLoaded', () => {
  // Auth Session State (Cookie HttpOnly gestionada por el servidor, sin tokens en localStorage)
  let currentUser = null;

  // Helpers UI: Toast propio y Confirm Modal propio (sin alert()/confirm() nativos)
  function showToast(message, type = 'info') {
    let container = document.getElementById('jrdbToastContainer');
    if (!container) {
      container = document.createElement('div');
      container.id = 'jrdbToastContainer';
      container.style.cssText = 'position:fixed;bottom:20px;right:20px;z-index:9999;display:flex;flex-direction:column;gap:8px;max-width:360px;';
      document.body.appendChild(container);
    }
    const toast = document.createElement('div');
    const bgMap = {
      error: 'rgba(239, 68, 68, 0.95)',
      success: 'rgba(16, 185, 129, 0.95)',
      warning: 'rgba(245, 158, 11, 0.95)',
      info: 'rgba(30, 41, 59, 0.95)'
    };
    toast.style.cssText = `background:${bgMap[type] || bgMap.info};color:#fff;padding:10px 14px;border-radius:8px;font-size:0.82rem;box-shadow:0 8px 24px rgba(0,0,0,0.45);border:1px solid rgba(255,255,255,0.12);`;
    toast.textContent = String(message || '');
    container.appendChild(toast);
    setTimeout(() => { toast.remove(); }, 4200);
  }

  function showConfirmModal(message) {
    return new Promise((resolve) => {
      const overlay = document.createElement('div');
      overlay.className = 'modal-overlay active';
      overlay.style.zIndex = '10000';
      const card = document.createElement('div');
      card.className = 'modal-card modal-sm';
      card.style.maxWidth = '420px';

      const header = document.createElement('div');
      header.className = 'modal-header';
      const title = document.createElement('div');
      title.className = 'modal-title';
      title.textContent = 'Confirmar acción';
      header.appendChild(title);

      const body = document.createElement('div');
      body.className = 'modal-body';
      const msgEl = document.createElement('p');
      msgEl.style.cssText = 'margin:0 0 16px 0;color:#e2e8f0;font-size:0.88rem;';
      msgEl.textContent = String(message || '');
      const actions = document.createElement('div');
      actions.className = 'form-actions';
      actions.style.cssText = 'display:flex;justify-content:flex-end;gap:8px;';

      const btnCancel = document.createElement('button');
      btnCancel.type = 'button';
      btnCancel.className = 'btn btn-secondary btn-sm';
      btnCancel.textContent = 'Cancelar';

      const btnOk = document.createElement('button');
      btnOk.type = 'button';
      btnOk.className = 'btn btn-primary btn-sm';
      btnOk.textContent = 'Confirmar';

      const cleanup = (val) => {
        document.removeEventListener('keydown', onKey);
        overlay.remove();
        resolve(val);
      };
      const onKey = (ev) => {
        if (ev.key === 'Escape') cleanup(false);
      };

      btnCancel.addEventListener('click', () => cleanup(false));
      btnOk.addEventListener('click', () => cleanup(true));
      document.addEventListener('keydown', onKey);

      actions.appendChild(btnCancel);
      actions.appendChild(btnOk);
      body.appendChild(msgEl);
      body.appendChild(actions);
      card.appendChild(header);
      card.appendChild(body);
      overlay.appendChild(card);
      document.body.appendChild(overlay);
      btnOk.focus();
    });
  }

  function safeHttpUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== 'string') return '#';
    try {
      const parsed = new URL(rawUrl.trim(), window.location.origin);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        return parsed.href;
      }
    } catch (_) {}
    return '#';
  }

  // Cerrar modales activos con tecla Escape (accesibilidad)
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      document.querySelectorAll('.modal-overlay.active').forEach(m => {
        if (m.id !== 'loginModal') m.classList.remove('active');
      });
    }
  });

  // Interceptar window.fetch para enviar cookies HttpOnly (same-origin) y manejar 401
  const originalFetch = window.fetch;
  window.fetch = function(url, options = {}) {
    const opts = { credentials: 'same-origin', ...options };
    opts.headers = { ...(opts.headers || {}) };
    return originalFetch(url, opts).then(response => {
      if (response.status === 401 && !String(url).includes('/api/auth/login') && !String(url).includes('/api/auth/me')) {
        showLoginModal('Sesión expirada o no autorizada. Inicia sesión de nuevo.');
      }
      return response;
    });
  };

  // State
  let currentTarget = 'local'; // 'local' | 'remote'
  let refreshRateMs = 3000;
  let refreshTimer = null;
  let watchdogTimer = null;
  let allContainers = [];
  let dashboardSettings = { remoteHostUrl: '', mikrotikIp: '192.168.1.1', apps: [] };
  let currentTerminalContainerId = null;
  let currentTerminalContainerName = '';

  // DOM Elements - Main
  const btnTargetLocal = document.getElementById('btnTargetLocal');
  const btnTargetRemote = document.getElementById('btnTargetRemote');
  const activeHostBadge = document.getElementById('activeHostBadge');
  const remoteConfigBar = document.getElementById('remoteConfigBar');
  const remoteHostInput = document.getElementById('remoteHostInput');
  const btnSaveRemoteHost = document.getElementById('btnSaveRemoteHost');
  const remoteHostStatus = document.getElementById('remoteHostStatus');
  const btnRefreshNow = document.getElementById('btnRefreshNow');
  const refreshStatusText = document.getElementById('refreshStatusText');
  


  // Hardware Elements
  const cpuPercent = document.getElementById('cpuPercent');
  const cpuBar = document.getElementById('cpuBar');
  const cpuCores = document.getElementById('cpuCores');
  const ramPercent = document.getElementById('ramPercent');
  const ramBar = document.getElementById('ramBar');
  const ramSub = document.getElementById('ramSub');
  const netRx = document.getElementById('netRx');
  const netTx = document.getElementById('netTx');
  const netSub = document.getElementById('netSub');
  const diskPercent = document.getElementById('diskPercent');
  const diskBar = document.getElementById('diskBar');
  const diskSub = document.getElementById('diskSub');
  const uptimeFormatted = document.getElementById('uptimeFormatted');
  const hostIp = document.getElementById('hostIp');
  const hostname = document.getElementById('hostname');

  // Apps Grid
  const appsGrid = document.getElementById('appsGrid');
  const btnAddApp = document.getElementById('btnAddApp');

  // Containers Table
  const containersSectionTitle = document.getElementById('containersSectionTitle');
  const containersTargetBadge = document.getElementById('containersTargetBadge');
  const containersTbody = document.getElementById('containersTbody');
  const containerCountBadge = document.getElementById('containerCountBadge');
  const containerSearchInput = document.getElementById('containerSearchInput');

  // Logs Modal
  const logsModal = document.getElementById('logsModal');
  const logsModalTitle = document.getElementById('logsModalTitle');
  const logsContent = document.getElementById('logsContent');
  const btnCloseLogs = document.getElementById('btnCloseLogs');
  const btnCopyLogs = document.getElementById('btnCopyLogs');

  // Terminal Shell Modal
  const terminalModal = document.getElementById('terminalModal');
  const terminalModalTitle = document.getElementById('terminalModalTitle');
  const terminalOutput = document.getElementById('terminalOutput');
  const terminalScreen = document.getElementById('terminalScreen');
  const terminalForm = document.getElementById('terminalForm');
  const terminalInput = document.getElementById('terminalInput');
  const terminalPrompt = document.getElementById('terminalPrompt');
  const btnCloseTerminal = document.getElementById('btnCloseTerminal');
  const btnClearTerminal = document.getElementById('btnClearTerminal');

  // Backups Modal
  const backupsModal = document.getElementById('backupsModal');
  const btnOpenBackups = document.getElementById('btnOpenBackups');
  const btnCloseBackups = document.getElementById('btnCloseBackups');
  const btnCreateBackupNow = document.getElementById('btnCreateBackupNow');
  const backupsTbody = document.getElementById('backupsTbody');
  const backupAlertMsg = document.getElementById('backupAlertMsg');

  // Settings Modal
  const settingsModal = document.getElementById('settingsModal');
  const btnOpenSettings = document.getElementById('btnOpenSettings');
  const btnCloseSettingsModal = document.getElementById('btnCloseSettingsModal');
  const btnCancelSettingsModal = document.getElementById('btnCancelSettingsModal');
  const settingsForm = document.getElementById('settingsForm');
  const settingsRemoteUrl = document.getElementById('settingsRemoteUrl');

  // Sparklines Data History (20 samples for rolling trend)
  const sparklineHistory = {
    cpu: new Array(20).fill(0),
    ram: new Array(20).fill(0),
    net: new Array(20).fill(0),
    disk: new Array(20).fill(0)
  };

  // Fullscreen / Kiosk Mode DOM
  const btnToggleKiosk = document.getElementById('btnToggleKiosk');

  // Settings Backup Export / Import DOM
  const btnExportSettings = document.getElementById('btnExportSettings');
  const btnTriggerImportSettings = document.getElementById('btnTriggerImportSettings');
  const importSettingsFile = document.getElementById('importSettingsFile');
  const settingsBackupAlert = document.getElementById('settingsBackupAlert');

  // App Add / Edit Modal
  const appModal = document.getElementById('appModal');
  const appModalTitle = document.getElementById('appModalTitle');
  const appFormId = document.getElementById('appFormId');
  const appFormName = document.getElementById('appFormName');
  const appFormHost = document.getElementById('appFormHost');
  const appFormPort = document.getElementById('appFormPort');
  const appFormDesc = document.getElementById('appFormDesc');
  const appFormIcon = document.getElementById('appFormIcon');
  const appUrlLivePreview = document.getElementById('appUrlLivePreview');
  const btnCloseAppModal = document.getElementById('btnCloseAppModal');
  const btnCancelAppModal = document.getElementById('btnCancelAppModal');
  const btnDeleteAppModal = document.getElementById('btnDeleteAppModal');
  const btnSubmitApp = document.getElementById('btnSubmitApp');
  const appForm = document.getElementById('appForm');

  // Auth DOM Elements
  const loginModal = document.getElementById('loginModal');
  const loginForm = document.getElementById('loginForm');
  const loginUsername = document.getElementById('loginUsername');
  const loginPassword = document.getElementById('loginPassword');
  const btnLoginSubmit = document.getElementById('btnLoginSubmit');
  const loginAlertMsg = document.getElementById('loginAlertMsg');

  // User Profile DOM
  const btnUserMenu = document.getElementById('btnUserMenu');
  const userDropdownMenu = document.getElementById('userDropdownMenu');
  const currentUsernameDisplay = document.getElementById('currentUsernameDisplay');
  const currentUserRoleBadge = document.getElementById('currentUserRoleBadge');
  const dropdownUsername = document.getElementById('dropdownUsername');
  const dropdownRole = document.getElementById('dropdownRole');
  const btnOpenChangePass = document.getElementById('btnOpenChangePass');
  const btnOpenUsersMgmt = document.getElementById('btnOpenUsersMgmt');
  const btnLogout = document.getElementById('btnLogout');

  // Change Password Modal DOM
  const changePassModal = document.getElementById('changePassModal');
  const changePassForm = document.getElementById('changePassForm');
  const currentPassInput = document.getElementById('currentPassInput');
  const newPassInput = document.getElementById('newPassInput');
  const confirmNewPassInput = document.getElementById('confirmNewPassInput');
  const btnCloseChangePassModal = document.getElementById('btnCloseChangePassModal');
  const btnCancelChangePass = document.getElementById('btnCancelChangePass');
  const changePassAlert = document.getElementById('changePassAlert');

  // Users Management Modal DOM
  const usersMgmtModal = document.getElementById('usersMgmtModal');
  const btnCloseUsersMgmtModal = document.getElementById('btnCloseUsersMgmtModal');
  const createUserForm = document.getElementById('createUserForm');
  const newUsernameInput = document.getElementById('newUsernameInput');
  const newUserPassInput = document.getElementById('newUserPassInput');
  const newUserRoleInput = document.getElementById('newUserRoleInput');
  const usersListTbody = document.getElementById('usersListTbody');
  const usersMgmtAlert = document.getElementById('usersMgmtAlert');

  function getDefaultWatchdogTargets() {
    return [
      { id: "gateway", label: "Router Principal", host: "192.168.1.1", port: 80, enabled: true },
      { id: "remote_vm", label: "Servidor / VM Remota", host: "192.168.1.100", port: 8082, enabled: false },
      { id: "dns_cloudflare", label: "Internet (Cloudflare)", host: "1.1.1.1", port: 53, enabled: true },
      { id: "dns_google", label: "Internet (Google DNS)", host: "8.8.8.8", port: 53, enabled: true }
    ];
  }

  // ---------------------------------------------------------------------------
  // AUTHENTICATION SESSION CONTROLLER
  // ---------------------------------------------------------------------------
  function showLoginModal(errMsg = '') {
    if (loginModal) {
      loginModal.style.display = 'flex';
      if (loginAlertMsg) {
        if (errMsg) {
          loginAlertMsg.textContent = errMsg;
          loginAlertMsg.style.display = 'block';
        } else {
          loginAlertMsg.style.display = 'none';
        }
      }
      if (loginUsername) loginUsername.focus();
    }
  }

  function hideLoginModal() {
    if (loginModal) loginModal.style.display = 'none';
  }

  async function checkAuthSession() {
    try {
      const resp = await originalFetch('/api/auth/me', {
        credentials: 'same-origin'
      });
      const data = await resp.json();
      if (resp.ok && (data.authenticated || data.success) && data.user) {
        currentUser = data.user;
        applyUserRoleUI(currentUser);
        hideLoginModal();
        return true;
      } else {
        showLoginModal();
        return false;
      }
    } catch (e) {
      showLoginModal('Error conectando con el servidor de autenticación.');
      return false;
    }
  }

  function applyUserRoleUI(user) {
    if (!user) return;
    if (currentUsernameDisplay) currentUsernameDisplay.textContent = user.username;
    if (dropdownUsername) dropdownUsername.textContent = user.username;
    const isAdmin = user.role === 'admin';
    if (currentUserRoleBadge) {
      currentUserRoleBadge.textContent = isAdmin ? 'ADMIN' : 'LECTOR';
      currentUserRoleBadge.className = 'badge-role ' + (isAdmin ? 'admin' : 'reader');
    }
    if (dropdownRole) {
      dropdownRole.textContent = isAdmin ? 'Administrador (Total)' : 'Lector (Solo Consulta)';
    }

    if (!isAdmin) {
      document.body.classList.add('role-reader');
    } else {
      document.body.classList.remove('role-reader');
    }
  }

  // ---------------------------------------------------------------------------
  // INITIALIZATION
  // ---------------------------------------------------------------------------
  async function init() {
    const authenticated = await checkAuthSession();
    if (!authenticated) return;

    await loadSettings();
    fetchMetrics();
    startAutoRefresh();
    checkAppsHealth();
  }

  async function loadSettings() {
    try {
      const resp = await fetch('/api/settings');
      if (resp.ok) {
        const data = await resp.json();
        dashboardSettings = data.settings || dashboardSettings;
        if (remoteHostInput) remoteHostInput.value = dashboardSettings.remoteHostUrl || '';
        if (settingsRemoteUrl) settingsRemoteUrl.value = dashboardSettings.remoteHostUrl || '';
        renderApps(dashboardSettings.apps || []);
      }
    } catch (e) {
      console.error('Error cargando ajustes:', e);
    }
  }

  // ---------------------------------------------------------------------------
  // TARGET SWITCHER (LOCAL HOST vs REMOTE VM)
  // ---------------------------------------------------------------------------
  if (btnTargetLocal) {
    btnTargetLocal.addEventListener('click', () => {
      currentTarget = 'local';
      btnTargetLocal.classList.add('active');
      btnTargetRemote.classList.remove('active');
      activeHostBadge.textContent = 'HOST LOCAL';
      activeHostBadge.className = 'badge badge-success';
      if (containersSectionTitle) containersSectionTitle.textContent = 'Contenedores Docker (Host Local)';
      if (containersTargetBadge) {
        containersTargetBadge.textContent = 'HOST LOCAL';
        containersTargetBadge.className = 'badge badge-success';
      }
      remoteConfigBar.style.display = 'none';
      fetchMetrics();
    });
  }

  if (btnTargetRemote) {
    btnTargetRemote.addEventListener('click', () => {
      currentTarget = 'remote';
      btnTargetRemote.classList.add('active');
      btnTargetLocal.classList.remove('active');
      activeHostBadge.textContent = 'VM REMOTA';
      activeHostBadge.className = 'badge badge-info';
      if (containersSectionTitle) containersSectionTitle.textContent = 'Contenedores Docker (VM Remota)';
      if (containersTargetBadge) {
        containersTargetBadge.textContent = 'VM REMOTA';
        containersTargetBadge.className = 'badge badge-info';
      }
      remoteConfigBar.style.display = 'block';
      fetchMetrics();
    });
  }

  if (btnSaveRemoteHost) {
    btnSaveRemoteHost.addEventListener('click', async () => {
      const url = remoteHostInput.value.trim();
      if (!url) return;
      dashboardSettings.remoteHostUrl = url;
      remoteHostStatus.innerHTML = '<i class="fa-solid fa-circle-notch fa-spin"></i> Guardando y conectando...';
      try {
        await fetch('/api/settings', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ remoteHostUrl: url })
        });
        remoteHostStatus.innerHTML = '<span style="color: var(--emerald);"><i class="fa-solid fa-check"></i> URL guardada</span>';
        fetchMetrics();
        fetchWatchdog();
      } catch (e) {
        remoteHostStatus.innerHTML = `<span style="color: var(--red);">Error: ${e.message}</span>`;
      }
    });
  }

  // ---------------------------------------------------------------------------
  // REFRESH TIMERS & METRICS FETCHING
  // ---------------------------------------------------------------------------
  function startAutoRefresh() {
    stopAutoRefresh();
    if (refreshRateMs > 0) {
      refreshTimer = setInterval(fetchMetrics, refreshRateMs);
      refreshStatusText.textContent = `Auto-refresco: ${refreshRateMs / 1000}s`;
    } else {
      refreshStatusText.textContent = 'Refresco: Manual';
    }
  }

  function stopAutoRefresh() {
    if (refreshTimer) clearInterval(refreshTimer);
    refreshTimer = null;
  }

  function startWatchdogTimer() {
    if (watchdogTimer) clearInterval(watchdogTimer);
    watchdogTimer = setInterval(fetchWatchdog, 10000);
  }

  document.querySelectorAll('.btn-rate').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.btn-rate').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      refreshRateMs = parseInt(btn.dataset.rate, 10);
      startAutoRefresh();
    });
  });

  if (btnRefreshNow) {
    btnRefreshNow.addEventListener('click', () => {
      fetchMetrics();
      checkAppsHealth();
    });
  }

  async function fetchMetrics() {
    try {
      if (currentTarget === 'local') {
        const resp = await fetch('/api/metrics');
        if (resp.ok) {
          const data = await resp.json();
          renderHostHardware(data.host || {});
          allContainers = data.containers || [];
          renderContainers(allContainers);
          if (refreshStatusText) {
            refreshStatusText.textContent = data.docker_degraded
              ? 'Actualizado (Docker Proxy degradado)'
              : `Actualizado ${data.timestamp || ''}`;
          }
        } else if (resp.status !== 401 && refreshStatusText) {
          refreshStatusText.textContent = `Error HTTP ${resp.status} obteniendo métricas`;
        }
      } else {
        const remoteUrl = remoteHostInput.value.trim() || dashboardSettings.remoteHostUrl;
        if (!remoteUrl) return;
        const resp = await fetch(`/api/remote?url=${encodeURIComponent(remoteUrl)}`);
        const data = await resp.json();
        if (resp.ok && data.success) {
          renderHostHardware(data.host || {});
          allContainers = data.containers || [];
          renderContainers(allContainers);
          remoteHostStatus.textContent = '';
          const okSpan = document.createElement('span');
          okSpan.style.color = 'var(--emerald)';
          okSpan.textContent = `● En línea (${data.remote_url || ''})`;
          remoteHostStatus.appendChild(okSpan);
        } else {
          const errMsg = data.error || `HTTP ${resp.status}: Sin respuesta`;
          remoteHostStatus.textContent = '';
          const errSpan = document.createElement('span');
          errSpan.style.color = 'var(--red)';
          errSpan.title = errMsg;
          errSpan.textContent = `⚠ ${errMsg}`;
          remoteHostStatus.appendChild(errSpan);
        }
      }
    } catch (err) {
      console.error('Error fetching metrics:', err);
      if (refreshStatusText) {
        refreshStatusText.textContent = 'Sin conexión con el servidor de métricas';
      }
    }
  }

  // ---------------------------------------------------------------------------
  // REAL-TIME SPARKLINES CANVAS RENDERER
  // ---------------------------------------------------------------------------
  function drawSparkline(canvasId, data, strokeColor, fillColor, minVal = 0, maxVal = 100) {
    const canvas = document.getElementById(canvasId);
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    const width = rect.width || canvas.width || 200;
    const height = rect.height || canvas.height || 32;

    if (canvas.width !== Math.floor(width * dpr) || canvas.height !== Math.floor(height * dpr)) {
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
    }
    ctx.resetTransform();
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, width, height);

    if (!data || data.length < 2) return;

    const effectiveMax = Math.max(maxVal, ...data, 1);
    const effectiveMin = minVal;
    const range = (effectiveMax - effectiveMin) || 1;

    const points = data.map((val, i) => {
      const x = (i / (data.length - 1)) * (width - 10) + 5;
      const normalized = Math.max(0, Math.min(1, (val - effectiveMin) / range));
      const y = (height - 5) - (normalized * (height - 10));
      return { x, y };
    });

    // Area Gradient Fill
    const gradient = ctx.createLinearGradient(0, 0, 0, height);
    gradient.addColorStop(0, fillColor);
    gradient.addColorStop(1, 'rgba(0, 0, 0, 0.0)');

    ctx.beginPath();
    ctx.moveTo(points[0].x, height);
    ctx.lineTo(points[0].x, points[0].y);
    for (let i = 1; i < points.length; i++) {
      const prev = points[i - 1];
      const curr = points[i];
      const cpX = (prev.x + curr.x) / 2;
      ctx.bezierCurveTo(cpX, prev.y, cpX, curr.y, curr.x, curr.y);
    }
    ctx.lineTo(points[points.length - 1].x, height);
    ctx.closePath();
    ctx.fillStyle = gradient;
    ctx.fill();

    // Smooth Stroke Line
    ctx.beginPath();
    ctx.moveTo(points[0].x, points[0].y);
    for (let i = 1; i < points.length; i++) {
      const prev = points[i - 1];
      const curr = points[i];
      const cpX = (prev.x + curr.x) / 2;
      ctx.bezierCurveTo(cpX, prev.y, cpX, curr.y, curr.x, curr.y);
    }
    ctx.strokeStyle = strokeColor;
    ctx.lineWidth = 1.8;
    ctx.lineCap = 'round';
    ctx.stroke();

    // End point highlight dot
    const last = points[points.length - 1];
    ctx.beginPath();
    ctx.arc(last.x, last.y, 2.5, 0, Math.PI * 2);
    ctx.fillStyle = strokeColor;
    ctx.fill();
  }

  function renderHostHardware(host) {
    const cpu = host.cpu_percent || 0;
    cpuPercent.textContent = `${cpu}%`;
    cpuBar.style.width = `${Math.min(100, Math.max(0, cpu))}%`;
    cpuCores.textContent = `${host.cpu_count || 1} Núcleos detectados`;

    const ram = host.ram_percent || 0;
    ramPercent.textContent = `${ram}%`;
    ramBar.style.width = `${Math.min(100, Math.max(0, ram))}%`;
    ramSub.textContent = `${host.ram_used_mb || 0} MB / ${host.ram_total_mb || 0} MB Usados`;

    const net = host.network || {};
    netRx.textContent = `${net.rx_kbps || 0} KB/s`;
    netTx.textContent = `${net.tx_kbps || 0} KB/s`;
    netSub.textContent = `Total: ${net.total_rx_mb || 0} MB RX / ${net.total_tx_mb || 0} MB TX`;

    const disk = host.disk || {};
    const dPct = disk.percent || 0;
    diskPercent.textContent = `${dPct}%`;
    diskBar.style.width = `${Math.min(100, Math.max(0, dPct))}%`;
    diskSub.textContent = `${disk.used_gb || 0} GB / ${disk.total_gb || 0} GB Usados`;

    uptimeFormatted.textContent = host.uptime_formatted || `${host.uptime_seconds || 0}s`;
    hostIp.textContent = `IP: ${host.ip || '127.0.0.1'}`;
    hostname.textContent = `Host: ${host.hostname || 'Servidor'}`;

    // Actualizar historial y renderizar sparklines en tiempo real
    sparklineHistory.cpu.push(cpu);
    sparklineHistory.cpu.shift();
    sparklineHistory.ram.push(ram);
    sparklineHistory.ram.shift();
    const netCombinedKb = (net.rx_kbps || 0) + (net.tx_kbps || 0);
    sparklineHistory.net.push(netCombinedKb);
    sparklineHistory.net.shift();
    sparklineHistory.disk.push(dPct);
    sparklineHistory.disk.shift();

    // Actualizar radial gauges circulares
    const circumference = 213.6;
    const cpuRadial = document.getElementById('cpuRadial');
    if (cpuRadial) {
      const val = Math.min(100, Math.max(0, cpu));
      cpuRadial.style.strokeDashoffset = (circumference * (1 - val / 100)).toFixed(1);
    }
    const ramRadial = document.getElementById('ramRadial');
    if (ramRadial) {
      const val = Math.min(100, Math.max(0, ram));
      ramRadial.style.strokeDashoffset = (circumference * (1 - val / 100)).toFixed(1);
    }
    const diskRadial = document.getElementById('diskRadial');
    if (diskRadial) {
      const val = Math.min(100, Math.max(0, dPct));
      diskRadial.style.strokeDashoffset = (circumference * (1 - val / 100)).toFixed(1);
    }

    drawSparkline('cpuSparkline', sparklineHistory.cpu, '#c084fc', 'rgba(192, 132, 252, 0.35)');
    drawSparkline('ramSparkline', sparklineHistory.ram, '#38bdf8', 'rgba(56, 189, 248, 0.35)');
    drawSparkline('netSparkline', sparklineHistory.net, '#34d399', 'rgba(52, 211, 153, 0.35)', 0, Math.max(50, ...sparklineHistory.net));
    drawSparkline('diskSparkline', sparklineHistory.disk, '#fbbf24', 'rgba(251, 191, 36, 0.35)');
  }

  // ---------------------------------------------------------------------------
  // NETWORK WATCHDOG RENDERER
  // ---------------------------------------------------------------------------
  async function fetchWatchdog() {
    // Watchdog desactivado según requerimientos
  }

  // ---------------------------------------------------------------------------
  // APP LAUNCHER RENDERER (CON BOTONES DE EDITAR Y ELIMINAR)
  // ---------------------------------------------------------------------------
  function renderApps(apps) {
    if (!appsGrid) return;
    const currentHost = window.location.hostname || 'localhost';

    if (!apps || apps.length === 0) {
      appsGrid.innerHTML = `
        <div style="grid-column: 1 / -1; text-align: center; padding: 30px; color: var(--text-dim); background: rgba(0,0,0,0.3); border-radius: 14px; border: 1px dashed var(--border-card);">
          No hay servicios configurados. Pulsa en <strong>"+ Añadir Servicio"</strong> para agregar uno.
        </div>
      `;
      return;
    }

    const iconMap = {
      'cube': 'fa-solid fa-cube',
      'server': 'fa-solid fa-server',
      'docker': 'fa-brands fa-docker',
      'database': 'fa-solid fa-database',
      'hard-drive': 'fa-solid fa-hard-drive',
      'box-archive': 'fa-solid fa-box-archive',
      'terminal': 'fa-solid fa-terminal',
      'wrench': 'fa-solid fa-wrench',
      'router': 'fa-solid fa-network-wired',
      'network-wired': 'fa-solid fa-network-wired',
      'shield-check': 'fa-solid fa-shield-halved',
      'lock': 'fa-solid fa-lock',
      'key': 'fa-solid fa-key',
      'globe': 'fa-solid fa-globe',
      'tower-broadcast': 'fa-solid fa-tower-broadcast',
      'tv': 'fa-solid fa-tv',
      'play': 'fa-solid fa-play',
      'film': 'fa-solid fa-film',
      'music': 'fa-solid fa-music',
      'headphones': 'fa-solid fa-headphones',
      'house-signal': 'fa-solid fa-house-signal',
      'lightbulb': 'fa-solid fa-lightbulb',
      'camera': 'fa-solid fa-camera',
      'bolt': 'fa-solid fa-bolt',
      'chart-line': 'fa-solid fa-chart-line',
      'list-check': 'fa-solid fa-list-check',
      'brain': 'fa-solid fa-brain',
      'robot': 'fa-solid fa-robot',
      'bell': 'fa-solid fa-bell',
      'envelope': 'fa-solid fa-envelope',
      'comment-dots': 'fa-solid fa-comment-dots',
      'folder-open': 'fa-solid fa-folder-open',
      'gear': 'fa-solid fa-gear',
      'rocket': 'fa-solid fa-rocket',
      'gamepad': 'fa-solid fa-gamepad',
      'print': 'fa-solid fa-print'
    };

    appsGrid.innerHTML = apps.map(app => {
      let targetUrl = (app.customUrl || '').trim();
      if (!targetUrl) {
        const host = app.host || currentHost;
        targetUrl = app.port ? `http://${host}:${app.port}/` : `http://${host}/`;
      } else if (!targetUrl.startsWith('http://') && !targetUrl.startsWith('https://')) {
        targetUrl = 'http://' + targetUrl.replace(/^\/+/, '');
      }

      const safeTargetUrl = safeHttpUrl(targetUrl);
      const safeTargetAttr = escapeHtml(safeTargetUrl);
      const safeAppId = escapeHtml(app.id);
      const safeAppName = escapeHtml(app.name);
      const iconClass = escapeHtml(iconMap[app.icon] || (app.icon ? `fa-solid fa-${app.icon}` : 'fa-solid fa-cube'));
      const hostLabel = escapeHtml(app.host ? `${app.host}${app.port ? ':' + app.port : ''}` : (app.port ? `Puerto :${app.port}` : 'Enlace Web'));

      return `
        <div class="app-card" id="cardApp_${safeAppId}">
          <div class="app-card-header">
            <div class="app-meta">
              <div class="app-icon">
                <i class="${iconClass}"></i>
              </div>
              <div class="app-info">
                <h3>${safeAppName}</h3>
              </div>
            </div>
            <div style="display: flex; align-items: center; gap: 6px;">
              <span class="app-status-badge online" id="statusBadge_${safeAppId}">
                <i class="fa-solid fa-circle" style="font-size: 6px;"></i> ONLINE
              </span>
              <button type="button" data-action="duplicate-app" data-app-id="${safeAppId}" class="btn-card-action" title="Duplicar / Clonar servicio" aria-label="Duplicar ${safeAppName}">
                <i class="fa-regular fa-copy"></i>
              </button>
              <button type="button" data-action="edit-app" data-app-id="${safeAppId}" class="btn-card-action" title="Editar servicio" aria-label="Editar ${safeAppName}">
                <i class="fa-solid fa-pen-to-square"></i>
              </button>
              <button type="button" data-action="delete-app" data-app-id="${safeAppId}" data-app-name="${safeAppName}" class="btn-card-action text-red" title="Eliminar del panel" aria-label="Eliminar ${safeAppName}">
                <i class="fa-solid fa-trash"></i>
              </button>
            </div>
          </div>

          <p class="app-desc">${escapeHtml(app.description || '')}</p>

          <div class="app-footer">
            <span class="app-endpoint font-mono" title="${safeTargetAttr}">${hostLabel}</span>
            <div style="display: flex; gap: 6px; align-items: center;">
              <a href="${safeTargetAttr}" target="_blank" rel="noopener noreferrer" class="btn-launch" title="Abrir: ${safeTargetAttr}">
                <span>Abrir Servicio</span>
                <i class="fa-solid fa-arrow-up-right-from-square"></i>
              </a>
            </div>
          </div>
        </div>
      `;
    }).join('');
  }

  if (appsGrid) {
    appsGrid.addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-action]');
      if (!btn) return;
      const action = btn.dataset.action;
      const appId = btn.dataset.appId;
      if (action === 'duplicate-app' && appId) window.duplicateAppCard(appId);
      else if (action === 'edit-app' && appId) window.openEditAppModal(appId);
      else if (action === 'delete-app' && appId) window.deleteAppCard(appId, btn.dataset.appName || '');
    });
  }

  async function checkAppsHealth() {
    try {
      const resp = await fetch('/api/apps/health');
      if (resp.ok) {
        const data = await resp.json();
        const health = data.health || {};
        for (const [appId, info] of Object.entries(health)) {
          const badge = document.getElementById(`statusBadge_${appId}`);
          if (badge) {
            if (info.status === 'online') {
              const latencyHtml = (info.latency_ms !== null && info.latency_ms !== undefined)
                ? `<span class="app-latency-tag">${info.latency_ms}ms</span>`
                : '';
              badge.className = 'app-status-badge online';
              badge.style.opacity = '1';
              badge.innerHTML = `<i class="fa-solid fa-circle" style="font-size: 6px;"></i> ONLINE ${latencyHtml}`;
            } else if (info.status === 'disabled') {
              badge.className = 'app-status-badge offline';
              badge.style.opacity = '0.55';
              badge.innerHTML = '<i class="fa-solid fa-pause" style="font-size: 6px;"></i> PAUSA';
            } else {
              badge.className = 'app-status-badge offline';
              badge.style.opacity = '1';
              badge.innerHTML = '<i class="fa-solid fa-circle" style="font-size: 6px;"></i> OFFLINE';
            }
          }
        }
      }
    } catch (e) {
      console.error('Error verificando salud de apps:', e);
    }
  }

  // ---------------------------------------------------------------------------
  // EDIT, DUPLICATE & DELETE APPS CONTROLLER
  // ---------------------------------------------------------------------------
  window.duplicateAppCard = function(appId) {
    const app = (dashboardSettings.apps || []).find(a => a.id === appId);
    if (!app) return;
    if (appFormId) appFormId.value = '';
    if (appFormName) appFormName.value = `${app.name} (Copia)`;
    
    let hostVal = app.host || '';
    let portVal = app.port || '';
    if (!hostVal && app.customUrl) {
      try {
        const u = new URL(app.customUrl.startsWith('http') ? app.customUrl : 'http://' + app.customUrl);
        hostVal = u.hostname;
        if (!portVal && u.port) portVal = u.port;
      } catch (e) {}
    }
    if (appFormHost) appFormHost.value = hostVal;
    if (appFormPort) appFormPort.value = portVal;
    if (appFormDesc) appFormDesc.value = app.description || '';
    if (appFormIcon) appFormIcon.value = app.icon || 'cube';
    
    updateAppUrlLivePreview();
    if (appModalTitle) appModalTitle.textContent = `Duplicar Servicio: ${app.name}`;
    if (btnSubmitApp) btnSubmitApp.textContent = 'Guardar Nuevo Servicio';
    if (btnDeleteAppModal) btnDeleteAppModal.style.display = 'none';
    if (appModal) appModal.classList.add('active');
  };

  window.openEditAppModal = function(appId) {
    const app = (dashboardSettings.apps || []).find(a => a.id === appId);
    if (!app) return;
    if (appFormId) appFormId.value = app.id;
    if (appFormName) appFormName.value = app.name || '';
    
    let hostVal = app.host || '';
    let portVal = app.port || '';
    if (!hostVal && app.customUrl) {
      try {
        const u = new URL(app.customUrl.startsWith('http') ? app.customUrl : 'http://' + app.customUrl);
        hostVal = u.hostname;
        if (!portVal && u.port) portVal = u.port;
      } catch (e) {}
    }
    if (appFormHost) appFormHost.value = hostVal;
    if (appFormPort) appFormPort.value = portVal;
    if (appFormDesc) appFormDesc.value = app.description || '';
    if (appFormIcon) appFormIcon.value = app.icon || 'cube';
    
    updateAppUrlLivePreview();
    if (appModalTitle) appModalTitle.textContent = `Configurar Servicio: ${app.name}`;
    if (btnSubmitApp) btnSubmitApp.textContent = 'Guardar Servicio';
    if (btnDeleteAppModal) btnDeleteAppModal.style.display = 'inline-flex';
    if (appModal) appModal.classList.add('active');
  };

  window.deleteAppCard = async function(appId, appName) {
    if (!(await showConfirmModal(`¿Estás seguro de que deseas eliminar '${appName}' del panel de monitoreo y accesos?`))) return;
    dashboardSettings.apps = (dashboardSettings.apps || []).filter(a => a.id !== appId);
    try {
      await fetch('/api/settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ apps: dashboardSettings.apps })
      });
      renderApps(dashboardSettings.apps);
      checkAppsHealth();
      showToast(`Servicio '${appName}' eliminado.`, 'success');
    } catch (e) {
      showToast(`Error al eliminar: ${e.message}`, 'error');
    }
  };

  if (btnDeleteAppModal) {
    btnDeleteAppModal.addEventListener('click', async () => {
      const appId = appFormId.value;
      const appName = document.getElementById('appFormName').value;
      if (!appId) return;
      if (!(await showConfirmModal(`¿Eliminar definitivamente el panel '${appName}'?`))) return;
      dashboardSettings.apps = (dashboardSettings.apps || []).filter(a => a.id !== appId);
      try {
        await fetch('/api/settings', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ apps: dashboardSettings.apps })
        });
        renderApps(dashboardSettings.apps);
        checkAppsHealth();
        appModal.classList.remove('active');
        showToast(`Panel '${appName}' eliminado.`, 'success');
      } catch (e) {
        showToast(`Error: ${e.message}`, 'error');
      }
    });
  }

  // ---------------------------------------------------------------------------
  // CONTAINERS TABLE RENDERER
  // ---------------------------------------------------------------------------
  function renderContainers(containers) {
    if (!containersTbody) return;
    const query = containerSearchInput.value.toLowerCase().trim();
    const filtered = containers.filter(c => 
      !query || 
      c.name.toLowerCase().includes(query) || 
      c.image.toLowerCase().includes(query) ||
      c.id.toLowerCase().includes(query)
    );

    containerCountBadge.textContent = `${filtered.length} Contenedores`;

    if (filtered.length === 0) {
      containersTbody.innerHTML = `
        <tr>
          <td colspan="9" class="table-loading">
            No se encontraron contenedores ${query ? 'que coincidan con la búsqueda' : 'activos en este host'}.
          </td>
        </tr>
      `;
      return;
    }

    containersTbody.innerHTML = filtered.map(c => {
      const isRunning = (c.state || '').toLowerCase() === 'running';
      const badgeClass = isRunning ? 'running' : 'stopped';
      const cpu = c.cpu_percent || 0;
      const memMb = c.memory_used_mb || 0;
      const memPct = c.memory_percent || 0;
      const netRxMb = c.net_rx_mb || 0;
      const netTxMb = c.net_tx_mb || 0;
      const isLocal = currentTarget === 'local';

      const safeName = escapeHtml(c.name || '');
      const safeId = escapeHtml(c.id || '');
      const safeFullId = escapeHtml(c.full_id || c.id || '');
      const safeImage = escapeHtml(c.image || '');
      const safeState = escapeHtml((c.state || 'UNKNOWN').toUpperCase());
      const safeStatus = escapeHtml(c.status || '--');
      const safePorts = escapeHtml(c.ports || '-');
      return `
        <tr>
          <td>
            <div style="display: flex; align-items: center; gap: 8px;">
              <i class="fa-brands fa-docker text-cyan" style="font-size: 1.1rem;"></i>
              <div>
                <strong style="color: #fff; font-size: 0.85rem;">${safeName}</strong>
                <div class="font-mono" style="font-size: 0.68rem; color: var(--text-muted);">${safeId}</div>
              </div>
            </div>
          </td>
          <td class="font-mono text-dim" style="font-size: 0.72rem;">${safeImage}</td>
          <td>
            <span class="container-badge ${badgeClass}">${safeState}</span>
          </td>
          <td class="font-mono text-dim" style="font-size: 0.72rem;">${safeStatus}</td>
          <td style="min-width: 90px;">
            <span class="font-mono" style="font-weight: 700; color: ${cpu > 50 ? 'var(--red)' : 'var(--cyan)'};">${cpu}%</span>
            <div class="mini-bar-bg">
              <div class="mini-bar-fill" style="width: ${Math.min(100, cpu)}%; background: ${cpu > 50 ? 'var(--red)' : 'var(--cyan)'};"></div>
            </div>
          </td>
          <td style="min-width: 110px;">
            <div class="font-mono" style="font-weight: 700; color: #fff;">${memMb} MB <span style="font-size: 0.68rem; color: var(--text-muted);">(${memPct}%)</span></div>
            <div class="mini-bar-bg">
              <div class="mini-bar-fill" style="width: ${Math.min(100, memPct)}%; background: var(--purple);"></div>
            </div>
          </td>
          <td class="font-mono text-dim" style="font-size: 0.72rem;">
            ⬇ ${netRxMb} MB / ⬆ ${netTxMb} MB
          </td>
          <td class="font-mono text-emerald" style="font-size: 0.72rem;">${safePorts}</td>
          <td class="text-right" style="white-space: nowrap;">
            ${isLocal ? `
              <button type="button" data-action="container-logs" data-cid="${safeFullId}" data-cname="${safeName}" class="btn btn-secondary btn-sm" style="margin-right: 4px;" title="Ver logs en vivo" aria-label="Ver logs de ${safeName}">
                <i class="fa-solid fa-file-lines"></i> Logs
              </button>
              <button type="button" data-action="container-restart" data-cid="${safeFullId}" data-cname="${safeName}" class="container-action-btn action-restart" style="margin-right: 4px;" title="Reiniciar contenedor" aria-label="Reiniciar ${safeName}">
                <i class="fa-solid fa-arrows-rotate"></i>
              </button>
              ${isRunning ? `
                <button type="button" data-action="container-stop" data-cid="${safeFullId}" data-cname="${safeName}" class="container-action-btn action-stop" title="Detener contenedor" aria-label="Detener ${safeName}">
                  <i class="fa-solid fa-stop"></i>
                </button>
              ` : `
                <button type="button" data-action="container-start" data-cid="${safeFullId}" data-cname="${safeName}" class="container-action-btn action-start" title="Iniciar contenedor" aria-label="Iniciar ${safeName}">
                  <i class="fa-solid fa-play"></i>
                </button>
              `}
            ` : `
              <span class="font-mono text-dim" style="font-size: 0.72rem;">Remoto</span>
            `}
          </td>
        </tr>
      `;
    }).join('');
  }

  if (containersTbody) {
    containersTbody.addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-action]');
      if (!btn) return;
      const action = btn.dataset.action;
      const cid = btn.dataset.cid;
      const cname = btn.dataset.cname || '';
      if (!cid) return;
      if (action === 'container-logs') window.openContainerLogs(cid, cname);
      else if (action === 'container-restart') window.restartContainer(cid, cname);
      else if (action === 'container-stop') window.stopContainer(cid, cname);
      else if (action === 'container-start') window.startContainer(cid, cname);
    });
  }

  containerSearchInput.addEventListener('input', () => {
    renderContainers(allContainers);
  });

  // ---------------------------------------------------------------------------
  // CONTAINER LOGS
  // ---------------------------------------------------------------------------
  window.openContainerLogs = async function(cId, cName) {
    logsModalTitle.textContent = `Logs de ${cName} (${String(cId).substring(0, 8)})`;
    logsContent.textContent = 'Obteniendo registros del contenedor en tiempo real...';
    logsModal.classList.add('active');

    try {
      const resp = await fetch(`/api/containers/${encodeURIComponent(cId)}/logs?tail=150`);
      if (resp.ok) {
        const data = await resp.json();
        logsContent.textContent = data.logs || 'Sin registros disponibles.';
      } else {
        logsContent.textContent = 'Error al consultar logs del contenedor.';
      }
    } catch (e) {
      logsContent.textContent = `Error de conexión: ${e.message}`;
    }
  };

  btnCloseLogs.addEventListener('click', () => logsModal.classList.remove('active'));

  btnCopyLogs.addEventListener('click', () => {
    navigator.clipboard.writeText(logsContent.textContent);
    btnCopyLogs.innerHTML = '<i class="fa-solid fa-check"></i> ¡Copiado!';
    setTimeout(() => { btnCopyLogs.innerHTML = '<i class="fa-regular fa-copy"></i> Copiar'; }, 2000);
  });

  // ---------------------------------------------------------------------------
  // CONTAINER WEB SHELL
  // ---------------------------------------------------------------------------
  window.openContainerTerminal = function(cId, cName) {
    currentTerminalContainerId = cId;
    currentTerminalContainerName = cName;
    terminalModalTitle.textContent = `Web Shell: ${cName} (${String(cId).substring(0, 8)})`;
    terminalPrompt.textContent = `root@${cName}:/#`;
    terminalOutput.textContent = `[Conectado a la terminal de '${cName}']\nEscribe un comando sh o pulsa un atajo rápido:\n`;
    terminalInput.value = '';
    terminalModal.classList.add('active');
    setTimeout(() => terminalInput.focus(), 150);
  };

  btnCloseTerminal.addEventListener('click', () => terminalModal.classList.remove('active'));
  btnClearTerminal.addEventListener('click', () => {
    terminalOutput.textContent = `[Terminal limpiada para '${currentTerminalContainerName}']\n`;
  });

  document.querySelectorAll('.shell-chip').forEach(chip => {
    chip.addEventListener('click', () => {
      const cmd = chip.dataset.cmd;
      if (cmd) executeShellCommand(cmd);
    });
  });

  terminalForm.addEventListener('submit', (e) => {
    e.preventDefault();
    const cmd = terminalInput.value.trim();
    if (!cmd) return;
    executeShellCommand(cmd);
    terminalInput.value = '';
  });

  async function executeShellCommand(cmd) {
    if (!currentTerminalContainerId) return;
    terminalOutput.textContent += `\nroot@${currentTerminalContainerName}:/# ${cmd}\n`;
    terminalScreen.scrollTop = terminalScreen.scrollHeight;

    try {
      const resp = await fetch(`/api/containers/${currentTerminalContainerId}/exec`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ cmd })
      });
      const data = await resp.json();
      if (resp.ok) {
        terminalOutput.textContent += (data.output || 'Listo.') + '\n';
      } else {
        terminalOutput.textContent += `Error: ${data.error || 'Fallo de ejecución'}\n`;
      }
    } catch (e) {
      terminalOutput.textContent += `Error de red: ${e.message}\n`;
    }
    terminalScreen.scrollTop = terminalScreen.scrollHeight;
  }

  // ---------------------------------------------------------------------------
  // DOCKER CONTAINER LIFECYCLE (RESTART, START, STOP)
  // ---------------------------------------------------------------------------
  window.restartContainer = async function(cId, cName) {
    if (!(await showConfirmModal(`¿Estás seguro de que deseas reiniciar el contenedor '${cName}'?`))) return;
    try {
      const resp = await fetch(`/api/containers/${encodeURIComponent(cId)}/restart`, { method: 'POST' });
      const data = await resp.json().catch(() => ({}));
      if (resp.ok) {
        showToast(data.message || `Contenedor '${cName}' reiniciado.`, 'success');
        fetchMetrics();
      } else {
        showToast(data.error || `Error al reiniciar contenedor '${cName}'.`, 'error');
      }
    } catch (e) {
      showToast(`Error conectando con Docker: ${e.message}`, 'error');
    }
  };

  window.startContainer = async function(cId, cName) {
    try {
      const resp = await fetch(`/api/containers/${encodeURIComponent(cId)}/start`, { method: 'POST' });
      const data = await resp.json().catch(() => ({}));
      if (resp.ok) {
        showToast(data.message || `Contenedor '${cName}' iniciado.`, 'success');
        fetchMetrics();
      } else {
        showToast(data.error || `Error al iniciar el contenedor '${cName}'.`, 'error');
      }
    } catch (e) {
      showToast(`Error conectando con Docker: ${e.message}`, 'error');
    }
  };

  window.stopContainer = async function(cId, cName) {
    if (!(await showConfirmModal(`¿Estás seguro de que deseas detener el contenedor '${cName}'?`))) return;
    try {
      const resp = await fetch(`/api/containers/${encodeURIComponent(cId)}/stop`, { method: 'POST' });
      const data = await resp.json().catch(() => ({}));
      if (resp.ok) {
        showToast(data.message || `Contenedor '${cName}' detenido.`, 'success');
        fetchMetrics();
      } else {
        showToast(data.error || `Error al detener el contenedor '${cName}'.`, 'error');
      }
    } catch (e) {
      showToast(`Error conectando con Docker: ${e.message}`, 'error');
    }
  };

  // ---------------------------------------------------------------------------
  // DATABASE BACKUPS MODAL
  // ---------------------------------------------------------------------------
  if (btnOpenBackups) {
    btnOpenBackups.addEventListener('click', () => {
      backupsModal.classList.add('active');
      fetchBackups();
    });
  }

  if (btnCloseBackups) {
    btnCloseBackups.addEventListener('click', () => backupsModal.classList.remove('active'));
  }

  window.downloadBackup = async function(filename) {
    try {
      const resp = await fetch(`/api/database/backups/${encodeURIComponent(filename)}`);
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (e) {
      showToast(`Error descargando backup: ${e.message}`, 'error');
    }
  };

  async function fetchBackups() {
    backupsTbody.innerHTML = `
      <tr>
        <td colspan="4" class="table-loading">
          <i class="fa-solid fa-circle-notch fa-spin"></i> Consultando copias de seguridad...
        </td>
      </tr>
    `;
    try {
      const resp = await fetch('/api/database/backups');
      if (resp.ok) {
        const data = await resp.json();
        const backups = data.backups || [];
        if (backups.length === 0) {
          backupsTbody.innerHTML = `
            <tr>
              <td colspan="4" class="table-loading" style="color: var(--text-dim);">
                No hay copias de seguridad creadas aún. Pulsa 'Crear Backup Ahora' para generar una.
              </td>
            </tr>
          `;
          return;
        }

        backupsTbody.innerHTML = backups.map(b => {
          const safeFile = escapeHtml(b.filename || '');
          const safeCreated = escapeHtml(b.created_formatted || b.created_at || '');
          return `
          <tr>
            <td>
              <div style="display: flex; align-items: center; gap: 8px;">
                <i class="fa-solid fa-file-zipper text-amber"></i>
                <span class="font-mono" style="font-weight: 700; color: #fff;">${safeFile}</span>
              </div>
            </td>
            <td class="font-mono text-cyan">${escapeHtml(String(b.size_mb))} MB</td>
            <td class="font-mono text-dim">${safeCreated}</td>
            <td class="text-right">
              <button type="button" data-action="download-backup" data-file="${safeFile}" class="btn btn-primary btn-sm" style="margin-right: 4px;" aria-label="Descargar ${safeFile}">
                <i class="fa-solid fa-download"></i> Descargar
              </button>
              <button type="button" data-action="delete-backup" data-file="${safeFile}" class="btn btn-secondary btn-sm" style="color: var(--red);" aria-label="Eliminar ${safeFile}">
                <i class="fa-solid fa-trash"></i>
              </button>
            </td>
          </tr>
        `;
        }).join('');
      }
    } catch (e) {
      backupsTbody.innerHTML = `<tr><td colspan="4" class="table-loading text-red">Error cargando backups: ${escapeHtml(e.message)}</td></tr>`;
    }
  }

  if (backupsTbody) {
    backupsTbody.addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-action]');
      if (!btn) return;
      const file = btn.dataset.file;
      if (!file) return;
      if (btn.dataset.action === 'download-backup') window.downloadBackup(file);
      else if (btn.dataset.action === 'delete-backup') window.deleteBackup(file);
    });
  }

  if (btnCreateBackupNow) {
    btnCreateBackupNow.addEventListener('click', async () => {
      btnCreateBackupNow.disabled = true;
      btnCreateBackupNow.innerHTML = '<i class="fa-solid fa-circle-notch fa-spin"></i> Creando Backup...';
      backupAlertMsg.style.display = 'none';

      try {
        const resp = await fetch('/api/database/backup', { method: 'POST' });
        const data = await resp.json();
        if (resp.ok) {
          backupAlertMsg.textContent = data.message || 'Copia de seguridad creada correctamente.';
          backupAlertMsg.style.display = 'block';
          showToast(data.message || 'Backup creado correctamente.', 'success');
          fetchBackups();
        } else {
          showToast('Error creando backup: ' + (data.error || 'Error desconocido'), 'error');
        }
      } catch (e) {
        showToast('Fallo de conexión al crear backup: ' + e.message, 'error');
      } finally {
        btnCreateBackupNow.disabled = false;
        btnCreateBackupNow.innerHTML = '<i class="fa-solid fa-plus"></i> <span>📦 Crear Backup Ahora</span>';
      }
    });
  }

  window.deleteBackup = async function(filename) {
    if (!(await showConfirmModal(`¿Eliminar la copia de seguridad '${filename}'?`))) return;
    try {
      const resp = await fetch(`/api/database/backups/${encodeURIComponent(filename)}`, { method: 'DELETE' });
      if (resp.ok) {
        showToast(`Backup '${filename}' eliminado.`, 'success');
        fetchBackups();
      } else {
        showToast('Error eliminando archivo.', 'error');
      }
    } catch (e) {
      showToast('Error de conexión: ' + e.message, 'error');
    }
  };

  // ---------------------------------------------------------------------------
  // ADD / EDIT APP MODAL FORM
  // ---------------------------------------------------------------------------
  if (btnAddApp) {
    btnAddApp.addEventListener('click', () => {
      if (appForm) appForm.reset();
      if (appFormId) appFormId.value = '';
      if (appFormHost) appFormHost.value = '';
      if (appFormPort) appFormPort.value = '';
      if (appFormDesc) appFormDesc.value = '';
      if (appFormIcon) appFormIcon.value = 'cube';
      if (appUrlLivePreview) appUrlLivePreview.style.display = 'none';
      if (appModalTitle) appModalTitle.textContent = 'Añadir Servicio a la Suite';
      if (btnSubmitApp) btnSubmitApp.textContent = 'Guardar Servicio';
      if (btnDeleteAppModal) btnDeleteAppModal.style.display = 'none';
      if (appModal) appModal.classList.add('active');
    });
  }

  if (btnCloseAppModal) btnCloseAppModal.addEventListener('click', () => appModal && appModal.classList.remove('active'));
  if (btnCancelAppModal) btnCancelAppModal.addEventListener('click', () => appModal && appModal.classList.remove('active'));

  if (appForm) {
    appForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const id = appFormId ? appFormId.value : '';
      const name = appFormName ? appFormName.value.trim() : '';
      let rawHost = appFormHost ? appFormHost.value.trim() : '';
      let rawPort = appFormPort ? parseInt(appFormPort.value, 10) : null;
      const description = appFormDesc ? appFormDesc.value.trim() : '';
      const icon = appFormIcon ? (appFormIcon.value || 'cube') : 'cube';

      let cleanHost = rawHost.replace(/^https?:\/\//i, '').replace(/\/+$/, '');
      if (cleanHost.includes(':')) {
        const parts = cleanHost.split(':');
        cleanHost = parts[0];
        if (!rawPort && parts[1]) {
          rawPort = parseInt(parts[1], 10);
        }
      }

      const port = (rawPort && !isNaN(rawPort)) ? rawPort : null;
      const host = cleanHost || (window.location.hostname || 'localhost');
      const customUrl = port ? `http://${host}:${port}/` : `http://${host}/`;

      if (id) {
        const idx = (dashboardSettings.apps || []).findIndex(a => a.id === id);
        if (idx !== -1) {
          dashboardSettings.apps[idx] = {
            ...dashboardSettings.apps[idx],
            name,
            host,
            port,
            customUrl,
            description,
            icon
          };
        }
      } else {
        const newApp = {
          id: `app_${Date.now()}`,
          name,
          host,
          port,
          customUrl,
          description,
          icon,
          enabled: true
        };
        dashboardSettings.apps = [...(dashboardSettings.apps || []), newApp];
      }

      try {
        const resp = await fetch('/api/settings', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ apps: dashboardSettings.apps })
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          showToast(data.error || 'Error al guardar servicio', 'error');
          return;
        }
        renderApps(dashboardSettings.apps);
        checkAppsHealth();
        if (appModal) appModal.classList.remove('active');
        showToast('Servicio guardado correctamente.', 'success');
      } catch (err) {
        showToast('Error al guardar servicio: ' + err.message, 'error');
      }
    });
  }

  function updateAppUrlLivePreview() {
    if (!appUrlLivePreview) return;
    const rawHost = appFormHost ? appFormHost.value.trim() : '';
    const rawPort = appFormPort ? appFormPort.value.trim() : '';

    if (!rawHost && !rawPort) {
      appUrlLivePreview.style.display = 'none';
      return;
    }

    let cleanHost = rawHost.replace(/^https?:\/\//i, '').replace(/\/+$/, '');
    let portVal = rawPort;
    if (cleanHost.includes(':')) {
      const parts = cleanHost.split(':');
      cleanHost = parts[0];
      if (!portVal && parts[1]) portVal = parts[1];
    }

    const host = cleanHost || (window.location.hostname || 'localhost');
    const previewUrl = portVal ? `http://${host}:${portVal}/` : `http://${host}/`;

    appUrlLivePreview.style.display = 'block';
    appUrlLivePreview.textContent = '';
    const icon = document.createElement('i');
    icon.className = 'fa-solid fa-link';
    const strong = document.createElement('strong');
    strong.style.color = '#fff';
    strong.textContent = previewUrl;
    appUrlLivePreview.appendChild(icon);
    appUrlLivePreview.appendChild(document.createTextNode(' Enlace: '));
    appUrlLivePreview.appendChild(strong);
  }

  if (appFormHost) appFormHost.addEventListener('input', updateAppUrlLivePreview);
  if (appFormPort) appFormPort.addEventListener('input', updateAppUrlLivePreview);

  function openSettingsModal() {
    if (settingsRemoteUrl) settingsRemoteUrl.value = dashboardSettings.remoteHostUrl || '';
    if (settingsModal) settingsModal.classList.add('active');
  }

  if (btnOpenSettings) btnOpenSettings.addEventListener('click', openSettingsModal);
  if (btnCloseSettingsModal) btnCloseSettingsModal.addEventListener('click', () => settingsModal && settingsModal.classList.remove('active'));
  if (btnCancelSettingsModal) btnCancelSettingsModal.addEventListener('click', () => settingsModal && settingsModal.classList.remove('active'));

  if (settingsForm) {
    settingsForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const url = settingsRemoteUrl ? settingsRemoteUrl.value.trim() : '';

      dashboardSettings.remoteHostUrl = url;
      if (remoteHostInput) remoteHostInput.value = url;

      try {
        const resp = await fetch('/api/settings', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            remoteHostUrl: url
          })
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          showToast(data.error || 'Error al guardar configuración', 'error');
          return;
        }
        if (settingsModal) settingsModal.classList.remove('active');
        showToast('Configuración guardada.', 'success');
        if (currentTarget === 'remote') fetchMetrics();
      } catch (err) {
        showToast(`Error al guardar configuración: ${err.message}`, 'error');
      }
    });
  }

  // ---------------------------------------------------------------------------
  // HTML ESCAPER HELPER
  // ---------------------------------------------------------------------------
  function escapeHtml(str) {
    if (!str) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }



  // ---------------------------------------------------------------------------
  // FULLSCREEN / NOC KIOSK MODE
  // ---------------------------------------------------------------------------
  if (btnToggleKiosk) {
    btnToggleKiosk.addEventListener('click', () => {
      if (!document.fullscreenElement) {
        document.documentElement.requestFullscreen().catch(() => {});
        document.body.classList.add('kiosk-mode');
        btnToggleKiosk.innerHTML = '<i class="fa-solid fa-compress"></i> <span class="hide-mobile">Salir Kiosk</span>';
      } else {
        if (document.exitFullscreen) document.exitFullscreen().catch(() => {});
        document.body.classList.remove('kiosk-mode');
        btnToggleKiosk.innerHTML = '<i class="fa-solid fa-expand"></i> <span class="hide-mobile">Pantalla Completa</span>';
      }
    });

    document.addEventListener('fullscreenchange', () => {
      if (!document.fullscreenElement) {
        document.body.classList.remove('kiosk-mode');
        btnToggleKiosk.innerHTML = '<i class="fa-solid fa-expand"></i> <span class="hide-mobile">Pantalla Completa</span>';
      } else {
        document.body.classList.add('kiosk-mode');
        btnToggleKiosk.innerHTML = '<i class="fa-solid fa-compress"></i> <span class="hide-mobile">Salir Kiosk</span>';
      }
    });
  }



  // ---------------------------------------------------------------------------
  // SETTINGS BACKUP EXPORT & IMPORT (JSON BACKUP / RESTORE)
  // ---------------------------------------------------------------------------
  if (btnExportSettings) {
    btnExportSettings.addEventListener('click', async () => {
      try {
        const resp = await fetch('/api/auth/ticket', { method: 'POST' });
        const data = await resp.json();
        if (resp.ok && data.ticket) {
          window.location.href = `/api/settings/export?ticket=${encodeURIComponent(data.ticket)}`;
        } else {
          showToast('No se pudo generar ticket de exportación.', 'error');
        }
      } catch (e) {
        showToast('Error exportando configuración: ' + e.message, 'error');
      }
    });
  }

  if (btnTriggerImportSettings && importSettingsFile) {
    btnTriggerImportSettings.addEventListener('click', () => {
      importSettingsFile.click();
    });

    importSettingsFile.addEventListener('change', async (e) => {
      const file = e.target.files[0];
      if (!file) return;

      const reader = new FileReader();
      reader.onload = async (event) => {
        try {
          const parsed = JSON.parse(event.target.result);
          if (!parsed || typeof parsed !== 'object') {
            throw new Error('El archivo no contiene un JSON válido.');
          }

          const resp = await fetch('/api/settings/import', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(parsed)
          });
          const resData = await resp.json();

          if (resp.ok && resData.success) {
            if (settingsBackupAlert) {
              settingsBackupAlert.textContent = '✓ Configuración restaurada y aplicada con éxito.';
              settingsBackupAlert.style.display = 'block';
              settingsBackupAlert.style.color = '#34d399';
            }
            await loadSettings();
            fetchMetrics();
            checkAppsHealth();
          } else {
            throw new Error(resData.error || 'Fallo al procesar el archivo');
          }
        } catch (err) {
          if (settingsBackupAlert) {
            settingsBackupAlert.textContent = `✗ Error: ${err.message}`;
            settingsBackupAlert.style.display = 'block';
            settingsBackupAlert.style.color = '#f87171';
          }
        } finally {
          importSettingsFile.value = '';
        }
      };
      reader.readAsText(file);
    });
  }

  // ---------------------------------------------------------------------------
  // AUTHENTICATION & LOGIN FORM HANDLER
  // ---------------------------------------------------------------------------
  if (loginForm) {
    loginForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const username = loginUsername.value.trim();
      const password = loginPassword.value;
      if (!username || !password) return;

      btnLoginSubmit.disabled = true;
      btnLoginSubmit.innerHTML = '<i class="fa-solid fa-circle-notch fa-spin"></i> Verificando...';
      if (loginAlertMsg) loginAlertMsg.style.display = 'none';

      try {
        const resp = await originalFetch('/api/auth/login', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username, password })
        });
        const data = await resp.json();

        if (resp.ok && data.success && data.user) {
          currentUser = data.user;
          applyUserRoleUI(currentUser);
          hideLoginModal();
          init();
        } else {
          showLoginModal(data.error || 'Credenciales no válidas.');
        }
      } catch (err) {
        showLoginModal('Error conectando con el servidor de autenticación.');
      } finally {
        btnLoginSubmit.disabled = false;
        btnLoginSubmit.innerHTML = '<i class="fa-solid fa-right-to-bracket"></i> Iniciar Sesión';
      }
    });
  }

  // User Dropdown Menu Toggles
  if (btnUserMenu && userDropdownMenu) {
    btnUserMenu.addEventListener('click', (e) => {
      e.stopPropagation();
      userDropdownMenu.style.display = userDropdownMenu.style.display === 'block' ? 'none' : 'block';
    });

    document.addEventListener('click', () => {
      userDropdownMenu.style.display = 'none';
    });

    userDropdownMenu.addEventListener('click', (e) => {
      e.stopPropagation();
    });
  }

  // Logout Handler
  if (btnLogout) {
    btnLogout.addEventListener('click', async () => {
      try {
        await fetch('/api/auth/logout', { method: 'POST' });
      } catch (_) {}
      location.reload();
    });
  }

  // Change Password Modal Handlers
  if (btnOpenChangePass && changePassModal) {
    btnOpenChangePass.addEventListener('click', () => {
      if (userDropdownMenu) userDropdownMenu.style.display = 'none';
      if (changePassAlert) changePassAlert.style.display = 'none';
      if (changePassForm) changePassForm.reset();
      changePassModal.classList.add('active');
    });
  }

  if (btnCloseChangePassModal && changePassModal) {
    btnCloseChangePassModal.addEventListener('click', () => changePassModal.classList.remove('active'));
  }
  if (btnCancelChangePass && changePassModal) {
    btnCancelChangePass.addEventListener('click', () => changePassModal.classList.remove('active'));
  }

  if (changePassForm) {
    changePassForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const currentPassword = currentPassInput.value;
      const newPassword = newPassInput.value;
      const confirmPassword = confirmNewPassInput.value;

      if (newPassword !== confirmPassword) {
        changePassAlert.textContent = 'Las nuevas contraseñas no coinciden.';
        changePassAlert.style.display = 'block';
        changePassAlert.style.color = '#f87171';
        return;
      }

      try {
        const resp = await fetch('/api/auth/change-password', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ currentPassword, newPassword })
        });
        const data = await resp.json();

        if (resp.ok && data.success) {
          changePassAlert.textContent = '✓ Contraseña actualizada correctamente.';
          changePassAlert.style.display = 'block';
          changePassAlert.style.color = '#34d399';
          changePassForm.reset();
          setTimeout(() => changePassModal.classList.remove('active'), 1500);
        } else {
          changePassAlert.textContent = data.error || 'Error cambiando contraseña.';
          changePassAlert.style.display = 'block';
          changePassAlert.style.color = '#f87171';
        }
      } catch (err) {
        changePassAlert.textContent = 'Error de conexión: ' + err.message;
        changePassAlert.style.display = 'block';
        changePassAlert.style.color = '#f87171';
      }
    });
  }

  // Users Management Modal Handlers (Admin Only)
  if (btnOpenUsersMgmt && usersMgmtModal) {
    btnOpenUsersMgmt.addEventListener('click', () => {
      if (userDropdownMenu) userDropdownMenu.style.display = 'none';
      if (usersMgmtAlert) usersMgmtAlert.style.display = 'none';
      usersMgmtModal.classList.add('active');
      fetchUsersList();
    });
  }

  if (btnCloseUsersMgmtModal && usersMgmtModal) {
    btnCloseUsersMgmtModal.addEventListener('click', () => usersMgmtModal.classList.remove('active'));
  }

  async function fetchUsersList() {
    if (!usersListTbody) return;
    usersListTbody.innerHTML = `
      <tr>
        <td colspan="4" class="table-loading">
          <i class="fa-solid fa-circle-notch fa-spin"></i> Cargando usuarios de la base de datos...
        </td>
      </tr>
    `;

    try {
      const resp = await fetch('/api/auth/users');
      if (resp.ok) {
        const data = await resp.json();
        const list = data.users || [];
        if (list.length === 0) {
          usersListTbody.innerHTML = `<tr><td colspan="4" class="table-loading">No hay usuarios registrados.</td></tr>`;
          return;
        }

        usersListTbody.innerHTML = list.map(u => {
          const isAdmin = u.role === 'admin';
          const isMe = currentUser && currentUser.username === u.username;
          return `
            <tr>
              <td>
                <div style="display: flex; align-items: center; gap: 8px;">
                  <i class="fa-solid fa-user text-cyan"></i>
                  <strong style="color: #fff;">${escapeHtml(u.username)}</strong>
                  ${isMe ? '<span style="font-size: 0.68rem; color: var(--text-muted);">(Tú)</span>' : ''}
                </div>
              </td>
              <td>
                <span class="badge-role ${isAdmin ? 'admin' : 'reader'}">${isAdmin ? 'ADMIN' : 'LECTOR'}</span>
              </td>
              <td class="font-mono text-dim" style="font-size: 0.72rem;">${u.created_at ? new Date(u.created_at).toLocaleDateString('es-ES') : '--'}</td>
              <td class="text-right">
                ${!isMe ? `
                  <button type="button" data-action="delete-user" data-username="${escapeHtml(u.username)}" class="btn btn-secondary btn-sm" style="color: var(--red);" title="Eliminar cuenta" aria-label="Eliminar ${escapeHtml(u.username)}">
                    <i class="fa-solid fa-trash"></i>
                  </button>
                ` : '<span style="font-size: 0.72rem; color: var(--text-muted);">Activo</span>'}
              </td>
            </tr>
          `;
        }).join('');
      } else {
        usersListTbody.innerHTML = `<tr><td colspan="4" class="table-loading text-red">Error cargando lista de usuarios.</td></tr>`;
      }
    } catch (e) {
      usersListTbody.innerHTML = `<tr><td colspan="4" class="table-loading text-red">Error: ${escapeHtml(e.message)}</td></tr>`;
    }
  }

  if (usersListTbody) {
    usersListTbody.addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-action="delete-user"]');
      if (!btn) return;
      const username = btn.dataset.username;
      if (username) window.deleteUserAccount(username);
    });
  }

  if (createUserForm) {
    createUserForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const username = newUsernameInput.value.trim();
      const password = newUserPassInput.value;
      const role = newUserRoleInput.value;

      try {
        const resp = await fetch('/api/auth/users', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username, password, role })
        });
        const data = await resp.json();

        if (resp.ok && data.success) {
          if (usersMgmtAlert) {
            usersMgmtAlert.textContent = `✓ Usuario '${username}' creado con rol ${role.toUpperCase()}.`;
            usersMgmtAlert.style.display = 'block';
            usersMgmtAlert.style.color = '#34d399';
          }
          createUserForm.reset();
          fetchUsersList();
        } else {
          if (usersMgmtAlert) {
            usersMgmtAlert.textContent = data.error || 'Error creando usuario.';
            usersMgmtAlert.style.display = 'block';
            usersMgmtAlert.style.color = '#f87171';
          }
        }
      } catch (err) {
        if (usersMgmtAlert) {
          usersMgmtAlert.textContent = 'Error: ' + err.message;
          usersMgmtAlert.style.display = 'block';
          usersMgmtAlert.style.color = '#f87171';
        }
      }
    });
  }

  window.deleteUserAccount = async function(username) {
    if (!(await showConfirmModal(`¿Estás seguro de que deseas eliminar al usuario '${username}'?`))) return;
    try {
      const resp = await fetch(`/api/auth/users/${encodeURIComponent(username)}`, { method: 'DELETE' });
      const data = await resp.json();
      if (resp.ok && data.success) {
        showToast(`Usuario '${username}' eliminado.`, 'success');
        fetchUsersList();
      } else {
        showToast(data.error || 'Error al eliminar usuario.', 'error');
      }
    } catch (e) {
      showToast('Error: ' + e.message, 'error');
    }
  };

  // Run!
  init();
});
