document.addEventListener('DOMContentLoaded', () => {
  // Elements
  const statCritical = document.getElementById('statCritical');
  const statCisa = document.getElementById('statCisa');
  const statStack = document.getElementById('statStack');
  const statHigh = document.getElementById('statHigh');
  const statTotal = document.getElementById('statTotal');
  const txtLastSync = document.getElementById('txtLastSync');

  const txtBriefingPreview = document.getElementById('txtBriefingPreview');
  const btnPlaySpeech = document.getElementById('btnPlaySpeech');
  const btnCopyEndpoint = document.getElementById('btnCopyEndpoint');

  const searchInput = document.getElementById('searchInput');
  const btnClearSearch = document.getElementById('btnClearSearch');
  const selectTimeframe = document.getElementById('selectTimeframe');
  const filterTabs = document.querySelectorAll('.filter-tab');
  const statCards = document.querySelectorAll('.stat-card');

  const cveGrid = document.getElementById('cveGrid');
  const lblItemsCount = document.getElementById('lblItemsCount');
  const listTitle = document.getElementById('listTitle');

  // Modals
  const detailModal = document.getElementById('detailModal');
  const btnCloseDetail = document.getElementById('btnCloseDetail');
  const modalSeverityBadge = document.getElementById('modalSeverityBadge');
  const modalCveId = document.getElementById('modalCveId');
  const modalTitle = document.getElementById('modalTitle');
  const modalScore = document.getElementById('modalScore');
  const modalVendor = document.getElementById('modalVendor');
  const modalProduct = document.getElementById('modalProduct');
  const modalDate = document.getElementById('modalDate');
  const modalDesc = document.getElementById('modalDesc');
  const modalRemediation = document.getElementById('modalRemediation');
  const modalStackField = document.getElementById('modalStackField');
  const modalStackTags = document.getElementById('modalStackTags');
  const btnNvdLink = document.getElementById('btnNvdLink');
  const btnCopyCveId = document.getElementById('btnCopyCveId');

  const shortcutModal = document.getElementById('shortcutModal');
  const btnOpenShortcutModal = document.getElementById('btnOpenShortcutModal');
  const btnCloseShortcut = document.getElementById('btnCloseShortcut');
  const shortcutUrlInput = document.getElementById('shortcutUrlInput');
  const btnCopyShortcutUrl = document.getElementById('btnCopyShortcutUrl');
  const btnTestSiriLive = document.getElementById('btnTestSiriLive');


  // Watchlist Modal Elements
  const watchlistModal = document.getElementById('watchlistModal');
  const btnOpenWatchlistModal = document.getElementById('btnOpenWatchlistModal');
  const btnCloseWatchlist = document.getElementById('btnCloseWatchlist');
  const watchlistItemsList = document.getElementById('watchlistItemsList');
  const btnAddNewComponent = document.getElementById('btnAddNewComponent');
  const btnResetWatchlist = document.getElementById('btnResetWatchlist');
  const btnSaveWatchlistToServer = document.getElementById('btnSaveWatchlistToServer');
  const watchlistStatusMsg = document.getElementById('watchlistStatusMsg');

  // Component Form Elements
  const componentFormBox = document.getElementById('componentFormBox');
  const componentFormTitle = document.getElementById('componentFormTitle');
  const inputCompEditIndex = document.getElementById('inputCompEditIndex');
  const inputCompName = document.getElementById('inputCompName');
  const inputCompIcon = document.getElementById('inputCompIcon');
  const inputCompKeywords = document.getElementById('inputCompKeywords');
  const btnSaveComponentItem = document.getElementById('btnSaveComponentItem');
  const btnCancelComponentItem = document.getElementById('btnCancelComponentItem');

  const btnForceSync = document.getElementById('btnForceSync');
  const btnBackToDashboard = document.getElementById('btnBackToDashboard');

  // State
  let currentFilter = 'ALL';
  let currentTimeframe = '30'; // Predeterminado: último mes
  let searchQuery = '';
  let cachedCves = [];
  let currentWatchlist = [];
  let siriBriefingText = '';
  let activeSpeechUtterance = null;

  // Setup Back to Dashboard Link
  btnBackToDashboard.addEventListener('click', (e) => {
    e.preventDefault();
    window.location.href = `${window.location.protocol}//${window.location.hostname}:80`;
  });

  // Setup Dynamic Shortcut URL based on browser address
  const shortcutFullUrl = `${window.location.protocol}//${window.location.host}/api/shortcuts/briefing`;
  shortcutUrlInput.value = shortcutFullUrl;

  // ---------------------------------------------------------------------------
  // FETCH STATS & BRIEFING
  // ---------------------------------------------------------------------------
  async function loadStats() {
    try {
      const res = await fetch(`/api/stats?days=${currentTimeframe}`);
      const data = await res.json();
      if (data.success && data.stats) {
        statCritical.textContent = data.stats.critical || '0';
        statCisa.textContent = data.stats.cisaKev || '0';
        statStack.textContent = data.stats.myStackAlerts || '0';
        statHigh.textContent = data.stats.high || '0';
        statTotal.textContent = data.stats.total || '0';

        if (data.stats.lastSync) {
          const date = new Date(data.stats.lastSync);
          txtLastSync.textContent = `Actualizado ${date.toLocaleTimeString('es-ES', { hour: '2-digit', minute: '2-digit' })}`;
        }
      }
    } catch (err) {
      console.warn('Error loading stats', err);
    }
  }

  async function loadBriefing() {
    try {
      // Para el atajo de iPhone y el resumen de audio: estrictamente la última semana (7 días)
      const res = await fetch('/api/shortcuts/briefing?format=json&days=7');
      const data = await res.json();
      if (data.success && data.speech) {
        siriBriefingText = data.speech;
        txtBriefingPreview.textContent = `"${data.speech}"`;
      }
    } catch (err) {
      txtBriefingPreview.textContent = "Consulta de audio disponible para la app Atajos de iPhone.";
    }
  }

  // ---------------------------------------------------------------------------
  // FETCH CVES
  // ---------------------------------------------------------------------------
  async function loadCves() {
    cveGrid.innerHTML = `
      <div class="loading-state">
        <i class="fa-solid fa-circle-notch fa-spin"></i>
        <span>Cargando vulnerabilidades del radar...</span>
      </div>
    `;

    try {
      let url = `/api/cves?limit=150&days=${currentTimeframe}`;
      if (searchQuery) url += `&q=${encodeURIComponent(searchQuery)}`;
      if (currentFilter === 'CRITICAL' || currentFilter === 'HIGH') url += `&severity=${currentFilter}`;
      if (currentFilter === 'STACK') url += `&stack=true`;
      if (currentFilter === 'CISA') url += `&cisa=true`;

      const res = await fetch(url);
      const data = await res.json();

      if (data.success) {
        cachedCves = data.cves || [];
        renderCves(cachedCves);
      } else {
        renderEmpty('Error al cargar datos del servidor');
      }
    } catch (err) {
      renderEmpty(`Error de conexión con la API de vulnerabilidades: ${err.message}`);
    }
  }

  function renderCves(list) {
    lblItemsCount.textContent = `${list.length} ${list.length === 1 ? 'amenaza' : 'amenazas'}`;

    if (!list || list.length === 0) {
      renderEmpty('No se encontraron vulnerabilidades para el filtro seleccionado.');
      return;
    }

    cveGrid.innerHTML = list.map(c => {
      const sevClass = (c.severity || 'medium').toLowerCase();
      const score = c.score ? c.score.toFixed(1) : '--';
      const stackTagsHtml = (c.stackTags && c.stackTags.length > 0)
        ? `<div class="card-stack-row"><span class="stack-lbl">Affected Stack:</span> ${c.stackTags.map(t => `<span class="stack-chip">${escapeHtml(t)}</span>`).join('')}</div>`
        : '';

      return `
        <article class="cve-card ${sevClass}" data-id="${c.cveId}">
          <div class="cve-card-top">
            <div>
              <span class="cve-id">${escapeHtml(c.cveId)}</span>
              <span class="cvss-ver-label font-mono">CVSS 3.1</span>
            </div>
            <div class="badges-wrap">
              <span class="badge-pill ${sevClass}">${c.severity} ${score}</span>
              <span class="badge-pill unpatched">UNPATCHED</span>
            </div>
          </div>

          <h4 class="cve-title">${escapeHtml(c.title || c.cveId)}</h4>

          ${c.isCisaKev ? `<div class="kev-active-pill"><i class="fa-solid fa-bolt"></i> CISA KEV ACTIVE</div>` : ''}

          ${stackTagsHtml}

          <p class="cve-summary">${escapeHtml(c.description || 'Sin descripción detallada.')}</p>

          <div class="cve-vector-row font-mono">
            <span>Score: <strong class="${sevClass}">${score}</strong> / 10 &bull; ${escapeHtml(c.vendor)} ${escapeHtml(c.product)}</span>
          </div>

          <div class="cve-card-actions">
            <button class="btn-card-cta" onclick="event.stopPropagation(); openDetailModal(cachedCves.find(x => x.cveId === '${c.cveId}'))">
              <i class="fa-solid fa-file-lines"></i> Details
            </button>
            <button class="btn-card-cta" onclick="event.stopPropagation(); openDetailModal(cachedCves.find(x => x.cveId === '${c.cveId}'))">
              <i class="fa-solid fa-shield-halved"></i> Mitigate
            </button>
            <a href="https://nvd.nist.gov/vuln/detail/${c.cveId}" target="_blank" class="btn-card-cta" onclick="event.stopPropagation();">
              <i class="fa-solid fa-wrench"></i> Patch
            </a>
          </div>
        </article>
      `;
    }).join('');

    // Attach click handlers to cards
    document.querySelectorAll('.cve-card').forEach(card => {
      card.addEventListener('click', () => {
        const cveId = card.getAttribute('data-id');
        const item = cachedCves.find(x => x.cveId === cveId);
        if (item) openDetailModal(item);
      });
    });
  }

  function renderEmpty(msg) {
    lblItemsCount.textContent = '0 resultados';
    cveGrid.innerHTML = `
      <div class="empty-state">
        <i class="fa-solid fa-shield-check" style="font-size: 2.5rem; color: #10b981;"></i>
        <p>${escapeHtml(msg)}</p>
      </div>
    `;
  }

  // ---------------------------------------------------------------------------
  // DETAIL MODAL
  // ---------------------------------------------------------------------------
  function openDetailModal(c) {
    const sev = (c.severity || 'medium').toLowerCase();
    modalSeverityBadge.className = `badge-pill ${sev}`;
    modalSeverityBadge.textContent = c.severity || 'INFO';
    modalCveId.textContent = c.cveId;
    modalTitle.textContent = c.title || c.cveId;

    modalScore.textContent = `${c.score ? c.score.toFixed(1) : '--'} / 10`;
    modalVendor.textContent = c.vendor || '--';
    modalProduct.textContent = c.product || '--';
    modalDate.textContent = c.publishedDate ? new Date(c.publishedDate).toLocaleDateString('es-ES') : '--';

    modalDesc.textContent = c.description || 'Sin descripción disponible.';
    modalRemediation.textContent = c.remediation || 'Aplicar las actualizaciones oficiales del fabricante.';

    if (c.affectsMyStack && c.stackTags && c.stackTags.length > 0) {
      modalStackField.style.display = 'flex';
      modalStackTags.innerHTML = c.stackTags.map(t => `<span class="stack-tag"><i class="fa-solid fa-check-circle"></i> ${escapeHtml(t)}</span>`).join('');
    } else {
      modalStackField.style.display = 'none';
    }

    btnNvdLink.href = `https://nvd.nist.gov/vuln/detail/${c.cveId}`;
    detailModal.classList.add('active');
  }

  btnCloseDetail.addEventListener('click', () => detailModal.classList.remove('active'));
  detailModal.addEventListener('click', (e) => {
    if (e.target === detailModal) detailModal.classList.remove('active');
  });

  btnCopyCveId.addEventListener('click', () => {
    const id = modalCveId.textContent;
    navigator.clipboard.writeText(id).then(() => {
      btnCopyCveId.innerHTML = '<i class="fa-solid fa-check"></i> ¡Copiado!';
      setTimeout(() => { btnCopyCveId.innerHTML = '<i class="fa-regular fa-copy"></i> Copiar CVE'; }, 2000);
    });
  });

  // ---------------------------------------------------------------------------
  // SHORTCUT MODAL & SIRI AUDIO PREVIEW
  // ---------------------------------------------------------------------------
  btnOpenShortcutModal.addEventListener('click', () => shortcutModal.classList.add('active'));
  btnCloseShortcut.addEventListener('click', () => shortcutModal.classList.remove('active'));
  shortcutModal.addEventListener('click', (e) => {
    if (e.target === shortcutModal) shortcutModal.classList.remove('active');
  });

  btnCopyShortcutUrl.addEventListener('click', () => {
    navigator.clipboard.writeText(shortcutUrlInput.value).then(() => {
      btnCopyShortcutUrl.innerHTML = '<i class="fa-solid fa-check"></i> ¡Copiada!';
      setTimeout(() => { btnCopyShortcutUrl.innerHTML = '<i class="fa-regular fa-copy"></i> Copiar'; }, 2000);
    });
  });

  btnCopyEndpoint.addEventListener('click', () => {
    navigator.clipboard.writeText(shortcutFullUrl).then(() => {
      btnCopyEndpoint.innerHTML = '<i class="fa-solid fa-check"></i> ¡URL Copiada!';
      setTimeout(() => { btnCopyEndpoint.innerHTML = '<i class="fa-regular fa-copy"></i> Copiar URL'; }, 2000);
    });
  });

  function playVoiceBriefing() {
    if (!('speechSynthesis' in window)) {
      alert('Tu navegador no soporta síntesis de voz Web Speech.');
      return;
    }

    if (window.speechSynthesis.speaking) {
      window.speechSynthesis.cancel();
      btnPlaySpeech.innerHTML = '<i class="fa-solid fa-volume-high"></i> <span>Escuchar Audio</span>';
      btnTestSiriLive.innerHTML = '<i class="fa-solid fa-play"></i> Probar lectura de voz en este navegador ahora';
      return;
    }

    const textToSpeak = siriBriefingText || 'Boletín de seguridad: Sin alertas recientes.';
    activeSpeechUtterance = new SpeechSynthesisUtterance(textToSpeak);
    activeSpeechUtterance.lang = 'es-ES';
    activeSpeechUtterance.rate = 1.0;
    activeSpeechUtterance.pitch = 1.0;

    activeSpeechUtterance.onstart = () => {
      btnPlaySpeech.innerHTML = '<i class="fa-solid fa-stop"></i> <span>Detener Audio</span>';
      btnTestSiriLive.innerHTML = '<i class="fa-solid fa-stop"></i> Detener audio de voz';
    };

    activeSpeechUtterance.onend = () => {
      btnPlaySpeech.innerHTML = '<i class="fa-solid fa-volume-high"></i> <span>Escuchar Audio</span>';
      btnTestSiriLive.innerHTML = '<i class="fa-solid fa-play"></i> Probar lectura de voz en este navegador ahora';
    };

    activeSpeechUtterance.onerror = () => {
      btnPlaySpeech.innerHTML = '<i class="fa-solid fa-volume-high"></i> <span>Escuchar Audio</span>';
      btnTestSiriLive.innerHTML = '<i class="fa-solid fa-play"></i> Probar lectura de voz en este navegador ahora';
    };

    window.speechSynthesis.speak(activeSpeechUtterance);
  }

  btnPlaySpeech.addEventListener('click', playVoiceBriefing);
  btnTestSiriLive.addEventListener('click', playVoiceBriefing);

  // ---------------------------------------------------------------------------
  // SEARCH & FILTERS
  // ---------------------------------------------------------------------------
  searchInput.addEventListener('input', () => {
    searchQuery = searchInput.value.trim();
    btnClearSearch.style.display = searchQuery ? 'block' : 'none';
    loadCves();
  });

  btnClearSearch.addEventListener('click', () => {
    searchInput.value = '';
    searchQuery = '';
    btnClearSearch.style.display = 'none';
    loadCves();
  });

  filterTabs.forEach(tab => {
    tab.addEventListener('click', () => {
      filterTabs.forEach(t => t.classList.remove('active'));
      tab.classList.add('active');
      currentFilter = tab.getAttribute('data-filter');
      updateListTitle();
      loadCves();
    });
  });

  statCards.forEach(card => {
    card.addEventListener('click', () => {
      const f = card.getAttribute('data-filter');
      filterTabs.forEach(t => {
        if (t.getAttribute('data-filter') === f) {
          t.click();
        }
      });
    });
  });

  if (selectTimeframe) {
    selectTimeframe.addEventListener('change', () => {
      currentTimeframe = selectTimeframe.value;
      updateListTitle();
      loadStats();
      loadCves();
    });
  }

  function updateListTitle() {
    const periodNames = {
      '7': 'Última semana',
      '30': 'Último mes',
      '90': 'Últimos 3 meses',
      '365': 'Último año',
      'all': 'Todo el histórico'
    };
    const pText = periodNames[currentTimeframe] || 'Último mes';
    const titles = {
      'ALL': `<i class="fa-solid fa-globe text-cyan"></i> Todas las Vulnerabilidades (${pText})`,
      'STACK': `<i class="fa-solid fa-server text-cyan"></i> Vulnerabilidades en Tu Infraestructura (${pText})`,
      'CISA': `<i class="fa-solid fa-fire text-amber"></i> Catálogo CISA KEV (${pText})`,
      'CRITICAL': `<i class="fa-solid fa-skull-crossbones text-rose"></i> Vulnerabilidades Críticas (${pText})`,
      'HIGH': `<i class="fa-solid fa-shield text-orange"></i> Vulnerabilidades de Riesgo Alto (${pText})`
    };
    listTitle.innerHTML = titles[currentFilter] || titles['ALL'];
  }

  // ---------------------------------------------------------------------------
  // FORCE SYNC
  // ---------------------------------------------------------------------------
  btnForceSync.addEventListener('click', async () => {
    btnForceSync.innerHTML = '<i class="fa-solid fa-rotate fa-spin"></i> <span class="hide-mobile">Sincronizando...</span>';
    btnForceSync.disabled = true;

    try {
      await fetch('/api/sync', { method: 'POST' });
      setTimeout(async () => {
        await loadStats();
        await loadBriefing();
        await loadCves();
        btnForceSync.innerHTML = '<i class="fa-solid fa-check text-emerald"></i> <span class="hide-mobile">Listo</span>';
        setTimeout(() => {
          btnForceSync.innerHTML = '<i class="fa-solid fa-rotate"></i> <span class="hide-mobile">Actualizar</span>';
          btnForceSync.disabled = false;
        }, 1500);
      }, 3000);
    } catch (e) {
      btnForceSync.innerHTML = '<i class="fa-solid fa-rotate"></i> <span class="hide-mobile">Actualizar</span>';
      btnForceSync.disabled = false;
    }
  });

  localStorage.removeItem('jrdb_cve_theme');

  // ---------------------------------------------------------------------------
  // WATCHLIST MANAGEMENT (MI INFRAESTRUCTURA)
  // ---------------------------------------------------------------------------
  async function loadWatchlistFromServer() {
    try {
      const res = await fetch('/api/watchlist');
      const data = await res.json();
      if (data.success && Array.isArray(data.watchlist)) {
        currentWatchlist = data.watchlist;
        renderWatchlistItems();
      }
    } catch (err) {
      console.warn('Error loading watchlist', err);
    }
  }

  function renderWatchlistItems() {
    if (!watchlistItemsList) return;
    if (currentWatchlist.length === 0) {
      watchlistItemsList.innerHTML = `
        <div class="empty-state" style="padding: 24px;">
          <p class="text-dim">No hay tecnologías configuradas. Haz clic en "Añadir Tecnología" para empezar.</p>
        </div>
      `;
      return;
    }

    watchlistItemsList.innerHTML = currentWatchlist.map((item, idx) => {
      const keywordsArray = Array.isArray(item.keywords) ? item.keywords : String(item.keywords || '').split(',');
      const tagsHtml = keywordsArray.map(kw => `<span class="keyword-pill">${escapeHtml(kw.trim())}</span>`).join('');
      const iconClass = item.icon || 'fa-solid fa-cube';

      return `
        <div class="watchlist-item-card" data-index="${idx}">
          <div class="item-left">
            <div class="item-icon-wrap">
              <i class="${escapeHtml(iconClass)}"></i>
            </div>
            <div class="item-info">
              <span class="item-name">${escapeHtml(item.name)}</span>
              <div class="item-keywords">${tagsHtml}</div>
            </div>
          </div>
          <div class="item-actions">
            <button class="btn-icon-action btn-edit-item" data-index="${idx}" title="Editar palabras clave">
              <i class="fa-regular fa-pen-to-square"></i>
            </button>
            <button class="btn-icon-action danger btn-delete-item" data-index="${idx}" title="Eliminar componente">
              <i class="fa-regular fa-trash-can"></i>
            </button>
          </div>
        </div>
      `;
    }).join('');

    watchlistItemsList.querySelectorAll('.btn-edit-item').forEach(btn => {
      btn.addEventListener('click', () => {
        const idx = parseInt(btn.getAttribute('data-index'), 10);
        showComponentForm(currentWatchlist[idx], idx);
      });
    });

    watchlistItemsList.querySelectorAll('.btn-delete-item').forEach(btn => {
      btn.addEventListener('click', () => {
        const idx = parseInt(btn.getAttribute('data-index'), 10);
        const name = currentWatchlist[idx]?.name || 'esta tecnología';
        if (confirm(`¿Eliminar "${name}" de tu lista de infraestructura monitorizada?`)) {
          currentWatchlist.splice(idx, 1);
          renderWatchlistItems();
          watchlistStatusMsg.textContent = 'Cambios pendientes. Haz clic en "Guardar y Re-analizar" para aplicar.';
        }
      });
    });
  }

  function showComponentForm(item = null, index = -1) {
    componentFormBox.style.display = 'block';
    inputCompEditIndex.value = index;
    if (item) {
      componentFormTitle.innerHTML = `<i class="fa-solid fa-pen-to-square text-cyan"></i> Editar: ${escapeHtml(item.name)}`;
      inputCompName.value = item.name || '';
      inputCompIcon.value = item.icon || 'fa-solid fa-cube';
      inputCompKeywords.value = Array.isArray(item.keywords) ? item.keywords.join(', ') : item.keywords;
    } else {
      componentFormTitle.innerHTML = `<i class="fa-solid fa-plus text-cyan"></i> Nueva Tecnología / Servicio`;
      inputCompName.value = '';
      inputCompIcon.value = 'fa-solid fa-cube';
      inputCompKeywords.value = '';
    }
    inputCompName.focus();
  }

  function hideComponentForm() {
    componentFormBox.style.display = 'none';
    inputCompEditIndex.value = '-1';
    inputCompName.value = '';
    inputCompKeywords.value = '';
  }

  if (btnAddNewComponent) {
    btnAddNewComponent.addEventListener('click', () => showComponentForm());
  }

  if (btnCancelComponentItem) {
    btnCancelComponentItem.addEventListener('click', (e) => {
      e.preventDefault();
      hideComponentForm();
    });
  }

  if (btnSaveComponentItem) {
    btnSaveComponentItem.addEventListener('click', (e) => {
      e.preventDefault();
      const name = inputCompName.value.trim();
      const keywordsRaw = inputCompKeywords.value.trim();
      const icon = inputCompIcon.value;
      const editIdx = parseInt(inputCompEditIndex.value, 10);

      if (!name) {
        alert('Por favor introduce un nombre para la tecnología.');
        return;
      }
      if (!keywordsRaw) {
        alert('Por favor introduce al menos una palabra clave.');
        return;
      }

      const keywords = keywordsRaw.split(',').map(k => k.trim().toLowerCase()).filter(Boolean);
      const id = name.toLowerCase().replace(/[^a-z0-9]/g, '_');

      if (editIdx >= 0 && editIdx < currentWatchlist.length) {
        currentWatchlist[editIdx] = { ...currentWatchlist[editIdx], name, keywords, icon };
      } else {
        currentWatchlist.unshift({ id, name, keywords, icon });
      }

      hideComponentForm();
      renderWatchlistItems();
      watchlistStatusMsg.textContent = 'Cambios pendientes. Haz clic en "Guardar y Re-analizar" para aplicar.';
    });
  }

  if (btnSaveWatchlistToServer) {
    btnSaveWatchlistToServer.addEventListener('click', async () => {
      btnSaveWatchlistToServer.innerHTML = '<i class="fa-solid fa-circle-notch fa-spin"></i> Re-analizando...';
      btnSaveWatchlistToServer.disabled = true;
      watchlistStatusMsg.textContent = 'Guardando infraestructura y re-evaluando catálogo global...';

      try {
        const res = await fetch('/api/watchlist', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ watchlist: currentWatchlist })
        });
        const data = await res.json();
        if (data.success) {
          watchlistStatusMsg.textContent = `¡Guardado! ${data.affectedCount} vulnerabilidades identificadas para tu entorno.`;
          btnSaveWatchlistToServer.innerHTML = '<i class="fa-solid fa-check text-emerald"></i> ¡Listo!';
          
          await loadStats();
          await loadBriefing();
          await loadCves();

          setTimeout(() => {
            btnSaveWatchlistToServer.innerHTML = '<i class="fa-solid fa-floppy-disk"></i> Guardar y Re-analizar Radar';
            btnSaveWatchlistToServer.disabled = false;
          }, 1800);
        } else {
          watchlistStatusMsg.textContent = `Error: ${data.error || 'No se pudo guardar'}`;
          btnSaveWatchlistToServer.disabled = false;
          btnSaveWatchlistToServer.innerHTML = '<i class="fa-solid fa-floppy-disk"></i> Reintentar';
        }
      } catch (err) {
        watchlistStatusMsg.textContent = `Error de red: ${err.message}`;
        btnSaveWatchlistToServer.disabled = false;
        btnSaveWatchlistToServer.innerHTML = '<i class="fa-solid fa-floppy-disk"></i> Reintentar';
      }
    });
  }

  if (btnResetWatchlist) {
    btnResetWatchlist.addEventListener('click', async () => {
      if (confirm('¿Restablecer tu infraestructura a los componentes por defecto recomendados (PHP, MikroTik, Linux, Docker, MongoDB...)?')) {
        try {
          btnResetWatchlist.disabled = true;
          const res = await fetch('/api/watchlist/reset', { method: 'POST' });
          const data = await res.json();
          if (data.success && Array.isArray(data.watchlist)) {
            currentWatchlist = data.watchlist;
            renderWatchlistItems();
            watchlistStatusMsg.textContent = 'Valores por defecto restablecidos con éxito.';
            await loadStats();
            await loadBriefing();
            await loadCves();
          }
        } catch (e) {
          console.warn('Error resetting watchlist', e);
        } finally {
          btnResetWatchlist.disabled = false;
        }
      }
    });
  }

  if (btnOpenWatchlistModal) {
    btnOpenWatchlistModal.addEventListener('click', () => {
      loadWatchlistFromServer();
      watchlistStatusMsg.textContent = '';
      hideComponentForm();
      watchlistModal.classList.add('active');
    });
  }

  if (btnCloseWatchlist) {
    btnCloseWatchlist.addEventListener('click', () => watchlistModal.classList.remove('active'));
  }
  if (watchlistModal) {
    watchlistModal.addEventListener('click', (e) => {
      if (e.target === watchlistModal) watchlistModal.classList.remove('active');
    });
  }

  // ---------------------------------------------------------------------------
  // FLOATING SIRI AUDIO BRIEFING PLAYER
  // ---------------------------------------------------------------------------
  const btnFloatingSiriPlay = document.getElementById('btnFloatingSiriPlay');
  const floatingPlayIcon = document.getElementById('floatingPlayIcon');
  const siriEqualizerBars = document.getElementById('siriEqualizerBars');
  const floatingSiriStatus = document.getElementById('floatingSiriStatus');
  let isSpeaking = false;

  if (btnFloatingSiriPlay) {
    btnFloatingSiriPlay.addEventListener('click', () => {
      if (isSpeaking) {
        window.speechSynthesis.cancel();
        isSpeaking = false;
        if (floatingPlayIcon) floatingPlayIcon.className = 'fa-solid fa-play';
        if (siriEqualizerBars) siriEqualizerBars.classList.remove('playing');
        if (floatingSiriStatus) floatingSiriStatus.textContent = 'Boletín de seguridad en pausa.';
        return;
      }

      const textToRead = siriBriefingText || "Radar de ciberseguridad activo. Monitorizando vulnerabilidades críticas y catálogo CISA KEV en tu infraestructura.";
      if (!('speechSynthesis' in window)) {
        alert('Tu navegador no soporta síntesis de voz Web Speech API.');
        return;
      }

      window.speechSynthesis.cancel();
      const utter = new SpeechSynthesisUtterance(textToRead);
      utter.lang = 'es-ES';
      utter.rate = 1.02;

      utter.onstart = () => {
        isSpeaking = true;
        if (floatingPlayIcon) floatingPlayIcon.className = 'fa-solid fa-pause';
        if (siriEqualizerBars) siriEqualizerBars.classList.add('playing');
        if (floatingSiriStatus) floatingSiriStatus.textContent = 'Reproduciendo boletín de seguridad del día...';
      };

      utter.onend = () => {
        isSpeaking = false;
        if (floatingPlayIcon) floatingPlayIcon.className = 'fa-solid fa-play';
        if (siriEqualizerBars) siriEqualizerBars.classList.remove('playing');
        if (floatingSiriStatus) floatingSiriStatus.textContent = 'Boletín finalizado. Pulsa reproducir para repetir.';
      };

      utter.onerror = () => {
        isSpeaking = false;
        if (floatingPlayIcon) floatingPlayIcon.className = 'fa-solid fa-play';
        if (siriEqualizerBars) siriEqualizerBars.classList.remove('playing');
        if (floatingSiriStatus) floatingSiriStatus.textContent = 'Error al sintetizar audio de Siri.';
      };

      window.speechSynthesis.speak(utter);
    });
  }

  // Utilities
  function escapeHtml(str) {
    if (!str) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }

  // Init
  loadStats();
  loadBriefing();
  loadCves();
});

