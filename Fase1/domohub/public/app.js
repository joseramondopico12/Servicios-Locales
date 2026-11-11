/**
 * DOMOHUB - CLIENT APPLICATION LOGIC
 * Dynamic local control for TP-Link Tapo Smart Devices (L530, P100, etc.)
 */

document.addEventListener('DOMContentLoaded', () => {
  // Estado local
  let allDevices = [];
  let currentRoomFilter = 'all';
  let currentTypeFilter = 'all';
  let isPolling = false;
  let pollingInterval = null;

  // DOM Elements
  const devicesGrid = document.getElementById('devicesGrid');
  const roomFilterTabs = document.getElementById('roomFilterTabs');
  const typeFilterBtns = document.querySelectorAll('.type-btn');
  const statActiveCount = document.getElementById('statActiveCount');
  const statTotalCount = document.getElementById('statTotalCount');
  const statPowerTotal = document.getElementById('statPowerTotal');
  const credentialsBanner = document.getElementById('credentialsBanner');
  const btnRefresh = document.getElementById('btnRefresh');
  const btnMasterAllOff = document.getElementById('btnMasterAllOff');
  const btnMasterAllOn = document.getElementById('btnMasterAllOn');

  // Modales
  const deviceModal = document.getElementById('deviceModal');
  const btnOpenAddModal = document.getElementById('btnOpenAddModal');
  const btnCloseDeviceModal = document.getElementById('btnCloseDeviceModal');
  const btnCancelDeviceModal = document.getElementById('btnCancelDeviceModal');
  const formDevice = document.getElementById('formDevice');
  const modalDeviceTitle = document.getElementById('modalDeviceTitle');
  const btnTestModalIp = document.getElementById('btnTestModalIp');
  const testConnectionFeedback = document.getElementById('testConnectionFeedback');

  const configModal = document.getElementById('configModal');
  const btnOpenConfigModal = document.getElementById('btnOpenConfigModal');
  const btnCloseConfigModal = document.getElementById('btnCloseConfigModal');
  const btnCancelConfigModal = document.getElementById('btnCancelConfigModal');
  const btnBannerConfig = document.getElementById('btnBannerConfig');
  const formConfig = document.getElementById('formConfig');
  const configEmailInput = document.getElementById('configEmail');
  const configPasswordInput = document.getElementById('configPassword');
  const btnTogglePassword = document.getElementById('btnTogglePassword');
  const configFeedback = document.getElementById('configFeedback');

  // ---------------------------------------------------------------------------
  // INICIALIZACIÓN
  // ---------------------------------------------------------------------------
  initApp();

  function initApp() {
    fetchConfig();
    fetchDevices();
    startPolling();
  }

  function startPolling() {
    if (pollingInterval) clearInterval(pollingInterval);
    pollingInterval = setInterval(() => {
      fetchDevices(false);
    }, 6000);
  }

  // ---------------------------------------------------------------------------
  // FETCH Y RENDER DE DISPOSITIVOS
  // ---------------------------------------------------------------------------
  async function fetchDevices(showLoading = true) {
    if (isPolling) return;
    isPolling = true;

    if (showLoading && allDevices.length === 0) {
      devicesGrid.innerHTML = `
        <div class="loading-state">
          <i class="fa-solid fa-circle-notch fa-spin"></i>
          <p>Conectando con tus dispositivos Tapo en la red local...</p>
        </div>
      `;
    }

    try {
      const res = await fetch('/api/devices');
      const data = await res.json();

      if (data.credentialsRequired) {
        credentialsBanner.style.display = 'flex';
      } else {
        credentialsBanner.style.display = 'none';
      }

      allDevices = data.devices || [];
      updateHeaderMetrics();
      renderRoomFilters();
      renderDevices();
    } catch (err) {
      console.error('Error al cargar dispositivos:', err);
      if (allDevices.length === 0) {
        devicesGrid.innerHTML = `
          <div class="empty-state">
            <i class="fa-solid fa-triangle-exclamation text-rose" style="font-size: 2.5rem;"></i>
            <h3>No se pudo conectar con el servidor DomoHub</h3>
            <p>${err.message}</p>
          </div>
        `;
      }
    } finally {
      isPolling = false;
    }
  }

  // Actualizar métricas de cabecera
  function updateHeaderMetrics() {
    const total = allDevices.length;
    let active = 0;
    let powerW = 0;

    allDevices.forEach(d => {
      if (d.device_on && d.online) {
        active++;
        powerW += (d.powerEstimateW || (d.type === 'P100' ? 50 : 9));
      }
    });

    statTotalCount.textContent = total;
    statActiveCount.textContent = active;
    statPowerTotal.textContent = powerW;
  }

  // Renderizar filtros de habitaciones dinámicamente
  function renderRoomFilters() {
    const rooms = ['all', ...new Set(allDevices.map(d => d.room).filter(Boolean))];
    const currentActive = currentRoomFilter;

    let html = `
      <button class="filter-tab ${currentActive === 'all' ? 'active' : ''}" data-room="all">
        <i class="fa-solid fa-layer-group"></i> Todas
      </button>
    `;

    rooms.filter(r => r !== 'all').forEach(room => {
      html += `
        <button class="filter-tab ${currentActive === room ? 'active' : ''}" data-room="${escapeHtml(room)}">
          ${escapeHtml(room)}
        </button>
      `;
    });

    roomFilterTabs.innerHTML = html;

    roomFilterTabs.querySelectorAll('.filter-tab').forEach(tab => {
      tab.addEventListener('click', () => {
        currentRoomFilter = tab.getAttribute('data-room');
        renderRoomFilters();
        renderDevices();
      });
    });
  }

  // Renderizar tarjetas de dispositivos
  function renderDevices() {
    let filtered = allDevices.filter(dev => {
      if (currentRoomFilter !== 'all' && dev.room !== currentRoomFilter) return false;
      if (currentTypeFilter === 'bulb' && !dev.type.startsWith('L')) return false;
      if (currentTypeFilter === 'plug' && !dev.type.startsWith('P')) return false;
      return true;
    });

    if (filtered.length === 0) {
      devicesGrid.innerHTML = `
        <div class="empty-state">
          <i class="fa-solid fa-ghost" style="font-size: 2.5rem; color: var(--text-dim);"></i>
          <h3>No hay dispositivos para mostrar</h3>
          <p>No se encontraron dispositivos que coincidan con los filtros seleccionados.</p>
          <button class="btn btn-primary" id="btnEmptyAdd">
            <i class="fa-solid fa-plus"></i> Añadir Dispositivo
          </button>
        </div>
      `;
      const btnEmpty = document.getElementById('btnEmptyAdd');
      if (btnEmpty) btnEmpty.addEventListener('click', openAddModal);
      return;
    }

    devicesGrid.innerHTML = filtered.map(dev => renderCard(dev)).join('');

    // Adjuntar eventos a los controles interactivos de las tarjetas
    attachCardEvents();
  }

  // Generar HTML de cada tarjeta
  function renderCard(dev) {
    const isBulb = dev.type.startsWith('L');
    const isPlug = dev.type.startsWith('P');
    const isOn = Boolean(dev.device_on && dev.online);
    const isOffline = !dev.online;

    // Colores para la bombilla
    let bulbGlowCss = '';
    let bulbRgbHex = '#fbbf24';
    if (isBulb && isOn) {
      if (dev.hue !== undefined && dev.saturation !== undefined) {
        bulbRgbHex = hsvToHex(dev.hue, dev.saturation, dev.brightness || 100);
      }
      bulbGlowCss = `
        --bulb-color: ${bulbRgbHex}33;
        --bulb-glow: ${bulbRgbHex}66;
        --bulb-border-color: ${bulbRgbHex}88;
        --bulb-text-color: ${bulbRgbHex};
      `;
    }

    return `
      <div class="device-card ${isOn ? 'is-on' : ''} ${isPlug && isOn ? 'plug-on' : ''} ${isOffline ? 'offline' : ''} ${isPlug ? 'plug-card' : ''}" 
           id="card-${dev.id}" 
           style="${bulbGlowCss}"
           data-id="${dev.id}">
        
        <!-- CARD HEADER -->
        <div class="card-header">
          <div class="device-info">
            <div class="device-icon-box ${isBulb ? 'bulb-icon' : 'plug-icon'}">
              <i class="fa-solid ${isBulb ? 'fa-lightbulb' : 'fa-plug'}"></i>
            </div>
            <div class="device-meta">
              <span class="device-name">${escapeHtml(dev.name)}</span>
              <span class="device-sub">
                <span class="tag-badge">${escapeHtml(dev.room || 'General')}</span>
                <span>• ${escapeHtml(dev.type)}</span>
              </span>
            </div>
          </div>

          <!-- TOGGLE SWITCH -->
          <label class="switch" title="${isOn ? 'Apagar' : 'Encender'}">
            <input type="checkbox" class="device-toggle" data-id="${dev.id}" ${isOn ? 'checked' : ''} ${isOffline ? 'disabled' : ''}>
            <span class="slider"></span>
          </label>
        </div>

        <!-- CONTROLES ADICIONALES (SOLO SI ES BOMBILLA) -->
        ${isBulb ? `
          <div class="device-controls" style="${isOn ? '' : 'opacity: 0.45; pointer-events: ' + (isOn ? 'auto' : 'none')}">
            <!-- BRILLO -->
            <div class="control-row">
              <span class="control-label"><i class="fa-solid fa-sun"></i> Brillo</span>
              <input type="range" class="range-slider brightness-slider" data-id="${dev.id}" min="1" max="100" value="${dev.brightness || 100}">
              <span class="slider-val val-brightness-${dev.id}">${dev.brightness || 100}%</span>
            </div>

            <!-- TEMPERATURA BLANCO (CCT) -->
            <div class="control-row">
              <span class="control-label"><i class="fa-solid fa-temperature-half"></i> Blanco</span>
              <input type="range" class="range-slider temp-slider cct-slider" data-id="${dev.id}" min="2500" max="6500" step="100" value="${dev.color_temp || 3000}">
              <span class="slider-val val-cct-${dev.id}">${dev.color_temp || 3000}K</span>
            </div>

            <!-- PRESETS DE COLOR (L530 MULTICOLOR) -->
            ${dev.type === 'L530' ? `
              <div class="color-wheel-wrapper">
                <div class="color-wheel-ring" id="wheel-${dev.id}">
                  <div class="color-wheel-center" id="wheel-center-${dev.id}" style="background: ${bulbRgbHex}; box-shadow: 0 0 16px ${bulbRgbHex}aa;"></div>
                </div>
              </div>
              <div class="color-presets-row">
                <span style="font-size: 0.72rem; color: var(--text-dim); margin-right: 4px;">Color:</span>
                <button class="color-dot" data-id="${dev.id}" data-hex="#ffb74d" style="background: #ffb74d;" title="Cálido Relax"></button>
                <button class="color-dot" data-id="${dev.id}" data-hex="#ffffff" style="background: #ffffff;" title="Blanco Puro"></button>
                <button class="color-dot" data-id="${dev.id}" data-hex="#38bdf8" style="background: #38bdf8;" title="Azul Cielo"></button>
                <button class="color-dot" data-id="${dev.id}" data-hex="#818cf8" style="background: #818cf8;" title="Azul Noche"></button>
                <button class="color-dot" data-id="${dev.id}" data-hex="#c084fc" style="background: #c084fc;" title="Violeta"></button>
                <button class="color-dot" data-id="${dev.id}" data-hex="#f43f5e" style="background: #f43f5e;" title="Rojo Pasión"></button>
                <button class="color-dot" data-id="${dev.id}" data-hex="#34d399" style="background: #34d399;" title="Verde Esmeralda"></button>
                <input type="color" class="color-picker-input custom-color-picker" data-id="${dev.id}" value="${bulbRgbHex}" title="Elegir cualquier color RGB">
              </div>
            ` : ''}
          </div>
        ` : `
          <!-- INFORMACIÓN ADICIONAL PARA ENCHUFE (Matching Mockup) -->
          <div class="device-controls">
            <div class="plug-power-box">
              <div class="plug-power-header">
                <span class="control-label"><i class="fa-solid fa-bolt text-amber"></i> Consumo Activo:</span>
                <span class="plug-power-val">${isOn ? `${dev.powerEstimateW || 14}W` : '0W'}</span>
              </div>
              <div class="equalizer-bars ${isOn ? 'animating' : ''}">
                <span class="eq-bar" style="--h: ${isOn ? '55%' : '10%'}"></span>
                <span class="eq-bar" style="--h: ${isOn ? '85%' : '10%'}"></span>
                <span class="eq-bar" style="--h: ${isOn ? '40%' : '10%'}"></span>
                <span class="eq-bar" style="--h: ${isOn ? '95%' : '10%'}"></span>
                <span class="eq-bar" style="--h: ${isOn ? '70%' : '10%'}"></span>
                <span class="eq-bar" style="--h: ${isOn ? '50%' : '10%'}"></span>
                <span class="eq-bar" style="--h: ${isOn ? '80%' : '10%'}"></span>
                <span class="eq-bar" style="--h: ${isOn ? '65%' : '10%'}"></span>
                <span class="eq-bar" style="--h: ${isOn ? '90%' : '10%'}"></span>
                <span class="eq-bar" style="--h: ${isOn ? '75%' : '10%'}"></span>
              </div>
            </div>
          </div>
        `}

        <!-- CARD FOOTER -->
        <div class="card-footer">
          <div class="ip-badge" title="${isOffline ? (dev.error || 'Dispositivo inaccesible') : 'Conexión local activa'}">
            <span class="status-dot ${dev.online ? 'online' : ''}"></span>
            <span>${escapeHtml(dev.ip)}</span>
            ${isOffline ? '<span style="color: var(--rose); font-size: 0.7rem;">(Offline)</span>' : ''}
          </div>

          <div class="card-actions-menu">
            <button class="btn-card-action btn-test-device" data-id="${dev.id}" title="Comprobar conexión">
              <i class="fa-solid fa-stethoscope"></i>
            </button>
            <button class="btn-card-action btn-edit-device" data-id="${dev.id}" title="Editar dispositivo">
              <i class="fa-solid fa-pen"></i>
            </button>
            <button class="btn-card-action delete btn-delete-device" data-id="${dev.id}" title="Eliminar de DomoHub">
              <i class="fa-solid fa-trash"></i>
            </button>
          </div>
        </div>

      </div>
    `;
  }

  // ---------------------------------------------------------------------------
  // MANEJADORES DE EVENTOS DE TARJETAS
  // ---------------------------------------------------------------------------
  function attachCardEvents() {
    // Toggles On/Off
    document.querySelectorAll('.device-toggle').forEach(chk => {
      chk.addEventListener('change', async (e) => {
        const id = chk.getAttribute('data-id');
        const card = document.getElementById(`card-${id}`);
        const isChecked = chk.checked;

        // Optimistic UI update
        if (card) {
          card.classList.toggle('is-on', isChecked);
        }

        try {
          const res = await fetch(`/api/devices/${id}/state`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ on: isChecked })
          });
          const data = await res.json();
          if (!data.success) {
            throw new Error(data.error);
          }
          showToast(`Dispositivo ${isChecked ? 'encendido' : 'apagado'}`, 'success');
          fetchDevices(false);
        } catch (err) {
          chk.checked = !isChecked;
          if (card) card.classList.toggle('is-on', !isChecked);
          showToast(`Error: ${err.message}`, 'error');
        }
      });
    });

    // Sliders de Brillo (con debounce)
    document.querySelectorAll('.brightness-slider').forEach(slider => {
      const id = slider.getAttribute('data-id');
      const valDisplay = document.querySelector(`.val-brightness-${id}`);

      slider.addEventListener('input', () => {
        if (valDisplay) valDisplay.textContent = `${slider.value}%`;
      });

      let debounceTimer = null;
      slider.addEventListener('change', () => {
        clearTimeout(debounceTimer);
        debounceTimer = setTimeout(async () => {
          try {
            await fetch(`/api/devices/${id}/brightness`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ brightness: Number(slider.value) })
            });
            showToast(`Brillo ajustado al ${slider.value}%`, 'info');
          } catch (err) {
            showToast(`Error de brillo: ${err.message}`, 'error');
          }
        }, 150);
      });
    });

    // Sliders de Temperatura CCT
    document.querySelectorAll('.cct-slider').forEach(slider => {
      const id = slider.getAttribute('data-id');
      const valDisplay = document.querySelector(`.val-cct-${id}`);

      slider.addEventListener('input', () => {
        if (valDisplay) valDisplay.textContent = `${slider.value}K`;
      });

      slider.addEventListener('change', async () => {
        try {
          await fetch(`/api/devices/${id}/color-temp`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ colorTemp: Number(slider.value) })
          });
          showToast(`Blanco ajustado a ${slider.value}K`, 'info');
        } catch (err) {
          showToast(`Error de temperatura: ${err.message}`, 'error');
        }
      });
    });

    // Botones de presets de color
    document.querySelectorAll('.color-dot').forEach(btn => {
      btn.addEventListener('click', async () => {
        const id = btn.getAttribute('data-id');
        const hex = btn.getAttribute('data-hex');
        try {
          await fetch(`/api/devices/${id}/color`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ hex })
          });
          showToast('Color aplicado correctamente', 'success');
          fetchDevices(false);
        } catch (err) {
          showToast(`Error al cambiar color: ${err.message}`, 'error');
        }
      });
    });

    // Input selector de color custom
    document.querySelectorAll('.custom-color-picker').forEach(picker => {
      picker.addEventListener('change', async () => {
        const id = picker.getAttribute('data-id');
        const hex = picker.value;
        try {
          await fetch(`/api/devices/${id}/color`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ hex })
          });
          showToast('Color personalizado aplicado', 'success');
          fetchDevices(false);
        } catch (err) {
          showToast(`Error al cambiar color: ${err.message}`, 'error');
        }
      });
    });

    // Anillo selector de color circular (Color Wheel Ring)
    document.querySelectorAll('.color-wheel-ring').forEach(ring => {
      ring.addEventListener('click', async (e) => {
        const id = ring.id.replace('wheel-', '');
        const rect = ring.getBoundingClientRect();
        const x = e.clientX - (rect.left + rect.width / 2);
        const y = e.clientY - (rect.top + rect.height / 2);
        let angle = Math.atan2(y, x) * (180 / Math.PI);
        if (angle < 0) angle += 360;
        const hue = Math.round((angle + 90) % 360);
        const hex = hsvToHex(hue, 100, 100);
        const center = document.getElementById(`wheel-center-${id}`);
        if (center) {
          center.style.background = hex;
          center.style.boxShadow = `0 0 16px ${hex}aa`;
        }
        try {
          await fetch(`/api/devices/${id}/color`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ hex })
          });
          showToast(`Color aplicado (${hex})`, 'success');
          fetchDevices(false);
        } catch (err) {
          console.warn('Error applying color wheel', err);
        }
      });
    });

    // Botón Test individual
    document.querySelectorAll('.btn-test-device').forEach(btn => {
      btn.addEventListener('click', async () => {
        const id = btn.getAttribute('data-id');
        btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i>';
        try {
          const res = await fetch(`/api/devices/${id}/test`, { method: 'POST' });
          const data = await res.json();
          if (data.success) {
            showToast(`✓ Conexión OK (${data.pingMs}ms) - Modelo: ${data.info.model || 'Tapo'}`, 'success');
          } else {
            showToast(`✗ Falló la conexión: ${data.error}`, 'error');
          }
        } catch (err) {
          showToast(`Error al probar: ${err.message}`, 'error');
        } finally {
          btn.innerHTML = '<i class="fa-solid fa-stethoscope"></i>';
        }
      });
    });

    // Botón Editar
    document.querySelectorAll('.btn-edit-device').forEach(btn => {
      btn.addEventListener('click', () => {
        const id = btn.getAttribute('data-id');
        openEditModal(id);
      });
    });

    // Botón Eliminar
    document.querySelectorAll('.btn-delete-device').forEach(btn => {
      btn.addEventListener('click', async () => {
        const id = btn.getAttribute('data-id');
        const dev = allDevices.find(d => d.id === id);
        if (!dev) return;

        if (confirm(`¿Estás seguro de que deseas eliminar "${dev.name}" de DomoHub?`)) {
          try {
            await fetch(`/api/devices/${id}`, { method: 'DELETE' });
            showToast(`Dispositivo "${dev.name}" eliminado`, 'info');
            fetchDevices(false);
          } catch (err) {
            showToast(`Error al eliminar: ${err.message}`, 'error');
          }
        }
      });
    });
  }

  // ---------------------------------------------------------------------------
  // MASTER ACTIONS (APAGAR / ENCENDER TODO)
  // ---------------------------------------------------------------------------
  btnMasterAllOff.addEventListener('click', async () => {
    if (!confirm('¿Deseas apagar todas las luces y enchufes?')) return;
    btnMasterAllOff.disabled = true;
    try {
      await fetch('/api/master/all-off', { method: 'POST' });
      showToast('Comando de apagado maestro enviado', 'info');
      fetchDevices(false);
    } catch (e) {
      showToast(`Error: ${e.message}`, 'error');
    } finally {
      btnMasterAllOff.disabled = false;
    }
  });

  btnMasterAllOn.addEventListener('click', async () => {
    btnMasterAllOn.disabled = true;
    try {
      await fetch('/api/master/all-on', { method: 'POST' });
      showToast('Comando de encendido maestro enviado', 'success');
      fetchDevices(false);
    } catch (e) {
      showToast(`Error: ${e.message}`, 'error');
    } finally {
      btnMasterAllOn.disabled = false;
    }
  });

  // ---------------------------------------------------------------------------
  // GESTIÓN DE DISPOSITIVOS (MODAL AÑADIR / EDITAR)
  // ---------------------------------------------------------------------------
  function openAddModal() {
    formDevice.reset();
    document.getElementById('deviceId').value = '';
    modalDeviceTitle.innerHTML = '<i class="fa-solid fa-plus-circle text-cyan"></i> Añadir Nuevo Dispositivo';
    testConnectionFeedback.style.display = 'none';
    deviceModal.style.display = 'flex';
  }

  function openEditModal(id) {
    const dev = allDevices.find(d => d.id === id);
    if (!dev) return;

    formDevice.reset();
    document.getElementById('deviceId').value = dev.id;
    document.getElementById('deviceName').value = dev.name;
    document.getElementById('deviceRoom').value = dev.room;
    document.getElementById('deviceType').value = dev.type;
    document.getElementById('deviceIp').value = dev.ip;
    document.getElementById('devicePowerW').value = dev.powerEstimateW || '';

    modalDeviceTitle.innerHTML = '<i class="fa-solid fa-pen text-cyan"></i> Editar Dispositivo';
    testConnectionFeedback.style.display = 'none';
    deviceModal.style.display = 'flex';
  }

  btnOpenAddModal.addEventListener('click', openAddModal);
  btnCloseDeviceModal.addEventListener('click', () => deviceModal.style.display = 'none');
  btnCancelDeviceModal.addEventListener('click', () => deviceModal.style.display = 'none');

  // Guardar formulario dispositivo
  formDevice.addEventListener('submit', async (e) => {
    e.preventDefault();
    const id = document.getElementById('deviceId').value;
    const payload = {
      name: document.getElementById('deviceName').value.trim(),
      room: document.getElementById('deviceRoom').value.trim(),
      type: document.getElementById('deviceType').value,
      ip: document.getElementById('deviceIp').value.trim(),
      powerEstimateW: Number(document.getElementById('devicePowerW').value) || 0
    };

    const isEdit = Boolean(id);
    const url = isEdit ? `/api/devices/${id}` : '/api/devices';
    const method = isEdit ? 'PUT' : 'POST';

    try {
      const res = await fetch(url, {
        method,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (!res.ok || !data.success) throw new Error(data.error || 'Error al guardar');

      showToast(`Dispositivo "${payload.name}" guardado con éxito`, 'success');
      deviceModal.style.display = 'none';
      fetchDevices(false);
    } catch (err) {
      showToast(`Error: ${err.message}`, 'error');
    }
  });

  // Probar IP desde el modal
  btnTestModalIp.addEventListener('click', async () => {
    const ip = document.getElementById('deviceIp').value.trim();
    if (!ip) {
      testConnectionFeedback.className = 'test-feedback error';
      testConnectionFeedback.textContent = 'Introduce una dirección IP válida para probar';
      testConnectionFeedback.style.display = 'flex';
      return;
    }

    testConnectionFeedback.className = 'test-feedback';
    testConnectionFeedback.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Conectando por protocolo KLAP con ' + escapeHtml(ip) + '...';
    testConnectionFeedback.style.display = 'flex';

    try {
      const res = await fetch('/api/test-ip', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip })
      });
      const data = await res.json();
      if (data.success) {
        testConnectionFeedback.className = 'test-feedback success';
        testConnectionFeedback.innerHTML = `<i class="fa-solid fa-check"></i> Conexión KLAP exitosa (${data.pingMs}ms). Modelo: <strong>${escapeHtml(data.info.model || 'Tapo')}</strong> (FW: ${escapeHtml(data.info.fw_ver || 'N/A')})`;
        // Si el campo de nombre está vacío y el dispositivo tiene nombre, autocompletarlo
        const nameInput = document.getElementById('deviceName');
        if (!nameInput.value.trim() && data.info.nickname) {
          nameInput.value = data.info.nickname;
        }
      } else {
        testConnectionFeedback.className = 'test-feedback error';
        testConnectionFeedback.innerHTML = `<i class="fa-solid fa-xmark"></i> ${escapeHtml(data.error || 'Falló la conexión')}`;
      }
    } catch (err) {
      testConnectionFeedback.className = 'test-feedback error';
      testConnectionFeedback.innerHTML = `<i class="fa-solid fa-xmark"></i> Error: ${escapeHtml(err.message)}`;
    }
  });

  // ---------------------------------------------------------------------------
  // GESTIÓN DE CREDENCIALES TAPO (MODAL CONFIG)
  // ---------------------------------------------------------------------------
  async function fetchConfig() {
    try {
      const res = await fetch('/api/config');
      const data = await res.json();
      if (data.tapoEmail) {
        configEmailInput.value = data.tapoEmail;
      }
    } catch (e) {
      console.error('Error al cargar config:', e);
    }
  }

  function openConfigModal() {
    configFeedback.style.display = 'none';
    configModal.style.display = 'flex';
  }

  btnOpenConfigModal.addEventListener('click', openConfigModal);
  if (btnBannerConfig) btnBannerConfig.addEventListener('click', openConfigModal);
  btnCloseConfigModal.addEventListener('click', () => configModal.style.display = 'none');
  btnCancelConfigModal.addEventListener('click', () => configModal.style.display = 'none');

  btnTogglePassword.addEventListener('click', () => {
    const isPass = configPasswordInput.type === 'password';
    configPasswordInput.type = isPass ? 'text' : 'password';
    btnTogglePassword.innerHTML = `<i class="fa-solid fa-eye${isPass ? '-slash' : ''}"></i>`;
  });

  formConfig.addEventListener('submit', async (e) => {
    e.preventDefault();
    const email = configEmailInput.value.trim();
    const password = configPasswordInput.value.trim();

    try {
      const res = await fetch('/api/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ tapoEmail: email, tapoPassword: password })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error);

      showToast('Credenciales de Tapo guardadas correctamente', 'success');
      configModal.style.display = 'none';
      credentialsBanner.style.display = 'none';
      fetchDevices(true);
    } catch (err) {
      configFeedback.className = 'test-feedback error';
      configFeedback.textContent = `Error: ${err.message}`;
      configFeedback.style.display = 'flex';
    }
  });

  // ---------------------------------------------------------------------------
  // FILTROS Y CONTROLES GENERALES
  // ---------------------------------------------------------------------------
  typeFilterBtns.forEach(btn => {
    btn.addEventListener('click', () => {
      typeFilterBtns.forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      currentTypeFilter = btn.getAttribute('data-type');
      renderDevices();
    });
  });

  btnRefresh.addEventListener('click', () => {
    btnRefresh.querySelector('i').classList.add('fa-spin');
    fetchDevices(false).finally(() => {
      setTimeout(() => {
        btnRefresh.querySelector('i').classList.remove('fa-spin');
      }, 500);
    });
  });

  // ---------------------------------------------------------------------------
  // CLOCK & QUICK SCENARIOS (MATCHING MOCKUP)
  // ---------------------------------------------------------------------------
  function updateClock() {
    const clockEl = document.getElementById('clockDisplay');
    if (clockEl) {
      const now = new Date();
      clockEl.textContent = now.toLocaleTimeString('es-ES', { hour: '2-digit', minute: '2-digit' });
    }
  }
  updateClock();
  setInterval(updateClock, 30000);

  document.querySelectorAll('.btn-scenario').forEach(btn => {
    btn.addEventListener('click', async () => {
      const scene = btn.getAttribute('data-scene');
      const bulbs = devices.filter(d => d.type && d.type.startsWith('L'));

      try {
        if (scene === 'movie') {
          showToast('🎬 Activando Noche de Cine (Luces tenue al 15%, tono azul)', 'info');
          for (const b of bulbs) {
            await fetch(`/api/devices/${b.id}/on`, { method: 'POST' }).catch(() => {});
            await fetch(`/api/devices/${b.id}/brightness`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ brightness: 15 })
            }).catch(() => {});
            await fetch(`/api/devices/${b.id}/color`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ hex: '#38bdf8' })
            }).catch(() => {});
          }
        } else if (scene === 'read') {
          showToast('📖 Activando Modo Lectura (Blanco cálido al 70%)', 'info');
          for (const b of bulbs) {
            await fetch(`/api/devices/${b.id}/on`, { method: 'POST' }).catch(() => {});
            await fetch(`/api/devices/${b.id}/brightness`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ brightness: 70 })
            }).catch(() => {});
            await fetch(`/api/devices/${b.id}/color-temp`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ colorTemp: 3500 })
            }).catch(() => {});
          }
        } else if (scene === 'night') {
          showToast('🌙 Activando Buenas Noches (Apagando todas las luces)', 'info');
          for (const b of bulbs) {
            await fetch(`/api/devices/${b.id}/off`, { method: 'POST' }).catch(() => {});
          }
        } else if (scene === 'focus') {
          showToast('💻 Activando Modo Enfoque (Blanco puro al 100%)', 'info');
          for (const b of bulbs) {
            await fetch(`/api/devices/${b.id}/on`, { method: 'POST' }).catch(() => {});
            await fetch(`/api/devices/${b.id}/brightness`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ brightness: 100 })
            }).catch(() => {});
            await fetch(`/api/devices/${b.id}/color-temp`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ colorTemp: 5500 })
            }).catch(() => {});
          }
        }
        setTimeout(() => fetchDevices(false), 500);
      } catch (e) {
        showToast(`Error al aplicar escenario: ${e.message}`, 'error');
      }
    });
  });

  // ---------------------------------------------------------------------------
  // TOASTS Y UTILIDADES
  // ---------------------------------------------------------------------------
  function showToast(message, type = 'info') {
    const container = document.getElementById('toastContainer');
    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    
    let icon = 'info-circle text-cyan';
    if (type === 'success') icon = 'circle-check text-emerald';
    if (type === 'error') icon = 'triangle-exclamation text-rose';

    toast.innerHTML = `
      <i class="fa-solid fa-${icon}"></i>
      <span>${escapeHtml(message)}</span>
    `;

    container.appendChild(toast);
    setTimeout(() => {
      toast.style.opacity = '0';
      toast.style.transform = 'translateX(20px)';
      toast.style.transition = 'all 0.25s ease';
      setTimeout(() => toast.remove(), 250);
    }, 3200);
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

  // Conversión HSV a Hexadecimal
  function hsvToHex(h, s, v) {
    s = s / 100;
    v = v / 100;
    const c = v * s;
    const x = c * (1 - Math.abs(((h / 60) % 2) - 1));
    const m = v - c;

    let r = 0, g = 0, b = 0;
    if (h >= 0 && h < 60) { r = c; g = x; b = 0; }
    else if (h >= 60 && h < 120) { r = x; g = c; b = 0; }
    else if (h >= 120 && h < 180) { r = 0; g = c; b = x; }
    else if (h >= 180 && h < 240) { r = 0; g = x; b = c; }
    else if (h >= 240 && h < 300) { r = x; g = 0; b = c; }
    else { r = c; g = 0; b = x; }

    const toHex = (n) => {
      const hex = Math.round((n + m) * 255).toString(16);
      return hex.length === 1 ? '0' + hex : hex;
    };

    return `#${toHex(r)}${toHex(g)}${toHex(b)}`;
  }
});
