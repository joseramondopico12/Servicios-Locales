/**
 * tapo-client.js
 * Cliente de comunicación local de alto rendimiento para dispositivos TP-Link Tapo
 * (Bombillas L530, Enchufes P100, P110, y modelos compatibles).
 *
 * Implementa el protocolo moderno KLAP (v1 y v2) exigido por el firmware reciente de TP-Link,
 * con fallback transparente al protocolo legacy AES si el dispositivo lo requiere.
 */

const http = require('http');
const https = require('https');
const crypto = require('crypto');

// Identificador único de terminal para las sesiones del hub
const TERMINAL_UUID = crypto.randomBytes(16).toString('base64');

// Credenciales de fallback (dispositivos sin vincular o cuenta test de app Tapo)
const FALLBACK_CREDENTIALS = [
  {
    username: Buffer.from('dGVzdEB0cC1saW5rLm5ldA==', 'base64').toString(),
    password: Buffer.from('dGVzdA==', 'base64').toString()
  },
  { username: '', password: '' }
];

/**
 * Genera el hash de digestión para un conjunto de buffers
 */
function digest(algorithm, ...parts) {
  const hash = crypto.createHash(algorithm);
  for (const part of parts) {
    hash.update(part);
  }
  return hash.digest();
}

/**
 * Calcula el hash de cuenta según la generación de protocolo (v1: MD5, v2: SHA-256 + SHA-1)
 */
function authHash(version, username, password) {
  const user = Buffer.from(username || '', 'utf8');
  const pass = Buffer.from(password || '', 'utf8');
  return version === 1
    ? digest('md5', digest('md5', user), digest('md5', pass))
    : digest('sha256', digest('sha1', user), digest('sha1', pass));
}

/**
 * Calcula la prueba esperada del dispositivo en Handshake 1
 */
function handshake1Proof(version, localSeed, remoteSeed, hash) {
  return version === 1
    ? digest('sha256', localSeed, hash)
    : digest('sha256', localSeed, remoteSeed, hash);
}

/**
 * Calcula la prueba que enviamos al dispositivo en Handshake 2
 */
function handshake2Proof(version, localSeed, remoteSeed, hash) {
  return version === 1
    ? digest('sha256', remoteSeed, hash)
    : digest('sha256', remoteSeed, localSeed, hash);
}

/**
 * Decodifica el nombre del dispositivo (nickname en Tapo viene en base64)
 */
function decodeNickname(raw) {
  if (!raw || typeof raw !== 'string') return '';
  try {
    const decoded = Buffer.from(raw, 'base64').toString('utf8');
    // Si contiene caracteres legibles, usar la versión decodificada
    if (/^[\x20-\x7E\xA0-\xFF\u0100-\uFFFF]+$/.test(decoded)) {
      return decoded;
    }
  } catch (_) {}
  return raw;
}

/**
 * Parsea las cookies Set-Cookie de la respuesta HTTP
 */
function parseCookies(setCookie) {
  const cookies = {};
  (setCookie || []).forEach((line) => {
    String(line)
      .split(';')
      .forEach((part) => {
        const index = part.indexOf('=');
        if (index <= 0) return;
        const name = part.slice(0, index).trim();
        if (/^(path|expires|domain|max-age|samesite)$/i.test(name)) return;
        cookies[name] = part.slice(index + 1).trim();
      });
  });
  return cookies;
}

/**
 * Realiza una petición HTTP o HTTPS POST binaria/JSON directa al dispositivo
 */
function httpPost({ host, port = 80, path, body, cookies, useHttps = false, timeoutMs = 4500 }) {
  return new Promise((resolve, reject) => {
    const payload = Buffer.isBuffer(body) ? body : Buffer.from(String(body || ''), 'utf8');
    const cookieHeader = cookies
      ? Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join('; ')
      : '';

    let settled = false;
    const chunks = [];
    let size = 0;
    const maxBytes = 1024 * 1024; // 1 MB límite

    const cleanup = () => {
      if (timer) clearTimeout(timer);
    };

    const settle = (err, val) => {
      if (settled) return;
      settled = true;
      cleanup();
      if (err) {
        try { req.destroy(); } catch (_) {}
        reject(err);
      } else {
        resolve(val);
      }
    };

    const timer = setTimeout(() => {
      settle(new Error(`Timeout de conexión con dispositivo ${host}:${port}`));
    }, timeoutMs);

    const transport = useHttps ? https : http;
    const req = transport.request(
      {
        host,
        port,
        path,
        method: 'POST',
        rejectUnauthorized: false, // Permitir certificados autofirmados del dispositivo
        headers: {
          'Content-Length': payload.length,
          'requestByApp': 'true',
          'Accept': '*/*',
          'User-Agent': 'Tapo/2.18.0 (Android; 14)',
          ...(cookieHeader ? { Cookie: cookieHeader } : {})
        }
      },
      (res) => {
        res.on('data', (chunk) => {
          size += chunk.length;
          if (size > maxBytes) {
            settle(new Error('Respuesta del dispositivo excede el límite permitido'));
            return;
          }
          chunks.push(chunk);
        });
        res.on('error', (e) => settle(e));
        res.on('aborted', () => settle(new Error('Conexión abortada por el dispositivo')));
        res.on('end', () => {
          settle(null, {
            status: res.statusCode,
            body: Buffer.concat(chunks),
            cookies: parseCookies(res.headers['set-cookie'])
          });
        });
      }
    );

    req.on('error', (e) => settle(e));
    req.end(payload);
  });
}

/**
 * Sesión cifrada activa de KLAP (claves derivadas y contador de secuencia)
 */
class KlapSession {
  constructor(localSeed, remoteSeed, hash) {
    const seeds = Buffer.concat([localSeed, remoteSeed, hash]);
    this.key = digest('sha256', Buffer.from('lsk'), seeds).subarray(0, 16);
    const fullIv = digest('sha256', Buffer.from('iv'), seeds);
    this.ivPrefix = fullIv.subarray(0, 12);
    this.seq = fullIv.readInt32BE(28);
    this.signatureKey = digest('sha256', Buffer.from('ldk'), seeds).subarray(0, 28);
  }

  ivFor(seq) {
    const tail = Buffer.alloc(4);
    tail.writeInt32BE(seq, 0);
    return Buffer.concat([this.ivPrefix, tail]);
  }

  encrypt(plaintext) {
    this.seq = (this.seq + 1) | 0; // Desbordamiento controlado de 32 bits con signo
    const cipher = crypto.createCipheriv('aes-128-cbc', this.key, this.ivFor(this.seq));
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const seqBytes = Buffer.alloc(4);
    seqBytes.writeInt32BE(this.seq, 0);
    const signature = digest('sha256', this.signatureKey, seqBytes, ciphertext);
    return {
      body: Buffer.concat([signature, ciphertext]),
      seq: this.seq
    };
  }

  decrypt(body, seq) {
    const decipher = crypto.createDecipheriv('aes-128-cbc', this.key, this.ivFor(seq));
    return Buffer.concat([decipher.update(body.subarray(32)), decipher.final()]);
  }
}

/**
 * Transporte KLAP para un dispositivo Tapo
 */
class KlapTransport {
  constructor({ ip, port = 80, username, password, timeoutMs = 4500 }) {
    this.ip = ip;
    this.port = port;
    this.useHttps = false;
    this.username = (username || '').trim();
    this.password = (password || '').trim();
    this.timeoutMs = timeoutMs;
    this.session = null;
    this.cookies = null;
    this.expiresAt = 0;
    this.version = null;
  }

  // Genera la lista de candidatos de credenciales a probar en el handshake
  getCandidates() {
    const list = [{ username: this.username, password: this.password }];

    // Variante en minúsculas por si la app Tapo normalizó el correo
    if (this.username && this.username.toLowerCase() !== this.username) {
      list.push({ username: this.username.toLowerCase(), password: this.password });
    }

    // Credenciales de fallback oficiales
    list.push(...FALLBACK_CREDENTIALS);

    // Ambas generaciones de protocolo (v2 primero, luego v1)
    return list.flatMap((cred) =>
      [2, 1].map((version) => ({
        version,
        hash: authHash(version, cred.username, cred.password)
      }))
    );
  }

  async handshake() {
    this.session = null;
    const localSeed = crypto.randomBytes(16);

    let first = await httpPost({
      host: this.ip,
      port: this.port,
      path: '/app/handshake1',
      body: localSeed,
      useHttps: this.useHttps,
      timeoutMs: this.timeoutMs
    });

    // Si responde con 403 o redirección en HTTP, probar en HTTPS (puerto 4433 o puerto configurado)
    if ((first.status === 403 || first.status === 301 || first.status === 302) && !this.useHttps) {
      try {
        const httpsRes = await httpPost({
          host: this.ip,
          port: this.port === 80 ? 4433 : this.port,
          path: '/app/handshake1',
          body: localSeed,
          useHttps: true,
          timeoutMs: 3000
        });
        if (httpsRes.status === 200 && httpsRes.body && httpsRes.body.length === 48) {
          first = httpsRes;
          this.useHttps = true;
          this.port = this.port === 80 ? 4433 : this.port;
        }
      } catch (_) {}
    }

    if (first.status === 404) {
      const err = new Error('Dispositivo no soporta protocolo KLAP (HTTP 404)');
      err.noKlap = true;
      throw err;
    }

    if (first.status === 403) {
      throw new Error(
        'El dispositivo rechazó la conexión (HTTP 403 - Acceso Denegado). ' +
        '1) En la app móvil Tapo, ve a Ajustes de la bombilla > Avanzado > y activa "Compatibilidad con terceros" (o en la pestaña Yo > Servicios de terceros). ' +
        '2) Si hiciste intentos fallidos antes, apaga la bombilla 10 segundos desde el interruptor de pared para limpiar el bloqueo temporal de seguridad.'
      );
    }

    if (first.status !== 200) {
      throw new Error(`Fallo en Handshake 1 de Tapo (HTTP ${first.status})`);
    }

    if (first.body.length !== 48) {
      throw new Error(`Respuesta de Handshake 1 inesperada (longitud ${first.body.length}, esperada 48)`);
    }

    const remoteSeed = first.body.subarray(0, 16);
    const proof = first.body.subarray(16);

    const candidates = this.getCandidates();
    const match = candidates.find((cand) =>
      handshake1Proof(cand.version, localSeed, remoteSeed, cand.hash).equals(proof)
    );

    if (!match) {
      throw new Error('Credenciales incorrectas: El correo o contraseña de Tapo configurados no coinciden con este dispositivo.');
    }

    const sessionCookie = first.cookies.TP_SESSIONID;
    this.cookies = sessionCookie ? { TP_SESSIONID: sessionCookie } : null;

    const timeoutSeconds = Number(first.cookies.TIMEOUT);
    const lifetime = Number.isFinite(timeoutSeconds) && timeoutSeconds > 0
      ? timeoutSeconds * 1000
      : 24 * 60 * 60 * 1000;
    this.expiresAt = Date.now() + Math.max(60 * 1000, lifetime - (20 * 60 * 1000));

    const second = await httpPost({
      host: this.ip,
      port: this.port,
      path: '/app/handshake2',
      body: handshake2Proof(match.version, localSeed, remoteSeed, match.hash),
      cookies: this.cookies,
      useHttps: this.useHttps,
      timeoutMs: this.timeoutMs
    });

    if (second.status !== 200) {
      throw new Error(`Fallo en Handshake 2 de Tapo (HTTP ${second.status})`);
    }

    this.version = match.version;
    this.session = new KlapSession(localSeed, remoteSeed, match.hash);
  }

  async send(request) {
    if (!this.session || Date.now() >= this.expiresAt) {
      await this.handshake();
    }

    const payload = Buffer.from(JSON.stringify(request), 'utf8');
    const { body, seq } = this.session.encrypt(payload);

    const answer = await httpPost({
      host: this.ip,
      port: this.port,
      path: `/app/request?seq=${seq}`,
      body,
      cookies: this.cookies,
      useHttps: this.useHttps,
      timeoutMs: this.timeoutMs
    });

    if (answer.status === 403) {
      // Sesión expirada en el dispositivo: reiniciar handshake e intentar una vez más
      this.session = null;
      await this.handshake();
      const retry = this.session.encrypt(payload);
      const retryAnswer = await httpPost({
        host: this.ip,
        port: this.port,
        path: `/app/request?seq=${retry.seq}`,
        body: retry.body,
        cookies: this.cookies,
        useHttps: this.useHttps,
        timeoutMs: this.timeoutMs
      });
      if (retryAnswer.status !== 200) {
        throw new Error(`Fallo en petición Tapo tras reintento (HTTP ${retryAnswer.status})`);
      }
      return JSON.parse(this.session.decrypt(retryAnswer.body, retry.seq).toString('utf8'));
    }

    if (answer.status !== 200) {
      throw new Error(`Fallo en petición Tapo (HTTP ${answer.status})`);
    }

    return JSON.parse(this.session.decrypt(answer.body, seq).toString('utf8'));
  }

  async request(method, params) {
    const req = {
      method,
      ...(params ? { params } : {}),
      request_time_milis: Date.now(),
      terminal_uuid: TERMINAL_UUID
    };

    const res = await this.send(req);
    if (res.error_code !== 0) {
      const err = new Error(`Error en método Tapo [${method}]: código ${res.error_code}`);
      err.code = res.error_code;
      throw err;
    }
    return res.result || {};
  }

  reset() {
    this.session = null;
    this.cookies = null;
    this.expiresAt = 0;
  }
}

/**
 * Cliente Unificado de Dispositivo Tapo (KLAP con fallback Legacy)
 */
class TapoDeviceClient {
  constructor(ip, email, password) {
    this.ip = ip;
    this.email = email;
    this.password = password;
    this.klap = new KlapTransport({ ip, username: email, password });
    this.legacyClient = null;
    this.useLegacy = false;
  }

  async getDeviceInfo() {
    if (this.useLegacy && this.legacyClient) {
      const raw = await this.legacyClient.getDeviceInfo();
      return {
        device_on: Boolean(raw.device_on),
        brightness: raw.brightness !== undefined ? raw.brightness : 100,
        hue: raw.hue !== undefined ? raw.hue : 0,
        saturation: raw.saturation !== undefined ? raw.saturation : 0,
        color_temp: raw.color_temp !== undefined ? raw.color_temp : 0,
        rssi: raw.rssi || raw.signal_level || null,
        signal_level: raw.signal_level || raw.rssi || null,
        overheated: Boolean(raw.overheated),
        model: raw.model || '',
        hw_ver: raw.hw_ver || '',
        fw_ver: raw.fw_ver || '',
        nickname: decodeNickname(raw.nickname),
        on_time: raw.on_time || 0,
        raw
      };
    }

    try {
      const raw = await this.klap.request('get_device_info');
      return {
        device_on: Boolean(raw.device_on),
        brightness: raw.brightness !== undefined ? raw.brightness : 100,
        hue: raw.hue !== undefined ? raw.hue : 0,
        saturation: raw.saturation !== undefined ? raw.saturation : 0,
        color_temp: raw.color_temp !== undefined ? raw.color_temp : 0,
        rssi: raw.rssi !== undefined ? raw.rssi : (raw.signal_level !== undefined ? raw.signal_level : null),
        signal_level: raw.signal_level !== undefined ? raw.signal_level : (raw.rssi !== undefined ? raw.rssi : null),
        overheated: Boolean(raw.overheated),
        model: raw.model || '',
        hw_ver: raw.hw_ver || '',
        fw_ver: raw.fw_ver || '',
        nickname: decodeNickname(raw.nickname),
        on_time: raw.on_time || 0,
        raw
      };
    } catch (err) {
      if (err.noKlap) {
        // Intentar fallback a tp-link-tapo-connect si existe en el entorno
        try {
          const tapoConnect = require('tp-link-tapo-connect');
          if (tapoConnect && tapoConnect.loginDeviceByIp) {
            console.log(`[TapoClient] Dispositivo ${this.ip} requiere protocolo legacy. Iniciando fallback...`);
            this.useLegacy = true;
            this.legacyClient = await tapoConnect.loginDeviceByIp(this.email, this.password, this.ip);
            return this.getDeviceInfo();
          }
        } catch (_) {}
      }
      throw err;
    }
  }

  async turnOn() {
    if (this.useLegacy && this.legacyClient) {
      return this.legacyClient.turnOn();
    }
    return this.klap.request('set_device_info', { device_on: true });
  }

  async turnOff() {
    if (this.useLegacy && this.legacyClient) {
      return this.legacyClient.turnOff();
    }
    return this.klap.request('set_device_info', { device_on: false });
  }

  async setBrightness(val) {
    const brightness = Math.min(100, Math.max(1, Number(val) || 100));
    if (this.useLegacy && this.legacyClient) {
      return this.legacyClient.setBrightness(brightness);
    }
    return this.klap.request('set_device_info', { brightness, device_on: true });
  }

  async setColorTemp(val) {
    const color_temp = Math.min(6500, Math.max(2500, Number(val) || 3000));
    if (this.useLegacy && this.legacyClient) {
      if (typeof this.legacyClient.setColorTemp === 'function') {
        return this.legacyClient.setColorTemp(color_temp);
      } else if (typeof this.legacyClient.setColourTemperature === 'function') {
        return this.legacyClient.setColourTemperature(color_temp);
      }
    }
    return this.klap.request('set_device_info', { color_temp, device_on: true });
  }

  async setColor(hue, saturation) {
    const h = Math.min(360, Math.max(0, Number(hue) || 0));
    const s = Math.min(100, Math.max(0, Number(saturation) || 0));
    if (this.useLegacy && this.legacyClient) {
      if (typeof this.legacyClient.setColour === 'function') {
        return this.legacyClient.setColour(h, s);
      } else if (typeof this.legacyClient.setColor === 'function') {
        return this.legacyClient.setColor(h, s);
      }
    }
    // Para bombillas multicolor (L530), color_temp: 0 conmuta del modo blanco al modo color
    return this.klap.request('set_device_info', { hue: h, saturation: s, color_temp: 0, device_on: true });
  }

  // Alias para compatibilidad de nomenclatura
  async setColour(hue, saturation) {
    return this.setColor(hue, saturation);
  }

  async setColourTemperature(val) {
    return this.setColorTemp(val);
  }

  async getEnergyUsage() {
    if (this.useLegacy && this.legacyClient && typeof this.legacyClient.getEnergyUsage === 'function') {
      return this.legacyClient.getEnergyUsage();
    }
    try {
      return await this.klap.request('get_energy_usage');
    } catch (_) {
      return null;
    }
  }

  reset() {
    this.klap.reset();
    this.legacyClient = null;
    this.useLegacy = false;
  }
}

/**
 * Función fábrica para obtener un cliente de dispositivo
 */
function createTapoClient(email, password, ip) {
  return new TapoDeviceClient(ip, email, password);
}

module.exports = {
  TapoDeviceClient,
  KlapTransport,
  KlapSession,
  createTapoClient,
  decodeNickname
};
