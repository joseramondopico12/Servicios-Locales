'use strict';

const { isSafeHttpUrl } = require('./ssrf-guard');

function sanitizeString(val, maxLen = 120) {
    if (typeof val !== 'string') return '';
    return val.trim().slice(0, maxLen);
}

function validateAppItem(item) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return null;
    const id = sanitizeString(item.id, 64).replace(/[^a-zA-Z0-9_-]/g, '');
    const name = sanitizeString(item.name, 80);
    if (!id || !name) return null;

    const customUrl = sanitizeString(item.customUrl || '', 512);
    if (customUrl && !isSafeHttpUrl(customUrl)) {
        return { error: `URL no permitida en app '${name}': solo se admiten http:// o https://` };
    }

    const portNum = item.port !== undefined && item.port !== '' ? Number(item.port) : null;
    if (portNum !== null && (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535)) {
        return { error: `Puerto inválido en app '${name}'` };
    }

    const pathVal = sanitizeString(item.path || '/', 200);
    const safePath = pathVal.startsWith('/') ? pathVal : `/${pathVal}`;

    return {
        value: {
            id,
            name,
            desc: sanitizeString(item.desc || '', 200),
            icon: sanitizeString(item.icon || '🌐', 16),
            port: portNum,
            path: safePath,
            customUrl: customUrl || undefined,
            category: sanitizeString(item.category || 'general', 40),
            color: /^#[0-9a-fA-F]{3,8}$/.test(String(item.color || '')) ? item.color : undefined
        }
    };
}

function validateWatchdogTarget(target) {
    if (!target || typeof target !== 'object' || Array.isArray(target)) return null;
    const id = sanitizeString(target.id || '', 64).replace(/[^a-zA-Z0-9_-]/g, '');
    const name = sanitizeString(target.name || '', 80);
    const host = sanitizeString(target.host || target.ip || '', 128);
    const port = target.port !== undefined ? Number(target.port) : 80;
    if (!name || !host) return null;
    if (!/^[a-zA-Z0-9._-]+$/.test(host)) return null;
    if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
    return { id: id || `wd_${Date.now()}`, name, host, port };
}

function validatePortAliases(rawAliases) {
    if (!rawAliases || typeof rawAliases !== 'object' || Array.isArray(rawAliases)) {
        return { error: 'portAliases debe ser un objeto clave-valor' };
    }
    const entries = Object.entries(rawAliases);
    if (entries.length > 200) {
        return { error: 'Demasiados alias de puerto (máximo 200)' };
    }
    const clean = {};
    for (const [k, v] of entries) {
        const portNum = Number(k);
        if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
            return { error: `Puerto inválido en portAliases: ${k}` };
        }
        const label = sanitizeString(String(v || ''), 64);
        if (!label) continue;
        clean[String(portNum)] = label;
    }
    return { value: clean };
}

function parseSuricataTimestamp(tsStr) {
    if (!tsStr || typeof tsStr !== 'string') return new Date();
    // Formato estándar Suricata fast.log: MM/DD/YYYY-HH:MM:SS.uuuuuu
    const match = tsStr.trim().match(/^(\d{2})\/(\d{2})\/(\d{4})-(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?$/);
    if (match) {
        const [, mm, dd, yyyy, hh, min, ss, frac] = match;
        const ms = frac ? Number(frac.slice(0, 3).padEnd(3, '0')) : 0;
        const dt = new Date(Date.UTC(Number(yyyy), Number(mm) - 1, Number(dd), Number(hh), Number(min), Number(ss), ms));
        if (!Number.isNaN(dt.getTime())) return dt;
    }
    const parsed = new Date(tsStr);
    return Number.isNaN(parsed.getTime()) ? new Date() : parsed;
}

module.exports = {
    sanitizeString,
    validateAppItem,
    validateWatchdogTarget,
    validatePortAliases,
    parseSuricataTimestamp
};
