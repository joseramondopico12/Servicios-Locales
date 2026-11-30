'use strict';

const dns = require('dns').promises;
const net = require('net');

function isSafeHttpUrl(urlStr) {
    if (typeof urlStr !== 'string' || urlStr.length === 0 || urlStr.length > 512) return false;
    try {
        const u = new URL(urlStr.trim());
        return u.protocol === 'http:' || u.protocol === 'https:';
    } catch (_) {
        return false;
    }
}

function ipv4ToInt(ip) {
    const parts = ip.split('.').map(Number);
    if (parts.length !== 4 || parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

function extractMappedIpv4(ip) {
    const lower = ip.toLowerCase();
    // Dotted IPv4-mapped IPv6: ::ffff:127.0.0.1
    const dotted = lower.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
    if (dotted) return dotted[1];
    // Hex IPv4-mapped IPv6 normalized by WHATWG URL: ::ffff:7f00:1 or ::ffff:7f00:0001
    const hex = lower.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (hex) {
        const hi = parseInt(hex[1], 16);
        const lo = parseInt(hex[2], 16);
        return `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
    }
    return null;
}

function classifyIp(rawIp) {
    const ip = String(rawIp || '').replace(/^\[|\]$/g, '').trim().toLowerCase();
    const mapped = extractMappedIpv4(ip);
    if (mapped) {
        return classifyIp(mapped);
    }

    if (net.isIPv4(ip)) {
        const num = ipv4ToInt(ip);
        if (num === null) return 'invalid';
        const b0 = (num >>> 24) & 255;
        const b1 = (num >>> 16) & 255;
        if (b0 === 0) return 'unspecified';
        if (b0 === 127) return 'loopback';
        if (b0 === 169 && b1 === 254) return 'link-local';
        if (b0 === 100 && b1 >= 64 && b1 <= 127) return 'cgnat';
        if (b0 >= 224) return 'reserved';
        if (b0 === 10) return 'private';
        if (b0 === 172 && b1 >= 16 && b1 <= 31) return 'private';
        if (b0 === 192 && b1 === 168) return 'private';
        return 'public';
    }

    if (net.isIPv6(ip)) {
        if (ip === '::' || ip === '0:0:0:0:0:0:0:0') return 'unspecified';
        if (ip === '::1' || ip === '0:0:0:0:0:0:0:1') return 'loopback';
        if (ip.startsWith('fe8') || ip.startsWith('fe9') || ip.startsWith('fea') || ip.startsWith('feb')) return 'link-local';
        if (ip.startsWith('fc') || ip.startsWith('fd')) return 'private';
        if (ip.startsWith('ff')) return 'reserved';
        return 'public';
    }

    return 'invalid';
}

function isAlwaysBlockedClass(cls) {
    return cls === 'invalid' || cls === 'loopback' || cls === 'unspecified' || cls === 'link-local' || cls === 'cgnat' || cls === 'reserved';
}

function parseAllowedHosts(rawAllowlist = '') {
    return String(rawAllowlist || '')
        .split(',')
        .map(s => s.trim().toLowerCase())
        .filter(Boolean);
}

async function validateRemoteUrl(urlStr, { allowedHosts = [], lookupFn = null } = {}) {
    if (!isSafeHttpUrl(urlStr)) {
        return { valid: false, reason: 'URL inválida: solo se permiten esquemas http:// o https://' };
    }

    const parsed = new URL(urlStr.trim());
    const hostname = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();

    if (!hostname || hostname === 'localhost' || hostname.endsWith('.localhost') || hostname.endsWith('.internal')) {
        return { valid: false, reason: 'Destino bloqueado por política SSRF (hostname local/interno)' };
    }

    const normalizedAllowlist = Array.isArray(allowedHosts)
        ? allowedHosts.map(h => String(h).trim().toLowerCase()).filter(Boolean)
        : parseAllowedHosts(allowedHosts);

    const isInAllowlist = normalizedAllowlist.length > 0 && normalizedAllowlist.includes(hostname);
    if (normalizedAllowlist.length > 0 && !isInAllowlist) {
        return { valid: false, reason: 'Destino no autorizado en REMOTE_ALLOWED_HOSTS' };
    }

    const resolver = lookupFn || ((host) => dns.lookup(host, { all: true, verbatim: true }));

    let ips = [];
    if (net.isIP(hostname) || extractMappedIpv4(hostname)) {
        ips = [hostname];
    } else {
        try {
            const records = await resolver(hostname);
            ips = (records || []).map(r => (typeof r === 'string' ? r : r.address)).filter(Boolean);
        } catch (_) {
            return { valid: false, reason: 'No se pudo resolver DNS del host remoto' };
        }
    }

    if (ips.length === 0) {
        return { valid: false, reason: 'Resolución DNS vacía para el host remoto' };
    }

    for (const ip of ips) {
        const cls = classifyIp(ip);
        if (isAlwaysBlockedClass(cls)) {
            return { valid: false, reason: `IP bloqueada por política SSRF (${cls})` };
        }
        // En red local (RFC1918), solo permitir si está explícitamente en allowlist
        if (cls === 'private' && !isInAllowlist) {
            return { valid: false, reason: 'IP privada bloqueada: añada el host a REMOTE_ALLOWED_HOSTS para autorizarlo' };
        }
    }

    return {
        valid: true,
        url: parsed.origin + parsed.pathname.replace(/\/+$/, ''),
        hostname,
        resolvedIps: ips
    };
}

module.exports = {
    isSafeHttpUrl,
    extractMappedIpv4,
    classifyIp,
    parseAllowedHosts,
    validateRemoteUrl
};
