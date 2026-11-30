'use strict';

const crypto = require('crypto');

const COOKIE_SECURE_ENV = process.env.COOKIE_SECURE;

function parseCookies(req) {
    const header = req && req.headers && req.headers.cookie;
    const result = {};
    if (!header || typeof header !== 'string') return result;
    const parts = header.split(';');
    for (const part of parts) {
        const idx = part.indexOf('=');
        if (idx <= 0) continue;
        const key = part.slice(0, idx).trim();
        const val = part.slice(idx + 1).trim();
        if (!key) continue;
        try {
            result[key] = decodeURIComponent(val);
        } catch (_) {
            result[key] = val;
        }
    }
    return result;
}

function isSecureRequest(req) {
    if (COOKIE_SECURE_ENV === 'false') return false;
    if (COOKIE_SECURE_ENV === 'true') return true;
    if (!req) return false;
    const xfProto = String((req.headers && req.headers['x-forwarded-proto']) || '').split(',')[0].trim().toLowerCase();
    return Boolean(req.secure || xfProto === 'https');
}

function setSessionCookie(req, res, name, value, { maxAgeSeconds = 86400 * 7 } = {}) {
    const attrs = [
        `${name}=${encodeURIComponent(value)}`,
        'Path=/',
        'HttpOnly',
        'SameSite=Strict',
        `Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}`
    ];
    if (isSecureRequest(req)) {
        attrs.push('Secure');
    }
    res.setHeader('Set-Cookie', attrs.join('; '));
}

function clearSessionCookie(req, res, name) {
    const attrs = [
        `${name}=`,
        'Path=/',
        'HttpOnly',
        'SameSite=Strict',
        'Max-Age=0'
    ];
    if (isSecureRequest(req)) {
        attrs.push('Secure');
    }
    res.setHeader('Set-Cookie', attrs.join('; '));
}

function createSecurityHeadersMiddleware({ extraScriptSrc = [] } = {}) {
    const scriptSources = ["'self'", ...extraScriptSrc].join(' ');
    const csp = [
        "default-src 'self'",
        `script-src ${scriptSources}`,
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
        "font-src 'self' https://fonts.gstatic.com data:",
        "img-src 'self' data: https:",
        "connect-src 'self' ws: wss:",
        "frame-ancestors 'none'",
        "base-uri 'self'",
        "form-action 'self'"
    ].join('; ');

    return function securityHeaders(req, res, next) {
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('X-Frame-Options', 'DENY');
        res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
        res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
        res.setHeader('Content-Security-Policy', csp);
        if (isSecureRequest(req)) {
            res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
        }
        next();
    };
}

function createCorsOptions(allowedOriginsRaw = '') {
    const configured = String(allowedOriginsRaw || '')
        .split(',')
        .map(s => s.trim())
        .filter(Boolean);

    return {
        credentials: true,
        origin(origin, callback) {
            if (!origin) return callback(null, true);
            if (configured.length > 0) {
                return callback(null, configured.includes(origin));
            }
            // Solo permitir orígenes locales por defecto cuando CORS_ALLOWED_ORIGINS no está definido
            if (/^https?:\/\/(localhost|127\.0\.0\.1|192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3})(:\d+)?$/.test(origin)) {
                return callback(null, true);
            }
            return callback(null, false);
        }
    };
}

function isOriginAllowed(origin, reqHost, allowedOriginsRaw = '') {
    if (!origin) return true;
    const configured = String(allowedOriginsRaw || '')
        .split(',')
        .map(s => s.trim())
        .filter(Boolean);
    if (configured.length > 0) {
        return configured.includes(origin);
    }
    try {
        const parsedOrigin = new URL(origin);
        if (reqHost && parsedOrigin.host === reqHost) return true;
    } catch (_) {
        return false;
    }
    return false;
}

function createAntiScanMiddleware() {
    const blockedPatterns = [
        /\.env$/i,
        /\.git(\/|$)/i,
        /wp-login\.php/i,
        /wp-admin/i,
        /phpinfo/i,
        /\/etc\/passwd/i,
        /\.\.\//
    ];
    return function antiScan(req, res, next) {
        const urlPath = String(req.url || '');
        if (blockedPatterns.some(rx => rx.test(urlPath))) {
            return res.status(404).json({ error: 'Not Found' });
        }
        next();
    };
}

function createLoginRateLimiter({ windowMs = 15 * 60 * 1000, maxAttempts = 10, maxEntries = 2000 } = {}) {
    const attempts = new Map();

    const cleanup = () => {
        const now = Date.now();
        for (const [key, entry] of attempts.entries()) {
            if (now > entry.resetAt) attempts.delete(key);
        }
        while (attempts.size > maxEntries) {
            const oldestKey = attempts.keys().next().value;
            attempts.delete(oldestKey);
        }
    };

    const timer = setInterval(cleanup, Math.min(windowMs, 5 * 60 * 1000));
    if (typeof timer.unref === 'function') timer.unref();

    return {
        check(ip) {
            const now = Date.now();
            const entry = attempts.get(ip);
            if (!entry) return { blocked: false, remaining: maxAttempts };
            if (now > entry.resetAt) {
                attempts.delete(ip);
                return { blocked: false, remaining: maxAttempts };
            }
            return {
                blocked: entry.count >= maxAttempts,
                remaining: Math.max(0, maxAttempts - entry.count),
                retryAfterSeconds: Math.ceil((entry.resetAt - now) / 1000)
            };
        },
        recordFailure(ip) {
            const now = Date.now();
            const entry = attempts.get(ip);
            if (!entry || now > entry.resetAt) {
                if (attempts.size >= maxEntries) cleanup();
                attempts.set(ip, { count: 1, resetAt: now + windowMs });
                return;
            }
            entry.count += 1;
        },
        reset(ip) {
            attempts.delete(ip);
        },
        size() {
            return attempts.size;
        },
        stop() {
            clearInterval(timer);
        }
    };
}

function createTicketStore({ ttlMs = 30 * 1000, maxTickets = 500 } = {}) {
    const store = new Map();

    const purge = () => {
        const now = Date.now();
        for (const [k, v] of store.entries()) {
            if (now > v.exp) store.delete(k);
        }
        while (store.size > maxTickets) {
            const oldest = store.keys().next().value;
            store.delete(oldest);
        }
    };

    const timer = setInterval(purge, 60 * 1000);
    if (typeof timer.unref === 'function') timer.unref();

    return {
        issue(payload = {}) {
            purge();
            const ticket = crypto.randomBytes(24).toString('hex');
            store.set(ticket, { payload, exp: Date.now() + ttlMs });
            return ticket;
        },
        consume(ticket) {
            if (!ticket || typeof ticket !== 'string') return null;
            const entry = store.get(ticket);
            if (!entry) return null;
            store.delete(ticket);
            if (Date.now() > entry.exp) return null;
            return entry.payload;
        },
        stop() {
            clearInterval(timer);
        }
    };
}

function sendSafeError(res, status, publicMessage, err, context = '') {
    if (err) {
        const prefix = context ? `[${context}] ` : '';
        console.error(`${prefix}${publicMessage}:`, err.message || err);
    }
    if (!res.headersSent) {
        res.status(status).json({ error: publicMessage });
    }
}

module.exports = {
    parseCookies,
    isSecureRequest,
    setSessionCookie,
    clearSessionCookie,
    createSecurityHeadersMiddleware,
    createCorsOptions,
    isOriginAllowed,
    createAntiScanMiddleware,
    createLoginRateLimiter,
    createTicketStore,
    sendSafeError
};
