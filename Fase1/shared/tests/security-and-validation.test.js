'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const {
  isSafeHttpUrl,
  classifyIp,
  validateRemoteUrl
} = require('../ssrf-guard');
const {
  validateAppItem,
  validatePortAliases,
  parseSuricataTimestamp
} = require('../validation');
const {
  parseCookies,
  isOriginAllowed,
  createLoginRateLimiter,
  createTicketStore
} = require('../security');

test('isSafeHttpUrl solo permite http y https', () => {
  assert.equal(isSafeHttpUrl('https://192.168.1.50:8443/'), true);
  assert.equal(isSafeHttpUrl('http://192.168.1.100:8082'), true);
  assert.equal(isSafeHttpUrl('javascript:alert(1)'), false);
  assert.equal(isSafeHttpUrl('data:text/html,<script>alert(1)</script>'), false);
  assert.equal(isSafeHttpUrl('file:///etc/passwd'), false);
});

test('classifyIp detecta loopback, link-local y IPv4-mapped IPv6', () => {
  assert.equal(classifyIp('127.0.0.1'), 'loopback');
  assert.equal(classifyIp('::1'), 'loopback');
  assert.equal(classifyIp('::ffff:127.0.0.1'), 'loopback');
  assert.equal(classifyIp('::ffff:7f00:1'), 'loopback');
  assert.equal(classifyIp('169.254.169.254'), 'link-local');
  assert.equal(classifyIp('192.168.1.100'), 'private');
  assert.equal(classifyIp('8.8.8.8'), 'public');
});

test('validateRemoteUrl bloquea evasiones SSRF (IPv6 mapeado, DNS loopback, privada sin allowlist)', async () => {
  const resMapped = await validateRemoteUrl('http://[::ffff:127.0.0.1]:8080');
  assert.equal(resMapped.valid, false);

  const resDnsRebind = await validateRemoteUrl('http://evil.example.com', {
    lookupFn: async () => [{ address: '127.0.0.1', family: 4 }]
  });
  assert.equal(resDnsRebind.valid, false);

  const resPrivateDenied = await validateRemoteUrl('http://192.168.1.100:8082', { allowedHosts: [] });
  assert.equal(resPrivateDenied.valid, false);

  const resPrivateAllowed = await validateRemoteUrl('http://192.168.1.100:8082', { allowedHosts: ['192.168.1.100'] });
  assert.equal(resPrivateAllowed.valid, true);
});

test('validateAppItem bloquea customUrl con javascript: y acepta https:', () => {
  const bad = validateAppItem({ id: 'xss', name: 'Evil', customUrl: 'javascript:alert(1)' });
  assert.ok(bad && bad.error);

  const good = validateAppItem({ id: 'ok', name: 'Portal', customUrl: 'https://192.168.1.50' });
  assert.ok(good && good.value && good.value.customUrl === 'https://192.168.1.50');
});

test('validatePortAliases valida rangos de puerto', () => {
  const bad = validatePortAliases({ '99999': 'Invalid' });
  assert.ok(bad.error);

  const good = validatePortAliases({ '22': 'SSH', '443': 'HTTPS' });
  assert.deepEqual(good.value, { '22': 'SSH', '443': 'HTTPS' });
});

test('parseSuricataTimestamp convierte MM/DD/YYYY-HH:MM:SS.uuuuuu en Date válido', () => {
  const dt = parseSuricataTimestamp('11/30/2026-14:22:10.123456');
  assert.equal(Number.isNaN(dt.getTime()), false);
  assert.equal(dt.getUTCFullYear(), 2026);
  assert.equal(dt.getUTCMonth(), 10); // Noviembre = 10
  assert.equal(dt.getUTCDate(), 30);

  const fallback = parseSuricataTimestamp('not-a-date');
  assert.equal(Number.isNaN(fallback.getTime()), false);
});

test('parseCookies, ticketStore y loginLimiter funcionan correctamente', () => {
  const cookies = parseCookies({ headers: { cookie: 'jrdb_session=abc.123; other=val' } });
  assert.equal(cookies.jrdb_session, 'abc.123');

  const tickets = createTicketStore({ ttlMs: 5000 });
  const t = tickets.issue({ username: 'admin', role: 'admin' });
  assert.deepEqual(tickets.consume(t), { username: 'admin', role: 'admin' });
  assert.equal(tickets.consume(t), null); // Un solo uso
  tickets.stop();

  const limiter = createLoginRateLimiter({ windowMs: 10000, maxAttempts: 2 });
  assert.equal(limiter.check('10.0.0.1').blocked, false);
  limiter.recordFailure('10.0.0.1');
  limiter.recordFailure('10.0.0.1');
  assert.equal(limiter.check('10.0.0.1').blocked, true);
  limiter.reset('10.0.0.1');
  assert.equal(limiter.check('10.0.0.1').blocked, false);
  limiter.stop();

  assert.equal(isOriginAllowed('https://192.168.1.50', '192.168.1.50', ''), true);
  assert.equal(isOriginAllowed('https://evil.com', '192.168.1.50', 'https://192.168.1.50'), false);
});
