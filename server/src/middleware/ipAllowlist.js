'use strict';

const net = require('node:net');

const LOOPBACK = new Set(['127.0.0.1', '::1']);

function normalizeIp(raw) {
  if (!raw || typeof raw !== 'string') return null;
  let ip = raw.trim();
  const zone = ip.indexOf('%');
  if (zone !== -1) ip = ip.slice(0, zone);
  if (ip.toLowerCase().startsWith('::ffff:')) {
    const mapped = ip.slice(7);
    if (net.isIPv4(mapped)) ip = mapped;
  }
  return net.isIP(ip) ? ip : null;
}

/**
 * Собирает matcher на встроенном net.BlockList (IPv4/IPv6, одиночные адреса и CIDR).
 * Возвращает null, если список пуст; бросает Error при некорректной записи.
 */
function buildIpMatcher(entries) {
  if (!entries || entries.length === 0) return null;

  const list = new net.BlockList();
  for (const raw of entries) {
    const item = String(raw).trim();
    if (!item) continue;

    const slash = item.indexOf('/');
    if (slash === -1) {
      const ip = normalizeIp(item);
      if (!ip) throw new Error(`некорректный IP-адрес "${item}"`);
      list.addAddress(ip, net.isIPv4(ip) ? 'ipv4' : 'ipv6');
      continue;
    }

    const ip = normalizeIp(item.slice(0, slash));
    const prefix = Number(item.slice(slash + 1));
    if (!ip) throw new Error(`некорректный адрес подсети "${item}"`);

    const type = net.isIPv4(ip) ? 'ipv4' : 'ipv6';
    const maxPrefix = type === 'ipv4' ? 32 : 128;
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > maxPrefix) {
      throw new Error(`некорректная маска подсети "${item}"`);
    }
    list.addSubnet(ip, prefix, type);
  }

  return list;
}

function ipMatches(matcher, rawIp) {
  if (!matcher) return true;
  const ip = normalizeIp(rawIp);
  if (!ip) return false;
  return matcher.check(ip, net.isIPv4(ip) ? 'ipv4' : 'ipv6');
}

function isLoopback(rawIp) {
  const ip = normalizeIp(rawIp);
  return Boolean(ip && LOOPBACK.has(ip));
}

/**
 * Когда задан TRUSTED_PROXIES, принимаем подключения только от указанного
 * reverse proxy (плюс loopback для локального healthcheck контейнера).
 */
function createProxyGuard(trustedProxies) {
  const matcher = buildIpMatcher(trustedProxies);
  if (!matcher) return (_req, _res, next) => next();

  return (req, res, next) => {
    const peer = req.socket && req.socket.remoteAddress;
    if (req.path === '/api/health' && isLoopback(peer)) return next();
    if (ipMatches(matcher, peer)) return next();
    return res.status(403).json({ error: 'proxy_not_trusted' });
  };
}

/** Ограничивает доступ по реальному IP клиента (IP_ALLOWLIST). */
function createIpAllowlist(allowlist) {
  const matcher = buildIpMatcher(allowlist);
  if (!matcher) return (_req, _res, next) => next();

  return (req, res, next) => {
    if (req.path === '/api/health' && isLoopback(req.socket && req.socket.remoteAddress)) return next();
    if (ipMatches(matcher, req.ip)) return next();
    return res.status(403).json({ error: 'ip_not_allowed' });
  };
}

module.exports = {
  normalizeIp,
  buildIpMatcher,
  ipMatches,
  isLoopback,
  createProxyGuard,
  createIpAllowlist,
};
