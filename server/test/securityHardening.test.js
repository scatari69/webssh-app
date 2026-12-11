'use strict';

const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const { afterEach, beforeEach, describe, it } = require('node:test');

const ctx = require('./helpers/context');
const {
  buildIpMatcher,
  createIpAllowlist,
  createProxyGuard,
  ipMatches,
} = require('../src/middleware/ipAllowlist');
const manager = require('../src/ssh/manager');
const { TerminalSession } = require('../src/ssh/session');

class FakeWs extends EventEmitter {
  constructor() {
    super();
    this.CONNECTING = 0;
    this.OPEN = 1;
    this.readyState = this.OPEN;
    this.closedWith = null;
  }

  send() {}

  close(code, reason) {
    this.closedWith = { code, reason };
    this.readyState = 3;
  }
}

function runMiddleware(mw, req) {
  let calledNext = false;
  let statusCode = null;
  let body = null;
  const res = {
    status(code) {
      statusCode = code;
      return this;
    },
    json(payload) {
      body = payload;
      return this;
    },
  };
  mw(req, res, () => {
    calledNext = true;
  });
  return { calledNext, statusCode, body };
}

describe('IP_ALLOWLIST и TRUSTED_PROXIES', () => {
  it('сопоставляет IPv4, IPv4-mapped IPv6 и CIDR и отклоняет мусор', () => {
    const matcher = buildIpMatcher(['203.0.113.0/24', '198.51.100.7', '2001:db8::/32']);

    assert.equal(ipMatches(matcher, '203.0.113.42'), true);
    assert.equal(ipMatches(matcher, '::ffff:203.0.113.42'), true);
    assert.equal(ipMatches(matcher, '198.51.100.7'), true);
    assert.equal(ipMatches(matcher, '2001:db8::1'), true);
    assert.equal(ipMatches(matcher, '198.51.100.8'), false);
    assert.equal(ipMatches(matcher, 'not-an-ip'), false);

    assert.throws(() => buildIpMatcher(['999.0.0.1/24']));
    assert.throws(() => buildIpMatcher(['10.0.0.0/33']));
  });

  it('createProxyGuard пропускает только доверенный прокси и локальный /api/health', () => {
    const guard = createProxyGuard(['10.8.0.1']);

    assert.equal(
      runMiddleware(guard, { path: '/api/login', socket: { remoteAddress: '::ffff:10.8.0.1' } }).calledNext,
      true
    );
    assert.equal(
      runMiddleware(guard, { path: '/api/health', socket: { remoteAddress: '127.0.0.1' } }).calledNext,
      true
    );

    const denied = runMiddleware(guard, { path: '/api/login', socket: { remoteAddress: '192.0.2.5' } });
    assert.equal(denied.calledNext, false);
    assert.equal(denied.statusCode, 403);
    assert.equal(denied.body.error, 'proxy_not_trusted');
  });

  it('createIpAllowlist блокирует чужой IP, но оставляет локальный /api/health', () => {
    const mw = createIpAllowlist(['203.0.113.0/24']);

    assert.equal(
      runMiddleware(mw, { path: '/api/me', ip: '203.0.113.10', socket: { remoteAddress: '10.8.0.1' } }).calledNext,
      true
    );
    assert.equal(
      runMiddleware(mw, { path: '/api/health', ip: '127.0.0.1', socket: { remoteAddress: '127.0.0.1' } }).calledNext,
      true
    );

    const denied = runMiddleware(mw, { path: '/api/me', ip: '198.51.100.9', socket: { remoteAddress: '10.8.0.1' } });
    assert.equal(denied.calledNext, false);
    assert.equal(denied.statusCode, 403);
    assert.equal(denied.body.error, 'ip_not_allowed');
  });
});

describe('закрытие терминалов при PATCH-деактивации и logout', () => {
  let adminAgent;
  let member;

  beforeEach(async () => {
    ctx.resetDb();
    await ctx.createUser({ username: 'admin', role: 'admin' });
    member = await ctx.createUser({ username: 'member', role: 'user' });
    ({ agent: adminAgent } = await ctx.loginAs('admin'));
  });

  afterEach(() => {
    manager.closeAll('test_cleanup');
  });

  it('PATCH /api/admin/users/:id с is_active=false рвёт открытые терминалы', async () => {
    const ws = new FakeWs();
    const session = new TerminalSession({ ws, user: member, ip: '10.0.0.5', userAgent: 'test' });
    manager.register(session);

    const res = await adminAgent.patch(`/api/admin/users/${member.id}`).send({ is_active: false });
    assert.equal(res.status, 200);
    assert.equal(res.body.terminals_closed, 1);
    assert.equal(session.closed, true);
    assert.equal(manager.size, 0);
  });

  it('POST /api/logout закрывает активные терминалы пользователя', async () => {
    const { agent: memberAgent } = await ctx.loginAs('member');
    const ws = new FakeWs();
    const session = new TerminalSession({ ws, user: member, ip: '10.0.0.5', userAgent: 'test' });
    manager.register(session);

    const res = await memberAgent.post('/api/logout').send({});
    assert.equal(res.status, 200);
    assert.equal(session.closed, true);
    assert.equal(manager.size, 0);
  });
});
