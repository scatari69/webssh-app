'use strict';

const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const { afterEach, beforeEach, describe, it } = require('node:test');

const ctx = require('./helpers/context');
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

describe('админ API: живые сессии', () => {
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

  it('закрыт для гостя и обычного пользователя', async () => {
    assert.equal((await ctx.request(ctx.app).get('/api/admin/sessions')).status, 401);

    const { agent } = await ctx.loginAs('member');
    assert.equal((await agent.get('/api/admin/sessions')).status, 403);
  });

  it('показывает живые сессии и позволяет закрыть чужую', async () => {
    const ws = new FakeWs();
    const session = new TerminalSession({ ws, user: member, ip: '10.0.0.9', userAgent: 'test' });
    manager.register(session);

    const listed = await adminAgent.get('/api/admin/sessions');
    assert.equal(listed.status, 200);
    assert.equal(listed.body.sessions.length, 1);
    assert.equal(listed.body.sessions[0].id, session.id);
    assert.equal(listed.body.sessions[0].username, 'member');

    const terminated = await adminAgent.delete(`/api/admin/sessions/${session.id}`);
    assert.equal(terminated.status, 200);
    assert.equal(terminated.body.terminated, true);
    assert.equal(session.closed, true);
    assert.equal(ws.closedWith.code, 4403);
    assert.equal(manager.size, 0);

    const entry = ctx.auditActions().find((a) => a.action === 'terminal.terminated_by_admin');
    assert.ok(entry, 'принудительное закрытие должно попасть в журнал');

    const missing = await adminAgent.delete(`/api/admin/sessions/${session.id}`);
    assert.equal(missing.status, 404);
  });
});
