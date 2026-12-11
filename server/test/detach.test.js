'use strict';

const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const { afterEach, beforeEach, describe, it } = require('node:test');

const ctx = require('./helpers/context');

const config = require('../src/config');
const manager = require('../src/ssh/manager');
const { ReplayBuffer } = require('../src/ssh/replayBuffer');
const { TerminalSession } = require('../src/ssh/session');
const { CLOSE } = require('../src/ws/protocol');

class FakeWs extends EventEmitter {
  constructor() {
    super();
    this.CONNECTING = 0;
    this.OPEN = 1;
    this.CLOSING = 2;
    this.CLOSED = 3;
    this.readyState = this.OPEN;
    this.bufferedAmount = 0;
    this.sent = [];
    this.binarySent = [];
    this.closedWith = null;
  }

  send(payload, options, callback) {
    if (options && options.binary) {
      this.binarySent.push(Buffer.isBuffer(payload) ? payload : Buffer.from(payload));
    } else {
      this.sent.push(payload);
    }
    if (typeof options === 'function') options();
    else if (typeof callback === 'function') callback();
  }

  close(code, reason) {
    this.closedWith = { code, reason };
    this.readyState = this.CLOSED;
  }
}

class FakeStream extends EventEmitter {
  constructor() {
    super();
    this.stderr = new EventEmitter();
    this.paused = false;
    this.ended = false;
    this.written = [];
  }

  isPaused() {
    return this.paused;
  }

  pause() {
    this.paused = true;
  }

  resume() {
    this.paused = false;
  }

  write(data) {
    this.written.push(data);
  }

  setWindow() {}

  end() {
    this.ended = true;
  }
}

describe('ReplayBuffer', () => {
  it('копит порции по порядку и очищается после drain', () => {
    const buf = new ReplayBuffer(16);
    buf.push(Buffer.from('hello '));
    buf.push(Buffer.from('world'));

    assert.equal(buf.size, 11);
    assert.equal(buf.truncated, false);

    const out = Buffer.concat(buf.drain()).toString('utf8');
    assert.equal(out, 'hello world');
    assert.equal(buf.size, 0);
    assert.deepEqual(buf.drain(), []);
  });

  it('при переполнении сохраняет хвост длиной не больше maxBytes', () => {
    const buf = new ReplayBuffer(10);
    buf.push(Buffer.from('123456'));
    buf.push(Buffer.from('7890abcd'));

    assert.equal(buf.size, 10);
    assert.equal(buf.truncated, true);
    assert.equal(Buffer.concat(buf.drain()).toString('utf8'), '567890abcd');
  });

  it('одна порция больше лимита обрезается до хвоста', () => {
    const buf = new ReplayBuffer(4);
    buf.push(Buffer.from('abcdefgh'));

    assert.equal(buf.size, 4);
    assert.equal(buf.truncated, true);
    assert.equal(Buffer.concat(buf.drain()).toString('utf8'), 'efgh');
  });

  it('при лимите 0 ничего не копит', () => {
    const buf = new ReplayBuffer(0);
    buf.push(Buffer.from('ignored'));

    assert.equal(buf.size, 0);
    assert.deepEqual(buf.drain(), []);
  });
});

describe('удержание PTY при обрыве WebSocket', () => {
  let user;
  let savedGraceMs;

  beforeEach(async () => {
    ctx.resetDb();
    user = await ctx.createUser({ username: 'mobile', role: 'user' });
    savedGraceMs = config.limits.detachGraceMs;
    config.limits.detachGraceMs = 5_000;
  });

  afterEach(() => {
    manager.closeAll('test_cleanup');
    config.limits.detachGraceMs = savedGraceMs;
  });

  function makeLiveSession() {
    const ws = new FakeWs();
    const stream = new FakeStream();
    const session = new TerminalSession({ ws, user, ip: '10.0.0.1', userAgent: 'phone' });
    session.stream = stream;
    session.attachClientHandlers();

    // Подключаем тот же forward, что и в openShell: пока ws оторван,
    // данные должны складываться в replayBuffer.
    stream.on('data', (chunk) => {
      session.bytesOut += chunk.length;
      if (!session.ws || session.ws.readyState !== session.ws.OPEN) {
        session.replayBuffer.push(chunk);
        return;
      }
      session.ws.send(chunk, { binary: true });
    });

    manager.register(session);
    return { ws, stream, session };
  }

  it('обрыв с кодом 1006 удерживает PTY и буферизует вывод до переподключения', () => {
    const { ws, stream, session } = makeLiveSession();

    // Имитируем паузу по обратному давлению: при detach её нужно снять.
    stream.pause();
    ws.emit('close', 1006);

    assert.equal(session.closed, false);
    assert.equal(session.isDetached, true);
    assert.equal(stream.ended, false);
    assert.equal(stream.isPaused(), false, 'пауза потока должна сниматься при detach');
    assert.equal(manager.get(session.id), session);

    stream.emit('data', Buffer.from('missed line 1\n'));
    stream.emit('data', Buffer.from('missed line 2\n'));

    const ws2 = new FakeWs();
    const ok = session.attach({ ws: ws2, ip: '10.0.0.2', userAgent: 'phone-lte' });

    assert.equal(ok, true);
    assert.equal(session.isDetached, false);
    assert.equal(session.ip, '10.0.0.2');

    const ready = JSON.parse(ws2.sent[0]);
    assert.equal(ready.type, 'ready');
    assert.equal(ready.session_id, session.id);
    assert.equal(ready.reattached, true);

    const replayed = Buffer.concat(ws2.binarySent).toString('utf8');
    assert.equal(replayed, 'missed line 1\nmissed line 2\n');

    const actions = ctx.auditActions().map((a) => a.action);
    assert.ok(actions.includes('terminal.detach'));
    assert.ok(actions.includes('terminal.reattach'));
  });

  it('явное закрытие (1000 и 1005) завершает сессию сразу без удержания', () => {
    for (const code of [CLOSE.NORMAL, 1005]) {
      const { ws, stream, session } = makeLiveSession();
      ws.emit('close', code);

      assert.equal(session.closed, true, `код ${code} должен закрывать сразу`);
      assert.equal(session.isDetached, false);
      assert.equal(stream.ended, true);
      assert.equal(manager.get(session.id), null);
    }
  });

  it('переподключение поверх полуоткрытого сокета не убивает сессию', () => {
    const { ws: staleWs, stream, session } = makeLiveSession();
    const freshWs = new FakeWs();

    const ok = session.attach({ ws: freshWs, ip: '10.0.0.3', userAgent: 'phone-lte' });
    assert.equal(ok, true);
    assert.equal(staleWs.closedWith.code, CLOSE.NORMAL);
    assert.equal(staleWs.closedWith.reason, 'session_reattached');

    // События от старого сокета не должны задевать новую связь.
    staleWs.emit('close', 1000);
    assert.equal(session.closed, false);
    assert.equal(stream.ended, false);
    assert.equal(session.ws, freshWs);
  });

  it('по истечении DETACH_GRACE_MS удержанная сессия закрывается сама', async () => {
    config.limits.detachGraceMs = 40;
    const { ws, stream, session } = makeLiveSession();

    ws.emit('close', 1006);
    assert.equal(session.isDetached, true);

    await new Promise((resolve) => setTimeout(resolve, 100));

    assert.equal(session.closed, true);
    assert.equal(stream.ended, true);
    assert.equal(manager.get(session.id), null);

    const close = ctx.auditActions().find((a) => a.action === 'terminal.close');
    assert.ok(close, 'должна появиться запись terminal.close');
    assert.match(close.detail, /detach_timeout/);
  });

  it('деактивация пользователя немедленно убивает и отцепленную сессию', () => {
    const { ws, stream, session } = makeLiveSession();

    ws.emit('close', 1006);
    assert.equal(session.isDetached, true);

    const closed = manager.closeAllForUser(user.id, 'account_disabled');
    assert.equal(closed, 1);
    assert.equal(session.closed, true);
    assert.equal(stream.ended, true);
    assert.equal(manager.size, 0);
  });
});
