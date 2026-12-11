'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { afterEach, beforeEach, describe, it } = require('node:test');

const ctx = require('./helpers/context');
const keys = require('./helpers/keys');

const config = require('../src/config');
const { rotateEncryptionKey } = require('../src/crypto/rotateKey');
const secretbox = require('../src/crypto/secretbox');
const totpService = require('../src/services/totp');
const configStore = require('../src/ssh/configStore');

const silent = { info() {}, warn() {}, error() {} };

describe('ротация ENCRYPTION_KEY', () => {
  let savedSecrets;

  beforeEach(() => {
    ctx.resetDb();
    savedSecrets = { ...config.secrets };
  });

  afterEach(() => {
    Object.assign(config.secrets, savedSecrets);
  });

  it('перешифровывает TOTP и passphrase на новый ключ, идемпотентна и переживает удаление старого ключа', async () => {
    const admin = await ctx.createUser({ username: 'admin', role: 'admin' });
    const { secret: totpSecret } = totpService.startEnrollment(admin);

    const { agent } = await ctx.loginAs('admin');
    const saved = await agent.put('/api/admin/ssh-config').send({
      host: '10.0.0.5',
      port: 22,
      ssh_username: 'deploy',
      private_key: keys.generateEd25519OpenSsh(),
      passphrase: 'rotate-me-passphrase',
    });
    assert.equal(saved.status, 200);

    const oldKey = config.secrets.encryptionKey;
    const oldKeyId = config.secrets.encryptionKeyId;
    const newKey = crypto.randomBytes(32);
    const newKeyId = oldKeyId + 1;

    // Переключаемся на новый ключ, оставляя старый в ENCRYPTION_KEY_PREVIOUS.
    config.secrets.encryptionKey = newKey;
    config.secrets.encryptionKeyId = newKeyId;
    config.secrets.previousEncryptionKey = oldKey;
    config.secrets.previousEncryptionKeyId = oldKeyId;

    const first = rotateEncryptionKey({ logger: silent });
    assert.deepEqual(first, {
      keyId: newKeyId,
      totp: { rotated: 1, skipped: 0 },
      passphrase: { rotated: 1, skipped: 0 },
    });

    // Повторный запуск ничего не трогает.
    const second = rotateEncryptionKey({ logger: silent });
    assert.deepEqual(second, {
      keyId: newKeyId,
      totp: { rotated: 0, skipped: 1 },
      passphrase: { rotated: 0, skipped: 1 },
    });

    // Убираем старый ключ — оба секрета обязаны расшифровываться новым.
    config.secrets.previousEncryptionKey = null;
    config.secrets.previousEncryptionKeyId = null;

    const userRow = ctx.getDb().prepare('SELECT id, totp_secret_enc FROM users WHERE id = ?').get(admin.id);
    assert.equal(userRow.totp_secret_enc[1], newKeyId);
    assert.equal(secretbox.openString(userRow.totp_secret_enc, totpService.secretContext(admin.id)), totpSecret);

    const conn = configStore.loadConnectionSecrets();
    assert.equal(conn.passphrase, 'rotate-me-passphrase');

    const auditEntry = ctx.auditActions().find((a) => a.action === 'crypto.key_rotated');
    assert.ok(auditEntry, 'факт ротации должен остаться в журнале');
  });
});
