'use strict';

const config = require('../config');
const { getDb, closeDb } = require('../db');
const audit = require('../services/audit');
const { secretContext } = require('../services/totp');
const secretbox = require('./secretbox');

const PASSPHRASE_CONTEXT = 'ssh_config:passphrase:1';

/**
 * Перешифровывает все секреты в БД текущим ENCRYPTION_KEY / ENCRYPTION_KEY_ID.
 *
 * Идемпотентно и атомарно: записи, уже зашифрованные текущим ключом,
 * пропускаются; при ошибке расшифровки любого блоба транзакция откатывается
 * целиком, чтобы база не осталась в полуперешифрованном состоянии.
 */
function rotateEncryptionKey({ logger = console } = {}) {
  const db = getDb();
  const now = new Date().toISOString();
  const targetKeyId = config.secrets.encryptionKeyId;

  const summary = {
    keyId: targetKeyId,
    totp: { rotated: 0, skipped: 0 },
    passphrase: { rotated: 0, skipped: 0 },
  };

  const reencrypt = (blob, context) => {
    const plain = secretbox.open(blob, context);
    try {
      return secretbox.seal(plain, context);
    } finally {
      plain.fill(0);
    }
  };

  db.transaction(() => {
    const users = db.prepare('SELECT id, totp_secret_enc FROM users WHERE totp_secret_enc IS NOT NULL').all();
    const updateUser = db.prepare('UPDATE users SET totp_secret_enc = ?, updated_at = ? WHERE id = ?');

    for (const row of users) {
      if (!secretbox.needsRotation(row.totp_secret_enc)) {
        summary.totp.skipped += 1;
        continue;
      }
      const next = reencrypt(row.totp_secret_enc, secretContext(row.id));
      updateUser.run(next, now, row.id);
      summary.totp.rotated += 1;
    }

    const cfg = db.prepare('SELECT passphrase_enc FROM ssh_config WHERE id = 1').get();
    if (cfg && cfg.passphrase_enc) {
      if (!secretbox.needsRotation(cfg.passphrase_enc)) {
        summary.passphrase.skipped += 1;
      } else {
        const next = reencrypt(cfg.passphrase_enc, PASSPHRASE_CONTEXT);
        db.prepare('UPDATE ssh_config SET passphrase_enc = ?, updated_at = ? WHERE id = 1').run(next, now);
        summary.passphrase.rotated += 1;
      }
    }

    if (summary.totp.rotated > 0 || summary.passphrase.rotated > 0) {
      audit.record({
        action: 'crypto.key_rotated',
        userId: null,
        actorUsername: 'system',
        detail: {
          key_id: targetKeyId,
          totp_rotated: summary.totp.rotated,
          passphrase_rotated: summary.passphrase.rotated,
        },
      });
    }
  })();

  logger.info(
    `[rotate-key] keyId=${targetKeyId}: ` +
      `totp перешифровано ${summary.totp.rotated} (пропущено ${summary.totp.skipped}), ` +
      `passphrase перешифровано ${summary.passphrase.rotated} (пропущено ${summary.passphrase.skipped})`
  );

  return summary;
}

module.exports = { rotateEncryptionKey };

if (require.main === module) {
  try {
    rotateEncryptionKey();
    closeDb();
  } catch (err) {
    console.error(`[rotate-key] ошибка: ${err.message}`);
    process.exit(1);
  }
}
