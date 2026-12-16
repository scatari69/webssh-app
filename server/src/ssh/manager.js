'use strict';

const config = require('../config');
const { destroyById: destroyWebSession } = require('../auth/session');
const audit = require('../services/audit');
const { CLOSE } = require('../ws/protocol');

/**
 * Реестр живых терминальных сессий.
 *
 * Хранится в памяти процесса намеренно: сессия неразрывно связана с
 * открытым сокетом и переживать перезапуск не может, а строка в БД после
 * падения осталась бы висеть и требовать чистки. История же и так есть в
 * audit_log.
 */

const sessions = new Map();

const IDLE_SWEEP_INTERVAL_MS = 30_000;

function countForUser(userId) {
  let count = 0;
  for (const session of sessions.values()) {
    if (session.user.id === userId) count += 1;
  }
  return count;
}

/**
 * Лимиты защищают общий хост: каждая сессия — это процесс на нём, и без
 * потолка одна вкладка в цикле способна исчерпать его ресурсы.
 *
 * @returns {{ok: true}|{ok: false, error: string, code: number}}
 */
function canOpen(userId) {
  if (sessions.size >= config.limits.maxSessionsTotal) {
    return { ok: false, error: 'session_limit_total', code: CLOSE.SESSION_LIMIT };
  }
  if (countForUser(userId) >= config.limits.maxSessionsPerUser) {
    return { ok: false, error: 'session_limit_user', code: CLOSE.SESSION_LIMIT };
  }
  return { ok: true };
}

function register(session) {
  sessions.set(session.id, session);
  session.onClosed = () => sessions.delete(session.id);
}

function get(sessionId) {
  return sessions.get(sessionId) || null;
}

function list() {
  return [...sessions.values()].map((session) => ({
    id: session.id,
    user_id: session.user.id,
    username: session.user.username,
    opened_at: new Date(session.startedAt).toISOString(),
    last_activity_at: new Date(session.lastActivityAt).toISOString(),
    bytes_in: session.bytesIn,
    bytes_out: session.bytesOut,
    ip: session.ip,
    detached: Boolean(session.isDetached),
    detached_at: session.detachedAt ? new Date(session.detachedAt).toISOString() : null,
  }));
}

function closeById(sessionId, reason = 'terminated_by_admin') {
  const session = sessions.get(sessionId);
  if (!session) return null;
  const summary = { id: session.id, user_id: session.user.id, username: session.user.username };
  session.terminate(CLOSE.FORBIDDEN, reason, 'Сессия завершена администратором.');
  return summary;
}

/**
 * Обрыв всех сессий пользователя. Нужен, чтобы деактивация учётной записи
 * и сброс пароля действовали на уже открытый шелл: иначе отключённый
 * пользователь продолжал бы работать на хосте до тех пор, пока сам не
 * закроет вкладку.
 */
function closeAllForUser(userId, reason = 'session_revoked') {
  let closed = 0;
  for (const session of [...sessions.values()]) {
    if (session.user.id !== userId) continue;
    session.terminate(CLOSE.FORBIDDEN, reason, 'Сессия завершена администратором.');
    closed += 1;
  }
  return closed;
}

function closeAll(reason = 'server_shutdown') {
  for (const session of [...sessions.values()]) {
    session.terminate(CLOSE.SERVER_SHUTDOWN, reason, 'Сервер останавливается.');
  }
}

function hasOtherActiveSession(webSessionId, excludeId, now) {
  for (const session of sessions.values()) {
    if (session.id !== excludeId && session.webSessionId === webSessionId && !session.isIdle(now)) {
      return true;
    }
  }
  return false;
}

function sweepIdle(now = Date.now()) {
  let closed = 0;
  for (const session of [...sessions.values()]) {
    if (!session.isIdle(now)) continue;
    const { id, webSessionId, user, ip, userAgent } = session;
    session.terminate(CLOSE.IDLE_TIMEOUT, 'idle_timeout', 'Сессия закрыта из-за простоя.');
    // Разлогиниваем веб-сессию, если в этом же браузере нет другой активной
    // вкладки терминала.
    if (webSessionId && !hasOtherActiveSession(webSessionId, id, now)) {
      if (destroyWebSession(webSessionId) > 0) {
        try {
          audit.record({
            action: 'auth.logout',
            userId: user.id,
            actorUsername: user.username,
            ip,
            userAgent,
            detail: { reason: 'idle_timeout' },
          });
        } catch {
          // Сбой записи в журнал не должен мешать очистке сессий.
        }
      }
    }
    closed += 1;
  }
  return closed;
}

let sweeper = null;

function startIdleSweeper() {
  if (sweeper) return sweeper;
  sweeper = setInterval(sweepIdle, IDLE_SWEEP_INTERVAL_MS);
  // Таймер не должен удерживать процесс от завершения.
  sweeper.unref();
  return sweeper;
}

function stopIdleSweeper() {
  if (!sweeper) return;
  clearInterval(sweeper);
  sweeper = null;
}

module.exports = {
  canOpen,
  register,
  get,
  list,
  countForUser,
  closeById,
  closeAllForUser,
  closeAll,
  sweepIdle,
  startIdleSweeper,
  stopIdleSweeper,
  get size() {
    return sessions.size;
  },
};
