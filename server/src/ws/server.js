'use strict';

const http = require('node:http');

const { WebSocketServer } = require('ws');

const config = require('../config');
const { resolveSessionUser } = require('../auth/rbac');
const { buildIpMatcher, ipMatches } = require('../middleware/ipAllowlist');
const audit = require('../services/audit');
const manager = require('../ssh/manager');
const { TerminalSession } = require('../ssh/session');
const { CLOSE, failAndClose } = require('./protocol');

const PATH = '/ws/terminal';

/**
 * Адрес клиента с тем же правилом доверия, что и у express: доверяем ровно
 * config.trustProxyHops ближайшим прокси. Заголовок приходит от клиента, и
 * доверять всей цепочке значило бы разрешить подделать адрес в журнале.
 */
function clientIp(req) {
  const peer = req.socket.remoteAddress || null;
  const proxyMatcher = buildIpMatcher(config.trustedProxies);
  const trustHeader = proxyMatcher ? ipMatches(proxyMatcher, peer) : config.trustProxyHops > 0;

  const header = trustHeader ? req.headers['x-forwarded-for'] : null;
  if (header) {
    const chain = String(header)
      .split(',')
      .map((part) => part.trim())
      .filter(Boolean);
    const candidate = chain[chain.length - config.trustProxyHops];
    if (candidate) return candidate;
  }
  return peer;
}

/**
 * Защита от cross-site WebSocket hijacking. На рукопожатие WebSocket не
 * распространяется ни SameSite, ни политика общего происхождения, поэтому
 * сверяем Origin вручную.
 *
 * Заголовок проверяется, когда он есть: браузер присылает его всегда, а
 * значит и страница злоумышленника пришлёт — со своим адресом. Клиенты вне
 * браузера (скрипты, тесты) Origin не шлют, и для них угрозы подмены
 * контекста не существует.
 */
function isOriginAllowed(req) {
  const origin = req.headers.origin;
  if (!origin) return true;
  return origin.replace(/\/+$/, '') === config.publicOrigin;
}

/**
 * Аутентификация на этапе upgrade. Прогоняем тот же middleware
 * express-session, что и на обычных запросах, — cookie одна и та же.
 * Требуется настоящий ServerResponse: express-session оборачивает
 * writeHead/end, и объект-заглушка привела бы к падению на некоторых путях.
 */
function loadSession(sessionMiddleware, req) {
  return new Promise((resolve) => {
    const res = new http.ServerResponse(req);
    sessionMiddleware(req, res, () => resolve());
  });
}

function createWebSocketServer({ server, sessionMiddleware }) {
  /*
   * maxPayload — единственная защита памяти, которая срабатывает ДО того,
   * как данные будут приняты: ws отбрасывает кадр, не дочитывая его. Всё,
   * что проверяется в обработчике сообщения, проверяется уже над принятым
   * в память буфером.
   */
  const wss = new WebSocketServer({
    noServer: true,
    maxPayload: config.limits.wsMaxMessageBytes,
  });

  server.on('upgrade', async (req, socket, head) => {
    let pathname;
    try {
      pathname = new URL(req.url, 'http://localhost').pathname;
    } catch {
      socket.destroy();
      return;
    }

    if (pathname !== PATH) {
      socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }

    const proxyMatcher = buildIpMatcher(config.trustedProxies);
    if (proxyMatcher && !ipMatches(proxyMatcher, req.socket.remoteAddress)) {
      socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }

    const allowlistMatcher = buildIpMatcher(config.access.ipAllowlist);
    if (allowlistMatcher && !ipMatches(allowlistMatcher, clientIp(req))) {
      audit.record({
        action: 'terminal.rejected',
        outcome: 'failure',
        userId: null,
        actorUsername: null,
        ip: clientIp(req),
        userAgent: req.headers['user-agent'] || null,
        detail: { reason: 'ip_not_allowed' },
      });
      wss.handleUpgrade(req, socket, head, (ws) => {
        failAndClose(ws, CLOSE.FORBIDDEN, 'ip_not_allowed', 'Доступ с вашего IP-адреса запрещён.');
      });
      return;
    }

    /*
     * Дальше отказы доводятся до клиента КОДОМ ЗАКРЫТИЯ, а не статусом HTTP,
     * и ради этого рукопожатие завершается даже там, где известно, что
     * работать не будем.
     *
     * Причина простая: браузерный WebSocket не показывает статус неудачного
     * рукопожатия — страница видит только обрыв с кодом 1006 и не может
     * отличить «сессия истекла» от «сеть моргнула». В результате отказ,
     * требующий действий человека, выглядел как временная неполадка, и
     * клиент переподключался по кругу бесконечно.
     *
     * Данных при этом не передаётся: соединение закрывается сразу, до
     * какого-либо обмена, поэтому завершённое рукопожатие с чужим Origin
     * ничего не даёт тому, кто его затеял.
     */
    if (!isOriginAllowed(req)) {
      // Единственный след такого отказа — здесь. Без него самая частая
      // причина «терминал не подключается» (PUBLIC_ORIGIN не совпадает с
      // адресом в браузере) не оставляла в системе ничего вообще.
      audit.record({
        action: 'terminal.rejected',
        outcome: 'failure',
        userId: null,
        actorUsername: null,
        ip: clientIp(req),
        userAgent: req.headers['user-agent'] || null,
        detail: {
          reason: 'origin_not_allowed',
          origin: String(req.headers.origin || '').slice(0, 200),
          expected: config.publicOrigin,
        },
      });

      wss.handleUpgrade(req, socket, head, (ws) => {
        failAndClose(ws, CLOSE.ORIGIN_NOT_ALLOWED, 'origin_not_allowed', 'Origin не совпадает с настроенным.');
      });
      return;
    }

    try {
      await loadSession(sessionMiddleware, req);
    } catch {
      socket.write('HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }

    // Та же проверка, что и у REST: сессия действительна, учётная запись
    // активна, пароль не менялся после входа. Незавершённый вход (ожидание
    // второго фактора) сюда не проходит — там нет session.user.
    const { user, error } = resolveSessionUser(req);

    if (error) {
      const code = error === 'account_disabled' ? CLOSE.FORBIDDEN : CLOSE.UNAUTHENTICATED;
      wss.handleUpgrade(req, socket, head, (ws) => {
        failAndClose(ws, code, error, 'Сессия недействительна.');
      });
      return;
    }

    wss.handleUpgrade(req, socket, head, (ws) => {
      handleConnection({ ws, req, user });
    });
  });

  manager.startIdleSweeper();

  return wss;
}

function requestedSessionId(req) {
  try {
    const id = new URL(req.url, 'http://localhost').searchParams.get('session_id');
    return id && id.length <= 64 ? id : null;
  } catch {
    return null;
  }
}

function handleConnection({ ws, req, user }) {
  const sessionId = requestedSessionId(req);
  if (sessionId) {
    const existing = manager.get(sessionId);
    // Переподключиться можно только к собственной живой сессии. Истекший
    // или чужой идентификатор не даёт отказа — открываем новый терминал,
    // чтобы человек не застревал на ошибке после долгого офлайна.
    if (
      existing &&
      existing.user.id === user.id &&
      existing.attach({
        ws,
        ip: clientIp(req),
        userAgent: req.headers['user-agent'] || null,
        webSessionId: req.sessionID || null,
      })
    ) {
      return;
    }
  }

  const permitted = manager.canOpen(user.id);

  if (!permitted.ok) {
    failAndClose(
      ws,
      permitted.code,
      permitted.error,
      permitted.error === 'session_limit_user'
        ? 'Достигнут предел одновременных сессий для вашей учётной записи.'
        : 'Достигнут общий предел одновременных сессий.'
    );
    return;
  }

  const session = new TerminalSession({
    ws,
    user,
    ip: clientIp(req),
    userAgent: req.headers['user-agent'] || null,
    webSessionId: req.sessionID || null,
  });

  manager.register(session);
  session.start();
}

module.exports = { createWebSocketServer, clientIp, isOriginAllowed, PATH, CLOSE };
