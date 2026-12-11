'use strict';

const path = require('node:path');

const express = require('express');
const helmet = require('helmet');

const config = require('./config');
const { requireCsrf } = require('./auth/csrf');
const { requireAdmin } = require('./auth/rbac');
const { createSessionMiddleware } = require('./auth/session');
const { createIpAllowlist, createProxyGuard } = require('./middleware/ipAllowlist');
const { createLoginRateLimiter, createTotpRateLimiter } = require('./middleware/rateLimit');
const adminAuditRoutes = require('./routes/admin.audit');
const adminSessionRoutes = require('./routes/admin.sessions');
const adminSshConfigRoutes = require('./routes/admin.sshConfig');
const adminUserRoutes = require('./routes/admin.users');
const authRoutes = require('./routes/auth');
const healthRoutes = require('./routes/health');
const { WEB_ROOT, pagesRouter } = require('./routes/pages');
const totpRoutes = require('./routes/totp');
const vendorRoutes = require('./routes/vendor');

/**
 * Источники для connect-src. Одного 'self' формально хватает и для
 * WebSocket того же происхождения, но реализации в браузерах расходились,
 * поэтому адрес указывается явно.
 */
function websocketOrigins() {
  try {
    const url = new URL(config.publicOrigin);
    const scheme = url.protocol === 'https:' ? 'wss:' : 'ws:';
    return [`${scheme}//${url.host}`];
  } catch {
    return [];
  }
}

function createApp() {
  const app = express();

  // Если задан TRUSTED_PROXIES, Express доверяет X-Forwarded-For только от
  // этих адресов; иначе — ровно config.trustProxyHops ближайшим прокси.
  app.set('trust proxy', config.trustedProxies.length ? config.trustedProxies : config.trustProxyHops);
  app.disable('x-powered-by');
  app.disable('etag');

  // Барьеры по IP стоят первыми — до сессий, БД и любых маршрутов.
  app.use(createProxyGuard(config.trustedProxies));
  app.use(createIpAllowlist(config.access.ipAllowlist));

  app.use(
    helmet({
      // HSTS выставляет Caddy — он терминирует TLS и знает, включён ли он.
      strictTransportSecurity: false,
      crossOriginEmbedderPolicy: false,
      referrerPolicy: { policy: 'no-referrer' },
      contentSecurityPolicy: {
        useDefaults: false,
        directives: {
          defaultSrc: ["'none'"],
          // Весь код свой: xterm.js раздаётся с этого же origin, внешних
          // источников нет вовсе. Инлайновых скриптов тоже нет.
          scriptSrc: ["'self'"],
          // 'unsafe-inline' нужен только стилям: xterm создаёт собственный
          // элемент <style> для размеров глифов и декораций.
          styleSrc: ["'self'", "'unsafe-inline'"],
          imgSrc: ["'self'", 'data:'],
          fontSrc: ["'self'"],
          connectSrc: ["'self'", ...websocketOrigins()],
          formAction: ["'self'"],
          frameAncestors: ["'none'"],
          baseUri: ["'none'"],
          objectSrc: ["'none'"],
        },
      },
    })
  );

  app.use(express.json({ limit: '256kb' }));

  // Тот же экземпляр понадобится обработчику upgrade: WebSocket
  // аутентифицируется той же cookie, что и REST.
  const sessionMiddleware = createSessionMiddleware();
  app.set('sessionMiddleware', sessionMiddleware);
  app.use(sessionMiddleware);

  // Лимит навешивается до маршрута, то есть до обращения к bcrypt.
  app.use('/api/login', createLoginRateLimiter());
  const totpLimiter = createTotpRateLimiter();
  app.use('/api/totp/verify', totpLimiter);
  app.use('/api/totp/confirm', totpLimiter);
  app.use('/api/totp/recovery-codes', totpLimiter);
  app.delete('/api/totp', totpLimiter);

  // Проверка токена — до маршрутов, чтобы ни один мутирующий обработчик не
  // мог оказаться забытым. Рукопожатие WebSocket сюда не попадает: заголовок
  // в нём выставить нельзя, и от подмены контекста там защищает сверка
  // Origin (см. ws/server.js).
  app.use('/api', requireCsrf);

  app.use('/api', healthRoutes);
  app.use('/api', authRoutes);
  app.use('/api/totp', totpRoutes);

  // Единый роутер, а не requireAdmin на каждом app.use('/api/admin', …):
  // во втором случае проверка (вместе с запросом к БД) выполнялась бы по
  // разу на каждый смонтированный роутер, даже когда путь ему не подходит.
  const adminRouter = express.Router();
  adminRouter.use(requireAdmin);
  adminRouter.use(adminUserRoutes);
  adminRouter.use(adminSessionRoutes);
  adminRouter.use(adminSshConfigRoutes);
  adminRouter.use(adminAuditRoutes);
  app.use('/api/admin', adminRouter);

  app.use('/vendor', vendorRoutes);
  app.use(pagesRouter);

  /*
   * Раздаются только каталоги ресурсов, а не web/ целиком: иначе страницы
   * были бы доступны по прямому имени файла в обход проверки сессии и
   * редиректов из pagesRouter.
   *
   * Кеш — `no-cache`, то есть «бери из кеша, но сперва переспроси». Вместе
   * с ETag это даёт 304 без тела, пока файл не менялся, и свежий файл сразу
   * после обновления.
   *
   * Раньше здесь стоял max-age=1h, и это давало неочевидный и неприятный
   * эффект: страницы отдаются с no-store и после выкатки приходят новыми, а
   * модули к ним — старыми, из кеша. Свежая разметка встречалась с
   * вчерашним кодом, и всё это выглядело как «обновление не применилось».
   * Имён с хешем содержимого у файлов нет (сборщика нет намеренно), а
   * версионировать URL вручную нельзя: модули импортируют друг друга по
   * относительным путям, и запрос в адресе до них не доходит. Поэтому
   * правильный размен здесь — условный запрос на файл вместо гадания о
   * сроке годности.
   */
  const staticOptions = {
    index: false,
    fallthrough: true,
    etag: true,
    lastModified: true,
    setHeaders(res) {
      res.setHeader('Cache-Control', 'no-cache');
    },
  };
  for (const dir of ['css', 'js', 'assets']) {
    app.use(`/${dir}`, express.static(path.join(WEB_ROOT, dir), staticOptions));
  }

  app.use((req, res) => {
    // Браузеру, зашедшему за страницей, полезнее увидеть форму входа, чем
    // JSON с ошибкой.
    if (req.method === 'GET' && (req.get('accept') || '').includes('text/html')) {
      return res.redirect('/login');
    }
    return res.status(404).json({ error: 'not_found' });
  });

  // Наружу уходит только код ошибки: стектрейсы и сообщения драйвера БД
  // могут содержать пути, SQL и фрагменты значений.
  // eslint-disable-next-line no-unused-vars
  app.use((err, _req, res, _next) => {
    // Ошибки разбора тела — это ошибки клиента, и отвечать на них
    // «внутренней ошибкой» значит отправлять отладку не в ту сторону.
    if (err.type === 'entity.parse.failed') {
      return res.status(400).json({ error: 'invalid_json' });
    }
    if (err.type === 'entity.too.large') {
      return res.status(413).json({ error: 'payload_too_large' });
    }

    console.error('[error]', err);
    return res.status(err.status || 500).json({ error: err.publicCode || 'internal_error' });
  });

  return app;
}

module.exports = { createApp };
