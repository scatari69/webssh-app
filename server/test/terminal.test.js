'use strict';

const assert = require('node:assert/strict');
const { after, before, describe, it } = require('node:test');

const ctx = require('./helpers/context');
const sshd = require('./helpers/sshd');
const wsClient = require('./helpers/wsClient');

const sshdAvailable = sshd.isAvailable();
const skip = sshdAvailable ? false : 'sshd/ssh-keygen недоступны: настоящий SSH-хост не поднять';

describe('WebSocket-терминал', { skip }, () => {
  let server;
  let host;
  let operatorCookie;

  /** Настраивает ssh_config через админский API — как это делал бы человек. */
  async function configureHost(overrides = {}) {
    const { agent } = await ctx.loginAs('admin');
    const res = await agent.put('/api/admin/ssh-config').send({
      host: '127.0.0.1',
      port: host.port,
      ssh_username: host.username,
      private_key: host.privateKey,
      ...overrides,
    });
    assert.equal(res.status, 200, `настройка хоста не удалась: ${JSON.stringify(res.body)}`);
    return res.body.ssh_config;
  }

  async function loginOperator() {
    const res = await ctx
      .request(server.baseUrl)
      .post('/api/login')
      .send({ username: 'operator', password: ctx.DEFAULT_PASSWORD });
    assert.equal(res.status, 200);
    return wsClient.cookieFrom(res);
  }

  before(async () => {
    host = await sshd.start();
    server = await wsClient.startServer(ctx.app);
  });

  after(async () => {
    // Сессии закрываем явно: упавший тест мог оставить открытый сокет, и
    // тогда процесс не завершится.
    require('../src/ssh/manager').closeAll();
    require('../src/ssh/manager').stopIdleSweeper();
    if (server) await server.close();
    if (host) await host.stop();
  });

  describe('доступ', () => {
    before(async () => {
      ctx.resetDb();
      await ctx.createUser({ username: 'admin', role: 'admin' });
      await ctx.createUser({ username: 'operator', role: 'user' });
      await configureHost();
      operatorCookie = await loginOperator();
    });

    it('без cookie сессии терминал не выдаётся', async () => {
      const { client } = await wsClient.connect(server.wsUrl);

      await client.waitForClose();
      assert.equal(client.closed.code, 4401);
      assert.equal(client.message('ready'), undefined, 'терминал выдаваться не должен');
    });

    it('отклоняет чужой Origin — кодом закрытия, а не статусом HTTP', async () => {
      /*
       * Рукопожатие завершается намеренно. Браузер не показывает странице
       * статус неудачного рукопожатия: она видит только обрыв 1006 и не
       * может отличить «отказано» от «сеть моргнула», из-за чего клиент
       * переподключался бесконечно. Код закрытия до неё доходит.
       */
      const { client } = await wsClient.connect(server.wsUrl, {
        cookie: operatorCookie,
        origin: 'https://evil.example.com',
      });

      await client.waitForClose();
      // Свой код, а не 4403: несовпадение Origin — ошибка настройки, и
      // уводить человека на форму входа, как при отозванной сессии,
      // означает загнать его в цикл «войти → тот же отказ → войти».
      assert.equal(client.closed.code, 4406);
      assert.equal(client.message('error').error, 'origin_not_allowed');

      // И, что важнее для разбора, отказ виден администратору: без записи
      // самая частая причина «терминал не подключается» не оставляла следа.
      const entry = ctx
        .getDb()
        .prepare("SELECT detail FROM audit_log WHERE action = 'terminal.rejected' ORDER BY id DESC LIMIT 1")
        .get();
      assert.match(entry.detail, /origin_not_allowed/);
      assert.match(entry.detail, /evil\.example\.com/);
    });

    it('недействительная сессия тоже закрывается кодом', async () => {
      const { client } = await wsClient.connect(server.wsUrl, { cookie: 'webssh.sid=s%3Aforged' });

      await client.waitForClose();
      assert.equal(client.closed.code, 4401);
    });

    it('пропускает со своим Origin', async () => {
      const { client } = await wsClient.connect(server.wsUrl, {
        cookie: operatorCookie,
        origin: 'http://localhost',
      });
      await client.waitForMessage('ready');
      client.close();
    });

    it('деактивация пользователя закрывает открытый терминал', async () => {
      const { client } = await wsClient.connect(server.wsUrl, { cookie: operatorCookie });
      await client.waitForMessage('ready');

      const target = ctx.getDb().prepare("SELECT id FROM users WHERE username = 'operator'").get();
      const { agent } = await ctx.loginAs('admin');
      const res = await agent.delete(`/api/admin/users/${target.id}`);

      assert.equal(res.body.terminals_closed, 1);
      await client.waitForClose();
      assert.equal(client.closed.code, 4403);

      // Возвращаем в строй для последующих наборов.
      await agent.patch(`/api/admin/users/${target.id}`).send({ is_active: true });
      operatorCookie = await loginOperator();
    });
  });

  describe('ненастроенный хост', () => {
    before(async () => {
      ctx.resetDb();
      await ctx.createUser({ username: 'operator', role: 'user' });
      operatorCookie = await loginOperator();
    });

    it('отдаёт понятную ошибку вместо попытки подключения', async () => {
      const { client } = await wsClient.connect(server.wsUrl, { cookie: operatorCookie });

      await client.waitForMessage('error');
      const error = client.message('error');

      assert.equal(error.error, 'ssh_not_configured');
      assert.match(error.message, /не настроен/i);

      await client.waitForClose();
      assert.equal(client.closed.code, 4404);
    });
  });

  describe('сквозная передача данных', () => {
    before(async () => {
      ctx.resetDb();
      await ctx.createUser({ username: 'admin', role: 'admin' });
      await ctx.createUser({ username: 'operator', role: 'user' });
      await configureHost();
      operatorCookie = await loginOperator();
    });

    it('выдаёт PTY и проводит команду до настоящего хоста и обратно', async () => {
      const { client } = await wsClient.connect(server.wsUrl, { cookie: operatorCookie });

      client.resize(100, 30);
      await client.waitForMessage('ready');

      client.write('echo PROOF-$((6*7))-OF-PTY\n');
      await client.waitForOutput('PROOF-42-OF-PTY');

      client.close();
      await client.waitForClose();
    });

    it('терминал именно интерактивный: TERM и признак tty на месте', async () => {
      const { client } = await wsClient.connect(server.wsUrl, { cookie: operatorCookie });
      await client.waitForMessage('ready');

      client.write('echo "TERM=[$TERM]"; tty | sed "s/^/TTY=/"\n');
      await client.waitForOutput('TERM=[xterm-256color]');
      await client.waitForOutput('TTY=/dev/pts/');

      client.close();
    });

    it('размеры окна доходят до хоста и меняются на лету', async () => {
      const { client } = await wsClient.connect(server.wsUrl, { cookie: operatorCookie });

      client.resize(120, 40);
      await client.waitForMessage('ready');

      client.write('stty size\n');
      await client.waitForOutput('40 120');

      client.resize(90, 25);
      // Небольшая пауза: setWindow идёт отдельным запросом по каналу.
      await new Promise((resolve) => setTimeout(resolve, 300));
      client.write('stty size\n');
      await client.waitForOutput('25 90');

      client.close();
    });

    it('переносит вывод, не разрушая многобайтовые символы', async () => {
      const { client } = await wsClient.connect(server.wsUrl, { cookie: operatorCookie });
      await client.waitForMessage('ready');

      // Длинная строка из трёхбайтовых символов гарантированно разрежется
      // на границе порции; при передаче байтами это безразлично.
      // Маркер конца склеивается из двух кусков: PTY отражает набранную
      // команду, и цельный маркер в эхе сработал бы раньше, чем придёт
      // собственно вывод.
      client.write(
        'printf "НАЧАЛО"; i=0; while [ $i -lt 400 ]; do printf "──────────"; i=$((i+1)); done; printf " КО""НЕЦ\\n"\n'
      );
      await client.waitForOutput('КОНЕЦ');
      await client.waitFor((c) => (c.text.match(/─/g) || []).length >= 4000, {
        label: 'полного длинного вывода',
      });

      /*
       * Проверяется вывод программы, а не эхо набранной команды.
       *
       * Эхо рисует readline на удалённом хосте, и при переносе строки на
       * границе окна он вставляет возврат каретки посреди трёхбайтового
       * символа, оставляя осиротевший байт. Это поведение удалённой
       * стороны: тот же байт на том же смещении приходит и через голый
       * ssh2, без участия здешнего кода. Прокси обязан донести байты как
       * есть — включая чужие странности, — а не «чинить» их.
       */
      const text = client.text;
      const start = text.lastIndexOf('НАЧАЛО');
      const end = text.indexOf('КОНЕЦ', start);
      assert.ok(start >= 0 && end > start, 'не нашли область вывода программы');

      const programOutput = text.slice(start, end);
      assert.equal(
        programOutput.includes('�'),
        false,
        'в выводе программы появился символ замены — байты испорчены'
      );
      // 4000 символов по 3 байта — заведомо больше одной порции чтения.
      const dashes = (programOutput.match(/─/g) || []).length;
      assert.equal(dashes, 4000, `символов получено: ${dashes}`);

      client.close();
    });

    it('сообщает о завершении шелла и закрывает соединение', async () => {
      const { client } = await wsClient.connect(server.wsUrl, { cookie: operatorCookie });
      await client.waitForMessage('ready');

      client.write('exit 3\n');

      await client.waitForMessage('exit');
      assert.equal(client.message('exit').code, 3);

      await client.waitForClose();
    });

    it('пишет в журнал открытие и закрытие, но не содержимое', async () => {
      const { client } = await wsClient.connect(server.wsUrl, { cookie: operatorCookie });
      await client.waitForMessage('ready');

      client.write('echo SECRET-CONTENT-MARKER\n');
      await client.waitForOutput('SECRET-CONTENT-MARKER');

      client.close();
      await client.waitForClose();
      await new Promise((resolve) => setTimeout(resolve, 300));

      const rows = ctx.auditActions();
      const open = rows.find((r) => r.action === 'terminal.open');
      const close = rows.find((r) => r.action === 'terminal.close');

      assert.ok(open, 'нет записи terminal.open');
      assert.ok(close, 'нет записи terminal.close');
      assert.match(close.detail, /bytes_in/);
      assert.match(close.detail, /duration_ms/);

      // Содержимое терминала в журнал попадать не должно: там пароли,
      // которые человек набирает в приглашениях sudo.
      assert.equal(JSON.stringify(rows).includes('SECRET-CONTENT-MARKER'), false);
    });

    it('отвечает на ping и отвергает мусор', async () => {
      const { client } = await wsClient.connect(server.wsUrl, { cookie: operatorCookie });
      await client.waitForMessage('ready');

      client.send({ type: 'ping' });
      await client.waitForMessage('pong');

      client.ws.send('это не json');
      await client.waitForMessage('error');
      assert.equal(client.message('error').error, 'invalid_json');

      client.send({ type: 'resize', cols: 0, rows: 5000 });
      await client.waitFor((c) => c.messages.filter((m) => m.type === 'error').length >= 2, {
        label: 'второй ошибки',
      });

      client.close();
    });
  });

  describe('ключ хоста', () => {
    before(async () => {
      ctx.resetDb();
      await ctx.createUser({ username: 'admin', role: 'admin' });
      await ctx.createUser({ username: 'operator', role: 'user' });
      await configureHost();
      operatorCookie = await loginOperator();
    });

    it('запоминается при первом подключении (TOFU)', async () => {
      const before = ctx.getDb().prepare('SELECT known_host_key FROM ssh_config WHERE id = 1').get();
      assert.equal(before.known_host_key, null);

      const { client } = await wsClient.connect(server.wsUrl, { cookie: operatorCookie });
      await client.waitForMessage('ready');
      client.close();

      const after = ctx.getDb().prepare('SELECT known_host_fingerprint FROM ssh_config WHERE id = 1').get();
      assert.equal(after.known_host_fingerprint, host.hostKeyFingerprint);
      assert.ok(ctx.auditActions().some((r) => r.action === 'ssh_config.host_key_learned'));
    });

    it('несовпадение с запомненным обрывает подключение', async () => {
      const { client: first } = await wsClient.connect(server.wsUrl, { cookie: operatorCookie });
      await first.waitForMessage('ready');
      first.close();

      // Подменяем запомненный ключ — как если бы на том же адресе оказался
      // другой сервер.
      const foreign = require('node:crypto').randomBytes(51).toString('base64');
      ctx.getDb().prepare('UPDATE ssh_config SET known_host_key = ? WHERE id = 1').run(foreign);

      const { client } = await wsClient.connect(server.wsUrl, { cookie: operatorCookie });
      await client.waitForMessage('error');

      assert.equal(client.message('error').error, 'ssh_host_key_mismatch');
      await client.waitForClose();
      assert.equal(client.closed.code, 4410);
      assert.ok(ctx.auditActions().some((r) => r.action === 'ssh_config.host_key_mismatch'));
    });
  });

  describe('ошибки подключения', () => {
    before(async () => {
      ctx.resetDb();
      await ctx.createUser({ username: 'admin', role: 'admin' });
      await ctx.createUser({ username: 'operator', role: 'user' });
    });

    it('закрытый порт — понятная причина, а не молчание', async () => {
      await configureHost({ port: 1 });
      operatorCookie = await loginOperator();

      const { client } = await wsClient.connect(server.wsUrl, { cookie: operatorCookie });
      await client.waitForMessage('error');

      const error = client.message('error');
      assert.ok(['ssh_connection_refused', 'ssh_host_unreachable'].includes(error.error), error.error);
      assert.ok(error.message.length > 0);

      await client.waitForClose();
      assert.equal(client.closed.code, 4500);
    });

    it('неподходящий ключ — отказ аутентификации', async () => {
      const { execFileSync } = require('node:child_process');
      const fs = require('node:fs');
      const os = require('node:os');
      const path = require('node:path');

      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-wrongkey-'));
      const keyFile = path.join(dir, 'wrong');
      execFileSync('ssh-keygen', ['-t', 'ed25519', '-f', keyFile, '-N', '', '-q']);

      await configureHost({ private_key: fs.readFileSync(keyFile, 'utf8') });
      fs.rmSync(dir, { recursive: true, force: true });
      operatorCookie = await loginOperator();

      const { client } = await wsClient.connect(server.wsUrl, { cookie: operatorCookie });
      await client.waitForMessage('error');

      assert.equal(client.message('error').error, 'ssh_auth_failed');
      assert.match(client.message('error').message, /ключ/i);

      await client.waitForClose();
      // Отвергнутый ключ сам не «пройдёт»: повтор по таймеру бессмыслен,
      // поэтому код должен быть постоянной ошибкой, а не временной.
      assert.equal(client.closed.code, 4501);
    });

    // Хост, который пускает по ключу, но не выдаёт терминал. Проба
    // соединения на нём проходит — она останавливается сразу после
    // аутентификации, — а сессия разваливается. Ровно это выглядит как
    // «в админке Connected, а терминал бесконечно переподключается».
    it('хост без PTY: проба проходит, сессия закрывается постоянной ошибкой', async () => {
      const noTty = await sshd.start({ extraConfig: ['PermitTTY no'] });
      try {
        const { agent } = await ctx.loginAs('admin');
        const saved = await agent.put('/api/admin/ssh-config').send({
          host: '127.0.0.1',
          port: noTty.port,
          ssh_username: noTty.username,
          private_key: noTty.privateKey,
        });
        assert.equal(saved.status, 200, JSON.stringify(saved.body));

        // Проба видит только аутентификацию — и потому довольна.
        const probe = await agent.post('/api/admin/ssh-config/test').send({});
        assert.equal(probe.status, 200);
        assert.equal(probe.body.ok, true, JSON.stringify(probe.body));

        // А терминал — нет, и говорит об этом кодом, после которого
        // клиент не повторяет попытку.
        operatorCookie = await loginOperator();
        const { client } = await wsClient.connect(server.wsUrl, { cookie: operatorCookie });
        await client.waitForMessage('error');

        assert.equal(client.message('error').error, 'ssh_pty_failed');

        await client.waitForClose();
        assert.equal(client.closed.code, 4501);

        const entry = ctx
          .getDb()
          .prepare("SELECT detail FROM audit_log WHERE action = 'terminal.rejected' ORDER BY id DESC LIMIT 1")
          .get();
        assert.match(entry.detail, /ssh_pty_failed/);
      } finally {
        await noTty.stop();
      }
    });
  });

  describe('лимиты', () => {
    before(async () => {
      ctx.resetDb();
      await ctx.createUser({ username: 'admin', role: 'admin' });
      await ctx.createUser({ username: 'operator', role: 'user' });
      await configureHost();
      operatorCookie = await loginOperator();
    });

    it('больше MAX_SESSIONS_PER_USER одновременных сессий не открывается', async () => {
      const limit = require('../src/config').limits.maxSessionsPerUser;
      const opened = [];

      for (let i = 0; i < limit; i += 1) {
        const { client } = await wsClient.connect(server.wsUrl, { cookie: operatorCookie });
        await client.waitForMessage('ready');
        opened.push(client);
      }

      const { client: extra } = await wsClient.connect(server.wsUrl, { cookie: operatorCookie });
      await extra.waitForMessage('error');

      assert.equal(extra.message('error').error, 'session_limit_user');
      await extra.waitForClose();
      assert.equal(extra.closed.code, 4409);

      for (const client of opened) client.close();
      await Promise.all(opened.map((client) => client.waitForClose()));
    });

    it('кадр сверх предела рвёт соединение, а не съедает память', async () => {
      const limit = require('../src/config').limits.wsMaxMessageBytes;
      const { client } = await wsClient.connect(server.wsUrl, { cookie: operatorCookie });
      await client.waitForMessage('ready');

      // Вдвое больше предела: ws отбрасывает такой кадр, не дочитывая его.
      client.write('x'.repeat(limit * 2));

      await client.waitForClose();
      assert.ok(
        client.closed.code === 4413 || client.closed.code === 1009,
        `ожидалось закрытие по превышению предела, получено ${client.closed.code}`
      );

      // Причина должна остаться в журнале: без неё обрыв неотличим от
      // обычного закрытия вкладки.
      const reasons = ctx
        .getDb()
        .prepare("SELECT detail FROM audit_log WHERE action = 'terminal.close' ORDER BY id DESC LIMIT 1")
        .get();
      assert.match(reasons.detail, /message_too_large/);
    });
  });

  describe('переподключение после обрыва', () => {
    before(async () => {
      ctx.resetDb();
      await ctx.createUser({ username: 'admin', role: 'admin' });
      await ctx.createUser({ username: 'operator', role: 'user' });
      await ctx.createUser({ username: 'other', role: 'user' });
      await configureHost();
      operatorCookie = await loginOperator();
    });

    it('сохраняет шелл и проигрывает накопленный вывод при возврате с session_id', async () => {
      const { client: first } = await wsClient.connect(server.wsUrl, { cookie: operatorCookie });
      await first.waitForMessage('ready');
      const ready1 = first.message('ready');
      assert.equal(ready1.reattached, false);
      const sessionId = ready1.session_id;

      // Задаём переменную окружения и запускаем отложенный вывод, который
      // случится уже после обрыва WebSocket.
      first.write('REATTACH_PROOF=alive; (sleep 0.4; echo "MISSED-WHILE-OFFLINE") &\n');
      await first.waitForOutput('REATTACH_PROOF=alive');

      // Имитируем внезапный обрыв сети (код 1006 на сервере).
      first.ws.terminate();
      await new Promise((resolve) => setTimeout(resolve, 700));

      const { client: second } = await wsClient.connect(
        `${server.wsUrl}?session_id=${encodeURIComponent(sessionId)}`,
        { cookie: operatorCookie }
      );
      await second.waitForMessage('ready');
      const ready2 = second.message('ready');
      assert.equal(ready2.session_id, sessionId);
      assert.equal(ready2.reattached, true);

      // Вывод, появившийся во время офлайна, должен приехать из буфера.
      await second.waitForOutput('MISSED-WHILE-OFFLINE');

      // И это действительно тот же самый шелл — переменная на месте.
      second.write('echo "STATE=$REATTACH_PROOF"\n');
      await second.waitForOutput('STATE=alive');

      second.close();
      await second.waitForClose();
    });

    it('чужой пользователь не может прицепиться к чужому session_id', async () => {
      const otherRes = await ctx
        .request(server.baseUrl)
        .post('/api/login')
        .send({ username: 'other', password: ctx.DEFAULT_PASSWORD });
      const otherCookie = wsClient.cookieFrom(otherRes);

      const { client: owner } = await wsClient.connect(server.wsUrl, { cookie: operatorCookie });
      await owner.waitForMessage('ready');
      const ownerSessionId = owner.message('ready').session_id;

      owner.ws.terminate();
      await new Promise((resolve) => setTimeout(resolve, 150));

      // Чужой пользователь получает свой новый терминал, а не чужой шелл.
      const { client: intruder } = await wsClient.connect(
        `${server.wsUrl}?session_id=${encodeURIComponent(ownerSessionId)}`,
        { cookie: otherCookie }
      );
      await intruder.waitForMessage('ready');
      const intruderReady = intruder.message('ready');
      assert.equal(intruderReady.reattached, false);
      assert.notEqual(intruderReady.session_id, ownerSessionId);

      intruder.close();
      await intruder.waitForClose();
      require('../src/ssh/manager').closeAll('test_cleanup');
    });
  });
});
