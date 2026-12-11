'use strict';

const express = require('express');

const audit = require('../services/audit');
const terminalManager = require('../ssh/manager');

const router = express.Router();

/** GET /api/admin/sessions — список живых терминальных сессий (включая удержанные). */
router.get('/sessions', (_req, res) => {
  res.json({ sessions: terminalManager.list() });
});

/** DELETE /api/admin/sessions/:id — принудительно закрыть терминальную сессию. */
router.delete('/sessions/:id', (req, res) => {
  const id = String(req.params.id || '').trim();
  if (!id || id.length > 64) return res.status(400).json({ error: 'id_invalid' });

  const closed = terminalManager.closeById(id, 'terminated_by_admin');
  if (!closed) return res.status(404).json({ error: 'not_found' });

  audit.record({
    req,
    action: 'terminal.terminated_by_admin',
    targetType: 'terminal_session',
    targetId: closed.id,
    terminalSessionId: closed.id,
    detail: { username: closed.username },
  });

  return res.json({ terminated: true, session: closed });
});

module.exports = router;
