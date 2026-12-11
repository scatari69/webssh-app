/** Живые терминальные сессии: просмотр и принудительное завершение. */

import { api } from '../common/api.js';
import { t } from '../common/i18n.js';
import {
  confirmAction,
  el,
  formatBytes,
  formatDateTime,
  node,
  renderTable,
  reportError,
  toast,
  withBusy,
} from './ui.js';

let onChanged = () => {};

function stateCell(session) {
  return session.detached
    ? node('span', 'chip chip-warn', t('sessions.detached'))
    : node('span', 'chip chip-ok', t('sessions.active'));
}

function trafficCell(session) {
  return node('span', 'mono', `↓ ${formatBytes(session.bytes_out)}  ↑ ${formatBytes(session.bytes_in)}`);
}

async function terminateSession(session, button) {
  const confirmed = await confirmAction({
    title: t('sessions.confirmTitle', { user: session.username }),
    message: t('sessions.confirmBody'),
    confirmLabel: t('sessions.terminate'),
  });
  if (!confirmed) return;

  await withBusy(button, async () => {
    try {
      await api.del(`/api/admin/sessions/${encodeURIComponent(session.id)}`);
      toast(t('sessions.terminatedToast', { user: session.username }));
      await load();
      onChanged();
    } catch (err) {
      reportError(err);
    }
  });
}

async function load() {
  const container = el('sessions-table');
  try {
    const { sessions } = await api.get('/api/admin/sessions');
    el('sessions-count').textContent = t('sessions.count', { count: sessions.length });

    renderTable(container, {
      rows: sessions,
      empty: t('sessions.empty'),
      columns: [
        { label: t('sessions.colUser'), cell: (s) => node('span', 'mono', s.username) },
        { label: t('sessions.colState'), cell: stateCell },
        { label: t('sessions.colOpened'), cell: (s) => formatDateTime(s.opened_at) },
        { label: t('sessions.colActivity'), cell: (s) => formatDateTime(s.last_activity_at) },
        { label: t('sessions.colTraffic'), cell: trafficCell },
        { label: t('sessions.colIp'), cell: (s) => s.ip || '—' },
        {
          label: t('users.colActions'),
          mobileLabel: '',
          cell: (s) => {
            const box = node('div', 'cell-actions');
            const btn = node('button', 'btn btn-small btn-danger', t('sessions.terminate'));
            btn.type = 'button';
            btn.addEventListener('click', () => terminateSession(s, btn));
            box.append(btn);
            return box;
          },
        },
      ],
    });
  } catch (err) {
    reportError(err);
    container.replaceChildren(node('p', 'empty', t('sessions.loadFailed')));
  }
}

export { load as reloadSessions };

export function initSessions({ onChange } = {}) {
  if (onChange) onChanged = onChange;
  el('sessions-refresh').addEventListener('click', (event) => withBusy(event.currentTarget, load));
  return load();
}
