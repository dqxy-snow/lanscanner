'use strict';

/* 定时巡检面板。复用 app.js 里的 $ / esc / api。 */

let ptTimer = null;

function ptError(message) {
  const box = $('ptError');
  if (!box) return;
  if (!message) { box.hidden = true; box.textContent = ''; return; }
  box.hidden = false;
  box.textContent = message;
}

function ptSetRunning(running) {
  if ($('ptStart')) $('ptStart').disabled = running;
  if ($('ptStop')) $('ptStop').disabled = !running;
  setModeBusy('patrol', running);
}

function ptRenderAlerts(items) {
  const box = $('ptAlerts');
  if (!box) return;
  if (!items || !items.length) {
    box.innerHTML = '<div class="empty-tip">暂无告警</div>';
    return;
  }
  box.innerHTML = items.map((a) => `<div class="alert-item${a.kind === 'error' ? ' c-conflict' : ''}">
    <span class="alert-time">${esc(a.time)}</span>
    <span class="alert-msg">${esc(a.message).replace(/\n/g, '<br>')}</span>
  </div>`).join('');
}

function ptRenderStatus(st) {
  if ($('ptState')) {
    $('ptState').textContent = st.running ? '巡检中' : '已停止';
    $('ptState').className = st.running ? 'c-online' : '';
  }
  if ($('ptOnline')) $('ptOnline').textContent = st.last_online_count || 0;
  if ($('ptCount')) $('ptCount').textContent = st.scan_count || 0;
  if ($('ptLast')) $('ptLast').textContent = st.last_run || '—';
  ptSetRunning(!!st.running);
  ptRenderAlerts(st.alerts);
  if (st.last_error) ptError(st.last_error);
}

async function ptLoadStatus() {
  try {
    const st = await api('/api/patrol/status');
    ptRenderStatus(st);
    if (st.running) ptPoll();
  } catch (err) { /* ignore */ }
}

function ptPoll() {
  clearTimeout(ptTimer);
  ptTimer = setTimeout(async () => {
    try {
      const st = await api('/api/patrol/status');
      ptRenderStatus(st);
      if (st.running) ptPoll();
    } catch (e) { /* ignore */ }
  }, 5000);
}

async function ptStart() {
  ptError('');
  const targets = $('ptTargets').value.trim();
  if (!targets) { ptError('请填写巡检网段'); return; }
  const minutes = Number($('ptInterval').value) || 5;
  const webhook = $('ptWebhook').value.trim();
  ptSetRunning(true);
  try {
    await api('/api/patrol/config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        targets,
        interval: Math.max(30, Math.round(minutes * 60)),
        webhook,
      }),
    });
    await api('/api/patrol/start', { method: 'POST' });
    toast('定时巡检已启动');
    ptLoadStatus();
  } catch (err) {
    ptSetRunning(false);
    ptError(err.message);
  }
}

async function ptStop() {
  try {
    await api('/api/patrol/stop', { method: 'POST' });
    clearTimeout(ptTimer);
    toast('定时巡检已停止');
    ptLoadStatus();
  } catch (err) {
    ptError(err.message);
  }
}

async function ptInit() {
  try {
    const st = await api('/api/patrol/status');
    if (st.targets && $('ptTargets') && !$('ptTargets').value) {
      $('ptTargets').value = st.targets;
    }
    if (st.interval && $('ptInterval') && !$('ptInterval').value) {
      $('ptInterval').value = Math.round(st.interval / 60);
    }
    ptRenderStatus(st);
    if (st.running) ptPoll();
  } catch (e) { /* ignore */ }
}

function ptBind() {
  if (!$('ptStart')) return;
  $('ptStart').addEventListener('click', ptStart);
  $('ptStop').addEventListener('click', ptStop);
}
ptBind();
