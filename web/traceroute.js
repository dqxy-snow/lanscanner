'use strict';

/* 路由追踪面板。job 模式：创建任务后轮询，刷新可续。 */

let trJobTimer = null;

function trFillDefaults() {
  const el = $('trTarget');
  if (!el) return;
  if (!el.value.trim()) {
    const nic = (typeof state !== 'undefined' && state.info && state.info.primary)
      ? state.info.primary : null;
    if (nic) el.value = nic.gateway || nic.ip || '';
  }
}

function trShowError(message) {
  const box = $('trError');
  if (!box) return;
  if (!message) { box.hidden = true; box.textContent = ''; return; }
  box.hidden = false;
  box.textContent = message;
}

function trRender(data) {
  const hops = data.hops || [];
  const list = $('trList');
  if (!list) return;
  if (!hops.length) {
    list.innerHTML = '<div class="empty-tip">目标不可达或没有返回路径</div>';
    return;
  }
  list.innerHTML = hops.map((h) => {
    const cls = h.timeout ? 'trace-hop timeout' : 'trace-hop';
    const ipText = h.timeout ? '请求超时' : esc(h.ip);
    const rttText = h.rtt != null ? `${h.rtt} ms` : '—';
    return `<div class="${cls}">
      <span class="hop-no">${h.hop}</span>
      <span class="hop-ip">${ipText}</span>
      <span class="hop-rtt">${rttText}</span>
    </div>`;
  }).join('');
}

async function trPoll(id) {
  clearTimeout(trJobTimer);
  try {
    const job = await api(`/api/traceroute/${id}`);
    if (job.state === 'running') {
      $('trPhase').textContent = '追踪中…';
      $('trList').innerHTML = '<div class="empty-tip">正在追踪，可能需要几秒到几十秒…</div>';
      trJobTimer = setTimeout(() => trPoll(id), 800);
      return;
    }
    $('trStart').disabled = false;
    $('trStart').textContent = '开始追踪';
    localStorage.removeItem('netping_tr_job');
    if (job.state === 'error') {
      trShowError(job.error || '追踪失败');
      $('trPhase').textContent = '追踪失败';
      $('trList').innerHTML = '<div class="empty-tip">追踪失败</div>';
      return;
    }
    trRender(job);
    $('trPhase').textContent = job.partial ? '追踪完成（部分）' : '追踪完成';
    $('trMeta').textContent = `${job.target} · ${(job.hops || []).length} 跳`;
    if (job.error) trShowError(job.error);
    try { localStorage.setItem('netping_tr_last', JSON.stringify(job)); } catch (e) { /* ignore */ }
  } catch (err) {
    $('trStart').disabled = false;
    $('trStart').textContent = '开始追踪';
    localStorage.removeItem('netping_tr_job');
    trShowError(err.message);
  }
}

async function trStart() {
  trShowError('');
  const target = $('trTarget').value.trim();
  if (!target) { trShowError('请填写目标地址'); return; }
  const maxHops = Number($('trMaxHops').value) || 20;
  const timeoutMs = Number($('trTimeout').value) || 500;

  $('trStart').disabled = true;
  $('trStart').textContent = '追踪中…';
  $('trPhase').textContent = '追踪中…';
  $('trMeta').textContent = target;
  $('trList').innerHTML = '<div class="empty-tip">正在追踪，可能需要几秒…</div>';

  try {
    const created = await api('/api/traceroute', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target, max_hops: maxHops, timeout_ms: timeoutMs }),
    });
    localStorage.setItem('netping_tr_job', JSON.stringify({ id: created.id }));
    trPoll(created.id);
  } catch (err) {
    $('trStart').disabled = false;
    $('trStart').textContent = '开始追踪';
    trShowError(err.message);
    $('trPhase').textContent = '追踪失败';
  }
}

function trBind() {
  if (!$('trStart')) return;
  $('trStart').addEventListener('click', trStart);
  $('trTarget').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') trStart();
  });
}

trBind();

/* 刷新后：有运行中的追踪任务就接回轮询 */
(function trRestore() {
  let saved = null;
  try { saved = JSON.parse(localStorage.getItem('netping_tr_job') || 'null'); } catch (e) { /* ignore */ }
  if (saved && saved.id) {
    $('trStart').disabled = true;
    $('trStart').textContent = '追踪中…';
    trPoll(saved.id);
    return;
  }
  // 无运行任务：恢复上次结果
  try {
    const raw = localStorage.getItem('netping_tr_last');
    if (!raw) return;
    const data = JSON.parse(raw);
    if (data && data.hops) {
      trRender(data);
      $('trPhase').textContent = '上次结果';
      $('trMeta').textContent = `${data.target || ''} · ${data.hops.length} 跳`;
    }
  } catch (e) { /* ignore */ }
})();
