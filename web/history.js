'use strict';

/* 历史对比面板。复用 app.js 里的 $ / esc / api。 */

function histShowError(message) {
  const box = $('histError');
  if (!box) return;
  if (!message) { box.hidden = true; box.textContent = ''; return; }
  box.hidden = false;
  box.textContent = message;
}

function histFillSelects(items) {
  const base = $('histBase');
  const target = $('histTarget');
  if (!base || !target) return;
  if (!items.length) {
    const empty = '<option value="">暂无快照（先扫描一次）</option>';
    base.innerHTML = empty;
    target.innerHTML = empty;
    return;
  }
  const opts = items.map((s) =>
    `<option value="${s.id}">#${s.id} · ${esc(s.created_at)} · ${esc(s.targets || '')} (${s.host_count}台/${s.online_count}在线)</option>`
  ).join('');
  base.innerHTML = opts;
  target.innerHTML = opts;
  // 列表倒序（最新在前）：基准取最早，目标取最新
  base.value = String(items[items.length - 1].id);
  target.value = String(items[0].id);
}

async function histLoad() {
  histShowError('');
  try {
    const data = await api('/api/history');
    histFillSelects(data.items || []);
  } catch (err) {
    histShowError('加载历史失败：' + err.message);
  }
}

function histTable(rows) {
  return `<div class="table-wrap"><table class="hosts"><thead><tr>
    <th>IP 地址</th><th>MAC</th><th>状态</th><th>厂商</th><th>主机名</th>
  </tr></thead><tbody>${rows.map((r) => `<tr>
    <td class="ip">${esc(r.ip)}</td>
    <td class="mac">${esc(r.mac || '')}</td>
    <td>${esc(r.status || '')}</td>
    <td>${esc(r.vendor || '')}</td>
    <td>${esc(r.hostname || '')}</td>
  </tr>`).join('')}</tbody></table></div>`;
}

function histRender(d) {
  $('histAdded').textContent = d.summary.added;
  $('histRemoved').textContent = d.summary.removed;
  $('histChanged').textContent = d.summary.changed;

  const parts = [];
  parts.push(`<p class="hint" style="margin-bottom:10px">对比：<b>${esc(d.base.created_at)}</b> → <b>${esc(d.target.created_at)}</b></p>`);

  if (d.added.length) {
    parts.push(`<h3 class="hist-sub c-online">新增设备 ${d.added.length}</h3>`);
    parts.push(histTable(d.added));
  }
  if (d.removed.length) {
    parts.push(`<h3 class="hist-sub c-off">下线设备 ${d.removed.length}</h3>`);
    parts.push(histTable(d.removed));
  }
  if (d.changed.length) {
    parts.push(`<h3 class="hist-sub c-conflict">发生变化 ${d.changed.length}</h3>`);
    parts.push(`<div class="table-wrap"><table class="hosts"><thead><tr>
      <th>IP 地址</th><th>变化项</th><th>原值</th><th>新值</th><th>厂商</th><th>主机名</th>
    </tr></thead><tbody>${d.changed.map((c) => {
      const items = [];
      if (c.mac_changed) items.push('MAC');
      if (c.status_changed) items.push('状态');
      return `<tr>
        <td class="ip">${esc(c.ip)}</td>
        <td>${items.join(' / ')}</td>
        <td class="mac">${esc((c.mac_changed ? c.base_mac : c.base_status) || '')}</td>
        <td class="mac">${esc((c.mac_changed ? c.target_mac : c.target_status) || '')}</td>
        <td>${esc(c.vendor || '')}</td>
        <td>${esc(c.hostname || '')}</td>
      </tr>`;
    }).join('')}</tbody></table></div>`);
  }
  if (!d.added.length && !d.removed.length && !d.changed.length) {
    parts.push('<div class="empty-tip">两次扫描之间没有变化</div>');
  }
  $('histResult').innerHTML = parts.join('');
}

async function histDiff() {
  histShowError('');
  const base = $('histBase').value;
  const target = $('histTarget').value;
  if (!base || !target) { histShowError('至少需要两个快照才能对比'); return; }
  if (base === target) { histShowError('请选择两个不同的快照'); return; }
  try {
    const d = await api(`/api/history/diff?base=${base}&target=${target}`);
    if (d.error) { histShowError(d.error); return; }
    histRender(d);
  } catch (err) {
    histShowError('对比失败：' + err.message);
  }
}

function histBind() {
  if (!$('histDiffBtn')) return;
  $('histDiffBtn').addEventListener('click', histDiff);
  $('histRefresh').addEventListener('click', histLoad);
}
histBind();
