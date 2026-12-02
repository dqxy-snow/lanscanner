'use strict';

/* 端口探测面板：单目标 + 多目标矩阵。job 模式，前端轮询，刷新可续。 */

let pcResults = [];
let pcStatus = 'all';
let pcMode = 'single';
let pcJobTimer = null;
let pcLastMatrix = null;

const PC_STATE_LABEL = {
  open: '开放', closed: '关闭', timeout: '超时', dns_error: '域名错误', error: '失败',
};
const PC_STATE_CLASS = {
  open: 'c-online', closed: 'c-off', timeout: 'c-conflict',
  dns_error: 'c-conflict', error: 'c-conflict',
};
const PM_STATE_CLASS = {
  open: 'cell-open', closed: 'cell-closed', timeout: 'cell-timeout',
  dns_error: 'cell-timeout', error: 'cell-timeout',
};
const PM_STATE_CHAR = {
  open: '开', closed: '关', timeout: '×', dns_error: '×', error: '×',
};

/* 常见端口 → 服务名 */
const PC_SERVICE = {
  20: 'FTP-Data', 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
  67: 'DHCP', 69: 'TFTP', 80: 'HTTP', 110: 'POP3', 111: 'RPCbind', 123: 'NTP',
  135: 'RPC', 137: 'NetBIOS', 139: 'NetBIOS', 143: 'IMAP', 161: 'SNMP',
  389: 'LDAP', 443: 'HTTPS', 445: 'SMB', 465: 'SMTPS', 514: 'Syslog',
  587: 'SMTP', 636: 'LDAPS', 873: 'Rsync', 993: 'IMAPS', 995: 'POP3S',
  1433: 'MSSQL', 1521: 'Oracle', 2049: 'NFS', 2181: 'ZooKeeper',
  2375: 'Docker', 2379: 'etcd', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL',
  5900: 'VNC', 6379: 'Redis', 8080: 'HTTP-Alt', 8443: 'HTTPS-Alt',
  9000: 'PHP-FPM', 9200: 'Elasticsearch', 11211: 'Memcached', 27017: 'MongoDB',
};

/* 高危端口（开放即提示风险） */
const PC_HIGH_RISK = new Set([
  23, 135, 137, 139, 445, 1433, 2049, 2375, 3389, 5900, 6379, 9200, 11211, 27017,
]);

function pcServiceOf(port) {
  return PC_SERVICE[port] || '';
}

function pcParsePorts(text) {
  if (!text) return [];
  const parts = text.split(/[\s,;]+/).filter(Boolean);
  const ports = new Set();
  for (const part of parts) {
    const range = part.match(/^(\d+)-(\d+)$/);
    if (range) {
      let a = Number(range[1]);
      let b = Number(range[2]);
      if (a > b) [a, b] = [b, a];
      if (a < 1 || b > 65535) return null;
      for (let i = a; i <= b; i += 1) ports.add(i);
    } else if (/^\d+$/.test(part)) {
      const value = Number(part);
      if (value < 1 || value > 65535) return null;
      ports.add(value);
    } else {
      return null;
    }
  }
  return [...ports].sort((a, b) => a - b);
}

function pcUpdateHint() {
  const hint = $('pcHint');
  if (!hint) return;
  const ports = pcParsePorts($('pcPorts').value.trim());
  const limit = pcMode === 'multi' ? 30 : 2000;
  if (ports === null) {
    hint.className = 'hint strong';
    hint.textContent = '端口格式无法识别：用逗号/空格分隔，范围写 1-1024';
    return;
  }
  if (ports.length > limit) {
    hint.className = 'hint strong';
    hint.textContent = `共 ${ports.length} 个端口，超过上限 ${limit}`;
    return;
  }
  hint.className = 'hint';
  if (pcMode === 'multi') {
    hint.textContent = ports.length ? `共 ${ports.length} 列端口` : '端口作为表头，最多 30 列';
  } else {
    hint.textContent = ports.length
      ? `共 ${ports.length} 个端口，将并发探测`
      : '支持逗号/空格分隔，支持范围 1-1024，单次最多 2000 个';
  }
}

function pcFillDefaults() {
  const hostEl = $('pcHost');
  if (!hostEl) return;
  if (!hostEl.value.trim()) {
    const nic = (typeof state !== 'undefined' && state.info && state.info.primary)
      ? state.info.primary : null;
    if (nic) hostEl.value = nic.gateway || nic.ip || '';
  }
  pcUpdateHint();
}

function pcSetMode(mode) {
  pcMode = mode;
  document.querySelectorAll('[data-pcmode]').forEach((b) => {
    b.classList.toggle('active', b.dataset.pcmode === mode);
  });
  const single = mode === 'single';
  if ($('pcHost')) $('pcHost').hidden = !single;
  if ($('pcHosts')) $('pcHosts').hidden = single;
  if ($('pcSingle')) $('pcSingle').hidden = !single;
  if ($('pcMulti')) $('pcMulti').hidden = single;
  pcUpdateHint();
  if (single) pcFillDefaults();
}

function pcShowError(message) {
  const box = $('pcError');
  if (!box) return;
  if (!message) { box.hidden = true; box.textContent = ''; return; }
  box.hidden = false;
  box.textContent = message;
}

function pcSetRunning(running) {
  if ($('pcStart')) {
    $('pcStart').disabled = running;
    $('pcStart').textContent = running ? '探测中…' : '开始探测';
  }
  setModeBusy('portcheck', running);
  if (running && $('pmExport')) $('pmExport').disabled = true;
}

function pcRenderSummary(data) {
  const results = data.results || [];
  const open = results.filter((r) => r.state === 'open').length;
  const closed = results.filter((r) => r.state === 'closed').length;
  const fail = results.length - open - closed;
  $('pcTotal').textContent = data.total != null ? data.total : results.length;
  $('pcOpen').textContent = open;
  $('pcClosed').textContent = closed;
  $('pcFail').textContent = fail;
  $('pcElapsed').textContent = data.elapsed_ms != null ? `${data.elapsed_ms} ms` : '—';
}

function pcRenderRows(rows) {
  const body = $('pcTbody');
  if (!body) return;
  if (!rows || !rows.length) {
    body.innerHTML = '<tr class="empty"><td colspan="5">暂无数据</td></tr>';
    return;
  }
  body.innerHTML = rows.map((row) => {
    const svc = pcServiceOf(row.port);
    const risk = row.state === 'open' && PC_HIGH_RISK.has(row.port);
    const svcCell = svc
      ? `${esc(svc)}${risk ? ' <span class="risk">高危</span>' : ''}`
      : '—';
    return `<tr>
      <td class="ip">${esc(String(row.port))}</td>
      <td>${svcCell}</td>
      <td class="${PC_STATE_CLASS[row.state] || ''}">${esc(PC_STATE_LABEL[row.state] || row.state)}</td>
      <td>${row.rtt != null ? `${row.rtt} ms` : '—'}</td>
      <td>${esc(row.note || '')}</td>
    </tr>`;
  }).join('');
}

function pcFilter() {
  let rows = pcResults;
  if (pcStatus === 'open') rows = rows.filter((r) => r.state === 'open');
  else if (pcStatus === 'closed') rows = rows.filter((r) => r.state === 'closed');
  else if (pcStatus === 'fail') rows = rows.filter((r) => !['open', 'closed'].includes(r.state));
  pcRenderRows(rows);
}

function pmRender(data) {
  const cols = data.columns || [];
  const rows = data.matrix || [];
  const wrap = $('pmMatrix');
  if (!wrap) return;
  if (!cols.length || !rows.length) {
    wrap.innerHTML = '<div class="empty-tip">暂无数据</div>';
    return;
  }
  pcLastMatrix = data;
  if ($('pmExport')) $('pmExport').disabled = data.state === 'running';
  let html = '<table class="matrix"><thead><tr><th class="corner">IP / 端口</th>';
  for (const p of cols) {
    const svc = pcServiceOf(p);
    html += `<th>${p}${svc ? `<small>${esc(svc)}</small>` : ''}</th>`;
  }
  html += '</tr></thead><tbody>';
  for (const row of rows) {
    html += `<tr><td class="row-host">${esc(row.host)}</td>`;
    for (const p of cols) {
      const st = row.cells[String(p)];
      if (st == null) { html += '<td class="cell cell-na">-</td>'; continue; }
      const label = PC_STATE_LABEL[st] || st;
      html += `<td class="cell ${PM_STATE_CLASS[st] || ''}" title="${esc(`${row.host}:${p} ${label}`)}">${PM_STATE_CHAR[st] || '?'}</td>`;
    }
    html += '</tr>';
  }
  html += '</tbody></table>';
  wrap.innerHTML = html;
}

function csvCell(value) {
  const text = value === null || value === undefined ? '' : String(value);
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

function pmExportCsv() {
  const data = pcLastMatrix;
  if (!data || !data.columns || !data.matrix) return;
  const cols = data.columns;
  const lines = ['主机,' + cols.map((p) => {
    const svc = pcServiceOf(p);
    return svc ? `${p} ${svc}` : String(p);
  }).join(',')];
  for (const row of data.matrix) {
    const cells = cols.map((p) => PC_STATE_LABEL[row.cells[String(p)]] || '');
    lines.push([row.host, ...cells].map(csvCell).join(','));
  }
  const blob = new Blob(['﻿' + lines.join('\r\n')],
    { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '');
  link.href = url;
  link.download = `端口矩阵_${stamp}.csv`;
  link.click();
  URL.revokeObjectURL(url);
}

async function pcPollSingle(id) {
  clearTimeout(pcJobTimer);
  try {
    const job = await api(`/api/portcheck/${id}`);
    pcResults = job.results || [];
    pcRenderSummary(job);
    pcFilter();
    const pct = Math.round((job.done / Math.max(1, job.total)) * 100);
    $('pcProgressFill').style.width = `${pct}%`;
    $('pcProgressText').textContent = `${job.done} / ${job.total}`;
    if (job.state === 'running') {
      $('pcPhase').textContent = '探测中…';
      $('pcMeta').textContent = `目标 ${job.host} · ${job.done}/${job.total} · 开放 ${job.open || 0}`;
      pcJobTimer = setTimeout(() => pcPollSingle(id), 500);
    } else {
      pcSetRunning(false);
      $('pcPhase').textContent = job.state === 'error' ? '探测失败' : '探测完成';
      $('pcMeta').textContent = `目标 ${job.host} · 共 ${job.total} 个端口 · 开放 ${job.open || 0} 个`;
      $('pcExport').disabled = !pcResults.length;
      localStorage.removeItem('netping_pc_job');
      if (job.state !== 'error') {
        try { localStorage.setItem('netping_pc_last_single', JSON.stringify(job)); } catch (e) { /* ignore */ }
      }
      if (job.state === 'error') pcShowError(job.error || '探测失败');
    }
  } catch (err) {
    pcSetRunning(false);
    localStorage.removeItem('netping_pc_job');
    pcShowError(err.message);
  }
}

async function pcPollMulti(id) {
  clearTimeout(pcJobTimer);
  try {
    const job = await api(`/api/portmatrix/${id}`);
    pmRender(job);
    if (job.state === 'running') {
      $('pmPhase').textContent = '探测中…';
      $('pmMeta').textContent = `已完成 ${job.done || 0} / ${job.host_count} 台`;
      pcJobTimer = setTimeout(() => pcPollMulti(id), 500);
    } else {
      pcSetRunning(false);
      $('pmPhase').textContent = job.state === 'error' ? '探测失败' : '探测完成';
      $('pmMeta').textContent = `${job.host_count} 台 × ${job.port_count} 端口`;
      localStorage.removeItem('netping_pc_job');
      if (job.state !== 'error') {
        try { localStorage.setItem('netping_pc_last_multi', JSON.stringify(job)); } catch (e) { /* ignore */ }
      }
      if (job.state === 'error') pcShowError(job.error || '探测失败');
    }
  } catch (err) {
    pcSetRunning(false);
    localStorage.removeItem('netping_pc_job');
    pcShowError(err.message);
  }
}

async function pcStart() {
  pcShowError('');
  const portsText = $('pcPorts').value.trim();
  if (!portsText) { pcShowError('请填写端口号'); return; }
  const parsed = pcParsePorts(portsText);
  if (parsed === null) { pcShowError('端口格式无法识别'); return; }
  if (!parsed.length) { pcShowError('请填写至少一个端口'); return; }

  const timeout = Number($('pcTimeout').value) || 2;

  if (pcMode === 'single') {
    const host = $('pcHost').value.trim();
    if (!host) { pcShowError('请填写目标地址'); return; }
    if (parsed.length > 2000) { pcShowError(`端口 ${parsed.length} 个，超过上限 2000`); return; }
    pcSetRunning(true);
    pcResults = [];
    pcStatus = 'all';
    document.querySelectorAll('[data-pcstatus]').forEach((b) => {
      b.classList.toggle('active', b.dataset.pcstatus === 'all');
    });
    $('pcTbody').innerHTML = '<tr class="empty"><td colspan="5">正在探测…</td></tr>';
    $('pcPhase').textContent = '探测中…';
    $('pcProgressFill').style.width = '0%';
    $('pcExport').disabled = true;
    try {
      const created = await api('/api/portcheck', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ host, ports: portsText, timeout }),
      });
      localStorage.setItem('netping_pc_job', JSON.stringify({ kind: 'single', id: created.id }));
      pcPollSingle(created.id);
    } catch (err) {
      pcSetRunning(false);
      pcShowError(err.message);
      $('pcTbody').innerHTML = '<tr class="empty"><td colspan="5">探测失败</td></tr>';
    }
    return;
  }

  const hosts = $('pcHosts').value.trim();
  if (!hosts) { pcShowError('请填写目标地址（每行一个）'); return; }
  const hostCount = hosts.split(/[\s,;]+/).filter(Boolean).length;
  if (hostCount > 50) { pcShowError(`目标 ${hostCount} 个，超过上限 50`); return; }
  if (parsed.length > 30) { pcShowError(`端口 ${parsed.length} 个，超过 30 列`); return; }

  pcSetRunning(true);
  pcLastMatrix = null;
  $('pmExport').disabled = true;
  $('pmPhase').textContent = '探测中…';
  $('pmMeta').textContent = `${hostCount} 台 × ${parsed.length} 端口`;
  $('pmMatrix').innerHTML = '<div class="empty-tip">正在探测…</div>';
  try {
    const created = await api('/api/portmatrix', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ hosts, ports: portsText, timeout }),
    });
    localStorage.setItem('netping_pc_job', JSON.stringify({ kind: 'multi', id: created.id }));
    pcPollMulti(created.id);
  } catch (err) {
    pcSetRunning(false);
    pcShowError(err.message);
    $('pmMatrix').innerHTML = '<div class="empty-tip">探测失败</div>';
  }
}

function pcExport() {
  if (!pcResults.length) return;
  const lines = ['端口,状态,耗时(ms),说明'];
  for (const row of pcResults) {
    lines.push([
      row.port,
      PC_STATE_LABEL[row.state] || row.state,
      row.rtt != null ? row.rtt : '',
      (row.note || '').replace(/,/g, '，'),
    ].join(','));
  }
  const blob = new Blob(['\ufeff' + lines.join('\r\n')],
    { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '');
  const hostName = (($('pcHost') && $('pcHost').value.trim()) || '结果')
    .replace(/[:/\\?*"<>|]/g, '_');
  link.href = url;
  link.download = `端口探测_${hostName}_${stamp}.csv`;
  link.click();
  URL.revokeObjectURL(url);
}

function pcBind() {
  if (!$('pcStart')) return;

  $('pcStart').addEventListener('click', pcStart);
  $('pcPorts').addEventListener('input', pcUpdateHint);
  $('pcExport').addEventListener('click', pcExport);
  $('pmExport').addEventListener('click', pmExportCsv);
  $('pcHost').addEventListener('keydown', (event) => {
    if (event.key === 'Enter') pcStart();
  });
  $('pcPorts').addEventListener('keydown', (event) => {
    if (event.key === 'Enter') pcStart();
  });

  document.querySelectorAll('[data-pcmode]').forEach((btn) => {
    btn.addEventListener('click', () => pcSetMode(btn.dataset.pcmode));
  });

  $('pcChipCommon').addEventListener('click', () => {
    $('pcPorts').value = '22,80,443,3306,3389,8080';
    pcUpdateHint();
  });
  $('pcChipWeb').addEventListener('click', () => {
    $('pcPorts').value = '80,443,8080,8443';
    pcUpdateHint();
  });
  $('pcChipClear').addEventListener('click', () => {
    $('pcPorts').value = '';
    pcUpdateHint();
    $('pcPorts').focus();
  });

  document.querySelectorAll('[data-pcstatus]').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('[data-pcstatus]').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      pcStatus = btn.dataset.pcstatus;
      pcFilter();
    });
  });
}

pcBind();

/* 刷新后：有运行中的 job 就接回轮询，否则恢复上次结果 */
(function pcRestore() {
  let saved = null;
  try { saved = JSON.parse(localStorage.getItem('netping_pc_job') || 'null'); } catch (e) { /* ignore */ }
  if (saved && saved.id) {
    pcSetRunning(true);
    if (saved.kind === 'multi') {
      pcSetMode('multi');
      $('pmMatrix').innerHTML = '<div class="empty-tip">正在探测…</div>';
      pcPollMulti(saved.id);
    } else {
      pcPollSingle(saved.id);
    }
    return;
  }
  // 无运行任务：恢复上次完成结果
  try {
    const singleRaw = localStorage.getItem('netping_pc_last_single');
    if (singleRaw) {
      const data = JSON.parse(singleRaw);
      pcResults = data.results || [];
      pcRenderSummary(data);
      pcFilter();
      $('pcPhase').textContent = '上次结果';
      $('pcExport').disabled = !pcResults.length;
    }
  } catch (e) { /* ignore */ }
  try {
    const multiRaw = localStorage.getItem('netping_pc_last_multi');
    if (multiRaw) {
      const data = JSON.parse(multiRaw);
      pmRender(data);
      $('pmPhase').textContent = '上次结果';
      $('pmMeta').textContent = `${data.host_count} 台 × ${data.port_count} 端口`;
    }
  } catch (e) { /* ignore */ }
})();
