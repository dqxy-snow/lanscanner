'use strict';

/* 长 Ping 面板。复用 app.js 里的 $ / esc / api / estimateTargets。 */

const lp = {
  jobId: null,
  timer: null,
  running: false,
  sort: 'ip',
  page: 1,
  size: 100,
  pages: 1,
};

const LP_STATE_TEXT = {
  pending: '准备中',
  running: '采集中',
  stopping: '正在停止',
  stopped: '已停止',
  done: '已完成',
  error: '出错',
};

const SPARK_CHARS = '▁▂▃▄▅▆▇█';

function fmtNum(value, digits) {
  if (value === null || value === undefined || value === '') return '—';
  const num = Number(value);
  if (Number.isNaN(num)) return '—';
  return digits === undefined ? String(num) : num.toFixed(digits);
}

function sparkline(samples) {
  if (!samples || !samples.length) return '<span style="color:#c3c8d0">—</span>';
  const values = samples.filter((v) => v !== null && v !== undefined);
  if (!values.length) return '<span style="color:#c3c8d0">全超时</span>';
  const min = Math.min(...values);
  const max = Math.max(...values);
  const span = max - min || 1;
  return samples.slice(-32).map((v) => {
    if (v === null || v === undefined) {
      return '<span style="color:#d1d5db">·</span>';
    }
    const index = Math.min(7, Math.floor((v - min) / span * 7));
    return SPARK_CHARS[index];
  }).join('');
}

/* ---------------- 模式切换 ---------------- */

function switchMode(mode) {
  try { localStorage.setItem('netping_mode', mode); } catch (e) { /* ignore */ }
  document.querySelectorAll('.mode').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.mode === mode);
  });
  ['scan', 'longping', 'portcheck', 'traceroute', 'history', 'patrol'].forEach((m) => {
    const view = $('view-' + m);
    if (view) view.hidden = m !== mode;
  });
  if (mode === 'longping') lpFillDefaults();
  if (mode === 'portcheck' && typeof pcFillDefaults === 'function') pcFillDefaults();
  if (mode === 'traceroute' && typeof trFillDefaults === 'function') trFillDefaults();
  if (mode === 'history' && typeof histLoad === 'function') histLoad();
  if (mode === 'patrol' && typeof ptInit === 'function') ptInit();
}

function lpCurrentNic() {
  if (typeof state === 'undefined' || !state.info) return null;
  const ip = $('nicSelect') ? $('nicSelect').value : '';
  return state.info.nics.find((n) => n.ip === ip) || state.info.primary || null;
}

function lpFillDefaults() {
  const nic = lpCurrentNic();
  if (!nic) return;
  if (!$('lpTargets').value.trim() && nic.gateway) {
    $('lpTargets').value = nic.gateway;
  }
  lpUpdateHint();
}

function lpUpdateHint() {
  const text = $('lpTargets').value;
  const hint = $('lpTargetHint');
  const count = estimateTargets(text);
  if (count === null) {
    hint.className = 'hint strong';
    hint.textContent = '格式无法识别：每行或每段填一个地址，支持 192.168.1.1、'
      + '网段 192.168.1.0/24、范围 192.168.1.1-254';
    return;
  }
  if (count > 256) {
    hint.className = 'hint strong';
    hint.textContent = `共 ${count} 个目标，超过长 Ping 上限 256。建议先用快速扫描定位在线设备，再对重点地址做长 Ping`;
    return;
  }
  const interval = Number($('lpInterval').value) || 1;
  const duration = Number($('lpDuration').value);
  const perRound = Math.max(1, Math.ceil(count / 128));
  const total = duration ? Math.round(duration / interval) : 0;
  hint.className = 'hint';
  hint.textContent = `共 ${count} 个目标 · 每 ${interval} 秒一轮`
    + (total ? ` · 约 ${total} 轮` : ' · 手动停止')
    + (perRound > 1 ? ` · 分批探测` : '');
}

/* ---------------- 启停 ---------------- */

function lpSetRunning(running) {
  lp.running = running;
  $('lpStart').disabled = running;
  $('lpStop').disabled = !running;
  $('lpStart').textContent = running ? '采集中…' : '开始长 Ping';
}

function lpShowError(message) {
  const box = $('lpError');
  if (!message) { box.hidden = true; box.textContent = ''; return; }
  box.hidden = false;
  box.textContent = message;
}

async function lpStart() {
  lpShowError('');
  const targets = $('lpTargets').value.trim();
  if (!targets) { lpShowError('请先填写目标地址或网段'); return; }

  const count = estimateTargets(targets);
  if (count !== null && count > 256) {
    lpShowError(`目标 ${count} 个，超过上限 256，请缩小范围`);
    return;
  }

  const interval = Number($('lpInterval').value) || 1;
  const payload = {
    targets,
    interval,
    duration: Number($('lpDuration').value) || 0,
    concurrency: Number($('lpConcurrency').value) || 128,
    timeout: Math.min(0.9, interval * 0.85),
  };

  lpSetRunning(true);
  lp.jobId = null;
  lp.page = 1;
  $('lpTbody').innerHTML = '<tr class="empty"><td colspan="10">正在初始化…</td></tr>';
  $('lpExport').disabled = true;

  try {
    const created = await api('/api/longping', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    lp.jobId = created.id;
    lpPoll();
  } catch (err) {
    lpSetRunning(false);
    lpShowError(err.message);
    $('lpTbody').innerHTML = '<tr class="empty"><td colspan="10">未能启动</td></tr>';
  }
}

function lpPoll() {
  clearTimeout(lp.timer);
  lp.timer = setTimeout(lpTick, 1000);
}

async function lpTick() {
  if (!lp.jobId) return;
  try {
    const snap = await api(`/api/longping/${lp.jobId}`);
    lpRender(snap);
    lpLoadRows();
    if (['running', 'stopping', 'pending'].includes(snap.state)) {
      lpPoll();
    } else {
      lpSetRunning(false);
      $('lpExport').disabled = false;
      lpLoadRows();
    }
  } catch (err) {
    lpSetRunning(false);
    lpShowError('获取进度失败：' + err.message);
  }
}

function lpRender(snap) {
  const summary = snap.summary || {};
  const stateText = LP_STATE_TEXT[snap.state] || snap.state;
  $('lpPhase').textContent = `${stateText} · 第 ${snap.rounds || 0} 轮`;
  $('lpProgressText').textContent = snap.duration
    ? `${Math.round((snap.progress || 0) * 100)}%`
    : `${snap.elapsed || 0}s`;

  const fill = snap.duration
    ? `${Math.round((snap.progress || 0) * 100)}%`
    : (snap.state === 'running' ? '100%' : '0%');
  $('lpProgressFill').style.width = fill;

  const bits = [
    `已用 ${snap.elapsed}s`,
    `间隔 ${snap.interval}s`,
    `目标 ${snap.total}`,
  ];
  if (snap.duration) bits.push(`总时长 ${snap.duration}s`);
  if (snap.error) bits.push(`错误：${snap.error}`);
  if (snap.probe_error) bits.push(`探测异常：${snap.probe_error}`);
  $('lpMeta').textContent = bits.join(' · ');

  $('lpTotal').textContent = summary.total || 0;
  $('lpAlive').textContent = summary.alive || 0;
  $('lpDead').textContent = summary.dead || 0;
  $('lpLoss').textContent = `${fmtNum(summary.avg_loss, 2)}%`;
  $('lpRtt').textContent = summary.avg_rtt === null || summary.avg_rtt === undefined
    ? '—' : `${fmtNum(summary.avg_rtt, 1)} ms`;
  $('lpGrade').textContent = summary.grade || '—';

  const worstBox = $('lpWorst');
  const worst = summary.worst;
  const items = [];
  if (worst && (worst.loss_rate > 0 || worst.jitter > 3)) {
    items.push(`最差目标：<b>${esc(worst.ip)}</b> · 丢包 ${fmtNum(worst.loss_rate, 2)}%`
      + ` · 抖动 ${fmtNum(worst.jitter, 2)} ms · 评级 ${esc(worst.grade)}`);
  }
  if (summary.alive > 0 && (summary.unreachable_rate || 0) >= 20) {
    items.push(`${summary.dead} 个地址始终无响应（占 ${fmtNum(summary.unreachable_rate, 1)}%），`
      + `可能本来就没有设备，未计入平均丢包与评级`);
  }
  if (items.length) {
    worstBox.hidden = false;
    worstBox.innerHTML = '<ul>' + items.map((text) => `<li>${text}</li>`).join('') + '</ul>';
  } else {
    worstBox.hidden = true;
  }
}

/* ---------------- 结果表 ---------------- */

async function lpLoadRows() {
  if (!lp.jobId) return;
  const params = new URLSearchParams({
    sort: lp.sort,
    page: String(lp.page),
    size: String(lp.size),
  });
  try {
    const data = await api(`/api/longping/${lp.jobId}/targets?${params}`);
    lp.pages = data.pages;
    if (lp.page > data.pages) { lp.page = data.pages; return lpLoadRows(); }
    lpRenderRows(data.rows);
    lpRenderPager(data);
  } catch (err) {
    $('lpTbody').innerHTML = '<tr class="empty"><td colspan="10">'
      + esc('加载失败：' + err.message) + '</td></tr>';
  }
}

function lpRenderRows(rows) {
  const body = $('lpTbody');
  if (!rows || !rows.length) {
    body.innerHTML = '<tr class="empty"><td colspan="10">暂无数据</td></tr>';
    return;
  }
  body.innerHTML = rows.map((row) => {
    const lossClass = row.loss_rate >= 10 ? 'c-conflict'
      : (row.loss_rate >= 1 ? '' : 'c-online');
    return `<tr>
      <td class="ip">${esc(row.ip)}</td>
      <td><span class="grade ${row.level}">${esc(row.grade)}</span></td>
      <td class="${lossClass}">${fmtNum(row.loss_rate, 2)}%</td>
      <td>${row.sent} / ${row.received}</td>
      <td>${fmtNum(row.min_rtt, 1)}</td>
      <td>${fmtNum(row.avg_rtt, 1)}</td>
      <td>${fmtNum(row.max_rtt, 1)}</td>
      <td>${fmtNum(row.jitter, 1)}</td>
      <td>${row.max_consecutive_lost}</td>
      <td class="spark" title="最近 ${(row.samples || []).length} 次探测">${sparkline(row.samples)}</td>
    </tr>`;
  }).join('');
}

function lpRenderPager(data) {
  $('lpPageInfo').textContent = data.total
    ? `第 ${data.page} / ${data.pages} 页 · 共 ${data.total} 条`
    : '共 0 条';
  $('lpPrev').disabled = data.page <= 1;
  $('lpNext').disabled = data.page >= data.pages;
}

async function lpStop() {
  if (!lp.jobId) return;
  $('lpStop').disabled = true;
  try {
    await api(`/api/longping/${lp.jobId}/stop`, { method: 'POST' });
    $('lpPhase').textContent = '正在停止…';
  } catch (err) {
    lpShowError('停止失败：' + err.message);
  }
}

function lpExport() {
  if (!lp.jobId) return;
  window.location.href = `/api/longping/${lp.jobId}/export.csv`;
}

/* ---------------- 绑定 ---------------- */

function lpBind() {
  document.querySelectorAll('.mode').forEach((btn) => {
    btn.addEventListener('click', () => switchMode(btn.dataset.mode));
  });

  $('lpStart').addEventListener('click', lpStart);
  $('lpStop').addEventListener('click', lpStop);
  $('lpExport').addEventListener('click', lpExport);
  $('lpTargets').addEventListener('input', lpUpdateHint);
  $('lpInterval').addEventListener('change', lpUpdateHint);
  $('lpDuration').addEventListener('change', lpUpdateHint);

  $('lpChipGateway').addEventListener('click', () => {
    const nic = lpCurrentNic();
    if (nic && nic.gateway) {
      $('lpTargets').value = nic.gateway;
      lpUpdateHint();
    } else {
      lpShowError('未获取到本机默认网关');
    }
  });

  $('lpChipLocal').addEventListener('click', () => {
    const nic = lpCurrentNic();
    if (nic) {
      $('lpTargets').value = nic.network;
      lpUpdateHint();
    }
  });

  $('lpChipClear').addEventListener('click', () => {
    $('lpTargets').value = '';
    lpUpdateHint();
    $('lpTargets').focus();
  });

  document.querySelectorAll('[data-lpsort]').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('[data-lpsort]').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      lp.sort = btn.dataset.lpsort;
      lp.page = 1;
      lpLoadRows();
    });
  });

  $('lpPrev').addEventListener('click', () => {
    if (lp.page > 1) { lp.page -= 1; lpLoadRows(); }
  });
  $('lpNext').addEventListener('click', () => {
    if (lp.page < lp.pages) { lp.page += 1; lpLoadRows(); }
  });
}

lpBind();

/* 支持 ?lp=<任务号> 直接打开某次长 Ping 结果；刷新页面后自动恢复正在运行的任务 */
(function lpRestore() {
  const preset = new URLSearchParams(location.search).get('lp');
  if (preset) {
    switchMode('longping');
    lp.jobId = preset;
    $('lpExport').disabled = false;
    lpTick();
    return;
  }
  // 刷新后自动恢复正在运行的长 Ping，避免"任务还在跑但界面空了"
  api('/api/longping/recent').then((data) => {
    const live = (data.items || []).find((j) =>
      ['running', 'pending', 'stopping'].includes(j.state));
    if (!live) return;
    lp.jobId = live.id;
    // 恢复原始目标地址到输入框（覆盖 lpFillDefaults 填的网关）
    if (live.targets) {
      $('lpTargets').value = live.targets;
      lpUpdateHint();
    }
    lpSetRunning(true);
    lpRender(live);
    lpLoadRows();
    lpTick();
  }).catch(() => {});
})();

/* 记住当前标签页，刷新后停留在原页而不是跳回首页 */
(function restoreMode() {
  let saved = null;
  try { saved = localStorage.getItem('netping_mode'); } catch (e) { /* ignore */ }
  if (saved && ['scan', 'longping', 'portcheck', 'traceroute'].includes(saved)) {
    switchMode(saved);
  }
})();
