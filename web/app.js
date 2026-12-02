'use strict';

const $ = (id) => document.getElementById(id);

const state = {
  jobId: null,
  info: null,
  timer: null,
  polls: 0,
  running: false,
  status: 'all',
  keyword: '',
  page: 1,
  size: 100,
  pages: 1,
  total: 0,
  autoSave: false,
  savedHistory: false,
};

const STATUS_TEXT = { online: '在线', offline: '离线', conflict: '冲突' };

function esc(value) {
  if (value === null || value === undefined) return '';
  return String(value)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

async function api(path, options) {
  const response = await fetch(path, options);
  if (!response.ok) {
    let detail = response.status + ' ' + response.statusText;
    try {
      const payload = await response.json();
      if (payload && payload.detail) {
        detail = typeof payload.detail === 'string'
          ? payload.detail : JSON.stringify(payload.detail);
      }
    } catch (err) { /* 保持默认信息 */ }
    throw new Error(detail);
  }
  return response.json();
}

function showError(message) {
  const box = $('errorBox');
  if (!message) { box.hidden = true; box.textContent = ''; return; }
  box.hidden = false;
  box.textContent = message;
}

/* ---------------- 轻提示 / 主题 / 模式切换 ---------------- */

function toast(message) {
  const host = $('toastHost');
  if (!host || !message) return;
  const item = document.createElement('div');
  item.className = 'toast';
  item.textContent = message;
  host.appendChild(item);
  requestAnimationFrame(() => item.classList.add('show'));
  setTimeout(() => {
    item.classList.remove('show');
    setTimeout(() => item.remove(), 220);
  }, 2600);
}

function setTheme(theme) {
  const next = theme === 'dark' ? 'dark' : 'light';
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem('netping_theme', next); } catch (e) { /* ignore */ }
  const btn = $('btnTheme');
  if (btn) {
    btn.setAttribute('aria-label', next === 'dark' ? '切换到浅色主题' : '切换到深色主题');
    btn.title = next === 'dark' ? '切换到浅色主题' : '切换到深色主题';
  }
}

function initTheme() {
  const btn = $('btnTheme');
  if (!btn) return;
  setTheme(document.documentElement.dataset.theme || 'light');
  btn.addEventListener('click', () => {
    setTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
  });
}

const MODE_TITLES = {
  scan: '快速扫描',
  longping: '长 Ping · 质量测试',
  portcheck: '端口探测',
  traceroute: '路由追踪',
  history: '历史对比',
  patrol: '定时巡检',
};

function switchMode(mode) {
  if (!MODE_TITLES[mode]) return;
  try { localStorage.setItem('netping_mode', mode); } catch (e) { /* ignore */ }
  document.querySelectorAll('.mode').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.mode === mode);
  });
  document.querySelectorAll('main[id^="view-"]').forEach((view) => {
    view.hidden = view.id !== `view-${mode}`;
  });
  document.title = `${MODE_TITLES[mode]} · 局域网扫描工具`;

  if (mode === 'longping' && typeof lpFillDefaults === 'function') lpFillDefaults();
  if (mode === 'portcheck' && typeof pcFillDefaults === 'function') pcFillDefaults();
  if (mode === 'traceroute' && typeof trFillDefaults === 'function') trFillDefaults();
  if (mode === 'history' && typeof histLoad === 'function') histLoad();
  if (mode === 'patrol' && typeof ptInit === 'function') ptInit();
}

function setModeBusy(mode, busy) {
  const btn = document.querySelector(`.mode[data-mode="${mode}"]`);
  if (btn) btn.classList.toggle('has-job', !!busy);
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch (e) {
    try {
      const area = document.createElement('textarea');
      area.value = text;
      area.style.position = 'fixed';
      area.style.opacity = '0';
      document.body.appendChild(area);
      area.select();
      const ok = document.execCommand('copy');
      area.remove();
      return ok;
    } catch (err) {
      return false;
    }
  }
}

/* 记录哪些扫描任务已经写过历史快照，防止刷新/重复打开时写入多条 */
const SAVED_JOBS_KEY = 'netping_saved_jobs';

function savedJobIds() {
  try {
    const raw = JSON.parse(localStorage.getItem(SAVED_JOBS_KEY) || '[]');
    return Array.isArray(raw) ? raw : [];
  } catch (e) {
    return [];
  }
}

function historySavedBefore(jobId) {
  return !!jobId && savedJobIds().includes(jobId);
}

function markHistorySaved(jobId) {
  if (!jobId) return;
  try {
    const ids = savedJobIds().filter((id) => id !== jobId);
    ids.push(jobId);
    while (ids.length > 100) ids.shift();
    localStorage.setItem(SAVED_JOBS_KEY, JSON.stringify(ids));
  } catch (e) { /* ignore */ }
}

/* ---------------- 初始化 ---------------- */

async function loadInfo() {
  const info = await api('/api/info');
  state.info = info;

  const select = $('nicSelect');
  select.innerHTML = '';
  info.nics.forEach((nic, index) => {
    const option = document.createElement('option');
    option.value = nic.ip;
    const tag = nic.is_virtual ? '［虚拟］' : '';
    option.textContent = `${tag}${nic.ip} / ${nic.prefix}`
      + (nic.gateway ? ` · 网关 ${nic.gateway}` : ' · 无网关');
    if (info.primary && nic.ip === info.primary.ip) option.selected = true;
    select.appendChild(option);
  });

  if (!info.nics.length) {
    const option = document.createElement('option');
    option.textContent = '未检测到可用网卡';
    select.appendChild(option);
  }

  // 恢复上次选择的网卡（必须在选项填充之后）
  try {
    const savedNic = localStorage.getItem('netping_field_nicSelect');
    if (savedNic && Array.from(select.options).some((opt) => opt.value === savedNic)) {
      select.value = savedNic;
    }
  } catch (e) { /* ignore */ }

  const caps = $('caps');
  const items = [];
  if (info.capabilities.scapy) {
    items.push('<span class="badge ok">ARP 深度探测就绪</span>');
  } else {
    items.push('<span class="badge warn" title="'
      + esc(info.capabilities.scapy_error || 'Npcap / WinPcap 不可用')
      + '">冲突检测降级</span>');
  }
  if (info.capabilities.raw_icmp) {
    items.push('<span class="badge ok">ICMP 原生引擎</span>');
  } else {
    items.push('<span class="badge warn">管理员权限缺失 · 降级 ping</span>');
  }
  items.push('<span class="badge">厂商库 ' + info.capabilities.oui_count + ' 条</span>');
  caps.innerHTML = items.join('');

  // 缺 Npcap 时给一条常驻说明：说清「能用什么、缺什么、怎么补」，避免用户以为工具坏了
  const hint = $('npcapHint');
  if (hint) {
    let closed = false;
    try { closed = localStorage.getItem('netping_npcap_hint_closed') === '1'; } catch (e) { /* ignore */ }
    hint.hidden = Boolean(info.capabilities.scapy) || closed;
    const closeBtn = $('npcapHintClose');
    if (closeBtn && !closeBtn.dataset.bound) {
      closeBtn.dataset.bound = '1';
      closeBtn.addEventListener('click', () => {
        hint.hidden = true;
        try { localStorage.setItem('netping_npcap_hint_closed', '1'); } catch (e) { /* ignore */ }
      });
    }
  }

  // 只填没有本地保存值的参数，避免刷新后把用户调过的参数恢复成默认值
  const fillDefault = (id, value) => {
    try {
      if (localStorage.getItem('netping_field_' + id) === null) $(id).value = value;
    } catch (e) {
      $(id).value = value;
    }
  };
  fillDefault('concurrency', info.defaults.concurrency);
  fillDefault('timeout', info.defaults.timeout);
  fillDefault('arpRounds', info.defaults.arp_rounds);

  onNicChange();
}

function currentNic() {
  if (!state.info) return null;
  const ip = $('nicSelect').value;
  return state.info.nics.find((n) => n.ip === ip) || null;
}

function onNicChange() {
  const nic = currentNic();
  if (!nic) { $('nicHint').textContent = '—'; return; }
  const parts = [`掩码 ${nic.netmask}`, `广播域 ${nic.network}`];
  if (nic.gateway) parts.push(`网关 ${nic.gateway}`);
  parts.push(`MAC ${nic.mac || '未知'}`);
  $('nicHint').textContent = parts.join(' · ');

  if (!$('targets').value.trim()) {
    $('targets').value = nic.network;
  }
  updateEstimate();
}

/* ---------------- 目标估算 ---------------- */

function countSegment(token) {
  const cidr = token.match(/^(\d+\.\d+\.\d+\.\d+)\/(\d{1,2})$/);
  if (cidr) {
    const prefix = Number(cidr[2]);
    if (prefix >= 31) return 2 ** (32 - prefix);
    return 2 ** (32 - prefix) - 2;
  }
  const range = token.match(/^(\d+\.\d+\.\d+\.\d+)-(\d+\.\d+\.\d+\.\d+)$/);
  if (range) {
    const toInt = (ip) => ip.split('.').reduce((acc, x) => acc * 256 + Number(x), 0);
    return Math.abs(toInt(range[2]) - toInt(range[1])) + 1;
  }
  const shortRange = token.match(/^(\d+\.\d+\.\d+)\.(\d+)-(\d+)$/);
  if (shortRange) {
    return Math.abs(Number(shortRange[3]) - Number(shortRange[2])) + 1;
  }
  if (/^\d+\.\d+\.\d+\.\d+$/.test(token)) return 1;
  return null;
}

function estimateTargets(text) {
  const tokens = (text || '').split(/[,;\s]+/).filter(Boolean);
  let total = 0;
  for (const token of tokens) {
    const n = countSegment(token);
    if (n === null) return null;
    total += n;
  }
  return total;
}

function updateEstimate() {
  const text = $('targets').value;
  const hint = $('targetHint');
  const count = estimateTargets(text);
  if (count === null) {
    hint.className = 'hint strong';
    hint.textContent = '格式无法识别：支持 192.168.1.0/24、192.168.1.1-254、多个用逗号分隔';
    return;
  }
  const concurrency = Math.max(1, Number($('concurrency').value) || 256);
  const timeout = Math.max(0.2, Number($('timeout').value) || 1);
  // ARP 多轮广播是固定开销（约 4~5 秒），只有 ICMP 部分随地址数线性增长
  const arpCost = ($('chkArp').checked && $('chkConflict').checked) ? 5 : 0;
  const seconds = Math.max(1, Math.round(
    arpCost + (count / concurrency) * timeout + 1));
  const pretty = seconds >= 60
    ? `${Math.floor(seconds / 60)} 分 ${seconds % 60} 秒` : `${seconds} 秒`;

  hint.className = count > 8192 ? 'hint strong' : 'hint';
  let extra = '';
  if (count > 65536) extra = ' · 目标过多，可能超出支持上限';
  else if (count > 4096) extra = ' · 大段扫描耗时较长，建议先用较小并发试跑';
  hint.textContent = `预计 ${count} 个地址 · 并发 ${concurrency} · 约 ${pretty}${extra}`;
}

/* ---------------- 扫描控制 ---------------- */

function setRunning(running) {
  state.running = running;
  $('btnScan').disabled = running;
  $('btnCancel').disabled = !running;
  $('btnScan').textContent = running ? '扫描中…' : '开始扫描';
  setModeBusy('scan', running);
}

async function startScan() {
  showError('');
  const targets = $('targets').value.trim();
  if (!targets) { showError('请先填写目标网段'); return; }

  const payload = {
    targets,
    nic_ip: $('nicSelect').value || null,
    concurrency: Number($('concurrency').value) || 256,
    timeout: Number($('timeout').value) || 1,
    arp_rounds: Number($('arpRounds').value) || 3,
    detect_conflict: $('chkConflict').checked,
    resolve_hostname: $('chkHostname').checked,
    use_arp: $('chkArp').checked,
    gateway: $('gateway').value.trim() || null,
  };

  setRunning(true);
  state.polls = 0;
  state.page = 1;
  state.jobId = null;
  state.autoSave = true;
  state.savedHistory = false;
  $('tbody').innerHTML = '<tr class="empty"><td colspan="9">正在准备扫描…</td></tr>';
  $('btnExport').disabled = true;

  try {
    const created = await api('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    state.jobId = created.id;
    state.savedHistory = false;
    state.page = 1;
    poll();
  } catch (err) {
    setRunning(false);
    showError(err.message);
    $('tbody').innerHTML = '<tr class="empty"><td colspan="9">扫描未能启动</td></tr>';
  }
}

function poll() {
  clearTimeout(state.timer);
  state.timer = setTimeout(tick, 400);
}

async function tick() {
  if (!state.jobId) return;
  try {
    const snap = await api(`/api/scan/${state.jobId}`);
    renderProgress(snap);
    state.polls += 1;

    if (state.polls % 4 === 0 || snap.state !== 'running') {
      loadHosts();
    }

    if (snap.state === 'running' || snap.state === 'cancelling' || snap.state === 'pending') {
      poll();
    } else {
      setRunning(false);
      $('btnExport').disabled = false;
      loadHosts();
      // 只保存本次会话真正跑完的扫描；查看历史任务（?job=）不重复写快照
      if (snap.state === 'done' && state.autoSave
          && !state.savedHistory && !historySavedBefore(state.jobId)) {
        state.savedHistory = true;
        api('/api/history', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ job_id: state.jobId }),
        }).then(() => markHistorySaved(state.jobId)).catch(() => {
          state.savedHistory = false;
        });
      }
    }
  } catch (err) {
    setRunning(false);
    showError('获取进度失败：' + err.message);
  }
}

function renderUsageBar(counts) {
  const total = counts.total || 0;
  const online = counts.online || 0;
  const conflict = counts.conflict || 0;
  const onlineOnly = Math.max(0, online - conflict);
  const pct = (value) => (total ? (value / total) * 100 : 0);
  $('usageOnline').style.width = `${pct(onlineOnly)}%`;
  $('usageConflict').style.width = `${pct(conflict)}%`;
  $('usageBar').title = `在线 ${onlineOnly} · 冲突 ${conflict} · 离线 ${Math.max(0, total - online)} / 共 ${total}`;
}

function renderProgress(snap) {
  const counts = snap.counts || {};
  $('phaseText').textContent = snap.phase || '—';
  $('progressText').textContent = `${snap.scanned} / ${counts.total || 0}`;
  $('progressFill').style.width = `${Math.round((snap.progress || 0) * 100)}%`;

  const bits = [`已用 ${snap.elapsed}s`];
  if (snap.arp_duration) bits.push(`ARP ${snap.arp_duration}s`);
  if (snap.icmp_duration) bits.push(`ICMP ${snap.icmp_duration}s`);
  if (snap.error) bits.push(`错误：${snap.error}`);
  $('progressMeta').textContent = bits.join(' · ');

  $('statTotal').textContent = counts.total || 0;
  $('statOnline').textContent = counts.online || 0;
  $('statOffline').textContent = counts.offline || 0;
  $('statConflict').textContent = counts.conflict || 0;
  $('statUsage').textContent = `${counts.usage || 0}%`;
  renderUsageBar(counts);

  const notes = snap.notes || [];
  const box = $('notes');
  if (notes.length) {
    box.hidden = false;
    box.innerHTML = '<ul>' + notes.map((n) => `<li>${esc(n)}</li>`).join('') + '</ul>';
  } else {
    box.hidden = true;
  }

  renderGateway(snap);
}

function renderGateway(snap) {
  const card = $('gatewayCard');
  const gw = snap.gateway;
  if (!gw) { card.hidden = true; return; }
  card.hidden = false;

  $('gwIp').textContent = gw.ip || '未识别';

  const sourceEl = $('gwSource');
  const label = gw.source_label || '';
  sourceEl.textContent = label;
  sourceEl.className = 'gw-source' + (gw.confidence === 'low' ? ' warn' : '');
  sourceEl.hidden = !label;

  $('gwMac').textContent = gw.mac || '—';
  $('gwVendor').textContent = gw.vendor || '';

  let latencyText = '';
  if (gw.ip) {
    if (gw.online === true) {
      latencyText = gw.latency !== null && gw.latency !== undefined
        ? `${gw.latency} ms` : '在线';
    } else if (gw.online === false) {
      latencyText = '无响应';
    } else {
      latencyText = '探测中…';
    }
  }
  $('gwLatency').textContent = latencyText;

  const evidenceEl = $('gwEvidence');
  if (gw.evidence) {
    evidenceEl.hidden = false;
    evidenceEl.textContent = '识别依据：' + gw.evidence;
  } else {
    evidenceEl.hidden = true;
  }

  const candEl = $('gwCandidates');
  const candidates = gw.candidates || [];
  if (candidates.length > 1) {
    candEl.hidden = false;
    candEl.innerHTML = '<span class="gw-cand-label">候选：</span>'
      + candidates.map((item) => {
        const latency = item.latency !== null && item.latency !== undefined
          ? `${item.latency}ms` : '—';
        const title = `评分 ${item.score}`
          + (item.vendor ? ` · ${item.vendor}` : '');
        return `<span class="gw-cand${item.likely ? ' likely' : ''}"`
          + ` title="${esc(title)}">${esc(item.ip)}<i>${esc(latency)}</i></span>`;
      }).join('');
  } else {
    candEl.hidden = true;
  }
}

async function cancelScan() {
  if (!state.jobId) return;
  $('btnCancel').disabled = true;
  try {
    await api(`/api/scan/${state.jobId}/cancel`, { method: 'POST' });
    $('phaseText').textContent = '正在取消…';
  } catch (err) {
    showError('取消失败：' + err.message);
  }
}

/* ---------------- 结果表格 ---------------- */

async function loadHosts() {
  if (!state.jobId) return;
  state.size = Number($('pageSize').value) || state.size || 100;
  const params = new URLSearchParams({
    status: state.status,
    keyword: state.keyword,
    page: String(state.page),
    size: String(state.size),
  });
  try {
    const data = await api(`/api/scan/${state.jobId}/hosts?${params}`);
    state.total = data.total;
    state.pages = data.pages;
    if (state.page > data.pages) {
      state.page = data.pages;
      return loadHosts();
    }
    renderRows(data.rows);
    renderPager(data);
  } catch (err) {
    $('tbody').innerHTML = '<tr class="empty"><td colspan="9">'
      + esc('加载结果失败：' + err.message) + '</td></tr>';
  }
}

function renderRows(rows) {
  const body = $('tbody');
  if (!rows || !rows.length) {
    body.innerHTML = '<tr class="empty"><td colspan="9">没有符合条件的记录</td></tr>';
    return;
  }

  body.innerHTML = rows.map((row) => {
    const conflict = row.status === 'conflict';
    const marks = (row.is_gateway ? '<span class="mark gw">网关</span>' : '')
      + (row.is_self ? '<span class="mark self">本机</span>' : '');
    const macText = row.macs && row.macs.length > 1
      ? `${esc(row.macs[0])} ＋${row.macs.length - 1}`
      : esc(row.mac || '—');
    const macTitle = row.macs && row.macs.length ? ` title="${esc(row.macs.join(' / '))}"` : '';
    const latency = row.latency === null || row.latency === undefined
      ? '—' : `${row.latency} ms`;
    const mac = (row.macs && row.macs.length ? row.macs.join(' ') : row.mac) || '';

    return `<tr class="${conflict ? 'conflict-row' : ''}">
      <td class="ip">${esc(row.ip)}${marks}</td>
      <td><span class="status ${row.status}">${STATUS_TEXT[row.status] || row.status}</span></td>
      <td>${latency}</td>
      <td class="mac"${macTitle}>${macText}</td>
      <td class="vendor" title="${esc(row.vendor)}">${esc(row.vendor || '—')}</td>
      <td class="hostname">${esc(row.hostname || '—')}</td>
      <td class="method">${esc((row.methods || []).join('+') || '—')}</td>
      <td class="note" title="${esc(row.note)}">${esc(row.note || '')}</td>
      <td class="ops"><div class="ops-btns">
        <button type="button" class="op-btn" data-op="lp" data-ip="${esc(row.ip)}"
                title="对该地址做长 Ping">Ping</button>
        <button type="button" class="op-btn" data-op="pc" data-ip="${esc(row.ip)}"
                title="探测该地址的端口">端口</button>
        <button type="button" class="op-btn" data-op="tr" data-ip="${esc(row.ip)}"
                title="追踪到该地址的路由">路由</button>
        <button type="button" class="op-btn" data-op="copy" data-ip="${esc(row.ip)}"
                data-mac="${esc(mac)}" title="复制 IP 和 MAC">复制</button>
      </div></td>
    </tr>`;
  }).join('');
}

/* 扫描结果行内快捷操作：把目标带到对应功能页，不自动开跑 */
function handleRowAction(event) {
  const btn = event.target.closest('.op-btn');
  if (!btn) return;
  const ip = btn.dataset.ip || '';
  const mac = btn.dataset.mac || '';
  if (!ip) return;

  if (btn.dataset.op === 'lp') {
    $('lpTargets').value = ip;
    if (typeof lpUpdateHint === 'function') lpUpdateHint();
    switchMode('longping');
    $('lpTargets').focus();
    toast(`已填入长 Ping 目标 ${ip}，点击「开始长 Ping」`);
  } else if (btn.dataset.op === 'pc') {
    $('pcHost').value = ip;
    if (!$('pcPorts').value.trim()) {
      $('pcPorts').value = '22,80,443,3389,8080';
    }
    if (typeof pcSetMode === 'function') pcSetMode('single');
    switchMode('portcheck');
    $('pcHost').focus();
    toast(`已填入端口探测目标 ${ip}，点击「开始探测」`);
  } else if (btn.dataset.op === 'tr') {
    $('trTarget').value = ip;
    switchMode('traceroute');
    $('trTarget').focus();
    toast(`已填入路由追踪目标 ${ip}，点击「开始追踪」`);
  } else if (btn.dataset.op === 'copy') {
    const text = mac ? `${ip}  ${mac}` : ip;
    copyText(text).then((ok) => {
      toast(ok ? `已复制：${text}` : '复制失败，请手动选择文本');
    });
  }
}

function renderPager(data) {
  $('pageInfo').textContent = data.total
    ? `第 ${data.page} / ${data.pages} 页 · 共 ${data.total} 条`
    : '共 0 条';
  $('btnPrev').disabled = data.page <= 1;
  $('btnNext').disabled = data.page >= data.pages;
}

function exportCsv() {
  if (!state.jobId) return;
  window.location.href = `/api/scan/${state.jobId}/export.csv`;
}

/* ---------------- 事件绑定 ---------------- */

function bind() {
  initTheme();

  $('btnScan').addEventListener('click', startScan);
  $('btnCancel').addEventListener('click', cancelScan);
  $('btnExport').addEventListener('click', exportCsv);
  $('nicSelect').addEventListener('change', onNicChange);
  $('tbody').addEventListener('click', handleRowAction);

  $('targets').addEventListener('keydown', (event) => {
    if (event.key === 'Enter') startScan();
  });

  $('btnMore').addEventListener('click', () => {
    const box = $('advanced');
    box.hidden = !box.hidden;
    $('btnMore').textContent = box.hidden ? '高级参数' : '收起参数';
  });

  $('chipLocal').addEventListener('click', () => {
    const nic = currentNic();
    if (nic) { $('targets').value = nic.network; updateEstimate(); }
  });

  $('chipWhole').addEventListener('click', () => {
    const nic = currentNic();
    if (!nic) return;
    const base = nic.ip.split('.').slice(0, 3).join('.');
    $('targets').value = `${base}.0/24`;
    updateEstimate();
  });

  $('chipRange').addEventListener('click', () => {
    const nic = currentNic();
    if (!nic) return;
    const base = nic.ip.split('.').slice(0, 3).join('.');
    $('targets').value = `${base}.1-254`;
    updateEstimate();
  });

  $('targets').addEventListener('input', updateEstimate);
  $('concurrency').addEventListener('input', updateEstimate);
  $('timeout').addEventListener('input', updateEstimate);

  $('tabs').addEventListener('click', (event) => {
    const tab = event.target.closest('.tab');
    if (!tab) return;
    $('tabs').querySelectorAll('.tab').forEach((el) => el.classList.remove('active'));
    tab.classList.add('active');
    state.status = tab.dataset.status;
    state.page = 1;
    loadHosts();
  });

  let searchTimer = null;
  $('search').addEventListener('input', (event) => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      state.keyword = event.target.value.trim();
      state.page = 1;
      loadHosts();
    }, 300);
  });
  $('search').addEventListener('keydown', (event) => {
    if (event.key === 'Escape') {
      $('search').value = '';
      state.keyword = '';
      state.page = 1;
      loadHosts();
    }
  });

  // 「/」快速定位搜索框（不在输入状态时）
  document.addEventListener('keydown', (event) => {
    if (event.key !== '/' || event.ctrlKey || event.metaKey || event.altKey) return;
    const tag = (document.activeElement && document.activeElement.tagName) || '';
    if (['INPUT', 'TEXTAREA', 'SELECT'].includes(tag)) return;
    if (document.querySelector('main:not([hidden])') !== $('view-scan')) return;
    event.preventDefault();
    $('search').focus();
  });

  $('btnPrev').addEventListener('click', () => {
    if (state.page > 1) { state.page -= 1; loadHosts(); }
  });
  $('btnNext').addEventListener('click', () => {
    if (state.page < state.pages) { state.page += 1; loadHosts(); }
  });
  $('pageSize').addEventListener('change', (event) => {
    state.size = Number(event.target.value);
    state.page = 1;
    loadHosts();
  });
}

bind();
loadInfo()
  .then(() => {
    const preset = new URLSearchParams(location.search).get('job');
    if (preset) {
      state.jobId = preset;
      state.polls = 0;
      state.autoSave = false;
      $('btnExport').disabled = false;
      api(`/api/scan/${preset}`)
        .then((snap) => { if (snap.targets) $('targets').value = snap.targets; })
        .catch(() => {});
      tick();
      return;
    }
    // 刷新后恢复正在运行的扫描（后端 job 仍在跑）
    api('/api/scans').then((data) => {
      const live = (data.items || []).find((j) =>
        ['running', 'cancelling', 'pending'].includes(j.state));
      if (!live) return;
      state.jobId = live.id;
      state.polls = 0;
      state.autoSave = true;
      setRunning(true);
      $('btnExport').disabled = false;
      if (live.targets) $('targets').value = live.targets;
      tick();
    }).catch(() => {});
  })
  .catch((err) => {
    showError('初始化失败：' + err.message
      + '（请确认服务已启动，且浏览器未拦截本地请求）');
  });

/* ---------------- 输入内容持久化：刷新页面不丢填写内容 ---------------- */
(function persistInputs() {
  const PREFIX = 'netping_field_';
  const fields = () => document.querySelectorAll(
    'input[id], textarea[id], select[id]');

  fields().forEach((el) => {
    const saved = localStorage.getItem(PREFIX + el.id);
    if (saved === null) return;
    if (el.type === 'checkbox') {
      el.checked = saved === '1';
    } else {
      el.value = saved;
    }
  });

  const save = (el) => {
    if (!el || !el.id) return;
    if (el.type === 'checkbox') {
      localStorage.setItem(PREFIX + el.id, el.checked ? '1' : '0');
    } else {
      localStorage.setItem(PREFIX + el.id, el.value);
    }
  };

  ['input', 'change'].forEach((evt) => {
    document.addEventListener(evt, (e) => {
      const el = e.target;
      if (el && el.id && ['INPUT', 'TEXTAREA', 'SELECT'].includes(el.tagName)) {
        save(el);
      }
    }, true);
  });
})();

/* 刷新后停留在上次的功能页。等所有脚本都加载完再切，保证历史/巡检页能初始化。 */
document.addEventListener('DOMContentLoaded', () => {
  // 带 ?job= / ?lp= 的分享链接优先，不被上次的标签页覆盖
  const params = new URLSearchParams(location.search);
  if (params.get('job') || params.get('lp')) return;
  let saved = null;
  try { saved = localStorage.getItem('netping_mode'); } catch (e) { /* ignore */ }
  if (saved && MODE_TITLES[saved]) switchMode(saved);
});
