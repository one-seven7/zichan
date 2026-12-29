/* zichan 前端核心：工具函数、路由、仪表盘、全局事件、设置 */
const SOURCES = [
  { id: 'subfinder', label: 'subfinder 子域名' },
  { id: 'crtsh', label: 'crt.sh 证书' },
  { id: 'certspotter', label: 'Certspotter 证书' },
  { id: 'securitytrails', label: 'SecurityTrails 历史' },
  { id: 'github', label: 'GitHub 代码搜索' },
  { id: 'virustotal', label: 'VirusTotal 历史' },
  { id: 'chinaz', label: '站长之家子域' },
  { id: 'intelx', label: 'IntelX 情报' },
  { id: 'urlscan', label: 'urlscan.io' },
  { id: 'dnsbrute', label: 'DNS 暴力枚举（1500+ 字典）' },
  { id: 'resolve', label: 'DNS 解析' },
  { id: 'portscan', label: '端口扫描' },
  { id: 'naabu', label: 'naabu 端口' },
  { id: 'nmap', label: 'nmap 指纹' },
  { id: 'httpx', label: 'HTTP 探测' },
  { id: 'fofa', label: 'FOFA 测绘' },
  { id: 'hunter', label: '鹰图测绘' },
  { id: 'quake', label: 'Quake 测绘' },
  { id: 'zoomeye', label: 'ZoomEye 测绘' },
  { id: 'censys', label: 'Censys 测绘' },
  { id: 'shodan', label: 'Shodan 测绘' },
  { id: 'oneforall', label: 'OneForAll 子域' },
];
const $ = (sel) => document.querySelector(sel);
const app = $('#app');
let toastTimer = null;
let eventsFilter = { type: '', project: '' };

function toast(msg, isErr = false) {
  const t = $('#toast');
  t.textContent = msg;
  t.className = 'toast' + (isErr ? ' err' : '');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add('hidden'), 3500);
}

async function api(path, opts = {}) {
  const res = await fetch(path, { headers: { 'Content-Type': 'application/json' }, ...opts });
  if (res.status === 401) { location.href = '/login'; throw new Error('未登录或会话已过期'); }
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = null; }
  if (!res.ok) throw new Error((data && data.error) || res.status);
  return data;
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function fmtTime(s) {
  if (!s) return '-';
  return s.replace('T', ' ').slice(0, 16);
}
function fmtTimeSec(s) {
  if (!s) return '-';
  return s.replace('T', ' ').slice(0, 19);
}
function statusTag(s) { return `<span class="tag ${esc(s)}">${esc(s)}</span>`; }

/* ---------- 路由 ---------- */
/* 注意：viewProjects / viewDiff 分别定义在 projects.js / diff.js（均晚于本文件加载），
   跨文件引用必须用惰性箭头函数包装——顶层求值时直接引用会抛 ReferenceError，
   中断整个脚本：hashchange 监听不注册、初始渲染不执行，页面空白且所有点击失效。 */
const routes = {
  dashboard: viewDashboard,
  projects: () => viewProjects(),
  events: (t) => viewEvents(t),
  diff: () => viewDiff(),
  settings: viewSettings,
};
window.addEventListener('hashchange', render);

/* v6.6.1 新增：
   renderSeq 路由请求序号——hash 快速切换时旧 fetch 的慢响应不再覆盖新视图；
   progressTimer 扫描进度轮询句柄收口到本文件（原先只有 renderDetail 入口清理，
   离开详情页后轮询泄漏，扫描结束时回调把用户所在页面劫持回旧详情页）。 */
let renderSeq = 0;
let dashboardTimer = null; // v6.12.0 仪表盘自动刷新句柄
let progressTimer = null;

function render() {
  const seq = ++renderSeq;
  // v6.6.1：离开详情页立即停止进度轮询（泄漏 + 视图劫持修复）。
  clearInterval(progressTimer);
  progressTimer = null;
  const seg = (location.hash.replace('#/', '') || 'dashboard').split('?')[0];
  const slash = seg.indexOf('/');
  const name = slash >= 0 ? seg.slice(0, slash) : seg;
  let arg = '';
  if (slash >= 0) {
    try { arg = decodeURIComponent(seg.slice(slash + 1)); }
    catch { arg = seg.slice(slash + 1); } // v6.6.1：畸形 hash（孤立 %）不再让路由整体失效
  }
  const navName = name === 'project' ? 'projects' : name;
  document.querySelectorAll('nav a').forEach((a) => a.classList.toggle('active', a.dataset.nav === navName));
  let view;
  if (name === 'project' && arg) view = () => viewProjectDetail(arg);
  else view = routes[name] || viewDashboard;
  clearInterval(dashboardTimer);
  dashboardTimer = null;
  // v6.16.0 fix: leave settings view -> stop tool/update download polling;
  // renderTools/renderUpdate recreate the timers when the view is re-entered.
  clearInterval(toolsTimer);
  toolsTimer = null;
  clearInterval(updateTimer);
  updateTimer = null;
  Promise.resolve(view()).then(() => {
    // v6.12.0：仍在仪表盘路由时 30s 自动刷新统计
    if (name === 'dashboard' || (location.hash.replace('#/', '') || 'dashboard').split('?')[0] === 'dashboard') {
      dashboardTimer = setInterval(() => {
        if ((location.hash.replace('#/', '') || 'dashboard').split('?')[0] === 'dashboard') render();
      }, 30000);
    }
  }).catch((e) => { app.innerHTML = `<div class="empty">加载失败: ${esc(e.message)}</div>`; });
}

/* ---------- data-act 事件委托（v6.6.1 XSS 修复核心） ----------
   原实现把 esc() 过的值拼进内联 onclick="fn('...')"：HTML 属性解码会把 &#39;
   还原成 ' 再交给 JS 求值，等于没转义——名称含撇号（don't / Bob's）时按钮必然
   失效，特殊字符 host 可逃逸单引号构成存储型 XSS。
   改为 data-* 属性 + 委托：dataset 只经过一次 HTML 实体解码，取到的即原始值。 */
const actions = {
  'host-detail': (el) => showHostDetail(el.dataset.pid, el.dataset.argHost),
  'tag-edit': (el) => showTagEdit(el.dataset.id, el.dataset.tags || '', el.dataset.note || ''),
  'del-confirm': (el) => showDeleteConfirm(el.dataset.argHost),
  'export-menu': (el) => exportMenu(el.dataset.id, el.dataset.argName),
  'export-all-word': () => exportAllWordDialog(),
  'delete-project': (el) => deleteProject(el.dataset.id, el.dataset.argName),
  'export-all': () => showExportAllPanel(),
  'icon-filter': (el) => { if (typeof detail !== 'undefined' && detail.id) { detail.iconHash = el.dataset.argName; detail.page = 1; closeModal(); reloadDetail(detail.id); toast('已按图标 hash 过滤资产列表'); } },
};
document.addEventListener('click', (e) => {
  const el = e.target.closest('[data-act]');
  if (!el || !actions[el.dataset.act]) return;
  e.preventDefault();
  actions[el.dataset.act](el);
});

/* scanAll 一键触发全部待扫描项目（走并发闸门排队，v6.9.0）。 */
async function scanAll() {
  if (!confirm('确定扫描全部待扫描（idle）项目？多个项目将按并发上限排队执行。')) return;
  try {
    const r = await api('/api/scan-all', { method: 'POST', body: '{}' });
    toast(`已触发 ${r.started} 个项目的扫描（按并发上限排队执行）`);
  } catch (e) { toast(e.message, true); }
}

/* ---------- 封面信息模板（v6.15） ----------
   人员/单位/部门 在导出面板填写，保存到 settings（report_person/unit/dept），
   下次导出自动带出；Word 报告封面直接使用。 */
function coverInputs() {
  return {
    person: ($('#cv-person') || {}).value || '',
    unit: ($('#cv-unit') || {}).value || '',
    dept: ($('#cv-dept') || {}).value || '',
  };
}
async function saveCoverTemplate() {
  try {
    await api('/api/report/cover', { method: 'PUT', body: JSON.stringify(coverInputs()) });
  } catch (e) { toast('封面保存失败: ' + e.message, true); }
}

/* showExportAllPanel 全部项目导出面板：封面信息填写 + Excel 台账 / Word 报告。 */
async function showExportAllPanel() {
  let cover = { person: '', unit: '', dept: '' };
  try { cover = await api('/api/report/cover') || cover; } catch {}
  $('#modal').innerHTML = `
  <div class="modal-mask" onclick="if(event.target===this)closeModal()">
    <div class="modal" style="width:460px">
      <h3>导出全部项目</h3>
      <div class="field"><label>封面信息（保存为模板，下次导出自动带出；仅 Word 报告使用）</label>
        <input id="cv-person" placeholder="人员" value="${esc(cover.person || '')}" style="margin-bottom:6px">
        <input id="cv-unit" placeholder="单位" value="${esc(cover.unit || '')}" style="margin-bottom:6px">
        <input id="cv-dept" placeholder="部门" value="${esc(cover.dept || '')}"></div>
      <div class="muted" style="font-size:12px;margin-bottom:10px">全部项目合并为一份文件：Excel 各 sheet 带项目列；Word 按 6.N 项目分节。打开 Word 后允许更新域即可生成目录。</div>
      <div class="field" style="display:flex;gap:8px;flex-wrap:wrap">
        <button class="btn primary" onclick="coverExportAll('excel')">Excel 台账（全部）</button>
        <button class="btn" onclick="coverExportAll('word')">Word 报告（全部）</button>
      </div>
      <div class="actions"><button type="button" class="btn" onclick="closeModal()">关闭</button></div>
    </div>
  </div>`;
}
// v6.15：await 保存完成后再打开下载（消除竞态）；Word 链接携带封面参数。
async function coverExportAll(kind) {
  await saveCoverTemplate();
  const c = coverInputs();
  const p = new URLSearchParams({ person: c.person, unit: c.unit, dept: c.dept });
  window.open('/api/export/' + (kind === 'excel' ? 'excel' : 'word?' + p.toString()), '_blank');
}

/* ---------- 仪表盘 ---------- */
async function viewDashboard() {
  const seq = renderSeq; // v6.6.1：慢响应不覆盖新切换的视图
  // v6.17.1: 骨架即时渲染——大数据量下后端聚合需数百毫秒，先画出页面壳与
  // 加载占位（复用 .empty 类），数据到达后再整体填充，消除「点了几秒没反应」。
  app.innerHTML = `
  <h2>仪表盘</h2>
  <div style="display:flex;justify-content:flex-end;margin-bottom:8px">
    <button class="btn small primary" onclick="scanAll()">🚀 扫描全部项目</button></div>
  <div class="cards">
    <div class="card"><div class="num">-</div><div class="label">项目数</div></div>
    <div class="card"><div class="num">-</div><div class="label">在线资产（域名）</div></div>
    <div class="card"><div class="num">-</div><div class="label">今日变动</div></div>
    <div class="card"><div class="num">-</div><div class="label">今日扫描</div></div>
  </div>
  <div class="empty">加载中…</div>`;
  const d = await api('/api/dashboard');
  if (seq !== renderSeq) return;
  const maxScans = Math.max(1, ...d.work_stats.map((w) => w.scans));
  app.innerHTML = `
  <h2>仪表盘</h2>
  <div style="display:flex;justify-content:flex-end;margin-bottom:8px">
    <button class="btn small primary" onclick="scanAll()">🚀 扫描全部项目</button></div>
  <div class="cards">
    <div class="card"><div class="num">${d.projects}</div><div class="label">项目数</div></div>
    <div class="card"><div class="num">${d.active_hosts ?? d.active_assets}</div><div class="label">在线资产（域名）</div></div>
    <div class="card"><div class="num">${d.today_events}</div><div class="label">今日变动</div></div>
    <div class="card"><div class="num">${d.today_scans}</div><div class="label">今日扫描</div></div>
  </div>
  ${d.running_now.length ? `<div class="panel">⏳ 正在扫描: ${d.running_now.map(esc).join('、')}</div>` : ''}
  <div style="display:grid;grid-template-columns:1fr 1fr;gap:24px">
    <div class="panel"><h3>近 14 天扫描次数</h3>
      <div class="bars">${d.work_stats.slice().reverse().map((w) => `
        <div class="bar-item" title="${esc(w.date)}: 扫描${w.scans} 资产${w.assets} 事件${w.events}">
          <div class="v">${w.scans || ''}</div>
          <div class="bar" style="height:${Math.round((w.scans / maxScans) * 90)}px"></div>
          <div class="d">${w.date.slice(5)}</div>
        </div>`).join('')}
      </div>
    </div>
    <div class="panel"><h3>资产 Top 目标（域名数）</h3>
      ${d.top_hosts.length ? `<table><tr><th>目标</th><th>域名数</th></tr>
        ${d.top_hosts.map((h) => `<tr><td class="mono">${esc(h.root)}</td><td>${h.count}</td></tr>`).join('')}</table>`
        : '<div class="empty">暂无数据</div>'}
    </div>
  </div>
  <div class="panel"><h3>最近变动事件（按域名聚合）</h3>${eventGroupsTable(d.recent_event_groups)}</div>`;
}

function eventTag(t) {
  const map = { first_seen: ['新增', 'first_seen'], back: ['上线', 'back'], changed: ['变更', 'changed'], removed: ['下线', 'removed'], sensitive: ['敏感信息', 'sensitive'], exposure: ['暴露面', 'exposure'], tls_expiry: ['证书临期', 'exposure'], domain_expiry: ['域名临期', 'exposure'], content_changed: ['内容变化', 'changed'], manual: ['手动删除', 'manual'] };
  const it = map[t];
  return it ? `<span class="tag ${it[1]}">${it[0]}</span>` : `<span class="tag">${esc(t)}</span>`;
}

/* groupTypes 事件类型标签组合（v6.9.0 加 证书/域名临期） */
function groupTypes(types) {
  const order = ['exposure', 'tls_expiry', 'domain_expiry', 'content_changed', 'first_seen', 'back', 'changed', 'removed', 'manual'];
  const label = { exposure: '暴露面', tls_expiry: '证书临期', domain_expiry: '域名临期', content_changed: '内容变化', first_seen: '新增', back: '上线', changed: '变更', removed: '下线', manual: '手动删除' };
  return order.filter((t) => types && types.includes(t))
    .map((t) => `<span class="tag ${t}">${label[t]}</span>`).join(' ')
    || '<span class="muted">-</span>';
}

/* eventGroupsTable 事件聚合表（一行一个域名，IP/端口合并截断、悬停显示全部）。
   projNames 可选：提供 id->名称映射时显示「项目」列。 */
function eventGroupsTable(list, projNames) {
  if (!list || !list.length) return '<div class="empty">暂无事件</div>';
  const projCol = projNames ? '<th>项目</th>' : '';
  const rows = list.map((g) => {
    const proj = projNames ? `<td>${esc(projNames[g.project_id] || g.project_id)}</td>` : '';
    const detail = (g.details || []).join('\n');
    const ipCell = joinSlice(g.ips, 3);
    const portCell = joinSlice(g.ports, 6, ',');
    return `<tr>
    <td class="muted">${esc(fmtTimeSec(g.last_at))}</td>${proj}
    <td>${groupTypes(g.types)}</td>
    <td class="mono">${esc(g.host)}</td>
    <td class="mono">${ipCell}</td><td>${portCell}</td>
    <td>${g.count > 1 ? `<span class="clip" title="${esc(detail)}">${g.count} 条变动</span>` : esc((g.details || [])[0] || '-')}</td>
    </tr>`;
  }).join('');
  return `<table><tr><th class="col-time">时间</th>${projCol}<th class="col-type">类型</th><th class="col-host">域名</th><th class="col-ip">IP</th><th class="col-port">端口</th><th>详情</th></tr>${rows}</table>`;
}

/* eventsTableFlat 事件逐条明细表（「切到明细」视图用），旧事件回退解析 asset_key。 */
function eventsTableFlat(list, projNames) {
  if (!list || !list.length) return '<div class="empty">暂无事件</div>';
  const projCol = projNames ? '<th>项目</th>' : '';
  const rows = list.map((e) => {
    const host = e.host || (e.asset_key || '').split('|')[0] || '-';
    const ip = e.ip || (e.asset_key || '').split('|')[1] || '';
    const port = e.port || parseInt((e.asset_key || '').split('|')[2], 10) || '';
    const proj = projNames ? `<td>${esc(projNames[e.project_id] || e.project_id)}</td>` : '';
    return `<tr><td class="muted">${fmtTime(e.created_at)}</td>${proj}<td>${eventTag(e.type)}</td>
    <td class="mono">${esc(host)}</td><td class="mono">${esc(ip) || '-'}</td><td>${port || '-'}</td>
    <td class="wrap">${esc(e.detail)}</td></tr>`;
  }).join('');
  return `<table><tr><th class="col-time">时间</th>${projCol}<th class="col-type">类型</th><th class="col-host">域名</th><th class="col-ip">IP</th><th class="col-port">端口</th><th>详情</th></tr>${rows}</table>`;
}

/* ---------- 全局事件 ---------- */
async function viewEvents(type) {
  if (type === undefined) type = eventsFilter.type;
  eventsFilter.type = type;
  const seq = renderSeq;
  const agg = eventsFilter.agg !== false;
  // v6.17.1: 骨架即时渲染——工具栏静态部分（类型筛选/视图切换/导出按钮）与
  // 加载占位先画出，事件表数据到达后整体填充（全局聚合在 40 万事件上原本
  // 数秒才出页面）。
  const opts = ['', 'exposure', 'tls_expiry', 'domain_expiry', 'content_changed', 'first_seen', 'removed', 'changed', 'back', 'sensitive', 'manual'];
  const typeLabel = { exposure: '暴露面', tls_expiry: '证书临期', domain_expiry: '域名临期', content_changed: '内容变化', first_seen: '新增', removed: '下线', changed: '变更', back: '上线', sensitive: '敏感信息', manual: '手动删除' };
  app.innerHTML = `<h2>变动事件</h2>
  <div class="toolbar">
    <select id="projSel" onchange="filterEventsByProject(this.value)">
      <option value="">全部项目</option>
    </select>
    <select id="typeSel" onchange="viewEvents(this.value).catch((e) => toast('加载失败: ' + e.message, true))">
      ${opts.map((t) => `<option value="${t}" ${t === type ? 'selected' : ''}>${t === '' ? '全部类型' : (typeLabel[t] || t)}</option>`).join('')}
    </select>
    <button class="btn small" onclick="toggleEventsView()">${agg ? '切到明细' : '切到域名聚合'}</button>
    <button class="btn small" onclick="exportEvents()">导出事件</button>
    <span class="muted">加载中…</span></div>
  <div class="panel" style="padding:0"><div class="empty">加载中…</div></div>`;
  const params = new URLSearchParams({ limit: '200' });
  if (type) params.set('type', type);
  if (!agg) params.set('agg', '0');
  if (eventsFilter.project) params.set('project_id', eventsFilter.project);
  const [data, projects] = await Promise.all([api('/api/events?' + params.toString()), api('/api/projects')]);
  if (seq !== renderSeq) return; // v6.6.1：快速切换筛选时旧响应不覆盖新筛选结果
  const names = {};
  for (const p of projects) names[p.id] = p.name;
  const table = agg ? eventGroupsTable(data.items, names) : eventsTableFlat(data.items, names);
  app.innerHTML = `<h2>变动事件</h2>
  <div class="toolbar">
    <select id="projSel" onchange="filterEventsByProject(this.value)">
      <option value="">全部项目</option>
      ${projects.map((p) => `<option value="${p.id}" ${p.id === eventsFilter.project ? 'selected' : ''}>${esc(p.name)}</option>`).join('')}
    </select>
    <select id="typeSel" onchange="viewEvents(this.value).catch((e) => toast('加载失败: ' + e.message, true))">
      ${opts.map((t) => `<option value="${t}" ${t === type ? 'selected' : ''}>${t === '' ? '全部类型' : (typeLabel[t] || t)}</option>`).join('')}
    </select>
    <button class="btn small" onclick="toggleEventsView()">${agg ? '切到明细' : '切到域名聚合'}</button>
    <button class="btn small" onclick="exportEvents()">导出事件</button>
    <span class="muted">${agg ? `${data.total} 个域名 / ${data.group_count || 0} 条变动` : `${data.total} 条`}</span></div>
  <div class="panel" style="padding:0">${table}</div>`;
}

/* exportEvents 导出事件流（确定=Excel，取消=JSON，沿用当前筛选）。 */
function exportEvents() {
  const p = eventsFilter.project ? ("project_id=" + eventsFilter.project + "&") : "";
  const tp = eventsFilter.type ? ("type=" + eventsFilter.type + "&") : "";
  if (confirm("确定 → 导出 Excel；取消 → 导出 JSON（均沿用当前筛选）")) {
    window.open("/api/events/export?" + p + tp, "_blank");
  } else {
    window.open("/api/events/export?" + p + tp + "format=json", "_blank");
  }
}

function toggleEventsView() {
  eventsFilter.agg = eventsFilter.agg === false;
  viewEvents().catch((e) => toast('加载失败: ' + e.message, true));
}

function filterEventsByProject(pid) {
  eventsFilter.project = pid;
  viewEvents().catch((e) => toast('加载失败: ' + e.message, true));
}

/* ---------- 设置 ---------- */
const SETTING_FIELDS = [
  { name: 'fofa_key', label: 'FOFA API Key', section: '网络空间测绘平台', type: 'password' },
  { name: 'hunter_key', label: 'Hunter API Key（鹰图 / 奇安信）', section: '网络空间测绘平台', type: 'password' },
  { name: 'quake_token', label: 'Quake API Token（360）', section: '网络空间测绘平台', type: 'password' },
  { name: 'zoomeye_key', label: 'ZoomEye API Key（知道创宇）', section: '网络空间测绘平台', type: 'password' },
  { name: 'shodan_key', label: 'Shodan API Key（免费账户无查询权限）', section: '网络空间测绘平台', type: 'password' },
  { name: 'censys_id', label: 'Censys API ID', section: '网络空间测绘平台', type: 'text', verify: 'censys' },
  { name: 'censys_secret', label: 'Censys API Secret', section: '网络空间测绘平台', type: 'password', noverify: true },
  { name: 'certspotter_token', label: 'Certspotter Token（可选，匿名即可用）', section: '证书透明度 / 子域情报', type: 'password' },
  { name: 'chinaz_key', label: '站长之家 chinaz API Key（apidata.chinaz.com）', section: '证书透明度 / 子域情报', type: 'password' },
  { name: 'intelx_key', label: 'Intelligence X API Key', section: '证书透明度 / 子域情报', type: 'password' },
  { name: 'urlscan_key', label: 'urlscan.io API Key（可选，检索匿名可用）', section: '证书透明度 / 子域情报', type: 'password' },
  { name: 'tool_subfinder', label: 'subfinder 路径或命令', section: '外部工具', type: 'text', ph: '留空自动从 PATH 检测；可填 D:\\tools\\subfinder.exe 或 python D:\\tools\\sf.py {{target}}' },
  { name: 'tool_naabu', label: 'naabu 路径或命令', section: '外部工具', type: 'text', ph: '留空自动从 PATH 检测' },
  { name: 'tool_httpx', label: 'httpx 路径或命令', section: '外部工具', type: 'text', ph: '留空自动从 PATH 检测（Python 版 httpx 同名冲突时必须在此指定）' },
  { name: 'tool_oneforall', label: 'OneForAll 路径或命令（Python）', section: '外部工具', type: 'text', ph: '例：python D:\\OneForAll\\oneforall.py {{target}}' },
  { name: 'tool_nmap', label: 'nmap 路径或命令', section: '外部工具', type: 'text', ph: '留空自动从 PATH 检测；用于服务版本指纹识别' },
  { name: 'screenshot_enabled', label: '启用资产截图（需外部 httpx）', section: '系统功能', type: 'checkbox' },
  { name: 'sensitive_enabled', label: '启用敏感信息检测', section: '系统功能', type: 'checkbox' },
  { name: 'exposure_enabled', label: '启用高危暴露面探测（Actuator/Druid/.git 等常见入口）', section: '系统功能', type: 'checkbox' },
  { name: 'recursive_subdomain', label: '递归子域发现深度（对发现的子域再过 crt.sh；1=一层 2=两层，空=关闭；每层约增加 1-3 分钟/目标）', section: '系统功能', type: 'text', ph: '1 或 2，留空关闭' },
  { name: 'scan_target_concurrency', label: '单次扫描内并行目标数（默认 3，多目标/CIDR 项目整轮耗时≈÷该值）', section: '系统功能', type: 'text' },
  { name: 'securitytrails_key', label: 'SecurityTrails API Key（被动 DNS 历史子域）', section: '证书透明度 / 子域情报', type: 'password' },
  { name: 'github_token', label: 'GitHub Token（代码搜索泄露，需 repo 权限）', section: '证书透明度 / 子域情报', type: 'password' },
  { name: 'virustotal_key', label: 'VirusTotal API Key（历史子域，免费 500 次/天）', section: '证书透明度 / 子域情报', type: 'password' },
  { name: 'webhook_url', label: 'Webhook 通知地址（事件产生时 POST，空 = 关闭）', section: '系统功能', type: 'text', ph: '例：https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=xxx' },
  { name: 'webhook_secret', label: 'Webhook 签名头（可选，请求头 X-Zichan-Secret）', section: '系统功能', type: 'text' },
  { name: 'webhook_ignore', label: 'Webhook 噪音过滤（逗号分隔关键词，项目名/消息命中即不推送）', section: '系统功能', type: 'text' },
  { name: 'alert_flap_dedup_min', label: '事件抖动抑制窗口（分钟，0=关；同资产同类型事件窗口内不重复推送）', section: '系统功能', type: 'text' },
  { name: 'alert_quiet_hours', label: '静默时段（如 23:00-08:00，空=关；时段内事件只落库不推送）', section: '系统功能', type: 'text' },
  { name: 'path_dict', label: '路径字典（逗号/换行分隔，如 /admin 或 /admin::关键词；配合高危暴露面开关使用，≤50 条）', section: '系统功能', type: 'text' },
  { name: 'report_logo', label: 'Word 封面 Logo（PNG data URL，形如 data:image/png;base64,...，≤512KB，空=不嵌入）', section: '系统功能', type: 'text' },
  { name: 'ddg_enabled', label: '启用 DuckDuckGo 子域源（补充被动子域收集，匿名可用、最佳努力型）', section: '系统功能', type: 'checkbox' },
  { name: 'entity_discovery_enabled', label: '主体发现开关（勾选后项目详情可发起同主体候选主域发现，人工确认后才入扫描）', section: '系统功能', type: 'checkbox' },
  { name: 'crawl_enabled', label: '站内爬虫（1=启用，从存活 Web 资产有界 BFS 采集 URL，严格同源）', section: '系统功能', type: 'text' },
  { name: 'crawl_max_depth', label: '爬虫最大深度（默认 2，上限 5）', section: '系统功能', type: 'text' },
  { name: 'crawl_max_urls', label: '单目标 URL 上限（默认 200，上限 2000）', section: '系统功能', type: 'text' },
  { name: 'origin_detect_enabled', label: 'CDN 源站检测（1=启用，多线索打分 + Host/SNI 主动确认）', section: '系统功能', type: 'text' },
  { name: 'api_token', label: 'API Token（程序化调用凭证，请求头 X-API-Token；空 = 禁用）', section: '系统功能', type: 'text' },
  { name: 'max_concurrent_scans', label: '全局并发扫描上限（0 = 不限制）', section: '系统功能', type: 'text', ph: '例：3——超过后新扫描排队等待，避免多项目同时扫描打爆资源' },
  { name: 'event_retention_days', label: '事件保留天数（空 = 永久保留）', section: '系统功能', type: 'text' },
  { name: 'port_scan_mode', label: '端口扫描模式（auto=勾选 naabu 源且可用则用 naabu 否则内置；connect=强制内置；naabu=强制外部不可用回退内置）', section: '系统功能', type: 'text' },
  { name: 'udp_ports', label: 'UDP 探测端口清单（逗号分隔，空=内置探针全表 53/123/161/137/500/4500/1701/3478/5060/5353/1900；仅列内置探针表内的端口生效）', section: '系统功能', type: 'text' },
  { name: 'udp_ssdp_probe', label: 'SSDP 探测开关（1=启用 1900 端口单条 M-SEARCH；默认关——SSDP 探测包可能被当放大攻击媒介）', section: '系统功能', type: 'text' },
  { name: 'port_range', label: '端口扫描范围（空 = 内置默认端口表，约 160 端口）', section: '系统功能', type: 'text', ph: '例：80,443,1000-2000；全端口填 1-65535（更全面但耗时成倍增加）' },
];

/* 设置页分类标签：只控制可见性。注意所有字段仍在同一个 form 中——
   后端 PUT /api/settings 是「空值=清除该项」语义，按分类拆 form 局部保存会误清其他分类。 */
const SETTING_TABS = [
  { id: 'keys', label: '网络空间测绘' },
  { id: 'subdomain', label: '证书 / 子域情报' },
  { id: 'tools', label: '采集工具' },
  { id: 'sys', label: '系统功能' },
  { id: 'update', label: '版本更新' },
  { id: 'account', label: '账户安全' },
];

async function viewSettings() {
  const seq = renderSeq;
  const s = await api('/api/settings');
  if (seq !== renderSeq) return;
  const bySection = {};
  for (const f of SETTING_FIELDS) (bySection[f.section] = bySection[f.section] || []).push(f);
  const renderFields = (section) => (bySection[section] || []).map((f) => {
    // checkbox 型字段（系统功能开关）：勾选=1 / 取消=空（后端空值=清除语义）。
    if (f.type === 'checkbox') {
      return `<div class="field checks"><label><input type="checkbox" name="${esc(f.name)}" ${s[f.name] === '1' ? 'checked' : ''}>${esc(f.label)}</label></div>`;
    }
    const vbtn = (f.section === '网络空间测绘平台' && !f.noverify)
      ? `<div style="margin-top:6px"><button type="button" class="btn small" onclick="return verifyKey('${esc(f.verify || f.name)}', '${esc(f.name)}')">✅ 验证此 Key</button> <span id="vb-${esc(f.name)}" class="muted"></span></div>` : '';
    return `<div class="field"><label>${esc(f.label)}</label><input type="${f.type || 'text'}" name="${esc(f.name)}" ${f.ph ? `placeholder="${esc(f.ph)}"` : ''} value="${esc(s[f.name] || '')}"></div>${vbtn}`;
  }).join('');
  const hint = (txt) => txt ? `<p class="muted" style="margin:4px 0 14px">${txt}</p>` : '';
  const saveBar = '<div style="margin-top:16px"><button class="btn primary" type="submit">保存</button></div>';
  app.innerHTML = `
  <h2>设置</h2>
  <div class="panel">
    <div class="tabs" id="setTabs">
      ${SETTING_TABS.map((t) => `<button type="button" class="tab${t.id === 'keys' ? ' active' : ''}" data-tab="${t.id}" onclick="switchSetTab('${t.id}')">${esc(t.label)}</button>`).join('')}
    </div>
    <form onsubmit="return saveSettings(event)">
      <div class="spane" data-pane="keys">
        ${hint('配置平台凭据后，可在项目里启用对应采集源。FOFA 仅需 API Key（无需邮箱）。填写后可先点「验证此 Key」测试可用性再保存。')}
        ${renderFields('网络空间测绘平台')}
        ${saveBar}
      </div>
      <div class="spane" data-pane="subdomain" hidden>
        ${hint('证书透明度与子域情报平台的凭据；certspotter / urlscan 不填 key 也可匿名使用。')}
        ${renderFields('证书透明度 / 子域情报')}
        ${saveBar}
      </div>
      <div class="spane" data-pane="tools" hidden>
        ${hint('路径可指定目录位置下的可执行文件；Python 工具可填完整命令（<code>{{target}}</code> 为目标占位符）；留空则自动从 PATH 检测。')}
        ${renderFields('外部工具')}
        ${saveBar}
        <div id="toolsPanel" style="margin-top:22px;border-top:1px solid var(--border);padding-top:14px">
          <h3 style="margin-top:0">外部工具管理</h3>
          <p class="muted" style="margin:6px 0">在线下载 subfinder / naabu / httpx / OneForAll 并一键启用：
            安装到 <code>data/tools/</code>，「启用」把安装路径写入上方工具配置，扫描时即按启用的工具执行。下载按当前平台自动选择（Windows exe / Linux 二进制）。</p>
          <div id="toolsList" class="muted">加载中…</div>
        </div>
      </div>
      <div class="spane" data-pane="sys" hidden>
        ${hint('截图依赖外部 httpx（无头浏览器渲染，默认关闭）；敏感信息检测扫描 HTTP 响应体中的密钥/手机号/身份证等（默认关闭）；事件保留天数留空或 0 表示永久保留；端口扫描范围支持 "单端口,起-止" 混合写法（如 80,443,8000-8100），填 1-65535 全端口扫描最全面但耗时成倍增加，留空用内置约 160 个常用端口；DNS 字典按「内置系统字典 → 数据目录 dict_subdomains_custom.txt → 项目字典」顺序扫描（项目字典在各项目里维护，导入资产时子域前缀自动提取进字典，所有资产收集完后统一去重）。')}
        ${renderFields('系统功能')}
        ${saveBar}
        <div style="margin-top:22px;border-top:1px solid var(--border);padding-top:14px" id="dataPanel">
          <h3 style="margin-top:0">历史数据管理</h3>
          <p class="muted" style="margin:6px 0">把指定天数之前的事件与扫描记录打包为 zip 存到 <code>data/archives/</code>，校验通过后自动清理原数据（打包失败绝不删数据）。归档可随时下载回查。</p>
          <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
            <select id="dataDays" class="input" style="width:auto">
              <option value="180">180 天前</option>
              <option value="90">90 天前</option>
              <option value="60">60 天前</option>
              <option value="30">30 天前</option>
            </select>
            <button type="button" class="btn" onclick="return dataPreview()">统计</button>
            <button type="button" class="btn" onclick="return dataArchiveRun()">打包并清理</button>
            <span id="dataStat" class="muted"></span>
          </div>
          <h3 style="margin-bottom:6px">归档文件</h3>
          <div id="archiveList" class="muted">加载中…</div>
        </div>
        <div style="margin-top:22px;border-top:1px solid var(--border);padding-top:14px" id="rulesPanel">
          <h3 style="margin-top:0">暴露面规则库（JSON）</h3>
          <p class="muted" style="margin:6px 0">文件 <code>data/rules/exposure.json</code>，保存即生效（下一轮扫描重新加载，无需重启）。规则字段：id / name / risk(high|medium|low) / paths[] / method / assert{status[], body[], header[]} / enabled——403/404 硬排除，宁漏勿误报；<code>path_dict</code> 保留为仅路径探活的低置信通道。留空保存 = 回退内置规则。下方初始内容为内置模板（内置规则 1:1 翻译 + 高频未授权面补齐）。</p>
          <textarea id="rulesContent" class="input" rows="12" style="width:100%;font-family:monospace;font-size:12px"></textarea>
          <div style="margin-top:8px;display:flex;gap:8px;align-items:center">
            <button type="button" class="btn" onclick="return rulesSave()">保存规则（热加载）</button>
            <button type="button" class="btn" onclick="return rulesReload()">重新加载</button>
            <span id="rulesStat" class="muted"></span>
          </div>
        </div>
      </div>
    </form>
    <div class="spane" data-pane="update" hidden id="updatePanel">
      <h3 style="margin-top:0">版本更新</h3>
      <p class="muted" style="margin:6px 0">从 GitHub Release 在线更新程序：检查新版本 → 后台下载（直连失败自动切镜像）→ 自动热替换本程序。更新完成后需手动重启生效（容器场景重启容器），旧版本自动备份为 <code>zichan(.exe).old</code>。更新包按当前平台选择：<code>zichan_版本_&lt;GOOS&gt;_&lt;GOARCH&gt;.zip</code>（如 windows_amd64 / linux_amd64）。</p>
      <div id="updateBox" class="muted">加载中…</div>
    </div>
    <div class="spane" data-pane="account" hidden id="passPanel">
      <h3 style="margin-top:0">修改密码</h3>
      <div class="field"><label>当前密码</label><input type="password" id="passOld" autocomplete="current-password"></div>
      <div class="field"><label>新密码（至少 8 位）</label><input type="password" id="passNew" autocomplete="new-password"></div>
      <div class="field"><label>确认新密码</label><input type="password" id="passNew2" autocomplete="new-password"></div>
      <button type="button" class="btn" onclick="changePassword()">修改密码</button>
      <span class="muted" style="margin-left:8px">修改成功后其他已登录会话将全部失效</span>
    </div>
  </div>`;
  renderTools();
  renderUpdate();
  loadArchives();
  rulesLoad();
}

/* dataPreview 统计所选天数前的可归档数据量（无副作用）。 */
async function dataPreview() {
  const days = document.getElementById('dataDays').value;
  const out = document.getElementById('dataStat');
  try {
    const r = await api(`/api/data/archive/preview?days=${days}`);
    out.textContent = `事件 ${r.events || 0} 条 / 扫描记录 ${r.runs || 0} 条可归档`;
  } catch (e) {
    out.textContent = '';
    toast('统计失败: ' + e.message);
  }
}

/* dataArchiveRun 打包并清理：二次确认后执行，成功刷新归档列表。 */
async function dataArchiveRun() {
  const days = document.getElementById('dataDays').value;
  if (!confirm(`将把 ${days} 天前的事件与扫描记录打包为 zip 并从数据库清理，\n强烈建议先下载已有归档确认可用。继续？`)) return false;
  try {
    const r = await api('/api/data/archive', { method: 'POST', body: JSON.stringify({ days: Number(days) }) });
    toast(`已归档：事件 ${r.events || 0} 条、扫描记录 ${r.runs || 0} 条 → ${r.file}`);
    loadArchives();
  } catch (e) {
    toast('归档失败: ' + e.message);
  }
  return false;
}

/* loadArchives 拉取归档文件列表（data/archives/）。 */
async function loadArchives() {
  const box = document.getElementById('archiveList');
  if (!box) return;
  try {
    const r = await api('/api/data/archives');
    const items = r.items || [];
    if (!items.length) { box.textContent = '暂无归档文件'; return; }
    box.innerHTML = items.map((a) => {
      const kb = a.size > 1048576 ? (a.size / 1048576).toFixed(1) + ' MB' : Math.max(1, Math.round(a.size / 1024)) + ' KB';
      return `<div style="display:flex;gap:10px;align-items:center;padding:4px 0">
        <span style="flex:1">${esc(a.name)} <span class="muted">（${esc(a.mtime)}，${kb}）</span></span>
        <a class="btn small" href="/api/data/archives/${encodeURIComponent(a.name)}" download>下载</a>
        <button type="button" class="btn small" onclick="return deleteArchive('${esc(a.name)}')">删除</button>
      </div>`;
    }).join('');
  } catch (e) {
    box.textContent = '加载失败: ' + e.message;
  }
}

/* deleteArchive 删除单个归档文件（二次确认）。 */
async function deleteArchive(name) {
  if (!confirm('删除归档文件 ' + name + '？删除后不可恢复。')) return false;
  try {
    await api('/api/data/archives/' + encodeURIComponent(name), { method: 'DELETE' });
    toast('已删除');
    loadArchives();
  } catch (e) {
    toast('删除失败: ' + e.message);
  }
  return false;
}

/* switchSetTab 切换设置页分类：仅切换可见性，所有输入仍在同一 form（后端 PUT 空值=清除，分 form 会误清其他分类）。 */
function switchSetTab(id) {
  document.querySelectorAll('#setTabs .tab').forEach((b) => b.classList.toggle('active', b.dataset.tab === id));
  document.querySelectorAll('.spane').forEach((p) => { p.hidden = p.dataset.pane !== id; });
}

/* verifyKey 在线验证平台 key：先静默保存再验证，保证后端拿到当前输入值。
   v6.16.1: name=后端验证键（f.verify||f.name），field=DOM 字段名（结果 span id 后缀）。
   两者对 censys 不同（censys vs censys_id），此前单参数导致结果 span 永远找不到（按钮静默无反应）。 */
async function verifyKey(name, field) {
  const out = $(`#vb-${field || name}`);
  if (!out) return false;
  const btn = out.parentElement.querySelector('button');
  if (btn) { btn.disabled = true; btn.textContent = '验证中…'; }
  out.textContent = '';
  try {
    await saveSettings(null, true);
    const r = await api('/api/settings/verify', { method: 'POST', body: JSON.stringify({ name }) });
    out.innerHTML = r.ok
      ? `<span style="color:var(--green)">✔ ${esc(r.message || '验证通过')}</span>`
      : `<span style="color:var(--red)">✘ ${esc(r.message || '验证失败')}</span>`;
  } catch (e) {
    out.innerHTML = `<span style="color:var(--red)">✘ ${esc(e.message)}</span>`;
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '✅ 验证此 Key'; }
  }
  return false;
}

async function saveSettings(ev, silent = false) {
  if (ev) ev.preventDefault();
  const form = document.querySelector('form');
  if (!form) return false;
  const body = {};
  for (const f of SETTING_FIELDS) {
    if (f.type === 'checkbox') {
      // checkbox：勾选=1，未勾选=空串（后端「空值=清除」语义，取消勾选即关闭）。
      body[f.name] = form[f.name] && form[f.name].checked ? '1' : '';
    } else {
      body[f.name] = form[f.name].value.trim();
    }
  }
  try {
    await api('/api/settings', { method: 'PUT', body: JSON.stringify(body) });
    if (!silent) toast('设置已保存');
  } catch (e) {
    if (!silent) toast(e.message, true);
    else throw e;
  }
  return false;
}

/* ---------- 外部工具管理（下载 / 启用） ---------- */
let toolsTimer = null;

/* renderTools 渲染外部工具列表，含安装/启用状态与下载任务进度。 */
async function renderTools() {
  if (toolsTimer) { clearInterval(toolsTimer); toolsTimer = null; }
  const box = $('#toolsList');
  if (!box) return;
  let d;
  try { d = await api('/api/tools'); } catch (e) {
    box.innerHTML = `<span style="color:var(--red)">加载失败: ${esc(e.message)}</span>`;
    return;
  }
  const rows = (d.items || []).map((t) => {
    const st = t.installed ? '<span style="color:var(--green)">已安装</span>'
      : (t.in_path ? '<span style="color:var(--green)">已随环境安装</span>' : '<span class="muted">未安装</span>');
    const en = t.enabled ? '<span style="color:var(--green)">已启用</span>'
      : ((t.installed || t.in_path) ? '<span style="color:#e6a23c">待启用</span>' : '');
    let job = '';
    if (t.job) {
      if (t.job.state === 'running') job = `<span class="job-st muted">⬇ ${esc(t.job.message || '下载中…')}</span>`;
      else if (t.job.state === 'error') job = `<span class="job-st" style="color:var(--red)">✘ ${esc(t.job.error || '下载失败')}</span>`;
      else job = `<span class="job-st" style="color:var(--green)">✔ ${esc(t.job.message || '安装完成')}</span>`;
    }
    const note = t.note ? `<div class="muted" style="font-size:12px">${esc(t.note)}</div>` : '';
    const path = t.inst_path ? `<div class="muted mono" style="font-size:12px" title="${esc(t.inst_path)}">${esc(t.inst_path)}</div>` : '';
    const val = t.value ? `<div class="muted" style="font-size:12px">当前配置: ${esc(t.value)}</div>` : '';
    const det = t.detect_path ? `<div class="muted mono" style="font-size:12px" title="${esc(t.detect_path)}">检测: ${esc(t.detect_path)}${t.detect_ver ? ' · ' + esc(t.detect_ver) : ''}</div>`
      : (t.installed ? '' : '<div class="muted" style="font-size:12px">检测: PATH 未命中（点「检测」复核）</div>');
    const running = t.job && t.job.state === 'running';
    const dl = `<button type="button" class="btn small" onclick="downloadTool('${esc(t.name)}')" ${running ? 'disabled' : ''}>下载安装</button>`;
    const enb = `<button type="button" class="btn small" onclick="enableTool('${esc(t.name)}')" ${(t.installed || t.in_path) ? '' : 'disabled'}>启用</button>`;
    const detBtn = `<button type="button" class="btn small" id="detect-${esc(t.name)}" onclick="detectTool('${esc(t.name)}')">检测</button>`;
    return `<div style="padding:8px 0;border-bottom:1px dashed var(--border)">
      <b>${esc(t.label)}</b> ${st} ${en} ${job}
      <div style="margin-top:6px">${dl} ${enb} ${detBtn}</div>${note}${path}${det}${val}
    </div>`;
  }).join('');
  box.innerHTML = rows || '<div class="empty">暂无可用工具</div>';
  // 有下载任务进行中时轮询刷新进度。
  if ((d.items || []).some((t) => t.job && t.job.state === 'running')) {
    toolsTimer = setInterval(async () => {
      const still = await refreshToolsStatus();
      if (!still) { clearInterval(toolsTimer); toolsTimer = null; renderTools(); }
    }, 1500);
  }
}

/* detectTool 手动检测单个工具的真实可用性（PATH + 身份校验），结果就地刷新。 */
async function detectTool(name) {
  const btn = $('#detect-' + name);
  if (btn) { btn.disabled = true; btn.textContent = '检测中…'; }
  try {
    const r = await api(`/api/tools/detect/${name}`, { method: 'POST' });
    if (r.found) toast(`${name} 检测通过${r.version ? '（' + r.version + '）' : ''}${r.path ? ': ' + r.path : ''}`);
    else toast(`${name} 未检测到可用安装${r.message ? '：' + r.message : ''}`, true);
    renderTools();
  } catch (e) {
    toast('检测失败: ' + e.message, true);
    if (btn) { btn.disabled = false; btn.textContent = '检测'; }
  }
}

/* refreshToolsStatus 轮询任务状态并就地更新进度文案；返回是否仍有任务在跑。 */
async function refreshToolsStatus() {
  let jobs;
  try { jobs = await api('/api/tools/status'); } catch { return false; }
  let any = false;
  for (const [k, j] of Object.entries(jobs || {})) {
    const row = document.querySelector(`#toolsList [onclick*="downloadTool('${k}')"]`);
    if (!row) continue;
    let html = '';
    if (j.state === 'running') { html = `⬇ ${esc(j.message || '下载中…')}`; any = true; }
    else if (j.state === 'error') html = `✘ ${esc(j.error || '下载失败')}`;
    else html = `✔ ${esc(j.message || '安装完成')}`;
    let tag = row.parentElement.querySelector('.job-st');
    if (!tag) { tag = document.createElement('span'); tag.className = 'job-st'; tag.style.marginLeft = '6px'; row.parentElement.appendChild(tag); }
    tag.className = 'job-st' + (j.state === 'running' ? ' muted' : '');
    tag.style.color = j.state === 'error' ? 'var(--red)' : (j.state === 'done' ? 'var(--green)' : '');
    tag.textContent = html;
  }
  return any;
}

/* downloadTool 启动后台下载安装任务。 */
async function downloadTool(name) {
  try {
    await api(`/api/tools/download/${name}`, { method: 'POST' });
    toast('下载任务已启动');
    renderTools();
  } catch (e) { toast(e.message, true); }
}

/* enableTool 一键启用：把安装产物写入工具配置（Python 工具自动生成 python/python3 命令，按平台选择启动器）。 */
async function enableTool(name) {
  try {
    const r = await api(`/api/tools/enable/${name}`, { method: 'POST' });
    toast(`已启用并写入配置: ${r.value}`);
    renderTools();
  } catch (e) { toast(e.message, true); }
}

/* ---------- 版本更新（GitHub Release 在线热替换） ---------- */
let updateTimer = null;

/* renderUpdate 渲染版本更新面板：当前版本、检查结果与更新任务进度。 */
async function renderUpdate() {
  if (updateTimer) { clearInterval(updateTimer); updateTimer = null; }
  const box = $('#updateBox');
  if (!box) return;
  let st;
  try { st = await api('/api/update/status'); } catch (e) {
    box.innerHTML = `<span style="color:var(--red)">加载失败: ${esc(e.message)}</span>`;
    return;
  }
  const job = st.job;
  let jobHtml = '';
  if (job && job.state === 'running') jobHtml = `<span class="muted">⬇ ${esc(job.message || '进行中…')}</span>`;
  else if (job && job.state === 'error') jobHtml = `<span style="color:var(--red)">✘ ${esc(job.error || '更新失败')}</span>`;
  else if (job && job.state === 'done') jobHtml = `<span style="color:var(--green)">✔ ${esc(job.message || '完成')}</span>`;
  box.innerHTML = `
    <div>当前版本: <b class="mono">${esc(st.current || '-')}</b> <span id="latestInfo" class="muted"></span></div>
    <div style="margin:8px 0">
      <button type="button" class="btn small" onclick="checkUpdate()">检查更新</button>
      <button type="button" class="btn small primary" id="updateApplyBtn" style="display:none" onclick="applyUpdate()">一键更新</button>
    </div>
    <div id="checkResult"></div>
    <div id="jobLine" style="margin-top:6px">${jobHtml}</div>`;
  if (job && job.state === 'running') {
    const b = $('#updateApplyBtn');
    if (b) { b.disabled = true; b.style.display = ''; }
    updateTimer = setInterval(async () => {
      const still = await refreshUpdateStatus();
      if (!still) { clearInterval(updateTimer); updateTimer = null; renderUpdate(); }
    }, 1500);
  }
}

/* refreshUpdateStatus 轮询更新任务并就地刷新进度行；返回是否仍在进行。 */
async function refreshUpdateStatus() {
  let st;
  try { st = await api('/api/update/status'); } catch { return false; }
  const line = $('#jobLine');
  if (!line) return false;
  const j = st.job;
  if (!j || j.state !== 'running') return false;
  line.innerHTML = `<span class="muted">⬇ ${esc(j.message || '下载中…')}</span>`;
  return true;
}

/* checkUpdate 手动检查 GitHub 最新 Release。 */
async function checkUpdate() {
  const out = $('#checkResult');
  if (!out) return;
  out.innerHTML = '<span class="muted">检查中…</span>';
  try {
    const r = await api('/api/update/check');
    const info = $('#latestInfo');
    if (info) info.textContent = r.latest ? `最新版本 ${r.latest}` : '';
    const b = $('#updateApplyBtn');
    if (r.update) {
      out.innerHTML = `<span style="color:var(--green)">发现新版本 ${esc(r.latest)}，可一键更新</span>` +
        (r.notes ? `<div class="muted" style="white-space:pre-wrap;font-size:12px;margin-top:4px;max-height:120px;overflow:auto">${esc(r.notes)}</div>` : '');
      if (b) b.style.display = '';
    } else {
      out.innerHTML = `<span class="muted">当前已是最新版本${r.latest ? `（最新 ${esc(r.latest)}）` : ''}</span>`;
      if (b) b.style.display = 'none';
    }
  } catch (e) {
    out.innerHTML = `<span style="color:var(--red)">✘ ${esc(e.message)}</span>`;
  }
}

/* applyUpdate 启动后台更新任务（下载 + 热替换，完成后手动重启生效）。 */
async function applyUpdate() {
  try {
    await api('/api/update/apply', { method: 'POST' });
    toast('更新任务已启动');
    renderUpdate();
  } catch (e) { toast(e.message, true); }
}

/* ---------- 登录账户 ---------- */

/* changePassword 修改管理账户密码（成功后其他会话全部失效）。 */
async function changePassword() {
  const oldV = $('#passOld').value, n1 = $('#passNew').value, n2 = $('#passNew2').value;
  if (!oldV || !n1) { toast('请填写当前密码与新密码', true); return; }
  if (n1 !== n2) { toast('两次输入的新密码不一致', true); return; }
  try {
    await api('/api/auth/password', { method: 'POST', body: JSON.stringify({ old: oldV, new: n1 }) });
    toast('密码已修改，其他已登录会话已全部失效');
    $('#passOld').value = $('#passNew').value = $('#passNew2').value = '';
  } catch (e) { toast(e.message, true); }
}

/* logout 退出登录并回到登录页。 */
async function logout() {
  try { await api('/api/auth/logout', { method: 'POST' }); } catch {}
  location.href = '/login';
}

/* ---------- WebSocket 实时进度 ---------- */
let liveWS = null;
let liveMsgs = [];
const LIVE_MAX = 200;
let liveCollapsed = false;
let liveHidden = false;   // 完全隐藏：浮窗不占位，仅屏幕右缘小标签可唤回
let liveHiddenMark = 0;   // 隐藏时刻的消息基数（缓存条数口径）
let liveUnread = 0;       // v6.6.1：隐藏期未读累加器——原「缓存长度-隐藏时刻基数」
                          // 在缓存被 200 条截断后计数失真（角标永远不亮）
let liveRetries = 0;      // WS 重连退避计数
let liveRenderTimer = null; // 渲染节流句柄

function liveBadge(k) {
  const map = { log: '💬', event: '⚡', scan: '🚀' };
  return map[k] || '·';
}

function renderLive() {
  const box = $('#liveBody');
  if (!box) return;
  if (liveHidden) {
    // 完全隐藏态：不渲染浮窗内容，仅更新右缘小标签上的未读计数
    const b = $('#liveTabBadge');
    if (b) {
      b.style.display = liveUnread > 0 ? 'inline-block' : 'none';
      b.textContent = liveUnread > 99 ? '99+' : String(liveUnread);
    }
    return;
  }
  const stick = box.scrollTop + box.clientHeight >= box.scrollHeight - 30;
  if (liveCollapsed) {
    box.innerHTML = `<div class="muted" style="text-align:center;padding:8px">实时进度已暂停显示（${liveMsgs.length} 条缓存）</div>`;
    return;
  }
  box.innerHTML = liveMsgs.map((m) =>
    `<div class="live-line"><span class="muted">${esc(m.ts)}</span> <span>${liveBadge(m.kind)}</span>` +
    `${m.project ? `<span class="tag running" style="margin:0 4px">${esc(m.project)}</span>` : ''}` +
    `<span class="wrap" style="display:inline">${esc(m.message)}</span></div>`
  ).join('');
  if (stick) box.scrollTop = box.scrollHeight;
}

/* scheduleLiveRender 渲染节流：高频日志消息到达时最多 150ms 合并渲染一次，
   替代每条消息全量重建 200 行 innerHTML 导致的长扫描期间页面持续卡顿。 */
function scheduleLiveRender() {
  if (liveRenderTimer) return;
  liveRenderTimer = setTimeout(() => { liveRenderTimer = null; renderLive(); }, 150);
}

function liveConnect() {
  if (liveWS) return;
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  try { liveWS = new WebSocket(`${proto}://${location.host}/api/ws`); } catch { liveWS = null; return; }
  liveWS.onopen = () => {
    liveRetries = 0; // 重连成功重置退避
    const st = $('#liveState');
    if (st) { st.textContent = '已连接'; st.style.color = 'var(--green)'; }
  };
  liveWS.onmessage = (ev) => {
    try {
      const m = JSON.parse(ev.data);
      liveMsgs.push(m);
      if (liveMsgs.length > LIVE_MAX) liveMsgs.splice(0, liveMsgs.length - LIVE_MAX);
      if (liveHidden) liveUnread++; // 未读独立累加，不受环形缓存截断影响
      scheduleLiveRender();
    } catch {}
  };
  liveWS.onclose = () => {
    liveWS = null;
    liveRetries++;
    // v6.6.1：指数退避（5s 起步、封顶 60s）——服务端长时间不可用时不再每 5s 永久重试。
    const delay = Math.min(60000, 5000 * Math.pow(2, Math.min(liveRetries - 1, 5)));
    const st = $('#liveState');
    if (st) { st.textContent = `已断开，${Math.round(delay / 1000)}s 后重连…`; st.style.color = 'var(--red)'; }
    setTimeout(liveConnect, delay);
  };
  liveWS.onerror = () => { try { liveWS.close(); } catch {} };
}

/* setLiveMode 切换浮窗显示模式：open 展开 / collapsed 收起成条 / hidden 完全隐藏。
   隐藏态页面零遮挡，仅右缘 📡 小标签可唤回（带未读计数）；状态持久化 localStorage，
   刷新/切页保持用户习惯；隐藏期间 WS 照常收消息入缓存，不丢进度。 */
function setLiveMode(mode) {
  liveCollapsed = mode === 'collapsed';
  liveHidden = mode === 'hidden';
  if (liveHidden) liveHiddenMark = liveMsgs.length;
  if (!liveHidden) liveUnread = 0; // 唤回/展开即清零未读
  const panel = $('#livePanel'), tab = $('#liveTab');
  if (panel) panel.style.display = liveHidden ? 'none' : '';
  if (tab) tab.style.display = liveHidden ? 'flex' : 'none';
  if (!liveHidden) {
    const b = $('#liveTabBadge');
    if (b) b.style.display = 'none';
  }
  try { localStorage.setItem('live_mode', mode); } catch {}
  const box = $('#liveBody');
  if (box && !liveHidden) box.style.height = liveCollapsed ? '34px' : '180px';
  renderLive();
}

function toggleLive() { setLiveMode(liveCollapsed ? 'open' : 'collapsed'); }
function hideLive(ev) { if (ev) ev.stopPropagation(); setLiveMode('hidden'); }
function showLive() { setLiveMode('open'); }

(function initLive() {
  const panel = document.createElement('div');
  panel.id = 'livePanel';
  panel.className = 'live-panel';
  panel.innerHTML = `
  <div class="live-head" onclick="toggleLive()">
    <span>📡 实时进度</span>
    <span class="muted" id="liveState">连接中…</span>
    <a class="live-x" title="完全隐藏浮窗（屏幕右缘 📡 小标签可唤回）" onclick="hideLive(event)">✕</a>
  </div>
  <div id="liveBody" class="live-body"></div>`;
  document.body.appendChild(panel);
  // 右缘唤回小标签（隐藏态才显示）：贴边 ~28px，不挡表格内容
  const tab = document.createElement('div');
  tab.id = 'liveTab';
  tab.className = 'live-tab';
  tab.title = '展开实时进度浮窗';
  tab.onclick = showLive;
  tab.innerHTML = `<span>📡</span><span class="live-tab-badge" id="liveTabBadge"></span>`;
  document.body.appendChild(tab);
  let saved = 'open';
  try { saved = localStorage.getItem('live_mode') || 'open'; } catch {}
  setLiveMode(saved);
  liveConnect();
})();

/* 初始路由渲染：等 DOMContentLoaded（全部脚本执行完）再进路由。
   app.js 先于 detail.js / diff.js 加载，若在此直接调用 render()，
   直达 #/diff 等路由时会引用尚未初始化的跨文件全局状态（TDZ ReferenceError）。 */
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', render);
} else {
  render();
}

/* rulesLoad/rulesSave/rulesReload 暴露面规则库面板（v6.18.0，file-backed）。
   规则文件 data/rules/exposure.json；GET 缺失时返回内置模板（template:true）。 */
async function rulesLoad() {
  const box = document.getElementById('rulesContent');
  const stat = document.getElementById('rulesStat');
  if (!box) return;
  try {
    const r = await api('/api/rules/exposure');
    box.value = r.content || '';
    if (stat) stat.textContent = r.file ? '当前规则文件已加载（' + (r.content || '').length + ' 字节）' : '规则文件不存在——下方为内置模板，保存后生效';
  } catch (e) { if (stat) stat.textContent = '加载失败: ' + e.message; }
}

async function rulesSave() {
  const stat = document.getElementById('rulesStat');
  try {
    const r = await api('/api/rules/exposure', { method: 'PUT', body: JSON.stringify({ content: document.getElementById('rulesContent').value }) });
    if (r.removed) { stat.textContent = '已删除规则文件——回退内置规则'; }
    else { stat.textContent = '已保存（' + (r.ok ? 'JSON 校验通过，下一轮扫描生效）' : '未知响应') ; }
  } catch (e) { stat.textContent = '保存失败: ' + e.message; }
}

async function rulesReload() { await rulesLoad(); if (document.getElementById('rulesStat')) document.getElementById('rulesStat').textContent = '已重新加载'; }
