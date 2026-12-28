/* zichan 前端：项目列表与表单（依赖 app.js 工具函数） */

/* exportMenu 导出方式选择（明细 / 仅域名 / Word 报告）。 */
function exportMenu(id, name) {
  $('#modal').innerHTML = `
  <div class="modal-mask" onclick="if(event.target===this)closeModal()">
    <div class="modal" style="width:460px">
      <h3>导出 - ${esc(name)}</h3>
      <div class="field">
        <button class="btn" style="width:100%;margin-bottom:10px" onclick="window.open('/api/projects/${id}/export','_blank');closeModal()">完整明细（Excel 一行一条 域名+IP+端口，含变动标色）</button>
        <button class="btn" style="width:100%;margin-bottom:10px" onclick="window.open('/api/projects/${id}/export?type=domains','_blank');closeModal()">仅域名（Excel 一行一个域名，多 IP / 多端口合并）</button>
      </div>
      <div class="field" style="border-top:1px solid var(--border,#2a2f3a);padding-top:10px">
        <button class="btn" style="width:100%;margin-top:8px" onclick="window.open('/api/projects/${id}/export?format=word','_blank');closeModal()">导出 Word 整备报告（模板《公共网络资产梳理》）</button>
      </div>
      <div class="actions"><button type="button" class="btn" onclick="closeModal()">取消</button></div>
    </div>
  </div>`;
}

async function viewProjects() {
  const seq = renderSeq; // v6.16.0 fix: stale slow response must not overwrite a newer view
  // v6.17.1: 骨架即时渲染——项目页壳（工具栏按钮不依赖数据）先画出，
  // 列表数据到达后填充，大数据量下不再白屏等待。
  app.innerHTML = `
  <div class="toolbar"><h2 style="margin:0">项目</h2><span class="muted">…</span>
    <span style="flex:1"></span>
    <button class="btn" onclick="showExportAllPanel()">导出全部</button>
    <button class="btn primary" onclick="showProjectForm()">+ 新建项目</button></div>
  <div class="empty">加载中…</div>`;
  const list = await api('/api/projects');
  if (seq !== renderSeq) return;
  app.innerHTML = `
  <div class="toolbar"><h2 style="margin:0">项目</h2><span class="muted">${list.length} 个</span>
    <span style="flex:1"></span>
    <button class="btn" onclick="showExportAllPanel()">导出全部</button>
    <button class="btn primary" onclick="showProjectForm()">+ 新建项目</button></div>
  ${list.length ? `<div class="panel" style="padding:0"><table>
    <tr><th>项目</th><th>目标</th><th>间隔</th><th>状态</th><th>最近扫描</th><th style="width:340px">操作</th></tr>
    ${list.map((p) => `<tr>
      <td><span class="link" onclick="viewProjectDetail('${p.id}')">${esc(p.name)}</span><div class="muted" style="font-size:12px">${esc(p.remark)}</div></td>
      <td class="wrap mono" style="max-width:260px;white-space:normal">${esc(p.targets_raw)}</td>
      <td>${p.interval_min ? p.interval_min + ' 分' : (p.cron_spec ? 'cron' : '-')}</td>
      <td>${statusTag(p.status)}</td>
      <td class="muted">${fmtTime(p.last_scan_at)}</td>
      <td>
        <button class="btn small primary" id="scan-${p.id}" onclick="triggerScan('${p.id}')">扫描</button>
        <button class="btn small" onclick="showProjectForm('${p.id}')">编辑</button>
        <button class="btn small" onclick="viewProjectDetail('${p.id}')">资产</button>
        <button class="btn small" data-act="export-menu" data-id="${p.id}" data-arg-name="${esc(p.name)}">导出</button>
        <button class="btn small danger" data-act="delete-project" data-id="${p.id}" data-arg-name="${esc(p.name)}">删除</button>
      </td></tr>`).join('')}
  </table></div>` : '<div class="empty">还没有项目，点击「新建项目」开始</div>'}
  <div id="modal"></div>`;
}

let projectsCache = [];
async function getProjectCached(id) {
  if (!projectsCache.length) projectsCache = await api('/api/projects');
  return projectsCache.find((p) => p.id === id);
}

async function showProjectForm(id) {
  projectsCache = [];
  const p = id ? await getProjectCached(id) : { name: '', remark: '', targets_raw: '', interval_min: 0, cron_spec: '', sources_json: '[]' };
  let sources = [];
  try { sources = JSON.parse(p.sources_json || '[]'); } catch {}
  if (!sources.length && !id) sources = ['subfinder', 'crtsh', 'dnsbrute', 'resolve', 'portscan', 'httpx'];
  const srcHint = `<div class="muted" style="font-size:12px;margin-top:4px">⚠️ 勾选任意子域名发现源（subfinder / crtsh / dnsbrute 等）时必须同时勾选 resolve——发现源只产出候选域名，须经 DNS 解析才能形成资产（缺失时扫描自动补跑解析）。</div>`;
  $('#modal').innerHTML = `
  <div class="modal-mask" onclick="if(event.target===this)closeModal()">
    <div class="modal">
      <h3>${id ? '编辑项目' : '新建项目'}</h3>
      <div class="field"><label>扫描模板（一键预选采集源，勾选后仍可自由增减）</label>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <button type="button" class="btn small" onclick="applyTpl('fast')">⚡ 快速</button>
          <button type="button" class="btn small" onclick="applyTpl('std')">📋 标准</button>
          <button type="button" class="btn small" onclick="applyTpl('deep')">🔍 深度</button>
        </div></div>
      <form onsubmit="return saveProject(event,'${id || ''}')">
        <div class="field"><label>项目名称 *</label><input name="name" required value="${esc(p.name)}"></div>
        <div class="field"><label>备注</label><input name="remark" value="${esc(p.remark)}"></div>
        <div class="field"><label>目标（主域名 / IP，换行或逗号分隔）*</label>
          <textarea name="targets" required placeholder="example.com&#10;1.2.3.4">${esc(p.targets_raw)}</textarea></div>
        <div class="field"><label>采集源</label><div class="checks">
          ${SOURCES.map((s) => `<label><input type="checkbox" name="src" value="${s.id}" ${sources.includes(s.id) ? 'checked' : ''}>${s.label}</label>`).join('')}
        </div>${srcHint}</div>
        <div class="field"><label>定时重扫间隔（分钟，0 = 不自动）</label>
          <input name="interval_min" type="number" min="0" value="${p.interval_min || 0}"></div>
        <div class="field"><label>Cron 计划任务（5 段式如 “0 8 * * 1-5”，空 = 按间隔，非空时优先）</label>
          <input name="cron_spec" type="text" value="${esc(p.cron_spec || '')}" placeholder="0 8 * * 1-5"></div>
        <div class="actions"><button type="button" class="btn" onclick="closeModal()">取消</button>
          <button type="submit" class="btn primary">保存</button></div>
      </form>
    </div>
  </div>`;
}

function closeModal() { const m = $('#modal'); if (m) m.innerHTML = ''; }

/* applyTpl 扫描模板（v6.7.1）：一键预选采集源复选框。
   快速=resolve+portscan+httpx；标准=+subfinder+crtsh；深度=全源（测绘类除外）。 */
function applyTpl(kind) {
  const sets = {
    fast: ['resolve', 'portscan', 'httpx'],
    std: ['subfinder', 'crtsh', 'resolve', 'portscan', 'httpx'],
    deep: ['subfinder', 'crtsh', 'certspotter', 'chinaz', 'intelx', 'urlscan', 'dnsbrute', 'resolve', 'portscan', 'naabu', 'nmap', 'httpx', 'oneforall'],
  };
  const want = sets[kind] || [];
  document.querySelectorAll('input[name=src]').forEach((i) => { i.checked = want.includes(i.value); });
  toast('已应用模板：' + { fast: '快速', std: '标准', deep: '深度' }[kind]);
}

/* ---------- 批量导入手工资产 ---------- */

/* showImportForm 批量导入弹窗：粘贴任意来源（其他工具 / 测绘平台导出）的域名清单 */
function showImportForm(id) {
  $('#modal').innerHTML = `
  <div class="modal-mask" onclick="if(event.target===this)closeModal()">
    <div class="modal">
      <h3>批量导入资产</h3>
      <form onsubmit="return submitImport(event,'${id}')">
        <div class="field"><label>域名 / IP / URL 列表（换行、逗号、分号分隔均可，单次上限 5000 条）</label>
          <textarea name="raw" rows="12" required placeholder="sub.example.com&#10;sub2.example.com,1.2.3.4&#10;https://sub3.example.com:8443/login&#10;1.2.3.4&#10;1.2.3.4:8080">${''}</textarea></div>
        <div class="muted" style="font-size:12px">域名会自动尝试解析补 IP；泛解析子域自动过滤；与项目已扫出资产<b>去重</b>后，对新增条目自动做<b>存活验证 + 端口扫描</b>（DNS 不通记为不开活）；子域前缀自动提取进<b>项目字典</b>，重扫时先扫系统字典再扫项目字典（所有资产收集完后统一去重）；导入来源标记为 import。<a href="#" onclick="return showDictForm('${id}')">编辑项目字典 →</a></div>
        <div class="actions"><button type="button" class="btn" onclick="closeModal()">取消</button>
          <button type="submit" class="btn primary" id="import-submit">导入</button></div>
      </form>
    </div>
  </div>`;
}

/* submitImport 提交导入并按当前视图刷新 */
async function submitImport(ev, id) {
  ev.preventDefault();
  const fd = new FormData(ev.target);
  const btn = $('#import-submit');
  if (btn) { btn.disabled = true; btn.textContent = '导入中...'; }
  try {
    const res = await api(`/api/projects/${id}/assets/import`, {
      method: 'POST',
      body: JSON.stringify({ raw: fd.get('raw') || '' }),
    });
    const parts = [`解析 ${res.parsed} 条`, `入库 ${res.imported} 条`];
    if (res.added != null) parts.push(`新增 ${res.added}`);
    if (res.dedup) parts.push(`与已有资产去重 ${res.dedup}`);
    if (res.duplicate) parts.push(`同批重复 ${res.duplicate}`);
    if (res.wildcard) parts.push(`泛解析过滤 ${res.wildcard}`);
    if (res.skipped) parts.push(`跳过 ${res.skipped}`);
    if (res.probe_new) parts.push(`探测新增 ${res.probe_new}`);
    if (res.probe_dead) parts.push(`不开活 ${res.probe_dead}`);
    toast('导入完成：' + parts.join(' / '));
    closeModal();
    // 已在项目详情页则原地刷新资产列表（v6.6.1：改走 reloadDetail 保留当前
    // 搜索词/标签筛选/视图状态——原先 viewProjectDetail 会整体重置全部筛选），
    // 否则刷新当前视图。
    if (typeof detail !== 'undefined' && detail.id === id && typeof reloadDetail === 'function') {
      reloadDetail(id);
    } else if (typeof render === 'function') {
      render();
    }
  } catch (e) {
    toast('导入失败: ' + e.message, true);
    if (btn) { btn.disabled = false; btn.textContent = '导入'; }
  }
  return false;
}

async function saveProject(ev, id) {
  ev.preventDefault();
  const f = ev.target;
  const body = {
    name: f.name.value.trim(),
    remark: f.remark.value.trim(),
    targets: f.targets.value.split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean),
    sources: [...f.querySelectorAll('input[name=src]:checked')].map((i) => i.value),
    interval_min: parseInt(f.interval_min.value || '0', 10) || 0,
    cron_spec: f.cron_spec.value.trim(),
  };
  try {
    if (id) await api('/api/projects/' + id, { method: 'PUT', body: JSON.stringify(body) });
    else await api('/api/projects', { method: 'POST', body: JSON.stringify(body) });
    closeModal();
    toast('已保存');
    render();
  } catch (e) { toast(e.message, true); }
  return false;
}

async function deleteProject(id, name) {
  if (!confirm(`确定删除项目「${name}」？其资产、事件、扫描记录将一并删除。`)) return;
  try { await api('/api/projects/' + id, { method: 'DELETE' }); toast('已删除'); render(); }
  catch (e) { toast(e.message, true); }
}

async function triggerScan(id) {
  const btn = $('#scan-' + id);
  if (btn) { btn.disabled = true; btn.textContent = '提交中'; }
  try {
    await api(`/api/projects/${id}/scan`, { method: 'POST', body: '{}' });
    toast('扫描已启动，可稍后刷新查看结果');
    // v6.6.1：延迟刷新仅在「路由未变且无打开弹窗」时执行——原先无条件 800ms 后
    // 整页重绘，会冲掉用户在这 800ms 内打开的编辑/导入弹窗及已输入内容。
    const hashAtClick = location.hash;
    setTimeout(() => {
      if (location.hash === hashAtClick && (!$('#modal') || !$('#modal').innerHTML)) render();
    }, 800);
  } catch (e) { toast(e.message, true); if (btn) { btn.disabled = false; btn.textContent = '扫描'; } }
}

/* exportProject 导出项目资产。type='' 完整明细；type='domains' 仅域名视图 */
function exportProject(id, type) {
  const q = type ? '?type=' + type : '';
  window.open(`/api/projects/${id}/export${q}`, '_blank');
}

/* ---------- v6.5 项目字典管理 ---------- */

/* showDictForm 项目子域字典弹窗：先扫系统（内置）字典、再扫该字典，收集结果统一去重 */
async function showDictForm(id) {
  let words = [];
  try {
    const d = await api(`/api/projects/${id}/dict`);
    words = d.words || [];
  } catch (e) { toast('字典加载失败: ' + e.message, true); }
  $('#modal').innerHTML = `
  <div class="modal-mask" onclick="if(event.target===this)closeModal()">
    <div class="modal">
      <h3>项目字典（子域前缀）</h3>
      <form onsubmit="return saveDict(event,'${id}')">
        <div class="field"><label>词条（每行一个，支持 # 注释；扫描时追加在系统字典之后）</label>
          <textarea name="words" rows="12" placeholder="oa&#10;vpn&#10;gitlab&#10;jenkins">${esc(words.join('\n'))}</textarea></div>
        <div class="muted" style="font-size:12px">导入资产时子域前缀会自动提取进本字典；此处也可手动增删。扫描顺序：内置系统字典 → 本字典 → 数据目录 dict_subdomains_custom.txt；多源资产收集完后统一去重。</div>
        <div class="actions"><button type="button" class="btn" onclick="closeModal()">取消</button>
          <button type="submit" class="btn primary">保存</button></div>
      </form>
    </div>
  </div>`;
  return false;
}

/* saveDict 保存项目字典（覆盖式） */
async function saveDict(ev, id) {
  ev.preventDefault();
  const text = ev.target.words.value;
  try {
    const r = await api(`/api/projects/${id}/dict`, { method: 'PUT', body: JSON.stringify({ text }) });
    toast(`字典已保存（${r.words} 条）`);
    closeModal();
  } catch (e) { toast(e.message, true); }
  return false;
}
