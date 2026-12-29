/* zichan 前端：项目详情（资产列表 + 扫描记录 + 标签备注 + 扫描进度） */

let detail = { showRemoved: false, view: 'agg', tag: '' };
/* progressTimer 声明移至 app.js（v6.6.1：路由切换时统一清理，防泄漏与视图劫持）。 */

/* viewProjectDetail 项目详情入口（hash 路由 #/project/<id>）。
   此前详情页不写 hash：从项目列表进入时 URL 仍是 #/projects，
   点「← 返回」时 hash 没有变化、不触发 hashchange，返回按钮毫无反应。
   现在进入详情即写 hash（同页直达/刷新则直接渲染），返回按钮与浏览器后退都能回到列表。 */
async function viewProjectDetail(id) {
  detail = { id, showRemoved: false, view: 'agg', tag: '', name: '' };
  const target = '#/project/' + id;
  if (location.hash === target) {
    await renderDetail(id, '', '');
  } else {
    location.hash = target; // 触发 hashchange → render → 再次进入本函数（hash 已匹配）渲染详情
  }
}

/* joinSlice 列表截断展示：超过 n 个显示 +N 角标，鼠标悬停（title）显示全部 */
function joinSlice(arr, n, sep) {
  sep = sep || ', ';
  if (!arr || !arr.length) return '-';
  const shown = arr.slice(0, n).join(sep);
  const rest = arr.length - n;
  const label = rest > 0 ? `${shown}${sep}+${rest}` : shown;
  return `<span class="clip" title="${esc(arr.join(sep))}">${esc(label)}</span>`;
}

/* titleClip 标题截断：单条超 30 字符省略号截断，多条合并展示（悬停 title 显示全部） */
function titleClip(titles) {
  if (!titles || !titles.length) return '-';
  const full = titles.join(' | ');
  const parts = titles.map((t) => (t.length > 30 ? t.slice(0, 30) + '…' : t));
  let label = parts.join(' | ');
  if (label.length > 60) label = label.slice(0, 60) + '…';
  return `<span class="clip" title="${esc(full)}">${esc(label)}</span>`;
}

/* changeRowClass 变动行标色：变更/下线红，新增/上线绿，无变动不着色 */
function changeRowClass(t) {
  if (t === 'changed' || t === 'removed') return 'row-changed';
  if (t === 'first_seen' || t === 'back') return 'row-new';
  return '';
}

function changeTag(t) {
  const map = { first_seen: '新增', back: '上线', changed: '变更', removed: '下线' };
  return map[t] ? `<span class="tag ${esc(t)}">${map[t]}</span>` : '<span class="muted">-</span>';
}

/* screenshotCell 截图查看单元格：有截图时渲染 📷 链接（新窗口查看，登录门禁内静态服务）。 */
function screenshotCell(a) {
  if (!a.screenshot) return '';
  return `<a class="link host-act" title="查看截图" target="_blank" href="/screenshots/${esc(a.screenshot)}">📷</a>`;
}

/* hitBadges 敏感信息/高危暴露面命中徽章（v6.17.2：此前命中只在事件页与导出可见，
   资产界面完全看不到）。红标复用 .tag removed 样式，悬停显示命中条数。 */
function hitBadges(a) {
  let nl = 0, ne = 0;
  try { nl = JSON.parse(a.leaks || '[]').length; } catch {}
  try { ne = JSON.parse(a.exposure || '[]').length; } catch {}
  let html = '';
  if (nl) html += `<span class="tag removed" title="敏感信息命中 ${nl} 条，点击域名查看明细">敏感</span> `;
  if (ne) html += `<span class="tag removed" title="高危暴露面命中 ${ne} 条，点击域名查看明细">暴露</span>`;
  return html ? ' ' + html : '';
}

/* tagsCell 标签单元格：标签串渲染 + 编辑按钮。aid 取聚合主记录或明细行 ID。 */
function tagsCell(a, isAgg) {
  const tags = isAgg ? (a.tags || []).join(',') : (a.tags || '');
  const note = a.note || '';
  const chips = tags ? tags.split(',').filter(Boolean).map((t) => `<span class="tag cdn" style="margin-right:4px">${esc(t)}</span>`).join('') : '';
  const noteTip = note ? ` title="${esc(note)}"` : '';
  const noteMark = note ? '📝' : '';
  return `${chips}<span class="muted"${noteTip}>${noteMark}</span>
    <a class="link" style="font-size:12px;margin-left:4px;cursor:pointer" data-act="tag-edit" data-id="${a.id}" data-tags="${esc(tags)}" data-note="${esc(note)}">✏️</a>`;
}

async function renderDetail(id, q, root) {
  const seq = renderSeq; // v6.6.1：快速切路由时旧响应不覆盖新视图
  const page = detail.page || 1;
  const params = new URLSearchParams({ limit: '500', offset: String((page - 1) * 500) });
  if (q) params.set('q', q);
  if (root) params.set('root', root);
  if (detail.tag) params.set('tag', detail.tag);
  if (detail.tech) params.set('tech', detail.tech);
  if (detail.showRemoved) params.set('active', '0');
  if (detail.iconHash) params.set('icon', detail.iconHash);
  const agg = detail.view === 'agg';
  if (agg) params.set('agg', '1');
  const [p, assets, runs, rootsData, techsData] = await Promise.all([
    api('/api/projects/' + id),
    api(`/api/projects/${id}/assets?` + params.toString()),
    api(`/api/projects/${id}/runs?limit=20`),
    api(`/api/projects/${id}/assets/roots`),
    api('/api/techs?project_id=' + id),
  ]);
  if (typeof renderSeq !== 'undefined' && seq !== renderSeq) return; // v6.6.1 守卫
  if (seq !== renderSeq) return; // v6.6.1：快速切路由时旧响应不覆盖新视图
  detail.name = p.name || ''; // 缓存项目名（删除确认弹窗展示用）
  // 扫描进行中：启动进度轮询（3s），结束自动刷新；未在扫描则停止轮询。
  clearInterval(progressTimer);
  progressTimer = null;
  let progressHTML = '';
  if (p.status === 'running') {
    const latest = runs.find((r) => r.status === 'running');
    const pct = latest ? (latest.progress || 0) : 0;
    const stage = latest && latest.stage ? esc(latest.stage) : '准备中…';
    progressHTML = `<div class="panel" style="margin-bottom:16px;padding:12px 16px">
      <div style="display:flex;justify-content:space-between;margin-bottom:6px">
        <span>⏳ 扫描进行中：${stage}</span><b>${pct}%</b></div>
      <div style="background:var(--bg);border-radius:4px;height:8px;overflow:hidden">
        <div style="width:${pct}%;height:100%;background:var(--accent);transition:width .6s"></div></div>
      <div style="margin-top:8px;text-align:right"><button type="button" class="btn small" onclick="stopScan('${id}')">⏹ 停止扫描</button></div></div>`;
    progressTimer = setInterval(async () => {
      // v6.6.1：离开详情页（hash 不再是本项目）时停止轮询，防止扫描结束时把用户
      // 当前所在页面劫持回旧详情页（与 app.js render() 的统一清理双保险）。
      if (!location.hash.startsWith('#/project/' + id)) { clearInterval(progressTimer); progressTimer = null; return; }
      try {
        const rs = await api(`/api/projects/${id}/runs?limit=1`);
        const cur = (rs || []).find((r) => r.status === 'running');
        if (!cur) { clearInterval(progressTimer); progressTimer = null; await renderDetail(id, q, root); return; }
        const bar = $('#progPct'), fill = $('#progFill'), st = $('#progStage');
        if (bar) bar.textContent = (cur.progress || 0) + '%';
        if (fill) fill.style.width = (cur.progress || 0) + '%';
        if (st) st.textContent = cur.stage || '进行中…';
      } catch {}
    }, 3000);
  }
  const items = assets.items || [];
  // v6.6.1：下拉改由后端 roots 接口提供全量目标（原先只从当前页 500 条取值构建，
  // 资产多时后面的目标永远不会出现在下拉里）；「未归属」用 __none__ 哨兵——
  // 原先发送 root=未归属 是拿字面量做精确匹配，必然查不到任何行、列表清空。
  const rootOpts = [];
  if (rootsData && Array.isArray(rootsData.roots)) {
    for (const r of rootsData.roots) rootOpts.push([r, r]);
  }
  if (rootsData && rootsData.unassigned) rootOpts.push(['__none__', '未归属']);
  const allTags = assets.tags || [];
  let rows;
  if (agg) {
    rows = items.map((a) => `<tr class="${changeRowClass(a.last_change_type)}">
      <td class="mono" title="${esc(a.host || a.ip || '')}"><span class="host-line">${hostLink(a)} ${screenshotCell(a)}${hitBadges(a)}</span></td>
      <td class="mono">${joinSlice(a.ips, 3)}</td>
      <td>${joinSlice(a.ports, 6, ',')}</td>
      <td>${joinSlice(a.services, 3)}</td>
      <td class="wrap" style="max-width:220px" title="${esc((a.titles || []).join(' | '))}">${titleClip(a.titles)}</td>
      <td class="clip" title="${esc(a.tech || '')}">${esc((a.tech || '').slice(0, 40)) || '-'}</td>
      <td class="clip" title="${esc(a.fingerprint || '')}">${esc((a.fingerprint || '').slice(0, 40)) || '-'}</td>
      <td>${tagsCell(a, true)}</td>
      <td title="${a.status_code || '-'}">${a.status_code || '-'}</td>
      <td>${a.cdn ? '<span class="tag cdn">CDN</span>' : ''}</td>
      <td class="muted" title="${esc(a.source) || '-'}">${esc(a.source) || '-'}</td>
      <td class="muted" title="${fmtTimeSec(a.first_seen_at)}">${fmtTime(a.first_seen_at)}</td>
      <td class="muted" title="${fmtTimeSec(a.last_seen_at)}">${fmtTime(a.last_seen_at)}</td>
      <td>${a.removed_at ? '<span class="tag removed">已下线</span>' : '<span class="tag idle">在线</span>'}</td>
      <td>${changeTag(a.last_change_type)}</td>
    </tr>`).join('');
  } else {
    rows = items.map((a) => `<tr class="${changeRowClass(a.last_change_type)}">
      <td class="mono" title="${esc(a.host || a.ip || '')}"><span class="host-line">${hostLink(a)} ${screenshotCell(a)}${hitBadges(a)}</span></td>
      <td class="mono">${esc(a.ip) || '-'}</td>
      <td>${a.port || '-'}</td>
      <td>${esc(a.service) || '-'}</td>
      <td class="wrap" style="max-width:220px" title="${esc(a.title)}">${titleClip([a.title])}</td>
      <td class="clip" title="${esc(a.tech || '')}">${esc((a.tech || '').slice(0, 40)) || '-'}</td>
      <td class="clip" title="${esc(a.fingerprint || '')}">${esc((a.fingerprint || '').slice(0, 40)) || '-'}</td>
      <td>${tagsCell(a, false)}</td>
      <td title="${a.status_code || '-'}">${a.status_code || '-'}</td>
      <td>${a.cdn ? '<span class="tag cdn">CDN</span>' : ''}</td>
      <td class="muted" title="${esc(a.source)}">${esc(a.source)}</td>
      <td class="muted" title="${fmtTimeSec(a.first_seen_at)}">${fmtTime(a.first_seen_at)}</td><td class="muted" title="${fmtTimeSec(a.last_seen_at)}">${fmtTime(a.last_seen_at)}</td>
      <td>${a.removed_at ? '<span class="tag removed">已下线</span>' : '<span class="tag idle">在线</span>'}</td>
      <td>${changeTag(a.last_change_type)}</td>
    </tr>`).join('');
  }
  const head = '<tr><th class="col-host">域名/Host</th><th class="col-ip">IP</th><th class="col-port">端口</th><th style="width:6%">服务</th><th style="width:10%">标题</th><th style="width:8%" title="技术栈指纹（框架/CMS/中间件）">技术栈</th><th style="width:8%" title="服务指纹">指纹</th><th style="width:7%" title="标签/备注">标签/备注</th><th style="width:4%" title="HTTP 状态码">状态码</th><th style="width:4%" title="CDN">CDN</th><th style="width:6%" title="首次发现来源">来源</th><th class="col-time" title="首次发现时间">首次发现</th><th class="col-time" title="最后在线时间">最后在线</th><th style="width:4%" title="在线状态">状态</th><th style="width:4%" title="最近变动">变动</th></tr>';
  app.innerHTML = `
  <div class="toolbar"><a class="btn small" href="#/projects">← 返回</a><h2 style="margin:0">${esc(p.name)}</h2>
    ${statusTag(p.status)}<span class="muted mono">${esc(p.targets_raw)}</span><span class="muted">${assets.total} 条${agg ? ` / 聚合 ${items.length} 行` : ''}</span>
    ${detail.iconHash ? `<span class="tag cdn" style="cursor:pointer" title="点击清除图标筛选" onclick="clearIconFilter('${id}')">图标筛选: ${esc(String(detail.iconHash).slice(0, 8))} ✕</span>` : ''}
    <span style="flex:1"></span>
    <input id="q" placeholder="搜索域名/IP" value="${esc(q)}" onkeydown="if(event.key==='Enter'){detail.page=1;reloadDetail('${id}')}">
    <select id="rootSel" onchange="reloadDetail('${id}')"><option value="">全部目标</option>
      ${rootOpts.map(([v, label]) => `<option value="${esc(v)}" ${v === root ? 'selected' : ''}>${esc(label)}</option>`).join('')}</select>
    <select id="techSel" onchange="reloadDetail('${id}')"><option value="">全部组件</option>
      ${(techsData && techsData.items ? techsData.items : []).map((t) => `<option value="${esc(t.tech)}" ${detail.tech === t.tech ? 'selected' : ''}>${esc(t.tech)} (${t.count})</option>`).join('')}</select>
    <select id="tagSel" onchange="filterByTag('${id}')"><option value="">全部标签</option>
      ${allTags.map((t) => `<option value="${esc(t)}" ${t === detail.tag ? 'selected' : ''}>${esc(t)}</option>`).join('')}</select>
    <button class="btn small" onclick="reloadDetail('${id}')">搜索</button>
    <button class="btn small" onclick="toggleAssetView('${id}')">${agg ? '切到明细' : '切到域名聚合'}</button>
    <button class="btn small" onclick="toggleRemoved('${id}')">${detail.showRemoved ? '隐藏已下线' : '显示已下线'}</button>
    <button class="btn small primary" onclick="triggerScan('${id}')">重新扫描</button>
    <button class="btn small" onclick="showImportForm('${id}')">批量导入</button>
    <button class="btn small" onclick="showExportPanel('${id}')">导出</button>
    ${assets.total > 500 ? `<span class="muted">第 ${page} 页 / 共 ${Math.ceil(assets.total / 500)} 页</span>
    <button class="btn small" onclick="pageAssets(${page - 1})" ${page <= 1 ? 'disabled' : ''}>上一页</button>
    <button class="btn small" onclick="pageAssets(${page + 1})" ${page * 500 >= assets.total ? 'disabled' : ''}>下一页</button>` : ''}
    </div>
  ${progressHTML}
  <div class="panel" style="padding:0"><table>
    ${head}
    ${rows || '<tr><td colspan="15" class="empty">暂无资产，先执行一次扫描</td></tr>'}
  </table></div>
  <div class="panel"><h3>扫描记录</h3>
    ${runs.length ? `<table><tr><th>#</th><th>状态</th><th>开始</th><th>结束</th><th>进度</th><th>总数</th><th>新增</th><th>移除</th><th>变更</th><th>信息</th></tr>
    ${runs.map((r) => `<tr><td>${r.id}</td><td><span class="tag ${r.status === 'done' ? 'idle' : r.status}">${r.status}</span></td>
      <td class="muted">${fmtTime(r.started_at)}</td><td class="muted">${fmtTime(r.finished_at)}</td>
      <td>${r.status === 'running' ? (r.progress || 0) + '% ' + esc(r.stage || '') : '-'}</td>
      <td>${r.total}</td><td style="color:var(--green)">${r.added}</td><td style="color:var(--red)">${r.removed}</td>
      <td style="color:var(--yellow)">${r.changed}</td><td class="wrap">${esc(r.message)}</td></tr>`).join('')}</table>`
      : '<div class="empty">尚无扫描记录</div>'}
  </div>
  <div class="panel"><h3>快照对比</h3><div id="snapBox"><div class="muted">加载中…</div></div></div>
  <div class="panel"><h3>主体发现（候选主域，人工确认后才入扫描）<span style="flex:1"></span><button type="button" class="btn small" onclick="entityDiscover('${id}')">🔍 发起发现</button></h3><div id="candBox"><div class="muted">加载中…</div></div></div>
  <div id="modal"></div>`;
  loadSnapshots(id);
  loadCandidates(id);
}
/* hostLink 域名单元格：名称可点击（弹窗查看该域名全部明细与变动历史），
   有 scheme 时附「↗」站点直达链接，末尾附「🗑️」手动删除入口（不属于本项目的域名可移除，
   删除会连带清理该域名的变动事件并写 manual 事件留痕）；
   截断时的完整名称由 td 的 title 悬停显示。
   名称带 host-name 类（外层 .host-line flex 中自行收缩截断），↗/🗑️ 带 host-act 类（固定不被截断）。 */
function hostLink(a) {
  const name = a.host || a.ip || '-';
  const key = a.host || a.ip || '';
  // v6.6.1：scheme 白名单——scheme 来自外部测绘平台响应字段，进 href 前只放行 http/https。
  const safeScheme = /^https?$/.test(a.scheme || '') ? a.scheme : '';
  const site = safeScheme && a.host
    ? ` <a class="link host-act" title="打开站点" href="${safeScheme}://${esc(a.host)}${a.port ? ':' + a.port : ''}" target="_blank">↗</a>`
    : '';
  // v6.6.1：内联 onclick 拼接改为 data-act 委托（app.js actions），转义不再被
  // HTML 属性解码二次还原，撇号名称/特殊字符 host 不再构成注入面。
  const del = ` <a class="link host-act" title="删除该资产（连同其变动事件）" style="cursor:pointer" data-act="del-confirm" data-arg-host="${esc(key)}">🗑️</a>`;
  return `<a class="link host-name" title="点击查看 ${esc(name)} 的全部明细" style="cursor:pointer" data-act="host-detail" data-pid="${esc(detail.id)}" data-arg-host="${esc(key)}">${esc(name)}</a>${site}${del}`;
}

/* showDeleteConfirm 手动删除二次确认弹窗（复用标签编辑的 modal 形态）。
   可选填删除原因，随 manual 事件落库留痕。 */
function showDeleteConfirm(host) {
  const pid = detail.id;
  const pname = detail.name || '';
  $('#modal').innerHTML = `
  <div class="modal-mask" onclick="if(event.target===this)closeModal()">
    <div class="modal" style="width:480px">
      <h3>删除资产</h3>
      <div class="muted" style="margin-bottom:10px">将删除项目「${esc(pname)}」中的 <b class="mono">${esc(host)}</b> 及其全部记录与变动事件，该操作不可恢复。</div>
      <form onsubmit="return submitDeleteAsset(event)">
        <input type="hidden" name="host" value="${esc(host)}">
        <div class="field"><label>删除原因（可选，记录到变动事件）</label>
          <input name="reason" placeholder="如：不属于本项目 / 误报"></div>
        <div class="actions"><button type="button" class="btn" onclick="closeModal()">取消</button>
          <button type="submit" class="btn" id="del-submit" style="background:var(--red);border-color:var(--red)">确认删除</button></div>
      </form>
    </div>
  </div>`;
}

/* submitDeleteAsset 提交手动删除并刷新列表（host 从表单 hidden 字段取，不再拼进内联处理器）。 */
async function submitDeleteAsset(ev) {
  ev.preventDefault();
  const host = ev.target.host.value;
  const btn = $('#del-submit');
  if (btn) { btn.disabled = true; btn.textContent = '删除中…'; }
  try {
    const r = await api(`/api/projects/${detail.id}/assets/delete`, {
      method: 'POST',
      body: JSON.stringify({ host, reason: ev.target.reason.value.trim() }),
    });
    toast(`已删除 ${host}（资产 ${r.deleted_assets} 条、事件 ${r.deleted_events} 条）`);
    closeModal();
    reloadDetail(detail.id);
  } catch (e) {
    toast(e.message, true);
    if (btn) { btn.disabled = false; btn.textContent = '确认删除'; }
  }
  return false;
}

function reloadDetail(id) {
  const q = $('#q') ? $('#q').value.trim() : '';
  const root = $('#rootSel') ? $('#rootSel').value : '';
  detail.tech = $('#techSel') ? $('#techSel').value : '';
  renderDetail(id, q, root).catch((e) => toast(e.message, true));
}

/* stopScan v6.16.0：请求停止进行中的扫描（手动 + 定时扫描共用 Cancels 注册表）。 */
async function stopScan(id) {
  if (!confirm('确认停止该项目的扫描？')) return;
  try {
    await api(`/api/projects/${id}/scan/stop`, { method: 'POST' });
    toast('已发送停止请求');
    reloadDetail(id);
  } catch (e) {
    toast('停止失败: ' + e.message, true);
  }
}

/* clearIconFilter v6.16.0：清除 favicon 图标筛选（此前一旦设置无法从 UI 撤销）。 */
function clearIconFilter(id) {
  detail.iconHash = null;
  detail.page = 1;
  reloadDetail(id);
}

/* pageAssets 资产列表翻页（v6.7.1：500 条一页，筛选变化时重置回第 1 页）。 */
function pageAssets(p) {
  if (p < 1) return;
  detail.page = p;
  reloadDetail(detail.id);
}

function resetAssetPage() { detail.page = 1; }

function toggleRemoved(id) {
  detail.showRemoved = !detail.showRemoved;
  reloadDetail(id);
}

function toggleAssetView(id) {
  detail.view = detail.view === 'agg' ? 'flat' : 'agg';
  reloadDetail(id);
}

/* filterByTag 标签筛选：detail.tag 切换后重载列表。 */
function filterByTag(id) {
  detail.tag = $('#tagSel') ? $('#tagSel').value : '';
  reloadDetail(id);
}

/* showTagEdit 标签/备注编辑弹窗：PUT /api/projects/{pid}/assets/{aid} 保存。 */
function showTagEdit(aid, tags, note) {
  $('#modal').innerHTML = `
  <div class="modal-mask" onclick="if(event.target===this)closeModal()">
    <div class="modal" style="width:480px">
      <h3>标签 / 备注</h3>
      <form onsubmit="return saveTagEdit(event,${aid})">
        <div class="field"><label>标签（逗号分隔，如 内网,重点,已审核）</label>
          <input name="tags" value="${esc(tags)}" placeholder="留空清除全部标签"></div>
        <div class="field"><label>备注</label>
          <textarea name="note" rows="4" placeholder="人工备注（扫描不会覆盖）">${esc(note)}</textarea></div>
        <div class="muted" style="font-size:12px">标签与备注为人工维护字段，重新扫描不会覆盖。</div>
        <div class="actions"><button type="button" class="btn" onclick="closeModal()">取消</button>
          <button type="submit" class="btn primary" id="tag-submit">保存</button></div>
      </form>
    </div>
  </div>`;
  window._tagEditPid = detail.id;
}

/* saveTagEdit 提交标签/备注更新并原地刷新列表。 */
async function saveTagEdit(ev, aid) {
  ev.preventDefault();
  const f = ev.target;
  const btn = $('#tag-submit');
  if (btn) { btn.disabled = true; btn.textContent = '保存中…'; }
  try {
    await api(`/api/projects/${window._tagEditPid}/assets/${aid}`, {
      method: 'PUT',
      body: JSON.stringify({ tags: f.tags.value.trim(), note: f.note.value.trim() }),
    });
    toast('已保存');
    closeModal();
    reloadDetail(window._tagEditPid);
  } catch (e) {
    toast(e.message, true);
    if (btn) { btn.disabled = false; btn.textContent = '保存'; }
  }
  return false;
}
/* ---------- 域名详情弹窗 ---------- */

/* showHostDetail 拉取单个域名（或纯 IP）的全部明细与变动历史并弹窗展示。 */
async function showHostDetail(pid, host) {
  try {
    const d = await api(`/api/projects/${pid}/assets/host/${encodeURIComponent(host)}`);
    $('#modal').innerHTML = renderHostDetail(host, d);
  } catch (e) {
    toast(e.message, true);
  }
}

function detailKV(label, val) {
  return `<div class="kv"><span>${label}</span><span>${val}</span></div>`;
}

/* renderHostDetail 域名详情弹窗：基本信息汇总 + 服务端点明细表 + 变动历史表。 */
function renderHostDetail(host, d) {
  const rows = d.assets || [];
  const evs = d.events || [];
  const p = d.project || {};
  const uniq = (f) => [...new Set(rows.map(f).filter((v) => v !== '' && v !== 0 && v != null))];
  const ips = uniq((x) => x.ip).sort();
  const ports = uniq((x) => x.port).sort((x, y) => x - y);
  const svcs = uniq((x) => x.service);
  const titles = uniq((x) => x.title);
  const servers = uniq((x) => x.server);
  const fps = uniq((x) => x.fingerprint);
  const tags = [...new Set(rows.flatMap((x) => (x.tags || '').split(',')).map((s) => s.trim()).filter(Boolean))];
  const notes = uniq((x) => x.note);
  // v6.17.2 fix: leaks is a JSON array [{rule,match,excerpt}] - the old
  // comma-split produced mangled JSON fragments in the modal.
  const leakRows = (() => { const seen = {}; const out = []; rows.flatMap((x) => { try { return JSON.parse(x.leaks || '[]'); } catch { return []; } }).forEach((l) => { const k = (l.rule || '') + '|' + (l.excerpt || l.match || ''); if (!seen[k]) { seen[k] = 1; out.push(l); } }); return out; })();
  // v6.7.0 新增汇总项：技术栈 / TLS 证书 / 暴露面 / favicon hash
  const techs = [...new Set(rows.flatMap((x) => (x.tech || '').split(',')).map((s) => s.trim()).filter(Boolean))];
  const tlsIssuers = [...new Set(rows.map((x) => x.tls_issuer || '').filter(Boolean))];
  const tlsNA = rows.map((x) => x.tls_not_after || '').filter(Boolean).sort().pop() || '';
  const tlsSoon = tlsNA && (new Date(tlsNA).getTime() - Date.now()) < 30 * 86400 * 1000;
  const exposures = rows.flatMap((x) => { try { return JSON.parse(x.exposure || '[]'); } catch { return []; } });
  const favicons = [...new Set(rows.flatMap((x) => { const e = (() => { try { return JSON.parse(x.extra || '{}'); } catch { return {}; } })(); return e.favicon ? [String(e.favicon)] : []; }))];
  // v6.7.1：根域 DNS 记录（MX/NS/TXT）与 WHOIS（挂在根域资产的 extra.dns 上）
  const dnsRec = (() => { const r0 = rows.find((x) => x.host === host && x.port === 0); if (!r0) return null; try { return JSON.parse(r0.extra || '{}').dns || null; } catch { return null; } })();
  const apiPaths = rows.flatMap((x) => { const e = (() => { try { return JSON.parse(x.extra || '{}'); } catch { return {}; } })(); return Array.isArray(e.api_paths) ? [e.api_paths] : []; })[0] || [];
  const whois = dnsRec && dnsRec.whois || null;
  // v6.17.0: ASN 归属（任一资产 extra.asn，Team Cymru 标注）
  const asn = rows.flatMap((x) => { const e = (() => { try { return JSON.parse(x.extra || '{}'); } catch { return {}; } })(); return e.asn ? [String(e.asn)] : []; })[0] || '';
  const alive = rows.some((x) => !x.removed_at);
  const removedN = rows.filter((x) => x.removed_at).length;
  const cdn = rows.some((x) => x.cdn);
  const firstSeen = rows.map((x) => x.first_seen_at || '').filter(Boolean).sort()[0] || '';
  const lastSeen = rows.map((x) => x.last_seen_at || '').filter(Boolean).sort().pop() || '';
  const ep = (x) => {
    // v6.6.1：scheme 白名单（scheme 来自外部测绘平台响应字段）。
    const sch = /^https?$/.test(x.scheme || '') ? x.scheme : '';
    return sch ? `${sch}://${esc(x.host)}:${x.port}` : x.port ? `${esc(x.host || x.ip)}:${x.port}` : esc(x.host || x.ip);
  };
  const siteLinks = rows.filter((x) => /^https?$/.test(x.scheme || '') && x.host && x.port > 0)
    .map((x) => `<a class="link" target="_blank" href="${x.scheme}://${esc(x.host)}:${x.port}">${ep(x)}</a>`).join('<br>') || '-';
  const epRows = rows.map((x) => `<tr>
    <td class="mono" title="${ep(x)}">${ep(x)}</td>
    <td class="mono">${esc(x.ip) || '-'}</td>
    <td>${esc(x.service) || '-'}</td>
    <td class="wrap" title="${esc(x.title || '')}">${esc(x.title || '-')}</td>
    <td title="${x.status_code || '-'}">${x.status_code || '-'}</td>
    <td class="muted" title="${esc(x.source) || '-'}">${esc(x.source) || '-'}</td>
    <td class="muted" title="${fmtTimeSec(x.last_seen_at)}">${fmtTime(x.last_seen_at)}</td>
    <td>${x.removed_at ? '<span class="tag removed">已下线</span>' : '<span class="tag idle">在线</span>'}</td>
  </tr>`).join('');
  const evLabel = { first_seen: '新增', back: '上线', changed: '变更', removed: '下线', sensitive: '敏感信息', manual: '手动删除' };
  const evRows = evs.map((e) => `<tr>
    <td class="muted">${fmtTimeSec(e.created_at)}</td>
    <td>${evLabel[e.type] ? `<span class="tag ${esc(e.type)}">${evLabel[e.type]}</span>` : esc(e.type)}</td>
    <td class="mono">${esc(e.ip) || '-'}</td>
    <td>${e.port || '-'}</td>
    <td class="wrap" title="${esc(e.detail || '')}">${esc(e.detail || '-')}</td>
  </tr>`).join('');
  return `
  <div class="modal-mask" onclick="if(event.target===this)closeModal()">
    <div class="modal" style="width:880px">
      <h3>域名详情 - ${esc(host)}</h3>
      <div class="muted" style="margin-bottom:10px">项目：${esc(p.name || '')} · ${rows.length} 条记录${removedN ? `（${removedN} 条已下线）` : ''}</div>
      <div class="kv-grid">
        ${detailKV('当前状态', alive ? '<span class="tag idle">在线</span>' : '<span class="tag removed">已下线</span>')}
        ${detailKV('CDN/负载均衡', cdn ? '<span class="tag cdn">是</span>' : '<span class="muted">否</span>')}
        ${detailKV('ASN 归属', asn ? esc(asn) : '-')}
        ${detailKV(`IP（${ips.length}）`, ips.map((v) => esc(v)).join('<br>') || '-')}
        ${detailKV('端口', ports.join(', ') || '-')}
        ${detailKV('服务', svcs.map(esc).join(', ') || '-')}
        ${detailKV('访问入口', siteLinks)}
        ${detailKV('标题', titles.map(esc).join('<br>') || '-')}
        ${detailKV('Server', servers.map(esc).join('<br>') || '-')}
        ${detailKV('指纹', fps.map(esc).join('<br>') || '-')}
        ${detailKV('标签', tags.map((t) => `<span class="tag cdn">${esc(t)}</span>`).join(' ') || '-')}
        ${detailKV('备注', notes.map(esc).join('<br>') || '-')}
        ${detailKV('敏感信息' + (leakRows.length ? `（${leakRows.length}）` : ''), leakRows.map((l) => `<div style="max-width:420px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(String(l.excerpt || l.match || '').slice(0, 300))}">⚠ ${esc(l.rule || '敏感规则')}：${esc(String(l.excerpt || l.match || '').slice(0, 120))}</div>`).join('') || '-')}
        ${detailKV('技术栈', techs.map((t) => `<span class="tag cdn">${esc(t)}</span>`).join(' ') || '-')}
        ${detailKV('TLS 颁发者', tlsIssuers.map(esc).join('<br>') || '-')}
        ${detailKV('证书有效期', tlsNA ? `<span ${tlsSoon ? 'style="color:var(--red)"' : ''}>${fmtTime(tlsNA)}${tlsSoon ? '（30 天内到期）' : ''}</span>` : '-')}
        ${detailKV('高危暴露面' + (exposures.length ? `（${exposures.length}）` : ''), exposures.map((x) => `<span class="tag removed" title="${esc(x.path || '')}">${esc(x.rule ? x.rule + '：' : '')}${esc(x.note || x.path)}${x.risk ? ` <span style="color:var(--red)">[${esc(x.risk)}]</span>` : ''}</span>`).join(' ') || '-')}
        ${detailKV('Favicon Hash', favicons.map((h) => '<a class="link" style="cursor:pointer" data-act="icon-filter" data-arg-name="' + esc(h) + '">' + esc(h) + '</a>').join('<br>') || '-')}
        ${dnsRec ? detailKV('MX 记录', (dnsRec.mx || []).map(esc).join('<br>') || '-') : ''}
        ${dnsRec ? detailKV('NS 记录', (dnsRec.ns || []).map(esc).join(', ') || '-') : ''}
        ${dnsRec ? detailKV('TXT 记录', (dnsRec.txt || []).map(esc).join('<br>') || '-') : ''}
        ${dnsRec && dnsRec.history_ips ? detailKV('历史解析 IP', dnsRec.history_ips.map(esc).join(', ')) : ''}
        ${apiPaths.length ? detailKV('Swagger API 路径（' + apiPaths.length + '）', apiPaths.slice(0, 15).map(esc).join('<br>') + (apiPaths.length > 15 ? '<br>…' : '')) : ''}
        ${whois ? detailKV('WHOIS', [whois.registrar ? '注册商: ' + esc(whois.registrar) : '', whois.expiry ? '到期: ' + esc(whois.expiry) : '', whois.status ? '状态: ' + esc(whois.status) : ''].filter(Boolean).join(' · ') || '-') : ''}
        ${detailKV('首次发现', fmtTime(firstSeen))}
        ${detailKV('最后在线', fmtTime(lastSeen))}
      </div>
      <h3 style="font-size:14px;margin:0 0 8px">服务端点明细</h3>
      <table><tr><th>端点</th><th>IP</th><th>服务</th><th>标题</th><th style="width:6%">状态码</th><th style="width:8%">来源</th><th style="width:11%">最后在线</th><th style="width:6%">状态</th></tr>
      ${epRows || '<tr><td colspan="8" class="empty">无记录</td></tr>'}</table>
      <h3 style="font-size:14px;margin:16px 0 8px">变动历史（${evs.length} 条）</h3>
      <table><tr><th class="col-time">时间</th><th class="col-type">类型</th><th class="col-ip">IP</th><th class="col-port">端口</th><th>详情</th></tr>
      ${evRows || '<tr><td colspan="5" class="empty">暂无变动记录</td></tr>'}</table>
      <div class="actions"><button class="btn" onclick="closeModal()">关闭</button></div>
    </div>
  </div>`;
}

/* 初始渲染由 app.js 在 DOMContentLoaded 后统一执行（此处不再顶层调用 render()，
   避免 detail.js 先于 diff.js 执行时进入 #/diff 路由引发跨文件初始化顺序问题）。 */

/* showExportPanel 导出面板（v6.15）：封面信息（人员/单位/部门）可填写并保存为
   封面模板（下次导出自动带出）；Excel 台账 / 仅域名 / Word 报告 / JSON 四种格式。
   封面信息存 settings（report_person/unit/dept），Word 报告封面直接使用。 */
async function showExportPanel(id) {
  let cover = { person: '', unit: '', dept: '' };
  try { cover = await api('/api/report/cover') || cover; } catch {}
  $('#modal').innerHTML = `
  <div class="modal-mask" onclick="if(event.target===this)closeModal()">
    <div class="modal" style="width:460px">
      <h3>导出项目资产</h3>
      <div class="field"><label>封面信息（保存为模板，下次导出自动带出；仅 Word 报告使用）</label>
        <input id="cv-person" placeholder="人员" value="${esc(cover.person || '')}" style="margin-bottom:6px">
        <input id="cv-unit" placeholder="单位" value="${esc(cover.unit || '')}" style="margin-bottom:6px">
        <input id="cv-dept" placeholder="部门" value="${esc(cover.dept || '')}"></div>
      <div class="muted" style="font-size:12px;margin-bottom:10px">Word 报告打开后如未显示目录条目，允许更新域即可自动生成。</div>
      <div class="field" style="display:flex;gap:8px;flex-wrap:wrap">
        <button class="btn primary" onclick="coverExport('excel')">Excel 台账</button>
        <button class="btn" onclick="coverExport('domains')">Excel 仅域名</button>
        <button class="btn" onclick="coverExport('word')">Word 报告</button>
        <button class="btn" onclick="coverExport('json')">JSON</button>
      </div>
      <div class="actions"><button type="button" class="btn" onclick="closeModal()">关闭</button></div>
    </div>
  </div>`;
}

/* coverExport 保存封面信息并按类型打开导出（type: excel/domains/word/json）。 */
// v6.15：await 保存完成后再打开下载——消除 PUT 与导出读模板的并发竞态；
// Word 与「仅域名」链接同时携带 person/unit/dept 查询参数，下载文件与面板输入强一致。
async function coverExport(kind) {
  await saveCoverTemplate();
  const c = coverInputs();
  const p = new URLSearchParams({ person: c.person, unit: c.unit, dept: c.dept });
  const q = kind === 'excel' ? '' : '?' + (kind === 'domains' ? 'type=domains&' + p.toString() : 'format=' + kind + (kind === 'word' ? '&' + p.toString() : ''));
  window.open(`/api/projects/${detail.id}/export${q}`, "_blank");
}

/* ---------- 快照对比（v6.17.0） ---------- */

/* loadSnapshots 拉取快照列表并渲染快照面板（创建按钮 + 双下拉 + 列表 + 结果容器）。 */
async function loadSnapshots(id) {
  const box = $('#snapBox');
  if (!box) return;
  let items = [];
  try {
    const r = await api(`/api/projects/${id}/snapshots`);
    items = (r && r.items) || [];
  } catch {}
  detail.snapshots = items;
  const opts = items.map((s) => `<option value="${s.id}">${esc(s.label)}（${esc(fmtTime(s.created_at))}）</option>`).join('');
  box.innerHTML = `
    <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:8px">
      <button type="button" class="btn small primary" onclick="createSnapshot('${id}')">📸 创建快照</button>
      <span class="muted">对比：</span>
      <select id="snapFrom" style="max-width:220px">${opts}</select>
      <span class="muted">→</span>
      <select id="snapTo" style="max-width:220px">${opts}</select>
      <button type="button" class="btn small" onclick="runSnapshotDiff('${id}')">对比</button>
      <span style="flex:1"></span>
      <span class="muted">共 ${items.length} 份（每项目保留最近 20 份）</span>
    </div>
    ${items.length ? `<div class="muted" style="margin-bottom:8px">已存快照：${items.map((s) => `<span class="tag idle" style="margin-right:6px">${esc(s.label)} · ${esc(fmtTime(s.created_at))} <a class="link" style="cursor:pointer" title="删除该快照" onclick="deleteSnapshot('${id}', ${s.id})">✕</a></span>`).join('')}</div>` : '<div class="muted" style="margin-bottom:8px">尚无快照——创建第一份后即可对比任意两个时点的资产变化。</div>'}
    <div id="snapResult"></div>`;
  // 默认旧时点选最早一份、新时点选最新一份
  if (items.length >= 2) {
    const from = $('#snapFrom'), to = $('#snapTo');
    if (from && to) { from.selectedIndex = items.length - 1; to.selectedIndex = 0; }
  }
}

/* createSnapshot 创建快照（可选标签），成功后刷新面板。 */
async function createSnapshot(id) {
  const label = prompt('快照标签（可选，如：v1 / 扫描后 / 月度基线）', '') || '';
  try {
    await api(`/api/projects/${id}/snapshots`, { method: 'POST', body: JSON.stringify({ label }) });
    toast('快照已创建');
    await loadSnapshots(id);
  } catch (e) { toast('创建失败: ' + e.message, true); }
}

/* deleteSnapshot 删除单份快照（二次确认）。 */
async function deleteSnapshot(id, sid) {
  if (!confirm('确认删除该快照？')) return;
  try {
    await api(`/api/projects/${id}/snapshots/${sid}`, { method: 'DELETE' });
    toast('快照已删除');
    await loadSnapshots(id);
  } catch (e) { toast('删除失败: ' + e.message, true); }
}

/* runSnapshotDiff 对比两个时点并渲染 新增/下线/变更 三区块结果。 */
async function runSnapshotDiff(id) {
  const from = $('#snapFrom'), to = $('#snapTo');
  if (!from || !to || !from.value || !to.value) { toast('需要两份快照才能对比'); return; }
  if (from.value === to.value) { toast('两个时点不能相同'); return; }
  const out = $('#snapResult');
  if (out) out.innerHTML = '<div class="muted">对比中…</div>';
  let res;
  try {
    res = await api(`/api/projects/${id}/snapshots/diff?from=${from.value}&to=${to.value}`);
  } catch (e) {
    if (out) out.innerHTML = `<div class="empty">对比失败: ${esc(e.message)}</div>`;
    return;
  }
  const cols = ['根域', '域名', 'IP', '端口', '服务', '标题', '状态码'];
  const rowHtml = (a) => `<tr><td>${esc(a.root || '-')}</td><td>${esc(a.host || a.ip || '-')}</td><td class="mono">${esc(a.ip || '-')}</td><td>${a.port || 0}</td><td>${esc(a.service || '-')}</td><td class="wrap">${esc(a.title || '-')}</td><td>${a.status_code || ''}</td></tr>`;
  const chRow = (c) => `<tr><td>${esc(c.to.root || '-')}</td><td>${esc(c.to.host || c.to.ip || '-')}</td><td class="mono">${esc(c.to.ip || '-')}</td><td>${c.to.port || 0}</td><td>${esc(c.to.service || '-')}</td><td class="wrap">${esc(c.from.title || '-')} → ${esc(c.to.title || '-')}</td><td>${c.from.status_code || ''} → ${c.to.status_code || ''}</td></tr>`;
  const block = (title, n, rows) => `
    <h4 style="margin:10px 0 6px">${title}（${n}）</h4>
    ${n ? `<div class="panel" style="padding:0;max-height:320px;overflow:auto"><table><tr>${cols.map((c) => '<th>' + c + '</th>').join('')}</tr>${rows}</table></div>` : '<div class="muted">无</div>'}`;
  out.innerHTML = `
    <div style="margin-top:10px;display:flex;align-items:center;gap:8px;flex-wrap:wrap">
      <b>对比结果</b>
      <span class="muted">${esc(res.from && res.from.label || '')} → ${esc(res.to && res.to.label || '')}</span>
      <button type="button" class="btn small" onclick="window.open('/api/projects/${id}/snapshots/diff/export?from=${from.value}&to=${to.value}')">导出 Excel</button>
    </div>
    ${block('🟢 新增', (res.added || []).length, (res.added || []).map(rowHtml).join(''))}
    ${block('🔴 下线', (res.removed || []).length, (res.removed || []).map(rowHtml).join(''))}
    ${block('🟡 变更', (res.changed || []).length, (res.changed || []).map(chRow).join(''))}`;
}

/* entityDiscover v6.18.0：发起同主体候选主域发现（红线：只产候选，人工确认后才入扫描）。 */
async function entityDiscover(id) {
  try {
    const r = await api(`/api/projects/${id}/entity-discover`, { method: 'POST' });
    toast(`主体发现完成：新增候选 ${r.added} 条`);
    loadCandidates(id);
  } catch (e) {
    toast('主体发现失败: ' + e.message);
  }
}

/* loadCandidates 候选主域面板（pending 可确认/拒绝，confirmed 已入 targets_raw）。 */
async function loadCandidates(id) {
  const box = document.getElementById('candBox');
  if (!box) return;
  try {
    const r = await api(`/api/projects/${id}/candidates`);
    const items = r.items || [];
    if (!items.length) {
      box.innerHTML = '<div class="empty">暂无候选主域——点击「发起发现」从 TXT/SAN/MX/品牌词收集线索</div>';
      return;
    }
    const srcLabel = { txt: 'TXT/SPF', san: '证书SAN', mx: 'MX/NS', brand: '品牌词' };
    const confColor = { high: 'var(--red)', medium: 'var(--warn, #d29922)', low: 'var(--muted, #8b949e)' };
    box.innerHTML = items.map((c) => `<div class="muted" style="display:flex;gap:8px;align-items:center;padding:4px 0;border-bottom:1px solid var(--border,#30363d)">
      <span class="mono">${esc(c.root)}</span>
      <span class="tag">${esc(srcLabel[c.source] || c.source)}</span>
      <span style="color:${confColor[c.confidence] || 'inherit'}">${esc(c.confidence)}</span>
      <span class="tag ${c.status === 'confirmed' ? 'online' : c.status === 'rejected' ? 'removed' : ''}">${esc(c.status)}</span>
      <span style="flex:1"></span>
      ${c.status === 'pending' ? `<button type="button" class="btn small" onclick="candidateAct('${id}',${c.id},'confirm')">✓ 确认入扫描</button>
      <button type="button" class="btn small" onclick="candidateAct('${id}',${c.id},'reject')">✕ 拒绝</button>` : ''}
    </div>`).join('');
  } catch (e) {
    box.innerHTML = `<div class="empty">${esc(e.message)}</div>`;
  }
}

/* candidateAct 确认（追加 targets_raw）/ 拒绝候选。 */
async function candidateAct(id, cid, act) {
  if (act === 'confirm' && !confirm('确认将该候选主域追加进项目目标并参与后续扫描？')) return;
  if (act === 'reject' && !confirm('拒绝该候选主域？（标记 rejected，可重新发起发现前忽略）')) return;
  try {
    const r = await api(`/api/projects/${id}/candidates/${cid}/${act}`, { method: 'POST' });
    toast(act === 'confirm' ? `已确认 ${r.root} 并加入目标` : `已拒绝 ${r.root}`);
    loadCandidates(id);
  } catch (e) {
    toast('操作失败: ' + e.message);
  }
}
