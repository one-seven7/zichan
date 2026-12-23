/* diff.js 多项目对比视图：按域名矩阵对比 2~8 个项目的有效资产。
   依赖 app.js 的 api/esc/toast 工具函数；index.html 引入（白名单已放行 /diff.js）。 */

let diffState = { sel: [], host: '' };

async function viewDiff() {
  const seq = renderSeq; // v6.6.1：慢响应不覆盖新切换的视图
  const projects = await api('/api/projects');
  if (seq !== renderSeq) return;
  if (!projects.length) {
    app.innerHTML = `<h2>项目对比</h2><div class="empty">还没有项目，先到「项目」页创建并完成一次扫描</div>`;
    return;
  }
  // 保持上次选择中仍然存在的项目；不足两个时全不选（提示用户勾选）。
  const ids = projects.map((p) => p.id);
  diffState.sel = (diffState.sel || []).filter((id) => ids.includes(id));
  const matrix = diffState.sel.length >= 2 ? await loadDiffMatrix() : null;
  if (seq !== renderSeq) return; // v6.16.0 fix: second await also re-checks seq
  app.innerHTML = `
  <h2>项目对比</h2>
  <div class="panel">
    <div class="checks" id="diffChecks">
      ${projects.map((p) => `<label><input type="checkbox" value="${p.id}" ${diffState.sel.includes(p.id) ? 'checked' : ''}
        onchange="toggleDiffProject('${p.id}')">${esc(p.name)}</label>`).join('')}
    </div>
    <div class="toolbar" style="margin-top:12px;margin-bottom:0">
      <input id="diffHost" placeholder="按域名过滤（可选）" value="${esc(diffState.host || '')}"
        onkeydown="if(event.key==='Enter')reloadDiff()">
      <button class="btn small" onclick="reloadDiff()">应用</button>
      <span class="muted">勾选 2~8 个项目自动对比；独占域名排前</span>
    </div>
  </div>
  <div class="panel" style="padding:0" id="diffTable">${matrix ? renderDiffTable(matrix) : '<div class="empty">勾选至少 2 个项目开始对比</div>'}</div>`;
}

/* toggleDiffProject 切换选中项目（上限 8），选中数 ≥2 时自动刷新矩阵。 */
function toggleDiffProject(id) {
  const i = diffState.sel.indexOf(id);
  if (i >= 0) diffState.sel.splice(i, 1);
  else {
    if (diffState.sel.length >= 8) { toast('最多对比 8 个项目', true); return; }
    diffState.sel.push(id);
  }
  diffState.sel = diffState.sel.slice();
  viewDiff().catch((e) => toast('加载失败: ' + e.message, true));
}

async function loadDiffMatrix() {
  const params = new URLSearchParams({ projects: diffState.sel.join(',') });
  if (diffState.host) params.set('host', diffState.host);
  return api('/api/diff?' + params.toString());
}

async function reloadDiff() {
  diffState.host = $('#diffHost') ? $('#diffHost').value.trim() : '';
  viewDiff().catch((e) => toast('加载失败: ' + e.message, true));
}

/* renderDiffTable 渲染域名存在矩阵表：每个项目一列（✓ 绿 / ✗ 红），行首域名。 */
function renderDiffTable(matrix) {
  const projs = matrix.projects || [];
  if (!projs.length) return '<div class="empty">无数据</div>';
  let head = '<tr><th class="col-host">域名 / Host</th>';
  for (const p of projs) head += `<th style="width:${Math.floor(70 / projs.length)}%">${esc(p.name)}</th>`;
  head += '<th style="width:12%">归属</th></tr>';
  const items = matrix.items || [];
  const rows = items.map((m) => {
    let cells = '';
    for (const p of projs) {
      const has = m.present && m.present[p.id];
      const cnt = (m.counts && m.counts[p.id]) || 0;
      const meta = m.meta && m.meta[p.id] ? esc(m.meta[p.id]) : '';
      cells += `<td style="text-align:center">` + (has
        ? `<span style="color:var(--green);font-weight:700" title="${meta}">✓ ${cnt > 1 ? cnt : ''}</span>`
        : `<span style="color:var(--red)" title="该项目不存在此域名">✗</span>`) + `</td>`;
    }
    const only = (m.only_in && m.only_in.length && m.only_in.length < projs.length)
      ? `<span class="muted" style="font-size:12px" title="仅存在于: ${esc(m.only_in.join('、'))}">独占 ${m.only_in.length}</span>` : '';
    return `<tr><td class="mono">${esc(m.host)} ${only}</td>${cells}<td class="muted">${esc(m.root || '-')}</td></tr>`;
  }).join('');
  const summary = items.length
    ? `<span class="muted">${items.length} 个域名（独占 ${(items.filter((m) => (m.only_in || []).length > 0)).length} 个）</span>`
    : '<span class="muted">所选项目无差异</span>';
  return `${summary}<table>${head}${rows || '<tr><td colspan="9" class="empty">暂无域名</td></tr>'}</table>`;
}