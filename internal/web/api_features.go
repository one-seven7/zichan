// api_features.go v6 功能轮新增 API：资产标签/备注、多项目 diff、事件保留期清理任务。
package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"zichan/internal/notify"
	"zichan/internal/store"
	"zichan/internal/model"
)

// ---------- 资产标签 / 备注 ----------

// tagsPayload 标签/备注更新请求体。
type tagsPayload struct {
	Tags string `json:"tags"` // 逗号分隔
	Note string `json:"note"`
}

// handleUpdateAssetTags PUT /api/projects/{id}/assets/{aid}  body: {"tags":"a,b","note":"..."}
func (s *Server) handleUpdateAssetTags(w http.ResponseWriter, r *http.Request) {
	if _, err := s.Store.GetProject(pathID(r)); writeStoreErr(w, err) {
		return
	}
	aid, err := strconv.ParseInt(r.PathValue("aid"), 10, 64)
	if err != nil || aid <= 0 {
		writeErr(w, 400, "资产 ID 不合法")
		return
	}
	var body tagsPayload
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "请求体不是合法 JSON: "+err.Error())
		return
	}
	// 标签清洗：拆分、去空白、去重、拼接（空标签整体置空串）。
	var cleaned []string
	seen := map[string]bool{}
	for _, t := range strings.Split(body.Tags, ",") {
		t = strings.TrimSpace(t)
		if t != "" && !seen[t] && len(t) <= 30 {
			seen[t] = true
			cleaned = append(cleaned, t)
		}
	}
	tags := strings.Join(cleaned, ",")
	if len(tags) > 200 {
		writeErr(w, 400, "标签总长超限（200 字符）")
		return
	}
	if len(body.Note) > 2000 {
		writeErr(w, 400, "备注超限（2000 字符）")
		return
	}
	if err := s.Store.UpdateAssetTagsNote(pathID(r), aid, tags, strings.TrimSpace(body.Note)); err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "tags": tags, "note": strings.TrimSpace(body.Note)})
}

// handleListAssetTags GET /api/projects/{id}/assets/tags —— 项目已用标签列表。
func (s *Server) handleListAssetTags(w http.ResponseWriter, r *http.Request) {
	tags, err := s.Store.ListAssetTags(pathID(r))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if tags == nil {
		tags = []string{}
	}
	writeJSON(w, 200, map[string]any{"items": tags})
}

// ---------- 多项目 diff（按域名矩阵对比） ----------

// diffHostMatrix 一个域名在多项目下的存在矩阵。
type diffHostMatrix struct {
	Host    string            `json:"host"`    // 域名（或纯 IP）
	Root    string            `json:"root"`    // 归属根
	Present map[string]bool   `json:"present"` // 项目ID → 是否存在（有效资产口径）
	Counts  map[string]int    `json:"counts"`  // 项目ID → 该域名下资产条数
	Meta    map[string]string `json:"meta"`    // 项目ID → 简要指纹（首个非空标题/IP）
	OnlyIn  []string          `json:"only_in"` // 仅存在于哪些项目（名称）
}

// handleMultiDiff GET /api/diff?projects=id1,id2&host=filter
// 按域名矩阵对比多个项目的有效资产：每域名一行，列出在哪些项目存在/缺失。
func (s *Server) handleMultiDiff(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	rawIDs := q.Get("projects")
	hostFilter := strings.ToLower(strings.TrimSpace(q.Get("host")))
	if rawIDs == "" {
		writeErr(w, 400, "缺少 projects 参数（逗号分隔项目 ID，至少 2 个）")
		return
	}
	seenID := map[string]bool{}
	var projIDs []string
	for _, id := range strings.Split(rawIDs, ",") {
		id = strings.TrimSpace(id)
		if id != "" && !seenID[id] {
			seenID[id] = true
			projIDs = append(projIDs, id)
		}
	}
	if len(projIDs) < 2 {
		writeErr(w, 400, "至少需要 2 个项目")
		return
	}
	if len(projIDs) > 8 {
		writeErr(w, 400, "最多支持 8 个项目对比")
		return
	}
	// v6.6.1：限制每项目拉取上限（可 ?limit= 覆盖，硬上限 20000）——原先 1,000,000
	// 全量拉取 + 前端一次性渲染，两项目各数万域名时页面冻结数秒。
	limit := atoi(q.Get("limit"), 5000)
	// v6.16.0 rev2: single gofmt-style clamp, keeps the documented multi-diff hard cap.
	if limit > 20000 {
		limit = 20000
	}
	// 逐项目拉有效资产，聚合域名矩阵。
	type projInfo struct{ id, name string }
	infos := make([]projInfo, 0, len(projIDs))
	matrices := map[string]*diffHostMatrix{}
	for _, pid := range projIDs {
		p, err := s.Store.GetProject(pid)
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		infos = append(infos, projInfo{id: pid, name: p.Name})
		assets, _, err := s.Store.ListAssets(pid, "", "", "", "", true, limit, 0)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		for _, a := range assets {
			key := a.Host
			if key == "" {
				key = a.IP
			}
			if key == "" {
				continue
			}
			if hostFilter != "" && !strings.Contains(strings.ToLower(key), hostFilter) &&
				!strings.Contains(strings.ToLower(a.Root), hostFilter) {
				continue
			}
			m := matrices[key]
			if m == nil {
				m = &diffHostMatrix{
					Host: key, Root: a.Root,
					Present: map[string]bool{}, Counts: map[string]int{}, Meta: map[string]string{},
				}
				matrices[key] = m
			}
			m.Present[pid] = true
			m.Counts[pid]++
			if m.Meta[pid] == "" {
				meta := a.Title
				if meta == "" {
					meta = a.IP
				}
				m.Meta[pid] = meta
			}
		}
	}
	// 输出排序：存在项目数少的（独占域名）排前，同数按域名字母序。
	keys := make([]string, 0, len(matrices))
	for k := range matrices {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := matrices[keys[i]], matrices[keys[j]]
		if len(a.Present) != len(b.Present) {
			return len(a.Present) < len(b.Present)
		}
		return a.Host < b.Host
	})
	out := make([]*diffHostMatrix, 0, len(keys))
	for _, k := range keys {
		m := matrices[k]
		// only_in：仅存在于部分项目时列出项目名。
		if len(m.Present) < len(projIDs) {
			names := []string{}
			for _, pi := range infos {
				if m.Present[pi.id] {
					names = append(names, pi.name)
				}
			}
			m.OnlyIn = names
		}
		out = append(out, m)
	}
	projs := []map[string]string{}
	for _, pi := range infos {
		projs = append(projs, map[string]string{"id": pi.id, "name": pi.name})
	}
	writeJSON(w, 200, map[string]any{"projects": projs, "items": out})
}

// ---------- 事件保留期清理（后台定时任务） ----------

// settingEventRetention settings 键：事件保留天数（空/0 = 永久保留）。
const settingEventRetention = "event_retention_days"

// StartEventCleanup 启动事件保留期后台清理（每 30 分钟检查一次；保留天数来自设置）。
// 启动时立即执行一次，改完设置尽快生效。StopCleanup 可停止（优雅退出覆盖）。
func (s *Server) StartEventCleanup() {
	s.cleanupStop = make(chan struct{})
	go func() {
		run := func() {
			v, err := s.Store.GetSetting(settingEventRetention)
			if err != nil || v == "" {
				return
			}
			days, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil || days <= 0 {
				return
			}
			n, err := s.Store.CleanupOldEvents(days)
			if err != nil {
				fmt.Printf("[cleanup] 事件清理失败: %v\n", err)
				return
			}
			if n > 0 {
				fmt.Printf("[cleanup] 已清理 %d 天前的 %d 条事件\n", days, n)
				notify.Publish(notify.KindLog, "", fmt.Sprintf("事件清理: 删除 %d 天前的 %d 条事件", days, n))
			}
		}
		run()
		ticker := time.NewTicker(30 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-s.cleanupStop:
				return
			case <-ticker.C:
				run()
			}
		}
	}()
}

// StopCleanup 停止事件保留期后台清理任务（优雅退出时调用）。
func (s *Server) StopCleanup() {
	if s.cleanupStop != nil {
		close(s.cleanupStop)
	}
}
// ---------- 域名详情（点击资产列表域名查看全部明细） ----------

// handleHostDetail GET /api/projects/{id}/assets/host/{host}
// 返回单个域名（或纯 IP 资产的 IP）的全部明细行 + 该域名的全部变动历史 + 项目名。
// URL 路径参数天然兼容带点域名；前端调用时需 encodeURIComponent。
func (s *Server) handleHostDetail(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	host := r.PathValue("host")
	host = strings.TrimSpace(host)
	if host == "" {
		writeErr(w, 400, "域名不能为空")
		return
	}
	p, err := s.Store.GetProject(id)
	if writeStoreErr(w, err) {
		return
	}
	assets, err := s.Store.GetAssetsByHost(id, host)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if len(assets) == 0 {
		writeStoreErr(w, store.ErrNotFound)
		return
	}
	events, err := s.Store.ListEventsByHost(id, host, 200)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if events == nil {
		events = []*model.AssetEvent{}
	}
	writeJSON(w, 200, map[string]any{
		"host":    host,
		"project": map[string]string{"id": p.ID, "name": p.Name},
		"assets":  assets,
		"events":  events,
	})
}

// handleProjectRoots GET /api/projects/{id}/assets/roots
// 返回项目内出现过的全部归属目标（DISTINCT root 升序）+ 是否存在未归属资产。
// v6.6.1 新增：原先前端只从当前页 500 条里取值构建下拉，资产多时后面的目标
// 永远不会出现在下拉里；「未归属」选中后会发 root=未归属 查不到任何行。
func (s *Server) handleProjectRoots(w http.ResponseWriter, r *http.Request) {
	roots, err := s.Store.ListProjectRoots(pathID(r))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, roots)
}