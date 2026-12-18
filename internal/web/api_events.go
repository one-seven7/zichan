// api_events.go — 事件列表 / 事件导出 / 项目导出 API（自 api_extra.go v6.13.3 拆分）。
package web

import (
	"net/http"
	"net/url"
	"time"

	"github.com/xuri/excelize/v2"

	"zichan/internal/export"
	"zichan/internal/model"
)

// handleEventsExport GET /api/events/export —— 事件流导出（v6.12.0）。
// 支持与 /api/events 相同的 project_id / type 过滤；format=json 或 xlsx（默认）。
func (s *Server) handleEventsExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	projectID := q.Get("project_id")
	evType := q.Get("type")
	limit := atoi(q.Get("limit"), 50000)
	if limit > 200000 {
		limit = 200000
	}
	events, _, err := s.Store.ListEvents(projectID, evType, limit, 0)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	names := map[string]string{}
	if projects, err := s.Store.ListProjects(); err == nil {
		for _, p := range projects {
			names[p.ID] = p.Name
		}
	}
	if q.Get("format") == "json" {
		data, err := export.EventsJSON(events, names)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape("事件导出_"+time.Now().Format("20060102_150405")+".json"))
		_, _ = w.Write(data)
		return
	}
	f, err := export.EventsExcel(events, names)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
	w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape("事件导出_"+time.Now().Format("20060102_150405")+".xlsx"))
	_ = f.Write(w)
}

// handleListEvents GET /api/projects/{id}/events 或 GET /api/events
// 默认返回按域名聚合视图（一行一个域名，多 IP / 多端口合并，同资产聚合视图）；
// agg=0 时返回逐条明细。
func (s *Server) handleListEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	projectID := q.Get("project_id")
	if id := pathID(r); id != "" {
		projectID = id
	}
	limit := atoi(q.Get("limit"), 100)
	offset := atoi(q.Get("offset"), 0)
	eventType := q.Get("type")
	if q.Get("agg") != "0" {
		groups, total, err := s.Store.ListEventGroups(projectID, eventType, limit, offset)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		// group_count：事件总条数（聚合视图 total 是域名组数，前端两者都展示）。
		groupCount, err := s.Store.CountEvents(projectID)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"total": total, "group_count": groupCount, "items": groups})
		return
	}
	events, total, err := s.Store.ListEvents(projectID, eventType, limit, offset)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if events == nil {
		events = []*model.AssetEvent{}
	}
	writeJSON(w, 200, map[string]any{"total": total, "items": events})
}

// handleExport GET /api/projects/{id}/export —— Excel 下载。
// type=domains 时导出「仅域名」视图（一行一个域名，多 IP / 多端口合并）；
// 默认导出完整明细。
func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	p, err := s.Store.GetProject(pathID(r))
	if writeStoreErr(w, err) {
		return
	}
	// v6.9.0：?format=json —— 项目资产 JSON 导出（给 nuclei/爬虫等外部工具消费）。
	if r.URL.Query().Get("format") == "json" {
		data, err := export.FromProjectJSON(s.Store, p)
		if err != nil {
			writeErr(w, 500, "生成 JSON 失败: "+err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(export.JSONFileName(p)))
		_, _ = w.Write(data)
		return
	}
	// v6.13.0：?format=word —— 按模板《公共网络资产整理》导出 Word 整备报告
	// （封面人员 / 单位留空待填，v6.13.3）。
	if r.URL.Query().Get("format") == "word" {
		data, err := export.FromProjectWord(s.Store, p)
		if err != nil {
			writeErr(w, 500, "生成 Word 报告失败: "+err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
		w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(export.DocFileName(p)))
		_, _ = w.Write(data)
		return
	}
	domainsOnly := r.URL.Query().Get("type") == "domains"
	var f *excelize.File
	if domainsOnly {
		f, err = export.FromProjectDomains(s.Store, p)
	} else {
		f, err = export.FromProject(s.Store, p)
	}
	if err != nil {
		writeErr(w, 500, "生成 Excel 失败: "+err.Error())
		return
	}
	name := export.FileName(p, domainsOnly)
	w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
	w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(name))
	if err := f.Write(w); err != nil {
		writeErr(w, 500, "写出 Excel 失败: "+err.Error())
	}
}
