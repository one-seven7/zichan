// api_events.go — 事件列表 / 事件导出 / 项目导出 API（自 api_extra.go v6.13.3 拆分）。
package web

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"time"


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
	if limit > 1000 { limit = 1000 } // v6.16.0: bounded to avoid whole-table materialization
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

// handleExport GET /api/projects/{id}/export —— Excel 下载（v6.14 起默认为
// 资产台账 v2 模板：总览/明细/域名聚合/高危发现/证书到期/事件）。
// type=domains 时导出「仅域名」视图（一行一个域名，多 IP / 多端口合并）；
// ?format=json 导出 JSON；?format=word 导出 Word 测绘报告 v2。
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
	// v6.14：?format=word —— 资产测绘报告 Word v2（用户确认样式）。
	// v6.15：链接可携带 person/unit/dept 查询参数（导出面板填写值）覆盖已存
	// 封面模板——下载文件与面板输入强一致，不依赖前端 PUT 的完成时序。
	if r.URL.Query().Get("format") == "word" {
		in, err := export.LoadReportInput(s.Store, p)
		if err != nil {
			writeErr(w, 500, "读取资产失败: "+err.Error())
			return
		}
		if v := r.URL.Query().Get("person"); v != "" {
			in.Person = v
		}
		if v := r.URL.Query().Get("unit"); v != "" {
			in.Unit = v
		}
		if v := r.URL.Query().Get("dept"); v != "" {
			in.Dept = v
		}
		data, err := export.FromReportWord([]export.ReportInput{in})
		if err != nil {
			writeErr(w, 500, "生成 Word 报告失败: "+err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
		w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(export.ReportWordFileName([]export.ReportInput{in})))
		_, _ = w.Write(data)
		return
	}
	// v6.14：默认 Excel 改为资产台账 v2（六 sheet 精排版）；
	// type=domains 保留「仅域名」轻量视图。
	domainsOnly := r.URL.Query().Get("type") == "domains"
	if domainsOnly {
		// v6.15：仅域名导出同样接入封面模板（人员/单位/部门）——
		// 先取已存模板，链接参数（导出面板填写值）优先覆盖。
		person, _ := s.Store.GetSetting(settingReportPerson)
		unit, _ := s.Store.GetSetting(settingReportUnit)
		dept, _ := s.Store.GetSetting(settingReportDept)
		if v := r.URL.Query().Get("person"); v != "" {
			person = v
		}
		if v := r.URL.Query().Get("unit"); v != "" {
			unit = v
		}
		if v := r.URL.Query().Get("dept"); v != "" {
			dept = v
		}
		f, err := export.FromProjectDomains(s.Store, p, person, unit, dept)
		if err != nil {
			writeErr(w, 500, "生成 Excel 失败: "+err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
		w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(export.FileName(p, true)))
		if err := f.Write(w); err != nil {
			// v6.16.0 fix: 200+partial already sent - a JSON error tail only makes
			// a corrupt file; log instead of writeErr.
			fmt.Fprintf(os.Stderr, "export domains-xlsx write failed: %v\n", err)
		}
		return
	}
	in, err := export.LoadReportInput(s.Store, p)
	if err != nil {
		writeErr(w, 500, "读取资产失败: "+err.Error())
		return
	}
	f, err := export.FromReportExcel([]export.ReportInput{in})
	if err != nil {
		writeErr(w, 500, "生成 Excel 失败: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
	w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(export.FileName(p, false)))
	if err := f.Write(w); err != nil {
		// v6.16.0 fix: 200+partial already sent - log instead of writeErr
		fmt.Fprintf(os.Stderr, "export excel-v2 write failed: %v\n", err)
	}
}
