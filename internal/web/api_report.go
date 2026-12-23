package web

// api_report.go — 报告导出入口：
// GET /api/export/excel —— 全部项目资产台账 Excel v2（六 sheet，各 sheet 带「项目」列）。
// GET /api/export/word  —— 全部项目资产测绘报告 Word v2（六.资产清单按 6.N 项目 → 6.N.M 根域）。

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"zichan/internal/export"
	"zichan/internal/model"
)

// handleExportAllExcel GET /api/export/excel —— 全部项目资产台账 Excel v2。
func (s *Server) handleExportAllExcel(w http.ResponseWriter, r *http.Request) {
	ins, err := export.LoadAllReportInputs(s.Store)
	if err != nil {
		writeErr(w, 500, "读取项目资产失败: "+err.Error())
		return
	}
	// v6.16.0 fix: an instance with zero projects previously returned a misleading
	// 500 - export a valid placeholder document instead (builders require >=1 input).
	if len(ins) == 0 {
		ins = []export.ReportInput{{Proj: &model.Project{Name: "（无项目）"}}}
	}
	f, err := export.FromReportExcel(ins)
	if err != nil {
		writeErr(w, 500, "生成 Excel 失败: "+err.Error())
		return
	}
	name := "资产台账_全部项目_" + time.Now().Format("20060102_150405") + ".xlsx"
	w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
	w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(name))
	// v6.16.0 fix: once f.Write starts streaming (200 + partial xlsx), a JSON
	// error tail only produces a corrupt file - log instead of writeErr.
	if err := f.Write(w); err != nil {
		fmt.Fprintf(os.Stderr, "export excel write failed: %v\n", err)
	}
}

// handleExportAllWord GET /api/export/word —— 全部项目资产测绘报告 Word v2。
func (s *Server) handleExportAllWord(w http.ResponseWriter, r *http.Request) {
	ins, err := export.LoadAllReportInputs(s.Store)
	if err != nil {
		writeErr(w, 500, "读取项目资产失败: "+err.Error())
		return
	}
	// v6.16.0 fix: zero-project instances export a valid placeholder document
	// instead of a misleading 500.
	if len(ins) == 0 {
		ins = []export.ReportInput{{Proj: &model.Project{Name: "（无项目）"}}}
	}
	// v6.15：链接携带 person/unit/dept 时覆盖已存封面模板（与导出面板输入强一致）。
	if v := r.URL.Query().Get("person"); v != "" {
		for i := range ins {
			ins[i].Person = v
		}
	}
	if v := r.URL.Query().Get("unit"); v != "" {
		for i := range ins {
			ins[i].Unit = v
		}
	}
	if v := r.URL.Query().Get("dept"); v != "" {
		for i := range ins {
			ins[i].Dept = v
		}
	}
	data, err := export.FromReportWord(ins)
	if err != nil {
		writeErr(w, 500, "生成 Word 报告失败: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
	w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(export.ReportWordFileName(ins)))
	_, _ = w.Write(data)
}

// ---------- 封面信息模板（v6.15） ----------
// settings 键：人员 / 单位 / 部门——导出弹窗填写，保存后作为封面模板，
// 下次导出（单项目 / 全部项目）自动带出。不在 settings 白名单内，
// 不受 PUT /api/settings 全量替换语义影响。
const (
	settingReportPerson = "report_person"
	settingReportUnit   = "report_unit"
	settingReportDept   = "report_dept"
)

// handleReportCoverGet GET /api/report/cover —— 读取封面信息模板。
func (s *Server) handleReportCoverGet(w http.ResponseWriter, r *http.Request) {
	person, _ := s.Store.GetSetting(settingReportPerson)
	unit, _ := s.Store.GetSetting(settingReportUnit)
	dept, _ := s.Store.GetSetting(settingReportDept)
	writeJSON(w, 200, map[string]string{
		"person": person, "unit": unit, "dept": dept,
	})
}

// handleReportCoverSave PUT /api/report/cover body {"person","unit","dept"} —— 保存封面模板。
// 空值同样保存（表示封面留空待填），与设置页「空值=清除」语义一致。
func (s *Server) handleReportCoverSave(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Person string `json:"person"`
		Unit   string `json:"unit"`
		Dept   string `json:"dept"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "请求体不是合法 JSON: "+err.Error())
		return
	}
	for _, kv := range []struct{ key, val string }{
		{settingReportPerson, strings.TrimSpace(body.Person)},
		{settingReportUnit, strings.TrimSpace(body.Unit)},
		{settingReportDept, strings.TrimSpace(body.Dept)},
	} {
		if err := s.Store.SetSetting(kv.key, kv.val); err != nil {
			writeErr(w, 500, "保存封面信息失败: "+err.Error())
			return
		}
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}
