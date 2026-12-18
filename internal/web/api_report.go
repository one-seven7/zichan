package web

// api_report.go — Word 整备报告导出入口（v6.13.0 起提供；v6.13.3 正文含目录页，封面为人员 / 单位留空待填）：
// GET /api/export/word —— 全部项目汇总一份 docx（模板《公共网络资产整理》结构）；时间固定取当天。

import (
	"net/http"
	"net/url"

	"zichan/internal/export"
)

// handleExportAllWord GET /api/export/word —— 全部项目 Word 整备报告下载。
func (s *Server) handleExportAllWord(w http.ResponseWriter, r *http.Request) {
	data, err := export.FromAllProjectsWord(s.Store)
	if err != nil {
		writeErr(w, 500, "生成 Word 报告失败: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
	w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(export.AllDocFileName()))
	_, _ = w.Write(data)
}
