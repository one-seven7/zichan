// api_update.go 程序自身在线更新的 API：检查最新版本、后台执行更新、轮询任务状态。
package web

import (
	"net/http"

	"zichan/internal/update"
)

// handleUpdateCheck GET /api/update/check —— 查询 GitHub 最新 Release 并比较版本。
func (s *Server) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	if s.Updater == nil {
		writeErr(w, 500, "更新模块不可用")
		return
	}
	st, err := update.Check()
	if err != nil {
		writeErr(w, 502, "检查更新失败: "+err.Error())
		return
	}
	writeJSON(w, 200, st)
}

// handleUpdateApply POST /api/update/apply —— 启动后台更新任务（下载 + 热替换）。
func (s *Server) handleUpdateApply(w http.ResponseWriter, r *http.Request) {
	if s.Updater == nil {
		writeErr(w, 500, "更新模块不可用")
		return
	}
	if err := s.Updater.Start(); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"message": "更新任务已启动"})
}

// handleUpdateStatus GET /api/update/status —— 当前版本与最近一次更新任务状态。
func (s *Server) handleUpdateStatus(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"current": update.Version}
	if s.Updater != nil {
		if j := s.Updater.Status(); j != nil {
			out["job"] = j
		}
	}
	writeJSON(w, 200, out)
}
