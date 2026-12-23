// api_snapshots.go —— 资产快照与对比 API（v6.17.0）。
// POST   /api/projects/{id}/snapshots          创建快照（body {"label": "..."} 可空）
// GET    /api/projects/{id}/snapshots          快照列表（新→旧，不含 payload）
// DELETE /api/projects/{id}/snapshots/{sid}    删除单份快照
// GET    /api/projects/{id}/snapshots/diff     对比（?from=&to=），from=旧时点
package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"

	"zichan/internal/export"
)

// handleSnapshotCreate POST /api/projects/{id}/snapshots
func (s *Server) handleSnapshotCreate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Label string `json:"label"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	id, err := s.Store.CreateSnapshot(pathID(r), body.Label)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": id})
}

// handleSnapshotList GET /api/projects/{id}/snapshots
func (s *Server) handleSnapshotList(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListSnapshots(pathID(r))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": list})
}

// handleSnapshotDelete DELETE /api/projects/{id}/snapshots/{sid}
func (s *Server) handleSnapshotDelete(w http.ResponseWriter, r *http.Request) {
	sid, err := strconv.ParseInt(r.PathValue("sid"), 10, 64)
	if err != nil {
		writeErr(w, 400, "快照 id 不合法")
		return
	}
	if err := s.Store.DeleteSnapshot(pathID(r), sid); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// handleSnapshotDiff GET /api/projects/{id}/snapshots/diff?from=&to=
func (s *Server) handleSnapshotDiff(w http.ResponseWriter, r *http.Request) {
	fromID, err1 := strconv.ParseInt(r.URL.Query().Get("from"), 10, 64)
	toID, err2 := strconv.ParseInt(r.URL.Query().Get("to"), 10, 64)
	if err1 != nil || err2 != nil || fromID <= 0 || toID <= 0 || fromID == toID {
		writeErr(w, 400, "需要两个不同的快照 id（?from=旧&to=新）")
		return
	}
	res, err := s.Store.DiffSnapshots(pathID(r), fromID, toID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, res)
}

// handleSnapshotDiffExport GET /api/projects/{id}/snapshots/diff/export?from=&to=
// 对比结果导出 Excel（新增/下线/变更三区块）。
func (s *Server) handleSnapshotDiffExport(w http.ResponseWriter, r *http.Request) {
	fromID, err1 := strconv.ParseInt(r.URL.Query().Get("from"), 10, 64)
	toID, err2 := strconv.ParseInt(r.URL.Query().Get("to"), 10, 64)
	if err1 != nil || err2 != nil || fromID <= 0 || toID <= 0 || fromID == toID {
		writeErr(w, 400, "需要两个不同的快照 id（?from=旧&to=新）")
		return
	}
	res, err := s.Store.DiffSnapshots(pathID(r), fromID, toID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	p, err := s.Store.GetProject(pathID(r))
	if writeStoreErr(w, err) {
		return
	}
	f, err := export.FromSnapshotDiff(p.Name, res)
	if err != nil {
		writeErr(w, 500, "生成 Excel 失败: "+err.Error())
		return
	}
	name := export.SnapshotDiffFileName(p.Name, date10(res.From.CreatedAt), date10(res.To.CreatedAt))
	w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
	w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(name))
	if err := f.Write(w); err != nil {
		// 200+partial 已发出，JSON 尾巴只会产出损坏文件——记日志（v6.16.0 约定）。
		fmt.Fprintf(os.Stderr, "snapshot-diff export write failed: %v\n", err)
	}
}

// date10 created_at（本地 RFC3339 文本）取日期段；异常时退回原串。
func date10(ts string) string {
	if len(ts) >= 10 {
		return ts[:10]
	}
	return ts
}
