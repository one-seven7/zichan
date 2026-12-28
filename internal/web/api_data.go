// api_data.go —— 历史数据打包备份与清理 API（v6.17.2）。
// POST   /api/data/archive          打包并清理（body {"days":180|90|60|30}）
// GET    /api/data/archive/preview?days=N   统计（无副作用）
// GET    /api/data/archives                归档文件列表（新→旧）
// GET    /api/data/archives/{name}         下载归档 zip
// DELETE /api/data/archives/{name}         删除归档文件
package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
)

// archiveDir 数据归档目录（与每日 DB 备份同根：数据目录下 archives/）。
func (s *Server) archiveDir() string {
	return filepath.Join(s.Cfg.Database.Dir(), "archives")
}

// archiveNameRe 归档文件名白名单：中文/字母/数字/下划线/连字符 + .zip（防路径穿越）。
var archiveNameRe = regexp.MustCompile(`^[\p{Han}A-Za-z0-9_-]+\.zip$`)

func (s *Server) validArchiveName(name string) bool {
	return archiveNameRe.MatchString(name) && filepath.Base(name) == name
}

// handleDataArchivePreview GET /api/data/archive/preview?days=N
func (s *Server) handleDataArchivePreview(w http.ResponseWriter, r *http.Request) {
	days := parseDaysParam(r.URL.Query().Get("days"))
	if days == 0 {
		writeErr(w, 400, "days 仅支持 180/90/60/30")
		return
	}
	events, runs, err := s.Store.CountOldData(days)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"days": days, "events": events, "runs": runs})
}

// handleDataArchive POST /api/data/archive —— 打包并清理。
func (s *Server) handleDataArchive(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Days int `json:"days"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body.Days == 0 {
		body.Days = parseDaysParam(r.URL.Query().Get("days"))
	}
	if body.Days == 0 {
		writeErr(w, 400, "days 仅支持 180/90/60/30")
		return
	}
	events, runs, err := s.Store.CountOldData(body.Days)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if events == 0 && runs == 0 {
		writeErr(w, 400, "该时间范围内没有可归档的历史数据")
		return
	}
	path, delEvents, delRuns, err := s.Store.ArchiveAndPrune(body.Days, s.archiveDir())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "file": filepath.Base(path), "events": delEvents, "runs": delRuns,
	})
}

// handleArchiveList GET /api/data/archives
func (s *Server) handleArchiveList(w http.ResponseWriter, r *http.Request) {
	entries, err := os.ReadDir(s.archiveDir())
	if err != nil {
		writeJSON(w, 200, map[string]any{"items": []any{}})
		return
	}
	type archiveFile struct {
		Name  string `json:"name"`
		Size  int64  `json:"size"`
		MTime string `json:"mtime"`
	}
	items := []archiveFile{}
	for _, e := range entries {
		if e.IsDir() || !s.validArchiveName(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		items = append(items, archiveFile{Name: e.Name(), Size: info.Size(), MTime: info.ModTime().Format("2006-01-02 15:04")})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Name > items[j].Name })
	writeJSON(w, 200, map[string]any{"items": items})
}

// handleArchiveDownload GET /api/data/archives/{name}
func (s *Server) handleArchiveDownload(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !s.validArchiveName(name) {
		writeErr(w, 400, "文件名不合法")
		return
	}
	path := filepath.Join(s.archiveDir(), name)
	if _, err := os.Stat(path); err != nil {
		writeErr(w, 404, "归档文件不存在")
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(name))
	http.ServeFile(w, r, path)
}

// handleArchiveDelete DELETE /api/data/archives/{name}
func (s *Server) handleArchiveDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !s.validArchiveName(name) {
		writeErr(w, 400, "文件名不合法")
		return
	}
	if err := os.Remove(filepath.Join(s.archiveDir(), name)); err != nil {
		writeErr(w, 404, "归档文件不存在或已删除")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// parseDaysParam 天数参数解析（仅 180/90/60/30）。
func parseDaysParam(v string) int {
	var days int
	if _, err := fmt.Sscanf(v, "%d", &days); err != nil {
		return 0
	}
	switch days {
	case 30, 60, 90, 180:
		return days
	}
	return 0
}


