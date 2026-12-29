// api_rules.go —— 暴露面规则文件读写（v6.18.0，file-backed，非 settings 键）。
// GET /api/rules/exposure  当前规则文件内容（缺失时返回内置模板，template:true）
// PUT /api/rules/exposure  保存规则（JSON 数组校验 + 512KB 上限 + 原子写，热加载）
// 空内容 = 删除规则文件（回退内置规则）。

package web

import (
	"encoding/json"
	"net/http"

	"zichan/internal/collect"
	"os"
	"path/filepath"
	"strings"
)

// rulesPath 规则库文件路径（数据目录 rules/ 下，与归档同根）。
func (s *Server) rulesPath() string {
	return filepath.Join(s.Cfg.Database.Dir(), "rules", "exposure.json")
}

// handleRulesGet GET /api/rules/exposure
func (s *Server) handleRulesGet(w http.ResponseWriter, r *http.Request) {
	b, err := os.ReadFile(s.rulesPath())
	if os.IsNotExist(err) {
		writeJSON(w, 200, map[string]any{"file": false, "content": collect.DefaultRulesJSON, "template": true})
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"file": true, "content": string(b)})
}

// handleRulesPut PUT /api/rules/exposure
func (s *Server) handleRulesPut(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Content string `json:"content"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	content := []byte(strings.TrimSpace(body.Content))
	if len(content) == 0 {
		// 空内容 = 删除规则文件（回退内置规则）
		_ = os.Remove(s.rulesPath())
		writeJSON(w, 200, map[string]any{"ok": true, "removed": true})
		return
	}
	if len(content) > 512*1024 {
		writeErr(w, 400, "规则文件超过 512KB 上限")
		return
	}
	var rules []json.RawMessage
	if err := json.Unmarshal(content, &rules); err != nil {
		writeErr(w, 400, "不是合法 JSON 数组: "+err.Error())
		return
	}
	dir := filepath.Dir(s.rulesPath())
	if err := os.MkdirAll(dir, 0o755); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	tmp := s.rulesPath() + ".tmp"
	if err := os.WriteFile(tmp, content, 0o644); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := os.Rename(tmp, s.rulesPath()); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
