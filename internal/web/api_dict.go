// api_dict.go — 项目导入字典管理 API（自 api_extra.go v6.13.3 拆分）。
package web

import (
	"encoding/json"
	"net/http"
	"strings"
)

// dictPayload 字典保存请求体（text 与 words 二选一，words 优先）。
type dictPayload struct {
	Text  string   `json:"text"`  // 整段文本（换行分隔，每行一个词条）
	Words []string `json:"words"` // 词条数组
}

// splitDictWords 解析字典文本为词条（换行/逗号分隔，忽略空行与 # 注释行，去重保序）。
func splitDictWords(text string) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' }) {
		w := strings.TrimSpace(f)
		if w == "" || strings.HasPrefix(w, "#") || seen[w] {
			continue
		}
		seen[w] = true
		out = append(out, w)
	}
	return out
}

// handleGetImportDict GET /api/projects/{id}/dict
func (s *Server) handleGetImportDict(w http.ResponseWriter, r *http.Request) {
	// v6.16.0 fix: bogus project id now 404s like sibling endpoints instead of
	// returning an empty list.
	if _, err := s.Store.GetProject(pathID(r)); writeStoreErr(w, err) {
		return
	}
	words, err := s.Store.GetImportDict(pathID(r))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if words == nil {
		words = []string{}
	}
	writeJSON(w, 200, map[string]any{"words": words})
}

// handlePutImportDict PUT /api/projects/{id}/dict
func (s *Server) handlePutImportDict(w http.ResponseWriter, r *http.Request) {
	proj, err := s.Store.GetProject(pathID(r))
	if writeStoreErr(w, err) {
		return
	}
	var body dictPayload
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "请求体不是合法 JSON: "+err.Error())
		return
	}
	words := body.Words
	if len(words) == 0 && body.Text != "" {
		words = splitDictWords(body.Text)
	}
	// v6.16.0: the words-array path previously stored entries verbatim (untrimmed
	// duplicates like ["  admin ","admin"] landed in the dnsbrute dictionary);
	// run the same cleaning as the text path (trim / drop #-comments / dedup).
	if len(words) > 0 {
		words = splitDictWords(strings.Join(words, "\n"))
	}
	// v6.16.0 fix: cap the manual word list like the auto-extract path - an
	// unbounded PUT previously accepted hundreds of thousands of rows in one tx.
	if len(words) > 5000 {
		words = words[:5000]
	}
	if err := s.Store.SetImportDict(proj.ID, words); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "words": len(words)})
}
