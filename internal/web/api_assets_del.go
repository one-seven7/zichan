// api_assets_del.go 手动删除资产：项目详情页资产列表支持删除不属于本项目的域名，
// 删除动作物理移除资产行 + 级联清理该域名的关联事件，并写一条 manual 事件留痕
// （事件流/仪表盘「今日变动」可见），同时通过 WebSocket 实时推送。
package web

import (
	"encoding/json"
	"net/http"

	"zichan/internal/notify"
)

// delAssetPayload 手动删除请求体。
type delAssetPayload struct {
	Host   string `json:"host"`   // 待删除的域名（或纯 IP 资产的 IP）
	Reason string `json:"reason"` // 删除原因（可选，写入事件详情）
}

// handleDeleteAsset POST /api/projects/{id}/assets/delete
// body: {"host":"evil.example.com","reason":"不属于本项目"}
// 删除该域名（或纯 IP）在项目内的全部资产记录 + 关联变动事件，写 manual 事件留痕。
func (s *Server) handleDeleteAsset(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	p, err := s.Store.GetProject(id)
	if writeStoreErr(w, err) {
		return
	}
	var body delAssetPayload
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "请求体不是合法 JSON: "+err.Error())
		return
	}
	if body.Host == "" {
		writeErr(w, 400, "缺少待删除的 host")
		return
	}
	if len(body.Host) > 253 {
		writeErr(w, 400, "host 长度超限")
		return
	}
	assets, nAssets, nEvents, err := s.Store.RecordManualDelete(id, p.Name, body.Host, body.Reason)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	// 实时推送删除消息到 WebSocket 浮窗。
	msg := "🗑️ 手动删除 " + body.Host + "（资产 " + itoa64(nAssets) + " 条，事件 " + itoa64(nEvents) + " 条）"
	notify.Publish(notify.KindEvent, p.Name, msg)
	writeJSON(w, 200, map[string]any{
		"ok":            true,
		"host":          body.Host,
		"deleted_assets": nAssets,
		"deleted_events": nEvents,
		"records":       len(assets),
	})
}

// itoa64 int64 转字符串（web 包局部，避免与 strconv 别名冲突）。
func itoa64(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
