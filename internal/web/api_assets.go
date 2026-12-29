// api_assets.go — 资产列表 API（自 api_extra.go v6.13.3 拆分：单文件超 400 行规约）。
package web

import (
	"net/http"

	"zichan/internal/model"
	"zichan/internal/store"
)

// handleListAssets GET /api/projects/{id}/assets
// agg=1 时返回按域名聚合视图：同一域名一行，IP/端口/服务合并为数组。
// tag=xx 过滤含指定标签的资产；响应附 tags 列表（前端筛选下拉用）。
func (s *Server) handleListAssets(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	root := q.Get("root")
	host := q.Get("q")
	tag := q.Get("tag")
	tech := q.Get("tech")
	onlyActive := q.Get("active") != "0"
	limit := atoi(q.Get("limit"), 200)
	if limit > 2000 { limit = 2000 } // v6.16.0: bounded to avoid whole-table materialization
	offset := atoi(q.Get("offset"), 0)
	// v6.10.0 同图标聚类：?icon=<hash> 过滤持有该 favicon 的资产。
	if icon := q.Get("icon"); icon != "" {
		assets, total, err := s.Store.ListAssetsByIcon(pathID(r), icon, limit, offset)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if assets == nil {
			assets = []*model.Asset{}
		}
		tags, _ := s.Store.ListAssetTags(pathID(r))
		if tags == nil {
			tags = []string{}
		}
		writeJSON(w, 200, map[string]any{"total": total, "items": assets, "tags": tags})
		return
	}
	if q.Get("agg") == "1" {
		// v6.16.1 fix: limit<=0 bypassed the clamp and materialized up to the
		// whole 20000-row aggregation window in one response - mirror the icon
		// branch's coerce-to-default.
		if limit <= 0 {
			limit = 200
		}
		rows, total, err := s.Store.ListHostAssets(pathID(r), root, host, tag, tech, onlyActive, limit, offset)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if rows == nil {
			rows = []*store.HostAsset{}
		}
		tags, _ := s.Store.ListAssetTags(pathID(r))
		if tags == nil {
			tags = []string{}
		}
		writeJSON(w, 200, map[string]any{"total": total, "items": rows, "tags": tags})
		return
	}
	assets, total, err := s.Store.ListAssets(pathID(r), root, host, tag, tech, onlyActive, limit, offset)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if assets == nil {
		assets = []*model.Asset{}
	}
	tags, _ := s.Store.ListAssetTags(pathID(r))
	if tags == nil {
		tags = []string{}
	}
	writeJSON(w, 200, map[string]any{"total": total, "items": assets, "tags": tags})
}

// handleTechs GET /api/techs?project_id= —— 组件聚合（v6.18.0 按组件反查视图）。
func (s *Server) handleTechs(w http.ResponseWriter, r *http.Request) {
	projectID := r.URL.Query().Get("project_id")
	rows, err := s.Store.ListTechs(projectID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": rows})
}
