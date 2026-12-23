// api_metrics.go —— GET /metrics + GET /docs（v6.17.0）。
// Prometheus 文本暴露；鉴权沿用全局 authMiddleware（会话 Cookie 或
// X-API-Token 头），额外支持 ?token=<api_token> 查询参数（Prometheus
// scrape 配置惯用 URL 传参；仅 /metrics 路径放行该形态，见 authMiddleware）。

package web

import (
	"net/http"

	_ "embed"
)

//go:embed static/docs.html
var docsPage []byte

// handleMetrics GET /metrics
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	m, err := s.Store.GetMetricsCounts()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(m.FormatProm()))
}

// handleDocsPage GET /docs —— API 文档页（/docs.html 由静态 FileServer 直达）。
func (s *Server) handleDocsPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(docsPage)
}
