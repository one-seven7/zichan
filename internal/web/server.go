// Package web 提供 REST API 与内嵌静态页面的 HTTP 服务。
package web

import (
	"bufio"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	"zichan/internal/config"
	"zichan/internal/engine"
	"zichan/internal/store"
	"zichan/internal/tools"
	"zichan/internal/update"
)

//go:embed static
var staticFS embed.FS

// Server HTTP 服务。
type Server struct {
	Store    *store.Store
	Cfg      *config.Config
	Pipeline *engine.Pipeline
	Tools    *tools.Manager // 外部工具下载管理（设置页）
	Auth     *authManager   // 单账户登录认证（nil = 认证不可用，直接放行）
	Updater  *update.Manager

	cleanupStop chan struct{}      // 事件保留期清理任务停止信号（StopCleanup 关闭）
	webhookPub  *webhookPublisher  // v6.7.0 事件 Webhook 通知发布器
}

// NewServer 构造 HTTP 服务。
func NewServer(st *store.Store, cfg *config.Config, pipe *engine.Pipeline) *Server {
	// 外部工具安装目录：<数据库所在目录>/tools。
	dl, err := tools.NewManager(filepath.Join(filepath.Dir(cfg.Database.Path), "tools"))
	if err != nil {
		fmt.Printf("工具管理初始化失败（下载功能不可用）: %v\n", err)
		dl = nil
	}
	// 登录认证：密码缺失时自动生成随机密码并打印到控制台。
	auth, err := newAuthManager(st, cfg.Addr())
	if err != nil {
		fmt.Printf("认证模块初始化失败（登录功能不可用）: %v\n", err)
		auth = nil
	}
	// 自更新管理器。
	up, err := update.NewManager()
	if err != nil {
		fmt.Printf("更新模块初始化失败（在线更新不可用）: %v\n", err)
		up = nil
	}
	return &Server{Store: st, Cfg: cfg, Pipeline: pipe, Tools: dl, Auth: auth, Updater: up}
}

// Handler 返回根路由。
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	// REST API
	mux.HandleFunc("GET /api/dashboard", s.handleDashboard)
	mux.HandleFunc("GET /api/projects", s.handleListProjects)
	mux.HandleFunc("POST /api/projects", s.handleCreateProject)
	mux.HandleFunc("GET /api/projects/{id}", s.handleGetProject)
	mux.HandleFunc("PUT /api/projects/{id}", s.handleUpdateProject)
	mux.HandleFunc("DELETE /api/projects/{id}", s.handleDeleteProject)
	mux.HandleFunc("POST /api/projects/{id}/scan", s.handleTriggerScan)
	mux.HandleFunc("POST /api/scan-all", s.handleScanAll)
	mux.HandleFunc("POST /api/projects/{id}/scan/stop", s.handleStopScan)
	mux.HandleFunc("GET /api/projects/{id}/runs", s.handleListRuns)
	mux.HandleFunc("GET /api/projects/{id}/assets", s.handleListAssets)
	mux.HandleFunc("POST /api/projects/{id}/assets/import", s.handleImportAssets)
	mux.HandleFunc("GET /api/projects/{id}/dict", s.handleGetImportDict)
	mux.HandleFunc("PUT /api/projects/{id}/dict", s.handlePutImportDict)
	mux.HandleFunc("PUT /api/projects/{id}/assets/{aid}", s.handleUpdateAssetTags)
	mux.HandleFunc("GET /api/projects/{id}/assets/tags", s.handleListAssetTags)
	mux.HandleFunc("GET /api/techs", s.handleTechs) // v6.18.0 组件聚合（按组件反查视图）
	mux.HandleFunc("GET /api/projects/{id}/assets/roots", s.handleProjectRoots)
	mux.HandleFunc("GET /api/projects/{id}/assets/host/{host}", s.handleHostDetail)
	mux.HandleFunc("POST /api/projects/{id}/assets/delete", s.handleDeleteAsset)
	mux.HandleFunc("GET /api/diff", s.handleMultiDiff)
	mux.HandleFunc("GET /api/projects/{id}/events", s.handleListEvents)
	mux.HandleFunc("GET /api/projects/{id}/export", s.handleExport)
	mux.HandleFunc("GET /api/report/cover", s.handleReportCoverGet)
	mux.HandleFunc("PUT /api/report/cover", s.handleReportCoverSave)
	mux.HandleFunc("POST /api/projects/{id}/entity-discover", s.handleEntityDiscover)        // v6.18.0 主体发现（候选/确认分级）
	mux.HandleFunc("GET /api/projects/{id}/candidates", s.handleCandidateList)               // v6.18.0 候选主域列表
	mux.HandleFunc("POST /api/projects/{id}/candidates/{cid}/confirm", s.handleCandidateConfirm) // v6.18.0 确认候选（追加 targets_raw）
	mux.HandleFunc("POST /api/projects/{id}/candidates/{cid}/reject", s.handleCandidateReject)   // v6.18.0 拒绝候选
	mux.HandleFunc("POST /api/projects/{id}/snapshots", s.handleSnapshotCreate)          // v6.17.0 快照对比
	mux.HandleFunc("GET /api/projects/{id}/snapshots", s.handleSnapshotList)             // v6.17.0 快照列表
	mux.HandleFunc("DELETE /api/projects/{id}/snapshots/{sid}", s.handleSnapshotDelete)  // v6.17.0 删除快照
	mux.HandleFunc("GET /api/projects/{id}/snapshots/diff", s.handleSnapshotDiff)        // v6.17.0 快照对比
	mux.HandleFunc("GET /api/projects/{id}/snapshots/diff/export", s.handleSnapshotDiffExport) // v6.17.0 对比导出
	mux.HandleFunc("GET /api/export/excel", s.handleExportAllExcel) // v6.14 全部项目资产台账 Excel
	mux.HandleFunc("POST /api/data/archive", s.handleDataArchive)             // v6.17.2 历史数据打包清理
	mux.HandleFunc("GET /api/data/archive/preview", s.handleDataArchivePreview) // v6.17.2 归档统计
	mux.HandleFunc("GET /api/data/archives", s.handleArchiveList)             // v6.17.2 归档列表
	mux.HandleFunc("GET /api/rules/exposure", s.handleRulesGet)               // v6.18.0 暴露面规则库（JSON 文件）
	mux.HandleFunc("PUT /api/rules/exposure", s.handleRulesPut)               // v6.18.0 保存规则（热加载）
	mux.HandleFunc("GET /api/data/archives/{name}", s.handleArchiveDownload)  // v6.17.2 归档下载
	mux.HandleFunc("DELETE /api/data/archives/{name}", s.handleArchiveDelete) // v6.17.2 归档删除
	mux.HandleFunc("GET /api/export/word", s.handleExportAllWord) // v6.13.0 全部项目 Word 整备报告
	mux.HandleFunc("GET /api/events", s.handleListEvents)
	mux.HandleFunc("GET /api/events/export", s.handleEventsExport)
	mux.HandleFunc("GET /metrics", s.handleMetrics) // v6.17.0 Prometheus 指标
	mux.HandleFunc("GET /docs", s.handleDocsPage)   // v6.17.0 API 文档页
	mux.HandleFunc("GET /api/ws", s.handleWS)
	mux.HandleFunc("GET /api/settings", s.handleGetSettings)
	mux.HandleFunc("PUT /api/settings", s.handlePutSettings)
	// 外部工具管理与 key 验证
	mux.HandleFunc("GET /api/tools", s.handleToolList)
	mux.HandleFunc("POST /api/tools/download/{name}", s.handleToolDownload)
	mux.HandleFunc("GET /api/tools/status", s.handleToolStatus)
	mux.HandleFunc("POST /api/tools/enable/{name}", s.handleToolEnable)
	mux.HandleFunc("POST /api/tools/detect/{name}", s.handleToolDetect)
	mux.HandleFunc("POST /api/settings/verify", s.handleVerifyKey)
	// 登录认证（固定单账户 zichan，首次启动生成随机密码打印在控制台）
	mux.HandleFunc("GET /login", s.handleLoginPage)
	mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/auth/logout", s.handleLogout)
	mux.HandleFunc("POST /api/auth/password", s.handleChangePassword)
	mux.HandleFunc("GET /api/auth/first-password", s.handleFirstPassword)
	// 程序在线更新（GitHub Release 检查 + 后台下载热替换）
	mux.HandleFunc("GET /api/update/check", s.handleUpdateCheck)
	mux.HandleFunc("POST /api/update/apply", s.handleUpdateApply)
	mux.HandleFunc("GET /api/update/status", s.handleUpdateStatus)
	// 静态资源（SPA）
	sub, err := fs.Sub(staticFS, "static")
	if err == nil {
		mux.Handle("GET /", http.FileServer(http.FS(sub)))
	}
	// 资产截图静态服务（登录门禁之内；文件名即 assets.screenshot 存储值）。
	// v6.16.0 fix: plain http.FileServer serves directory listings - swap for a
	// files-only handler (404 on anything not a regular file path).
	screensDir := filepath.Join(filepath.Dir(s.Cfg.Database.Path), "screenshots")
	mux.Handle("GET /screenshots/", http.StripPrefix("/screenshots/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		if name == "" || strings.HasSuffix(name, "/") {
			http.NotFound(w, r)
			return
		}
		http.ServeFile(w, r, filepath.Join(screensDir, filepath.FromSlash(name)))
	})))
	return s.authMiddleware(logMiddleware(mux))
}

// logMiddleware 请求日志 + panic 兜底：处理器 panic 时返回 500 而不是
// 直接断开连接，也不让 goroutine 崩掉整个进程。
func logMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// v6.6.1：API 请求体限 2MB（原先全库无 MaxBytesReader，匿名登录接口可被
		// 超大 body 打 OOM；2MB 足够 5000 条导入 + JSON 开销）。
		if strings.HasPrefix(r.URL.Path, "/api/") {
			r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
		}
		rec := &statusRecorder{ResponseWriter: w, status: 200}
		isAPI := strings.HasPrefix(r.URL.Path, "/api/")
		defer func() {
			if rr := recover(); rr != nil {
				rec.status = http.StatusInternalServerError
				fmt.Printf("[panic] %s %s: %v\n", r.Method, r.URL.Path, rr)
				if !rec.wrote { // 已开始写出时无法再安全写错误响应，只记日志
					if isAPI {
						writeErr(rec, 500, "服务器内部错误")
					} else {
						http.Error(rec, "Internal Server Error", http.StatusInternalServerError)
					}
				}
			}
			if isAPI {
				engine.LogRequest(r.Method, r.URL.Path, rec.status)
			}
		}()
		next.ServeHTTP(rec, r)
	})
}

// statusRecorder 记录响应码与是否已开始写出（panic 恢复时判断能否安全写错误响应）。
type statusRecorder struct {
	http.ResponseWriter
	status int
	wrote  bool
}

// WriteHeader 拦截状态码。
func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.wrote = true
	r.ResponseWriter.WriteHeader(code)
}

// Write 标记已开始写出（Go 在首次 Write 时会隐式发送 200 状态头）。
func (r *statusRecorder) Write(b []byte) (int, error) {
	r.wrote = true
	return r.ResponseWriter.Write(b)
}

// Hijack 透传底层连接，支持 WebSocket 升级（gorilla/websocket 需要）。
func (r *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := r.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("底层 ResponseWriter 不支持 Hijack")
	}
	return h.Hijack()
}

// Flush 透传 Flusher（SSE / 流式响应需要）。
func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// writeJSON 输出 JSON 响应。
func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// writeErr 输出错误 JSON。
func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// pathID 取路径参数 {id}。
func pathID(r *http.Request) string {
	return r.PathValue("id")
}

// atoi 安全转 int。
func atoi(s string, def int) int {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return def
	}
	return n
}
