package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"zichan/internal/engine"
	"zichan/internal/model"
	"zichan/internal/store"
)

// projPayload 创建/更新项目的请求体。
type projPayload struct {
	Name        string   `json:"name"`
	Remark      string   `json:"remark"`
	Targets     []string `json:"targets"`
	Sources     []string `json:"sources"`
	IntervalMin int      `json:"interval_min"`
}

// handleDashboard GET /api/dashboard
func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	d, err := s.Store.GetDashboard()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, d)
}

// handleListProjects GET /api/projects
func (s *Server) handleListProjects(w http.ResponseWriter, r *http.Request) {
	ps, err := s.Store.ListProjects()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if ps == nil {
		ps = []*model.Project{}
	}
	writeJSON(w, 200, ps)
}

// handleCreateProject POST /api/projects
func (s *Server) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	var p projPayload
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		writeErr(w, 400, "请求体不是合法 JSON: "+err.Error())
		return
	}
	proj, code, err := s.buildProject(&p, "")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	if err := s.Store.CreateProject(proj); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, proj)
}

// buildProject 校验请求体并构造项目对象；existID 非空时做重名校验排除自身。
func (s *Server) buildProject(p *projPayload, existID string) (*model.Project, int, error) {
	if strings.TrimSpace(p.Name) == "" {
		return nil, 400, errors.New("项目名不能为空")
	}
	targets := engine.NormalizeTargets(p.Targets)
	if len(targets) == 0 {
		return nil, 400, errors.New("至少需要一个有效目标（域名或 IP）")
	}
	if other, err := s.Store.GetProjectByName(strings.TrimSpace(p.Name)); err == nil && other.ID != existID {
		return nil, 409, errors.New("项目名已存在")
	}
	return &model.Project{
		ID:          uuid.NewString(),
		Name:        strings.TrimSpace(p.Name),
		Remark:      p.Remark,
		TargetsRaw:  strings.Join(targets, "\n"),
		SourcesJSON: marshalSources(p.Sources),
		IntervalMin: p.IntervalMin,
	}, 0, nil
}

// handleGetProject GET /api/projects/{id}
func (s *Server) handleGetProject(w http.ResponseWriter, r *http.Request) {
	p, err := s.Store.GetProject(pathID(r))
	if writeStoreErr(w, err) {
		return
	}
	writeJSON(w, 200, p)
}

// handleUpdateProject PUT /api/projects/{id}
func (s *Server) handleUpdateProject(w http.ResponseWriter, r *http.Request) {
	p, err := s.Store.GetProject(pathID(r))
	if writeStoreErr(w, err) {
		return
	}
	var body projPayload
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "请求体不是合法 JSON: "+err.Error())
		return
	}
	np, code, err := s.buildProject(&body, p.ID)
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	p.Name, p.Remark = np.Name, np.Remark
	p.TargetsRaw, p.SourcesJSON, p.IntervalMin = np.TargetsRaw, np.SourcesJSON, np.IntervalMin
	if err := s.Store.UpdateProject(p); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, p)
}

// handleDeleteProject DELETE /api/projects/{id}
func (s *Server) handleDeleteProject(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	p, err := s.Store.GetProject(id)
	if writeStoreErr(w, err) {
		return
	}
	// 运行中删除会产生孤儿资产/事件（扫描 goroutine 还在往已删除项目写数据）。
	if p.Status == "running" {
		writeErr(w, 409, "项目正在扫描中，请等待扫描完成后再删除")
		return
	}
	if err := s.Store.DeleteProject(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// handleTriggerScan POST /api/projects/{id}/scan —— 异步触发扫描。
func (s *Server) handleTriggerScan(w http.ResponseWriter, r *http.Request) {
	p, err := s.Store.GetProject(pathID(r))
	if writeStoreErr(w, err) {
		return
	}
	if p.Status == "running" {
		writeErr(w, 409, "该项目已有扫描正在进行")
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Minute)
		defer cancel()
		if _, err := s.Pipeline.Scan(ctx, p); err != nil {
			engine.LogRequest("SCAN", p.Name, 500)
		}
	}()
	writeJSON(w, 202, map[string]string{"status": "started"})
}

// handleListRuns GET /api/projects/{id}/runs
func (s *Server) handleListRuns(w http.ResponseWriter, r *http.Request) {
	limit := atoi(r.URL.Query().Get("limit"), 50)
	runs, err := s.Store.ListRuns(pathID(r), limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if runs == nil {
		runs = []*model.ScanRun{}
	}
	writeJSON(w, 200, runs)
}

// writeStoreErr 统一处理 store 错误响应；返回 true 表示已写出响应。
func writeStoreErr(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, 404, "记录不存在")
		return true
	}
	writeErr(w, 500, err.Error())
	return true
}

// marshalSources 源列表转 JSON 字符串。
func marshalSources(src []string) string {
	if len(src) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(src)
	return string(b)
}
