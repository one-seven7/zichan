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
	CronSpec    string   `json:"cron_spec"` // v6.17.0 cron 计划任务（5 段式，空=按间隔）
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
		CronSpec:    strings.TrimSpace(p.CronSpec),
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
	p.TargetsRaw, p.SourcesJSON, p.IntervalMin, p.CronSpec = np.TargetsRaw, np.SourcesJSON, np.IntervalMin, np.CronSpec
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
	// 扫描 ctx 注册进共享注册表：POST /api/projects/{id}/scan/stop 可取消
	// （60 分钟兜底超时 + 手动取消双保险，防慢源卡死无法回收，见 P41）。
	// v6.6.1：改用 Pipeline.Cancels——scheduler 也共用同一张表（定时扫描也可 stop），
	// 且按句柄身份删除，修复旧扫描 goroutine 删掉新扫描句柄的竞态。
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Minute)
	h := s.Pipeline.Cancels.Store(p.ID, cancel)
	go func() {
		defer s.Pipeline.Cancels.Delete(p.ID, h)
		defer cancel()
		if _, err := s.Pipeline.Scan(ctx, p); err != nil {
			// v6.17.0: a user-initiated stop cancels ctx - that is not a 500.
			code := 500
			if errors.Is(err, context.Canceled) {
				code = 499
			}
			engine.LogRequest("SCAN", p.Name, code)
		}
	}()
	writeJSON(w, 202, map[string]string{"status": "started"})
}

// handleScanAll POST /api/scan-all —— 一键触发全部待扫描（idle）项目的扫描。
// v6.9.0：批量编排入口，各项目走既有并发闸门（max_concurrent_scans）排队执行。
func (s *Server) handleScanAll(w http.ResponseWriter, r *http.Request) {
	projects, err := s.Store.ListProjects()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	started := 0
	for _, p := range projects {
		if p.Status != "idle" {
			continue // running/error 项目不重复触发（error 由用户自行排查后重试）
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Minute)
		h := s.Pipeline.Cancels.Store(p.ID, cancel)
		go func(id string, cancel context.CancelFunc, h *engine.CancelHandle) {
			defer s.Pipeline.Cancels.Delete(id, h)
			defer cancel()
			proj, err := s.Store.GetProject(id)
			if err != nil {
				return
			}
			if _, err := s.Pipeline.Scan(ctx, proj); err != nil {
				code := 500
				if errors.Is(err, context.Canceled) {
					code = 499
				}
				engine.LogRequest("SCAN", proj.Name, code)
			}
		}(p.ID, cancel, h)
		started++
	}
	writeJSON(w, 200, map[string]any{"ok": true, "started": started})
}

// handleStopScan POST /api/projects/{id}/scan/stop —— 取消项目进行中的扫描。
// 通过 ctx 取消让流水线尽快收敛（采集器/解析均带 ctx 检查），
// 随后扫描按取消错误收尾：run 置 error、项目状态释放回 idle。
func (s *Server) handleStopScan(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	if p, err := s.Store.GetProject(id); err == nil && p.Status != "running" {
		writeErr(w, 409, "该项目没有正在进行的扫描")
		return
	}
	c, ok := s.Pipeline.Cancels.Load(id)
	if !ok {
		// 无在册 ctx（进程重启后状态残留等）：直接释放项目状态，恢复可扫描。
		if _, err := s.Store.UpdateProjectStatusCAS(id, "running", "idle"); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]string{"status": "released"})
		return
	}
	c.Cancel()
	writeJSON(w, 200, map[string]string{"status": "stopping"})
}

// handleListRuns GET /api/projects/{id}/runs
func (s *Server) handleListRuns(w http.ResponseWriter, r *http.Request) {
	limit := atoi(r.URL.Query().Get("limit"), 50)
	if limit > 1000 { limit = 1000 } // v6.16.0: bounded to avoid whole-table materialization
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
