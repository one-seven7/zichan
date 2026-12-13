package engine

import (
	"context"
	"fmt"
	"sync"
	"time"

	"zichan/internal/model"
	"zichan/internal/store"
)

// Scheduler 定时监控调度器：按项目的 interval_min 周期性触发重扫。
type Scheduler struct {
	Store    *store.Store
	Pipeline *Pipeline
	interval time.Duration
	stopCh   chan struct{}
	once     sync.Once
	mu       sync.Mutex
	running  map[string]bool // 防止同项目重复排队
}

// NewScheduler 创建调度器，tick 为轮询间隔。
func NewScheduler(st *store.Store, p *Pipeline, tick time.Duration) *Scheduler {
	if tick <= 0 {
		tick = time.Minute
	}
	return &Scheduler{
		Store:    st,
		Pipeline: p,
		interval: tick,
		stopCh:   make(chan struct{}),
		running:  map[string]bool{},
	}
}

// Start 启动调度循环（goroutine）。
func (s *Scheduler) Start() {
	go s.loop()
}

// Stop 停止调度器。
func (s *Scheduler) Stop() {
	s.once.Do(func() { close(s.stopCh) })
}

// loop 调度主循环。
func (s *Scheduler) loop() {
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.tickOnce()
		}
	}
}

// tickOnce 检查所有到期项目并触发扫描。
func (s *Scheduler) tickOnce() {
	projects, err := s.Store.ListProjects()
	if err != nil {
		return
	}
	now := time.Now()
	for _, p := range projects {
		if p.IntervalMin <= 0 || p.Status == "running" {
			continue
		}
		s.mu.Lock()
		if s.running[p.ID] {
			s.mu.Unlock()
			continue
		}
		s.mu.Unlock()
		if !due(p, now) {
			continue
		}
		s.mu.Lock()
		s.running[p.ID] = true
		s.mu.Unlock()
		logLine(p.Name, fmt.Sprintf("定时监控触发（间隔 %d 分钟），开始重扫", p.IntervalMin))
		go func(proj *model.Project) {
			defer func() {
				s.mu.Lock()
				delete(s.running, proj.ID)
				s.mu.Unlock()
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
			defer cancel()
			if _, err := s.Pipeline.Scan(ctx, proj); err != nil {
				logLine(proj.Name, "定时扫描失败: "+err.Error())
			}
		}(p)
	}
}

// due 判断项目是否到达重扫时间。
func due(p *model.Project, now time.Time) bool {
	if p.LastScanAt == nil {
		return true // 从未扫描过的项目立即执行一次
	}
	return now.Sub(*p.LastScanAt) >= time.Duration(p.IntervalMin)*time.Minute
}
