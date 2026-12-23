package engine

import (
	"strconv"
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
	scanWG   sync.WaitGroup  // 在飞定时扫描计数（Stop 限时等待收尾）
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

// Stop 停止调度循环，并取消所有在飞的定时扫描（限时等待其收尾）。
// 采集器/解析均带 ctx 检查，取消后通常数秒内收敛；超时不阻塞退出。
func (s *Scheduler) Stop() {
	s.once.Do(func() {
		close(s.stopCh)
		// 取消在飞扫描：与 web 触发的扫描共用 Pipeline.Cancels 注册表，按项目 ID
		// 逐个 cancel（进程即将退出，无论来源一并取消是预期行为）。
		s.mu.Lock()
		ids := make([]string, 0, len(s.running))
		for id := range s.running {
			ids = append(ids, id)
		}
		s.mu.Unlock()
		for _, id := range ids {
			if h, ok := s.Pipeline.Cancels.Load(id); ok {
				h.Cancel()
			}
		}
		// 限时等待在飞扫描收尾，超时不阻塞退出（DB 由进程退出兜底）。
		done := make(chan struct{})
		go func() { s.scanWG.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(8 * time.Second):
		}
	})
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
// v6.13.3：改用 ListDueProjects 粗筛（interval>0 / 非 running / 上轮扫描早于 now-1min），
// 全量项目不再每分钟从库里过一遍；候选仍经 due() 按各自 interval_min 精确复核。
func (s *Scheduler) tickOnce() {
	// interval_min>0 意味着最小间隔 1 分钟，故 now-1min 之前的上轮扫描才可能到期。
	projects, err := s.Store.ListDueProjects(time.Now().Add(-time.Minute))
	if err != nil {
		return
	}
	now := time.Now()
	for _, p := range projects {
		if p.Status == "running" || (p.IntervalMin <= 0 && p.CronSpec == "") {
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
		if p.CronSpec != "" {
			logLine(p.Name, "计划任务触发（cron "+p.CronSpec+"），开始重扫")
		} else {
			logLine(p.Name, fmt.Sprintf("定时监控触发（间隔 %d 分钟），开始重扫", p.IntervalMin))
		}
		// v6.16.0: scheduled-scan timeout is settings-configurable
		// (scheduled_timeout_min, default 30, clamped to [5, 1200]) - previously a
		// hard 30-min cap failed legitimate long scans every interval.
		timeoutMin := 30
		if v, _ := s.Pipeline.Store.GetSetting("scheduled_timeout_min"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n >= 5 && n <= 1200 {
				timeoutMin = n
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMin)*time.Minute)
		// v6.6.1：把取消句柄注册进共享注册表——此前 scheduler 自建 ctx 从不注册，
		// stop 端点对定时扫描无效，还会盲改项目状态造成双扫描互踩。
		h := s.Pipeline.Cancels.Store(p.ID, cancel)
		s.scanWG.Add(1)
		go func(proj *model.Project, h *CancelHandle) {
			defer s.scanWG.Done()
			defer func() {
				s.mu.Lock()
				delete(s.running, proj.ID)
				s.mu.Unlock()
			}()
			defer s.Pipeline.Cancels.Delete(proj.ID, h)
			defer cancel()
			if _, err := s.Pipeline.Scan(ctx, proj); err != nil {
				logLine(proj.Name, "定时扫描失败: "+err.Error())
			}
		}(p, h)
	}
}

// due 判断项目是否到达重扫时间。
func due(p *model.Project, now time.Time) bool {
	// v6.17.0: cron 计划任务优先于 interval；同一分钟内不重复触发
	// （上轮扫描结束于本分钟内时跳过，由 tickOnce 的 running 门与
	// ListDueProjects 的 now-1min 粗筛共同保证）。
	if p.CronSpec != "" {
		return MatchCron(p.CronSpec, now) &&
			(p.LastScanAt == nil || now.Sub(*p.LastScanAt) >= time.Minute)
	}
	if p.LastScanAt == nil {
		return true // 从未扫描过的项目立即执行一次
	}
	return now.Sub(*p.LastScanAt) >= time.Duration(p.IntervalMin)*time.Minute
}
