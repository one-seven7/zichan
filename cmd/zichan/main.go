// Package main zichan 资产收集与变动监控平台入口。
package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"zichan/internal/collect"
	"zichan/internal/config"
	"zichan/internal/engine"
	"zichan/internal/store"
	"zichan/internal/web"
)

func main() {
	// v6.16.0 fix: os.Exit skips ALL defers (st.Close / sched.Stop /
	// StopWebhookPublisher / StopCleanup...), so the serveErr path left DB/WAL
	// unclosed and contradicted the v6.6.1 comment. Defers must run before the
	// exit code is applied: real work lives in run() int; main just maps it.
	os.Exit(run())
}

func run() int {
	exitCode := 0
	cfgPath := flag.String("config", "config.yaml", "配置文件路径")
	flag.Parse()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fatal("加载配置失败: %v", err)
	}
	if err := cfg.EnsureDirs(); err != nil {
		fatal("创建数据目录失败: %v", err)
	}

	st, err := store.Open(cfg.Database.Path)
	if err != nil {
		fatal("打开数据库失败: %v", err)
	}
	defer st.Close()

	// v6.16.0: one-time re-key of historical import rows' service naming
	// (old import parse inferred service from scheme; scan products use
	// collect.ServiceName - mismatches became permanent ghost rows). fn injected
	// to avoid a store dependency on collect.
	if err := st.MigrateImportServiceKeys(collect.ServiceName); err != nil {
		fmt.Printf("import service migration failed (non-fatal): %v\n", err)
	}

	// 上次异常退出（崩溃/断电）可能把项目卡在 running：启动时统一复位，保证可再次扫描。
	if n, err := st.ResetStuckScans(); err == nil && n > 0 {
		fmt.Printf("检测到 %d 个项目处于异常中断的扫描状态，已复位为待扫描\n", n)
	}
	// v6.7.0：一次性清理历史 first_seen 噪音事件（键序 bug 时期的重复记录，
	// 幂等：完成后写 settings 标记不再执行）。
	if n, err := st.CleanupNoiseFirstSeen(); err == nil && n > 0 {
		fmt.Printf("已清理历史重复的 first_seen 噪音事件 %d 条\n", n)
	}

	startDailyBackup(st, cfg.Database.Path) // v6.12.0 每日自动备份（保留 7 份）

	pipe := &engine.Pipeline{Store: st, DBPath: cfg.Database.Path, DataDir: cfg.Database.Dir(), Cancels: engine.NewCancelRegistry(), Gate: engine.NewScanGate(), Cfg: &engine.EngineConfig{
		HTTPTimeout:     time.Duration(cfg.Scan.HTTPTimeoutSec) * time.Second,
		HTTPConcurrency: cfg.Scan.HTTPConcurrency,
		PortTimeout:     time.Duration(cfg.Scan.PortTimeoutMs) * time.Millisecond,
		PortConcurrency: cfg.Scan.PortConcurrency,
		DNSConcurrency:  cfg.Scan.DNSConcurrency,
		MaxTargets:      cfg.Scan.MaxTargetsPerProj,
	}}

	// 定时监控调度器。
	sched := engine.NewScheduler(st, pipe, time.Minute)
	sched.Start()
	defer sched.Stop()

	srv := web.NewServer(st, cfg, pipe)
	srv.StartEventCleanup()      // 事件保留期后台清理（event_retention_days 设置）
	srv.StartWebhookPublisher()  // v6.7.0 事件 Webhook 通知（webhook_url 设置）
	defer srv.StopWebhookPublisher() // v6.7.0 优雅退出覆盖 webhook 发布器
	defer srv.StopCleanup()      // v6.6.1：优雅退出覆盖事件清理任务
	httpSrv := &http.Server{
		Addr:    cfg.Addr(),
		Handler: srv.Handler(),
		// v6.6.1：补齐服务器超时（slowloris 慢速连接可长期占用连接与 goroutine）。
		// 注意不设全局 WriteTimeout——会杀掉 WebSocket 长连接。
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	// v6.6.1：ListenAndServe 失败（典型：端口被占用）改走统一关闭路径——原先在
	// HTTP goroutine 里直接 fatal→os.Exit(1)，跳过全部 defer（DB 不走 Close、
	// 调度器不 Stop），且错误输出到 stdout 而非 stderr。
	serveErr := make(chan error, 1)
	go func() {
		fmt.Printf("zichan 已启动: http://%s  (数据库: %s)\n", cfg.Addr(), absPath(cfg.Database.Path))
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fmt.Fprintf(os.Stderr, "HTTP 服务异常退出: %v\n", err)
			serveErr <- err
		}
	}()

	// 优雅退出：信号或 HTTP 启动失败。
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt, syscall.SIGTERM)
	select {
	case <-quit:
	case <-serveErr:
		fmt.Println("启动失败，正在关闭...")
		exitCode = 1
	}
	fmt.Println("正在关闭...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
	// v6.6.1：defer 链（sched.Stop / st.Close）执行完毕后按退出码退出，
	// 启动失败（如端口被占）时进程退出码为 1，便于容器/脚本探测。
	return exitCode
}

func fatal(format string, args ...any) {
	// v6.6.1：致命错误输出到 stderr（容器日志采集按 stderr 归类错误）。
	fmt.Fprintf(os.Stderr, "致命错误: "+format+"\n", args...)
	os.Exit(1)
}

func absPath(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

// startDailyBackup 每日自动备份数据库（v6.12.0）：启动时若最近备份超过 24h
// 立即备份一次，之后每 24h 一次；保留最近 7 份（zichan.db.bak-YYYYMMDD）。
// 非致命：失败仅记日志。
func startDailyBackup(st *store.Store, dbPath string) {
	go func() {
		run := func() {
			out := dbPath + fmt.Sprintf(".bak-%s", time.Now().Format("20060102"))
			if err := st.VacuumInto(out); err != nil {
				fmt.Printf("[backup] 备份失败: %v\n", err)
				return
			}
			// 清理 7 天前的备份
			pattern := dbPath + ".bak-"
			entries, _ := filepath.Glob(pattern + "*")
			cutoff := time.Now().AddDate(0, 0, -7).Format("20060102")
			for _, f := range entries {
				suffix := strings.TrimPrefix(f, pattern)
				if len(suffix) == 8 && suffix < cutoff {
					_ = os.Remove(f)
				}
			}
		}
		run()
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		for range ticker.C {
			run()
		}
	}()
}
