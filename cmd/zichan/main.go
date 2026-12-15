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
	"syscall"
	"time"

	"zichan/internal/config"
	"zichan/internal/engine"
	"zichan/internal/store"
	"zichan/internal/web"
)

func main() {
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

	// 上次异常退出（崩溃/断电）可能把项目卡在 running：启动时统一复位，保证可再次扫描。
	if n, err := st.ResetStuckScans(); err == nil && n > 0 {
		fmt.Printf("检测到 %d 个项目处于异常中断的扫描状态，已复位为待扫描\n", n)
	}

	pipe := &engine.Pipeline{Store: st, DBPath: cfg.Database.Path, DataDir: cfg.Database.Dir(), Cfg: &engine.EngineConfig{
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
	srv.StartEventCleanup() // 事件保留期后台清理（event_retention_days 设置）
	httpSrv := &http.Server{
		Addr:    cfg.Addr(),
		Handler: srv.Handler(),
	}

	go func() {
		fmt.Printf("zichan 已启动: http://%s  (数据库: %s)\n", cfg.Addr(), absPath(cfg.Database.Path))
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fatal("HTTP 服务异常退出: %v", err)
		}
	}()

	// 优雅退出。
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt, syscall.SIGTERM)
	<-quit
	fmt.Println("正在关闭...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
}

func fatal(format string, args ...any) {
	fmt.Printf("致命错误: "+format+"\n", args...)
	os.Exit(1)
}

func absPath(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}
