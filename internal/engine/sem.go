package engine

// sem.go — 全局并发扫描闸门（v6.7.0）：限制同时进行的扫描数（设置项
// max_concurrent_scans，0/空=不限制）。web 手动触发与 scheduler 定时触发共用；
// ctx 取消可打断排队（stop 端点对排队中的扫描同样生效——取消后 acquire 返回
// false，扫描直接失败收尾，项目状态由 fail 路径释放）。

import (
	"context"
	"sync"
)

// scanGate 上下文可取消的计数闸门（broadcast-channel 模式，max 可动态调整）。
type scanGate struct {
	mu      sync.Mutex
	max     int
	cur     int
	waiters []chan struct{} // 每个 waiter 一个关闭即广播的通道
}

func newScanGate() *scanGate { return &scanGate{max: 0} }

// NewScanGate 构造并发扫描闸门（导出供 main 装配）。
func NewScanGate() *scanGate { return &scanGate{max: 0} }

// setMax 动态调整上限（≤0 = 不限制）。
func (g *scanGate) setMax(n int) {
	g.mu.Lock()
	g.max = n
	g.mu.Unlock()
}

// acquire 占用一个槽位；max<=0 时直接放行。ctx 取消可打断排队。
func (g *scanGate) acquire(ctx context.Context) bool {
	for {
		g.mu.Lock()
		if g.max <= 0 || g.cur < g.max {
			g.cur++
			g.mu.Unlock()
			return true
		}
		w := make(chan struct{})
		g.waiters = append(g.waiters, w)
		g.mu.Unlock()
		select {
		case <-w:
			// 被唤醒后重试竞争槽位
		case <-ctx.Done():
			// 从等待队列摘除自身，防止泄漏
			g.mu.Lock()
			for i, x := range g.waiters {
				if x == w {
					g.waiters = append(g.waiters[:i], g.waiters[i+1:]...)
					break
				}
			}
			g.mu.Unlock()
			return false
		}
	}
}

// release 释放槽位并唤醒全部 waiter（重新竞争）。
func (g *scanGate) release() {
	g.mu.Lock()
	if g.max > 0 && g.cur > 0 {
		g.cur--
	}
	ws := g.waiters
	g.waiters = nil
	g.mu.Unlock()
	for _, w := range ws {
		close(w)
	}
}
