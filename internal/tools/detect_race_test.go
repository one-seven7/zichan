package tools

// detect_race_test.go — v6.16.0 singleflight 回归测试：
// 并发探测同一未缓存工具时，20 个 goroutine 共享一次探测（原先每个并发
// /api/tools 请求各自起一遍校验子进程）。同一包内测试，直接重置进程级缓存。

import (
	"sync"
	"testing"
	"time"
)

// resetDetectState 清空探测缓存与 in-flight 表（仅测试进程内生效）。
func resetDetectState() {
	detectLock.Lock()
	detectItems = map[string]DetectResult{}
	detectLock.Unlock()
	detectInflightMu.Lock()
	detectInflight = map[string]*detectCall{}
	detectInflightMu.Unlock()
}

// TestDetectToolSingleflight 20 个 goroutine 同时探测同一个未缓存工具：
// - 全部拿到完全一致的结果（singleflight 等待方共享发起方的 DetectResult）；
// - inflight 表中的共享调用必须已 resolved（done 已关闭，否则等待方永久阻塞）;
// - 30s 内无死锁；
// - -race 下无数据竞争。
//
// 说明：detectUncached 由 DetectTool 以普通函数直接调用，无法在不改生产代码的
// 前提下插桩计数「恰好一次」。故按降级口径断言：未知工具名走 default 分支
// （不 spawn 子进程、失败极快），20 个并发调用结果逐一相同 + inflight 收敛，
// 并在 -race 下运行。计数口径的「恰好一次」由实现保证（done 关闭后新到的
// 调用在 detectItems 缓存命中返回，不会再进 detectUncached）。
func TestDetectToolSingleflight(t *testing.T) {
	resetDetectState()

	name := "definitely-missing-tool-name-xyz"
	const n = 20
	resCh := make(chan DetectResult, n)

	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resCh <- DetectTool(name)
		}()
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("DetectTool 死锁：20 个并发调用 30s 内未返回")
	}
	close(resCh)

	var first DetectResult
	count := 0
	for r := range resCh {
		if count == 0 {
			first = r
		} else if r != first {
			t.Fatalf("结果不一致：%+v vs %+v", first, r)
		}
		count++
	}
	if count != n {
		t.Fatalf("收到 %d 个结果, want %d", count, n)
	}
	if first.Name != name || first.Found {
		t.Fatalf("意外结果: %+v", first)
	}

	// v6.16.1: 完成后条目必须已删除（旧断言把泄漏当成了正确行为——条目残留
	// 会被任意 detect 名缓慢撑大，且未来若引入缓存失效，stale 的 closed-done
	// 条目会永久短路重探测）。
	detectInflightMu.Lock()
	_, ok := detectInflight[name]
	detectInflightMu.Unlock()
	if ok {
		t.Fatal("detectInflight 条目完成后未被删除（泄漏）")
	}

	// 热缓存路径返回同一结论。
	if r := DetectTool(name); r != first {
		t.Fatalf("缓存结果漂移: %+v vs %+v", r, first)
	}
}
