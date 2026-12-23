package web

// webhook_race_test.go — v6.16.0 webhook 配置缓存回归测试：
// dispatch 此前在锁外直接读 publisher 的 ignore/secret 字段（今天恰好单
// goroutine 安全，第二条派发路径出现即是数据竞争）；修复后 url/ignore/secret
// 在 currentCfg 锁内同批刷新。本测试以 10 个 dispatch goroutine 并发读缓存
// （每轮强制失效 → 锁内重建）+ 设置在两代完整配置间切换，-race 下验证
// 无数据竞争、读到的 url+secret 永远来自同一代。

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"zichan/internal/notify"
)

// TestWebhookCfgRace 并发派发 + 配置翻换。
//
// 注：两代配置通过两次独立 SetSetting 写库（生产 handler 也是逐键写），无法
// 原子提交——因此阶段间用 channel 同步，保证一个阶段内 DB 里始终是完整的一代，
// 阶段内所有刷新读到的 (url, secret) 必须同代；若出现混合对即判定失败。
func TestWebhookCfgRace(t *testing.T) {
	st := newWebTestStore(t)
	s := &Server{Store: st}

	// 本地接收端：记录观察到的每一对 (path, secret)。
	var mu sync.Mutex
	seen := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Path+"|"+r.Header.Get("X-Zichan-Secret")]++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	pub := &webhookPublisher{
		client: &http.Client{Timeout: 5 * time.Second},
		stop:   make(chan struct{}),
	}
	s.webhookPub = pub

	type gen struct{ path, secret string }
	gens := []gen{{"/gen1", "sec-one"}, {"/gen2", "sec-two"}}

	const (
		workers = 10
		iters   = 25
	)
	msg := notify.Message{Kind: notify.KindEvent, Project: "p", Message: "asset changed", Ts: "t"}

	for _, g := range gens {
		// 先完整写入这一代配置。
		if err := st.SetSetting(settingWebhookURL, srv.URL+g.path); err != nil {
			t.Fatalf("SetSetting url: %v", err)
		}
		if err := st.SetSetting("webhook_secret", g.secret); err != nil {
			t.Fatalf("SetSetting secret: %v", err)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for i := 0; i < iters; i++ {
					// 每轮强制缓存失效：下一轮 currentCfg 在锁内重新查库——
					// 与其他 worker 的刷新/读取相互竞争（被测并发面）。
					pub.mu.Lock()
					pub.loaded = false
					pub.mu.Unlock()
					pub.dispatch(s, msg)
				}
			}()
		}
		close(start)
		wg.Wait()
	}

	mu.Lock()
	defer mu.Unlock()
	want := map[string]bool{
		"/gen1|sec-one": true,
		"/gen2|sec-two": true,
	}
	for pair, n := range seen {
		if !want[pair] {
			t.Errorf("观察到混合代配置 %q x%d（url 与 secret 来自不同代）", pair, n)
		}
	}
	if len(seen) != 2 {
		t.Errorf("观察到 %d 种 (url,secret) 组合, want 2: %v", len(seen), seen)
	}
}
