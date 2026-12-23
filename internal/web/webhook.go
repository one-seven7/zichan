package web

// webhook.go — 事件 Webhook 通知（v6.7.0）：订阅进程内广播总线（与 WebSocket
// 同一数据源），资产变动/扫描状态消息异步 POST 到用户配置的 URL。
// 设计：订阅缓冲 64 满即丢（与 WS 同口径，不阻塞扫描）；设置页 webhook_url
// 每 60s 刷新缓存；POST 5s 超时、失败仅记日志（通知失败不影响扫描）。

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"zichan/internal/notify"
)

// settingWebhookURL settings 键：Webhook 通知地址（空 = 关闭）。
const settingWebhookURL = "webhook_url"

// webhookPublisher Webhook 发布器。
type webhookPublisher struct {
	mu        sync.Mutex
	url       string    // 缓存的 webhook 地址
	ignore    string    // v6.16.0: cached webhook_ignore (previously re-read per message)
	secret    string    // v6.16.0: cached webhook_secret (same)
	loadedAt  time.Time // 缓存时间
	loaded    bool      // v6.16.0: cache refresh now fires even when url is empty
	client    *http.Client
	stop      chan struct{}
}

// startWebhookPublisher 启动 webhook 发布器（订阅广播总线，后台 goroutine）。
func (s *Server) StartWebhookPublisher() {
	if s.webhookPub == nil {
		s.webhookPub = &webhookPublisher{
			client: &http.Client{Timeout: 5 * time.Second},
			stop:   make(chan struct{}),
		}
	}
	sub := notify.Subscribe()
	go func() {
		defer notify.Unsubscribe(sub)
		for {
			select {
			case <-s.webhookPub.stop:
				return
			case m := <-sub:
				s.webhookPub.dispatch(s, m)
			}
		}
	}()
}

// stopWebhookPublisher 停止发布器（优雅退出）。
func (s *Server) StopWebhookPublisher() {
	if s.webhookPub != nil {
		close(s.webhookPub.stop)
	}
}

// dispatch 处理一条广播消息（KindEvent / KindScan 推送，KindLog 只在扫描结束时推送）。
func (w *webhookPublisher) dispatch(s *Server, m notify.Message) {
	if m.Kind != notify.KindEvent && m.Kind != notify.KindScan {
		return
	}
	cfg := w.currentCfg(s)
	if cfg.url == "" {
		return
	}
	// v6.16.0: webhook_ignore/secret read from the 60s cache (per-message DB reads removed).
	if ig := cfg.ignore; ig != "" {
		low := strings.ToLower(m.Project + " " + m.Message)
		for _, kw := range strings.Split(ig, ",") {
			if kw = strings.ToLower(strings.TrimSpace(kw)); kw != "" && strings.Contains(low, kw) {
				return
			}
		}
	}
	payload, err := json.Marshal(map[string]string{
		"ts":      m.Ts,
		"kind":    m.Kind,
		"project": m.Project,
		"message": m.Message,
	})
	if err != nil {
		return
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, cfg.url, bytes.NewReader(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if secret := cfg.secret; secret != "" {
		req.Header.Set("X-Zichan-Secret", secret)
	}
	resp, err := w.client.Do(req)
	if err != nil {
		log.Printf("[webhook] 推送失败: %v", err)
		return
	}
	_ = resp.Body.Close()
}

// webhookCfg 60s 缓存的 webhook 配置快照（url/ignore/secret 同批刷新）。
type webhookCfg struct {
	url, ignore, secret string
}

// currentCfg 读 webhook_url/ignore/secret 设置（60s 缓存，避免每条消息查库）。
// v6.16.0: 全部字段在锁内读取——原先 dispatch 在锁外直接读 w.ignore/w.secret，
// 今天恰好单 goroutine 安全，但第二条派发路径出现即是数据竞争。
func (w *webhookPublisher) currentCfg(s *Server) webhookCfg {
	w.mu.Lock()
	defer w.mu.Unlock()
	// v6.16.0: url + ignore + secret share one 60s cache refresh (previously
	// ignore/secret hit the DB on every dispatched message).
	// v6.16.1 fix: cache the empty config too - the old `w.url != ""` conjunct
	// made the disabled state re-read 3 settings per message, defeating the
	// purpose of the cache; w.loaded alone is the correct freshness flag.
	if w.loaded && time.Since(w.loadedAt) < time.Minute {
		return webhookCfg{url: w.url, ignore: w.ignore, secret: w.secret}
	}
	w.url = strings.TrimSpace(s.settingValue(settingWebhookURL))
	w.ignore = s.settingValue("webhook_ignore")
	w.secret = s.settingValue("webhook_secret")
	w.loadedAt = time.Now()
	w.loaded = true
	return webhookCfg{url: w.url, ignore: w.ignore, secret: w.secret}
}
