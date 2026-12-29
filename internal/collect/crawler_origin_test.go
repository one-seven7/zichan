package collect

// crawler_origin_test.go —— v6.18.0 批次C 单测：URL 提取/同源门控/边界 +
// CDN 段匹配 + 源站确认比对逻辑。

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCrawlURLExtraction(t *testing.T) {
	html := `<!doctype html><html><head><base href="/app/">
		<title>Index</title></head><body>
		<a href="page2.html">p2</a>
		<a href="/abs/page3">p3</a>
		<a href="https://other.example.net/x">外链</a>
		<form action="login.do"></form>
		<script src="js/app.js"></script>
		<meta http-equiv="refresh" content="0; url=/next/">
		<img src="http://cdn.example.com/pic.png">
		</body></html>`
	seed := CrawlSeed{Scheme: "http", Host: "127.0.0.1:1"}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".png") || strings.HasSuffix(r.URL.Path, ".ico") {
			w.WriteHeader(404)
			return
		}
		_, _ = w.Write([]byte(html))
	}))
	defer ts.Close()
	// 把 seed 指向测试服务器（host 一致性由服务器 host 决定）
	u := strings.TrimPrefix(ts.URL, "http://")
	seed.Host = u
	o := CrawlOptions{Enabled: true, MaxDepth: 2, MaxURLs: 20, Timeout: 2 * time.Second, Concurrency: 4}
	client := ts.Client()
	urls := Crawl(context.Background(), client, seed, o, nil)
	if len(urls) == 0 {
		t.Fatal("未采集到 URL")
	}
	for _, c := range urls {
		if strings.Contains(c.URL, "other.example.net") || strings.Contains(c.URL, "cdn.example.com") {
			t.Fatalf("跨域 URL 入队: %s", c.URL)
		}
	}
	found := map[string]bool{}
	for _, c := range urls {
		found[c.URL] = true
	}
	if !found[ts.URL+"/app/page2.html"] && !found[ts.URL+"/page2.html"] {
		t.Fatalf("相对路径 page2.html 未按 base 修正: %v", found)
	}
}

func TestCrawlBounds(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 无限链：/n → /n+1
		n := 0
		for _, part := range strings.Split(r.URL.Path, "/") {
			if part != "" {
				n = atoiCollect(part)
				break
			}
		}
		_, _ = w.Write([]byte(`<a href="/` + itoaC(n+1) + `">next</a>`))
	}))
	defer ts.Close()
	u := strings.TrimPrefix(ts.URL, "http://")
	o := CrawlOptions{Enabled: true, MaxDepth: 5, MaxURLs: 10, Timeout: 2 * time.Second, Concurrency: 4}
	urls := Crawl(context.Background(), ts.Client(),
		CrawlSeed{Scheme: "http", Host: u}, o, nil)
	if len(urls) > 10 {
		t.Fatalf("URL 上限失效: %d", len(urls))
	}
}

func TestCDNCIDRMatch(t *testing.T) {
	cidrs := loadCDNCIDRs("") // 内置默认
	if !isCDNRangeIP("104.16.1.1", cidrs) {
		t.Fatal("Cloudflare 段未命中")
	}
	if isCDNRangeIP("8.8.8.8", cidrs) {
		t.Fatal("8.8.8.8 误判为 CDN")
	}
}

func TestOriginConfirmCompare(t *testing.T) {
	var gotHost string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		_, _ = w.Write([]byte("<title>Origin Title</title>body"))
	}))
	defer ts.Close()
	hostPort := strings.TrimPrefix(ts.URL, "http://")
	// host:port 拆分
	idx := strings.LastIndex(hostPort, ":")
	ip := hostPort[:idx]
	var port int
	for _, c := range hostPort[idx+1:] {
		port = port*10 + int(c-'0')
	}
	title, hash, _ := originConfirm(context.Background(), "http", ip, port, "audit.example.com")
	if gotHost != "audit.example.com" {
		t.Fatalf("Host 头未覆盖: %q", gotHost)
	}
	if title != "Origin Title" {
		t.Fatalf("确认页标题 = %q", title)
	}
	if hash == "" {
		t.Fatal("body hash 为空")
	}
}
