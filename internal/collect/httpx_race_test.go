package collect

// httpx_race_test.go — v6.16.0 并发修复的回归测试：
// runBuiltIn 此前由各 goroutine 直接写共享 jsHosts map（无锁），并发下触发
// runtime fatal "concurrent map writes"；修复后候选在 mu 锁内并入。本测试以
// HTTPConcurrency=20 驱动 40 个探测端点（全部返回含同根域候选的同一页面，
// 候选跨 goroutine 大量碰撞），在 -race 下验证合并路径不再有数据竞争。

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"zichan/internal/model"
)

// TestRunBuiltInConcurrentJS 40 probes x 20 并发打同一 httptest 服务，
// 每个响应都携带相同的 5 个同根域候选 → 全部 goroutine 竞写同一 jsHosts map。
// 修复若被回退，本测试在 -race（甚至不加 -race）下以 concurrent map writes fatal。
func TestRunBuiltInConcurrentJS(t *testing.T) {
	// 强制走内置探测路径：PATH 清空后 externalHTTPx 的 LookPath("httpx") 必然
	// 未命中（Go 1.19+ 的 LookPath 不再返回当前目录命中，测试目录无 httpx 二进制），
	// externalHTTPx 返回 "" → runBuiltIn。
	t.Setenv("PATH", "")

	const (
		root      = "example.test"
		nProbes   = 40
		nCandRoot = 5
	)

	// 所有响应携带同一组同根域主机 → 候选跨 goroutine 完全碰撞。
	hosts := make([]string, 0, nCandRoot)
	for i := 0; i < nCandRoot; i++ {
		hosts = append(hosts, fmt.Sprintf("s%d.%s", i, root))
	}
	var page strings.Builder
	page.WriteString("<html><title>race</title><body>")
	for _, h := range hosts {
		page.WriteString(`<a href="https://` + h + `/">x</a>`)
		page.WriteString(`<script src="https://` + h + `/app.js"></script>`)
	}
	page.WriteString("</body></html>")
	body := page.String()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/favicon.ico" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Server", "httptest")
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	host, portStr, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("解析 httptest 地址 %q: %v", srv.URL, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("解析端口 %q: %v", portStr, err)
	}

	tgt := &Target{Raw: root, Root: root, Host: root}
	for i := 0; i < nProbes; i++ {
		// Host/IP 用 httptest 的 127.0.0.1 保证可直连；Root 用 example.test，
		// ExtractHostsFromHTML 只按 Root 过滤候选，二者互不影响。
		tgt.Probes = append(tgt.Probes, Probe{Host: host, IP: host, Port: port, Scheme: "http"})
	}

	h := &HTTPProbeCollector{}
	opt := Options{
		HTTPTimeout:     10 * time.Second,
		HTTPConcurrency: 20, // 与修复前触发 concurrent map writes 的并发口径一致
		// Progress 留空 → Logf 为 no-op
	}
	proj := &model.Project{ID: "proj-race", Name: "race"}

	assets, err := h.runBuiltIn(context.Background(), proj, tgt, opt)
	if err != nil {
		t.Fatalf("runBuiltIn: %v", err)
	}
	if len(assets) != nProbes {
		t.Fatalf("assets = %d, want %d", len(assets), nProbes)
	}

	// 候选合并结果：恰好 5 个同根域候选（每页去重后），一个不少。
	if len(h.jsHosts) != nCandRoot {
		t.Fatalf("jsHosts = %v, want %d 个候选", h.jsHosts, nCandRoot)
	}
	got := map[string]bool{}
	for _, v := range h.jsHosts {
		got[v] = true
	}
	for _, want := range hosts {
		if !got[want] {
			t.Fatalf("jsHosts 缺少候选 %q（got %v）", want, h.jsHosts)
		}
	}
}
