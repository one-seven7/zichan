// ddg.go —— DuckDuckGo 子域源（v6.17.0，best-effort）。
// 向 DDG HTML 端点投递 site:<root> 查询，从结果链接提取同根域子域候选。
// DDG 可能限流/无结果/改版——所有失败只记日志，绝不影响扫描主流程。
// 解析函数独立导出（parseDDGResults）便于无网络单测。

package collect

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"zichan/internal/model"
)

// SrcDDG DuckDuckGo 搜索源标识（v6.17.0）。
const SrcDDG = "ddg"

var (
	ddgDirectRe = regexp.MustCompile(`href="(https?://[^"]+)"`)
	ddgUddgRe   = regexp.MustCompile(`uddg=([^&"]+)`)
)

// DDGCollector DuckDuckGo 搜索引擎子域源。
type DDGCollector struct{}

// Name 实现 Collector。
func (c *DDGCollector) Name() string { return SrcDDG }

// Collect 检索 site:<root>，返回同根域子域候选（仅域名行；IP 由下游解析阶段补齐）。
// 设置 ddg_enabled=1 开启（source.go 注册处按开关构造）。
func (c *DDGCollector) Collect(ctx context.Context, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	if tgt.IsIP || tgt.Root == "" {
		return nil, nil
	}
	body, err := ddgFetch(ctx, tgt.Root)
	if err != nil {
		return nil, fmt.Errorf("DDG 检索失败: %w", err)
	}
	subs := parseDDGResults(body, tgt.Root)
	if len(subs) == 0 {
		return nil, nil
	}
	opt.Logf("[ddg] %s 检索到 %d 个子域候选", tgt.Root, len(subs))
	out := make([]*model.Asset, 0, len(subs))
	for _, h := range subs {
		out = append(out, &model.Asset{
			ProjectID: proj.ID,
			Root:      tgt.Root,
			Host:      h,
			Source:    SrcDDG,
		})
	}
	return out, nil
}

// ddgFetch POST html.duckduckgo.com/html/?q=site:<root>，body 上限 2MB。
func ddgFetch(ctx context.Context, root string) (string, error) {
	form := url.Values{}
	form.Set("q", "site:"+root)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://html.duckduckgo.com/html/", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36")
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// parseDDGResults 从结果 HTML 提取同根域子域（去重、去根域自身、上限 200）。
// 支持两种链接形态：直接 href 与 DDG 重定向参数 uddg=<urlencoded>。
func parseDDGResults(htmlBody, root string) []string {
	lroot := strings.ToLower(root)
	seen := map[string]bool{}
	var out []string
	add := func(u string) {
		u = strings.TrimSpace(u)
		if u == "" {
			return
		}
		h := hostOfURL(u)
		if h == "" {
			return
		}
		h = strings.ToLower(strings.TrimSuffix(h, "."))
		if h == lroot || !strings.HasSuffix(h, "."+lroot) {
			return
		}
		if seen[h] {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	for _, m := range ddgUddgRe.FindAllStringSubmatch(htmlBody, -1) {
		if dec, e := url.QueryUnescape(m[1]); e == nil {
			add(dec)
		}
	}
	for _, m := range ddgDirectRe.FindAllStringSubmatch(htmlBody, -1) {
		add(m[1])
	}
	if len(out) > 200 {
		out = out[:200]
	}
	return out
}

// hostOfURL 从 URL 文本取主机名（无 scheme 时按 host/path 粗解析）。
func hostOfURL(u string) string {
	if !strings.Contains(u, "://") {
		u = "http://" + u
	}
	parsed, err := url.Parse(u)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}
