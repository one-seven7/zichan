package collect

// githubsearch.go — GitHub 代码搜索源（v6.9.0）：按根域名搜索公开代码中的
// 子域/内网地址泄露（text-match 片段提取同根域）。需在设置页配置 github_token。

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"zichan/internal/model"
)

const githubSearchAPI = "https://api.github.com/search/code"

// githubLimitOnce 限流提示只打一次（v6.10.0）。
var githubLimitOnce sync.Once

// GitHubCollector GitHub 代码搜索源。
type GitHubCollector struct {
	Token string
}

// Name 实现 Collector。
func (g *GitHubCollector) Name() string { return SrcGitHub }

// Collect 搜索包含根域名的公开代码，从 text-match 片段提取同根域候选。
func (g *GitHubCollector) Collect(ctx context.Context, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	if g.Token == "" {
		opt.Logf("[github] 未配置 token，跳过（可在设置页配置 github_token）")
		return nil, nil
	}
	if tgt.IsIP {
		return nil, nil
	}
	q := url.QueryEscape(`"` + tgt.Root + `"`)
	u := githubSearchAPI + "?q=" + q + "&per_page=30"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+g.Token)
	req.Header.Set("Accept", "application/vnd.github.text-match+json")
	req.Header.Set("User-Agent", "zichan/1.0")
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode == 403 || resp.StatusCode == 429 {
		// v6.10.0：代码搜索限流 30 次/分钟——降级跳过本目标（全局只提示一次），不刷错误日志。
		githubLimitOnce.Do(func() {
			opt.Logf("[github] 触发限流（HTTP %d），后续目标将静默跳过；建议每轮扫描目标数不超过配额或降低扫描频率", resp.StatusCode)
		})
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncStr(string(body), 120))
	}
	var gr struct {
		Items []struct {
			Path        string `json:"path"`
			HTMLURL     string `json:"html_url"`
			TextMatches []struct {
				Fragment string `json:"fragment"`
			} `json:"text_matches"`
		} `json:"items"`
	}
	if json.Unmarshal(body, &gr) != nil {
		return nil, fmt.Errorf("解析响应失败")
	}
	seen := map[string]bool{}
	var out []*model.Asset
	for _, it := range gr.Items {
		for _, tm := range it.TextMatches {
			for _, h := range ExtractHostsFromHTML([]byte(tm.Fragment), tgt.Root) {
				if seen[h] {
					continue
				}
				seen[h] = true
				out = append(out, domainAsset(proj.ID, tgt.Root, h, SrcGitHub))
			}
		}
	}
	opt.Logf("[github] %s 代码搜索到 %d 条子域候选", tgt.Root, len(out))
	return out, nil
}
