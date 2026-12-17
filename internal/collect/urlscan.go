package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"zichan/internal/model"
)

// urlscan.io API 端点。
const (
	urlscanSearchAPI = "https://urlscan.io/api/v1/search/"
	urlscanSubmitAPI = "https://urlscan.io/api/v1/scan/"
)

// URLScanCollector urlscan.io 检索采集器。
// 检索公开数据无需 key；配置 urlscan_key 后对检索不到的目标提交一次
// 限隐私（unlisted）扫描，结果待 urlscan 处理后由后续轮次检索到。
type URLScanCollector struct {
	Key string // API Key（可选）
}

// Name 实现 Collector。
func (c *URLScanCollector) Name() string { return SrcURLScan }

// urlscanResp /api/v1/search 响应。
type urlscanResp struct {
	Results []struct {
		Task struct {
			Domain   string `json:"domain"`
			Time     string `json:"time"`
			Visibility string `json:"visibility"`
		} `json:"task"`
		Page struct {
			Domain   string `json:"domain"`
			IP       string `json:"ip"`
			URL      string `json:"url"`
			ASN      string `json:"asn"`
			ASNName  string `json:"asnname"`
		} `json:"page"`
	} `json:"results"`
	Total int `json:"total"`
}

// Collect 实现 Collector。
// 查询语法：domain:<root>（域名）或 ip:<root>（IP），取前 500 条。
func (c *URLScanCollector) Collect(ctx context.Context, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	root := tgt.Root
	if root == "" {
		return nil, nil
	}
	cctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	q := "domain:" + root
	if tgt.IsIP {
		q = "ip:" + root
	}
	u := urlscanSearchAPI + "?q=" + url.QueryEscape(q) + "&size=500"
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	if c.Key != "" {
		req.Header.Set("API-Key", c.Key)
	}
	client := &http.Client{Timeout: 45 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		opt.Logf("[urlscan] %s 查询失败: %v", root, err)
		return nil, err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		opt.Logf("[urlscan] HTTP %d，跳过本源: %s", resp.StatusCode, truncStr(string(body), 120))
		return nil, nil
	}
	var sr urlscanResp
	if err := json.Unmarshal(body, &sr); err != nil {
		return nil, fmt.Errorf("解析 urlscan 响应失败: %w", err)
	}
	rootSeen := false
	seen := map[string]bool{}
	var assets []*model.Asset
	for _, r := range sr.Results {
		dom := SanitizeHost(r.Page.Domain)
		ip := r.Page.IP
		if dom == "" && ip == "" {
			continue
		}
		if dom != "" {
			if !rootSuffix(dom, root) {
				continue
			}
			if dom == root {
				rootSeen = true
			}
			if seen["d|"+dom] {
				continue
			}
			seen["d|"+dom] = true
			a := domainAsset(proj.ID, root, dom, SrcURLScan)
			if ip != "" {
				a.IP = ip
			}
			assets = append(assets, a)
			continue
		}
		// 纯 IP 记录（无域名）：IP 目标时产出，域名目标跳过。
		if tgt.IsIP && !seen["i|"+ip] {
			seen["i|"+ip] = true
			a := newBaseAsset(proj.ID, root)
			a.Host = ip
			a.IP = ip
			a.Source = SrcURLScan
			assets = append(assets, a)
		}
	}
	// 域名目标检索无结果且有 key：提交一次限隐私扫描，后续轮次可检索到。
	if !rootSeen && !tgt.IsIP && c.Key != "" {
		opt.Logf("[urlscan] 检索无结果，提交一次 urlscan 扫描（结果后续轮次可检索到）")
		_ = c.submit(cctx, client, root)
	}
	opt.Logf("[urlscan] %s 检索到 %d 条", root, len(assets))
	return assets, nil
}

// submit 提交一次 unlisted 扫描（失败静默，不影响采集结果）。
func (c *URLScanCollector) submit(ctx context.Context, client *http.Client, domain string) error {
	body, _ := json.Marshal(map[string]any{
		"url":        "https://" + domain,
		"visibility": "unlisted",
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, urlscanSubmitAPI, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("API-Key", c.Key)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusBadRequest { // 400: 已在 5 分钟内扫描过
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var out struct {
		UUID string `json:"uuid"`
	}
	return json.NewDecoder(resp.Body).Decode(&out)
}