package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"zichan/internal/model"
)

// Certspotter API 端点（证书透明度日志，本工具免费版无需 key）。
const certspotterAPI = "https://api.certspotter.com/v1/issuances"

// CertspotterCollector Certspotter 证书透明度子域收集采集器。
// 可选配置 certspotter_token 提升配额；未配置时匿名调用（100 条 / 小时）。
type CertspotterCollector struct {
	Token string // API Token（可选）
}

// Name 实现 Collector。
func (c *CertspotterCollector) Name() string { return SrcCertspotter }

// certspotterResp 证书签发记录（重叠通配符已由参数展开）。
type certspotterResp []struct {
	DNSNames []string `json:"dns_names"`
}

// Collect 实现 Collector。仅处理域名目标。
func (c *CertspotterCollector) Collect(ctx context.Context, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	if tgt.IsIP || tgt.Root == "" {
		return nil, nil
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	u := certspotterAPI + "?domain=" + url.QueryEscape(tgt.Root) +
		"&include_subdomains=true&expand=dns_names"
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "zichan/1.0 (domain asset collector)")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		opt.Logf("[certspotter] %s 查询失败: %v", tgt.Root, err)
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusPaymentRequired {
		opt.Logf("[certspotter] 配额受限（HTTP %d），跳过本源（可配置 certspotter_token 提升配额）", resp.StatusCode)
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		opt.Logf("[certspotter] HTTP %d，跳过本源", resp.StatusCode)
		return nil, nil
	}
	var cr certspotterResp
	if err := json.NewDecoder(resp.Body).Decode(&cr); err != nil {
		return nil, fmt.Errorf("解析 Certspotter 响应失败: %w", err)
	}
	root := tgt.Root
	seen := map[string]bool{}
	var assets []*model.Asset
	for _, iss := range cr {
		for _, name := range iss.DNSNames {
			name = SanitizeHost(name)
			if name == "" || !rootSuffix(name, root) || seen[name] {
				continue
			}
			seen[name] = true
			assets = append(assets, domainAsset(proj.ID, root, name, SrcCertspotter))
		}
	}
	opt.Logf("[certspotter] %s 收集到 %d 个子域", root, len(assets))
	return assets, nil
}

// rootSuffix 判断 name 是否等于 root 或为其子域名。
func rootSuffix(name, root string) bool {
	return name == root || len(name) > len(root) && name[len(name)-len(root)-1] == '.' && name[len(name)-len(root):] == root
}