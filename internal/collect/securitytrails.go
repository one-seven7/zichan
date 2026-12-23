package collect

// securitytrails.go — SecurityTrails 被动 DNS 历史源（v6.9.0）：查询根域名的
// 历史子域前缀，拼回完整子域候选。需在设置页配置 securitytrails_key。

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"zichan/internal/model"
)

const securitytrailsAPI = "https://api.securitytrails.com/v1"

// SecurityTrailsCollector SecurityTrails 被动 DNS 源。
type SecurityTrailsCollector struct {
	Key string
}

// Name 实现 Collector。
func (s *SecurityTrailsCollector) Name() string { return SrcSecurityTrails }

// Collect 查询根域名的历史子域前缀，产出同根域候选资产。
func (s *SecurityTrailsCollector) Collect(ctx context.Context, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	if s.Key == "" {
		opt.Logf("[securitytrails] 未配置 key，跳过（可在设置页配置 securitytrails_key）")
		return nil, nil
	}
	if tgt.IsIP {
		return nil, nil
	}
	u := securitytrailsAPI + "/domain/" + urlEscapeCollect(tgt.Root) + "/subdomains"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("APIKEY", s.Key)
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncStr(string(body), 120))
	}
	var sr struct {
		Subdomains []string `json:"subdomains"`
	}
	if json.Unmarshal(body, &sr) != nil {
		return nil, fmt.Errorf("解析响应失败")
	}
	var out []*model.Asset
	for _, p := range sr.Subdomains {
		h := SanitizeHost(p + "." + tgt.Root)
		if h == "" || !rootSuffix(h, tgt.Root) {
			continue
		}
		a := domainAsset(proj.ID, tgt.Root, h, SrcSecurityTrails)
		out = append(out, a)
	}
	opt.Logf("[securitytrails] %s 检索到 %d 条历史子域", tgt.Root, len(out))
	return out, nil
}

// urlEscapeCollect 包内简写（避免与 url 包名冲突）。
func urlEscapeCollect(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, " ", "%20"), "/", "%2f")
}

// HistoryIPs 查询根域名的历史解析 IP（v6.10.0：/v1/history/dns/{root}/a 首页，
// 去重 cap 50——发现换过站的资产/隐藏服务）。失败返回空（尽力而为）。
func (s *SecurityTrailsCollector) HistoryIPs(ctx context.Context, root string) []string {
	if s.Key == "" || root == "" {
		return nil
	}
	u := securitytrailsAPI + "/history/dns/" + urlEscapeCollect(root) + "/a"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("APIKEY", s.Key)
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var hr struct {
		Records []struct {
			// v6.16.0 fix: history A-record values are objects {"ip": "..."} - the old
			// []string unmarshal errored on every response and HistoryIPs silently
			// returned nil since launch.
			Values []struct {
				IP string `json:"ip"`
			} `json:"values"`
		} `json:"records"`
	}
	if json.Unmarshal(body, &hr) != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, r := range hr.Records {
		for _, v := range r.Values {
			ip := v.IP
			if ip != "" && !seen[ip] {
				seen[ip] = true
				out = append(out, ip)
				if len(out) >= 50 {
					return out
				}
			}
		}
	}
	return out
}
