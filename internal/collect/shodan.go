package collect

import (
	"context"
	"encoding/json"
	"io"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"zichan/internal/model"
)

// Shodan API 端点。
const shodanAPI = "https://api.shodan.io/shodan/host/search"

// ShodanCollector Shodan 网络空间测绘采集器。
// 需要在设置页配置 shodan_key（免费账户无 host/search 权限，需至少会员套餐）。
type ShodanCollector struct {
	Key string // API Key
}

// Name 实现 Collector。
func (c *ShodanCollector) Name() string { return SrcShodan }

// shodanResp Shodan host/search 响应结构。
type shodanResp struct {
	Total    int `json:"total"`
	Matches  []struct {
		IP        string `json:"ip_str"`
		Port      int    `json:"port"`
		Transport string `json:"transport"`
		Hostnames []string `json:"hostnames"`
		Domains   []string `json:"domains"`
		Product   string `json:"product"`
		Title     string `json:"title"`
		// v6.16.0: web title/server also live under http{} - fallback mapping.
		HTTP      struct {
			Title  string `json:"title"`
			Server string `json:"server"`
		} `json:"http"`
	} `json:"matches"`
	Error string `json:"error"`
}

// Collect 实现 Collector。
// 域名目标用 hostname:<root>，IP 目标用 ip:<root>，取前 500 条。
func (c *ShodanCollector) Collect(ctx context.Context, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	if c.Key == "" {
		opt.Logf("[shodan] 未配置 shodan_key，跳过（可在设置页配置）")
		return nil, nil
	}
	query := fmt.Sprintf(`hostname:%s`, tgt.Root)
	if tgt.IsIP {
		query = fmt.Sprintf(`ip:%s`, tgt.Root)
	}
	assets, err := c.search(ctx, query)
	if err != nil {
		opt.Logf("[shodan] %s 查询失败: %v", tgt.Root, err)
		return nil, err
	}
	for _, a := range assets {
		a.ProjectID = proj.ID
		a.Root = tgt.Root
		a.Source = SrcShodan
		a.Host = SanitizeHost(a.Host)
	}
	opt.Logf("[shodan] %s 检索到 %d 条", tgt.Root, len(assets))
	return assets, nil
}

// search 调用 Shodan host/search API（GET + key 参数）。
func (c *ShodanCollector) search(ctx context.Context, query string) ([]*model.Asset, error) {
	u := shodanAPI + "?key=" + url.QueryEscape(c.Key) +
		"&query=" + url.QueryEscape(query)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	// v6.16.0 fix: check status before decoding - proxy/CDN/WAF HTML error
	// pages decoded as JSON produced misleading parse errors.
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s API HTTP %d", "Shodan", resp.StatusCode)
	}
	var sr shodanResp
	if err := json.NewDecoder(resp.Body).Decode(&sr); err != nil {
		return nil, fmt.Errorf("解析 Shodan 响应失败: %w", err)
	}
	if sr.Error != "" {
		return nil, fmt.Errorf("Shodan 错误: %s", sr.Error)
	}
	var assets []*model.Asset
	for _, m := range sr.Matches {
		a := &model.Asset{IP: m.IP, Port: m.Port, Server: m.Product, Title: m.Title}
		if a.Title == "" {
			a.Title = m.HTTP.Title
		}
		if a.Server == "" {
			a.Server = m.HTTP.Server
		}
		if len(m.Hostnames) > 0 {
			a.Host = m.Hostnames[0]
		}
		// transport 为 tcp/udp；web 类服务转 scheme，其余按端口推断服务名。
		switch m.Transport {
		case "tcp", "udp", "":
		default:
			a.Service = m.Transport
		}
		if a.Service == "" {
			a.Service = ServiceName(a.Port)
		}
		if a.Service == "http" || a.Service == "https" {
			a.Scheme = a.Service
		}
		// 其余 hostnames 作为同 IP 的补充域名资产（无端口语义），一轮最多 20 个。
		for i, hn := range m.Hostnames {
			if i == 0 {
				continue // 第一个已作为 a.Host
			}
			if i >= 20 {
				break
			}
			assets = append(assets, domainAsset("", "", hn, SrcShodan))
		}
		assets = append(assets, a)
	}
	return assets, nil
}
// IPQuery Shodan IP 反查（v6.12.0）：/api/shodan/host/{ip} 直接查询主机全部
// 开放端口与服务（需付费 key）。产物由调用方补 ProjectID/Root/Source。
func (s *ShodanCollector) IPQuery(ctx context.Context, ip string, size int) ([]*model.Asset, error) {
	if s.Key == "" {
		return nil, fmt.Errorf("未配置 shodan_key")
	}
	if ip == "" {
		return nil, nil
	}
	// v6.16.0 修复：URL 此前多一段 /api（/api/shodan/host/），与官方文档端点
	// /shodan/host/{ip} 不符——每次反查必 404，功能自上线即失效。
	u := "https://api.shodan.io/shodan/host/" + ip + "?key=" + s.Key
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncStr(string(body), 120))
	}
	var hr struct {
		Hostnames []string `json:"hostnames"`
		Ports     []int    `json:"ports"`
		Data      []struct {
			Port      int    `json:"port"`
			Transport string `json:"transport"`
			Product   string `json:"product"`
			Title     string `json:"title"`
			Hostnames []string `json:"hostnames"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &hr) != nil {
		return nil, fmt.Errorf("解析响应失败")
	}
	var out []*model.Asset
	for _, d := range hr.Data {
		host := ""
		if len(d.Hostnames) > 0 {
			host = SanitizeHost(d.Hostnames[0])
		}
		out = append(out, &model.Asset{Host: host, IP: ip, Port: d.Port,
			Service: ServiceName(d.Port), Title: d.Title, Source: SrcShodan})
	}
	return out, nil
}
