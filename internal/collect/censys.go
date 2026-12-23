package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"zichan/internal/model"
)

// Censys API v2 端点。
const censysAPI = "https://search.censys.io/api/v2/hosts/search"

// CensysCollector Censys 主机检索采集器。
// Basic 认证（API ID:SECRET），免费账户每月有限额，查询失败不影响整体扫描。
type CensysCollector struct {
	ID     string // API ID
	Secret string // API Secret
}

// Name 实现 Collector。
func (c *CensysCollector) Name() string { return SrcCensys }

// censysResp Censys v2 检索响应结构。
type censysResp struct {
	Code   int    `json:"code"`
	Status string `json:"status"`
	Error  string `json:"error"`
	Result struct {
		Total int `json:"total"`
		Hits  []struct {
			IP   string `json:"ip"`
			Name string `json:"name"`
			DNS  struct {
				Names []string `json:"names"`
			} `json:"dns"`
			Services []struct {
				TransportProtocol   string `json:"transport_protocol"`
				ServiceName         string `json:"service_name"`
				ExtendedServiceName string `json:"extended_service_name"`
				Port                int    `json:"port"`
				HTTP                struct {
					Response struct {
						Headers map[string][]string `json:"headers"`
						HTML    struct {
							Title string `json:"title"`
						} `json:"html"`
						// v6.16.0: real flat field per Censys v2 (nested html.title stays as fallback).
						HTMLTitle string `json:"html_title"`
						StatusCode int `json:"status_code"`
					} `json:"response"`
				} `json:"http"`
			} `json:"services"`
		} `json:"hits"`
	} `json:"result"`
}

// Collect 实现 Collector。
// 域名目标用 dns.names 过滤，IP 目标用 ip 过滤，取前 250 条。
func (c *CensysCollector) Collect(ctx context.Context, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	if c.ID == "" || c.Secret == "" {
		opt.Logf("[censys] 未配置 censys_id / censys_secret，跳过（可在设置页配置）")
		return nil, nil
	}
	query := fmt.Sprintf(`dns.names: "%s"`, tgt.Root)
	if tgt.IsIP {
		query = fmt.Sprintf(`ip: "%s"`, tgt.Root)
	}
	// per_page 上限 100（v6.6.1：原 250 疑似超 Censys v2 /hosts/search 上限导致整源
	// 恒 400 失败；按 API 文档上限取 100，宁少勿败）。
	assets, err := c.search(ctx, query, 100)
	if err != nil {
		opt.Logf("[censys] %s 查询失败: %v", tgt.Root, err)
		return nil, err
	}
	for _, a := range assets {
		a.ProjectID = proj.ID
		a.Root = tgt.Root
		a.Source = SrcCensys
		a.Host = SanitizeHost(a.Host)
	}
	opt.Logf("[censys] %s 检索到 %d 条", tgt.Root, len(assets))
	return assets, nil
}

// search 调用 Censys hosts 检索 API（v2，Basic 认证）。
func (c *CensysCollector) search(ctx context.Context, query string, limit int) ([]*model.Asset, error) {
	body, _ := json.Marshal(map[string]any{"q": query, "per_page": limit})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, censysAPI, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth(c.ID, c.Secret)
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	// v6.16.0 fix: check status before decoding - proxy/CDN/WAF HTML error
	// pages decoded as JSON produced misleading parse errors.
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s API HTTP %d", "Censys", resp.StatusCode)
	}
	var cr censysResp
	if err := json.NewDecoder(resp.Body).Decode(&cr); err != nil {
		return nil, fmt.Errorf("解析 Censys 响应失败: %w", err)
	}
	// v6.16.0 fix: Censys v2 success envelope is {"code":200,"status":"OK"} (uppercase).
	// The old lowercase "ok" comparison failed on EVERY successful response, making
	// the whole source return zero assets. Check the numeric code instead.
	if cr.Code != 200 {
		if cr.Error == "" {
			cr.Error = cr.Status
		}
		return nil, fmt.Errorf("Censys 错误: %s", cr.Error)
	}
	var assets []*model.Asset
	for _, hit := range cr.Result.Hits {
		for _, svc := range hit.Services {
			a := &model.Asset{IP: hit.IP, Port: svc.Port}
			if len(hit.DNS.Names) > 0 {
				a.Host = hit.DNS.Names[0]
			} else if hit.Name != "" {
				a.Host = hit.Name
			}
			a.Service = svc.ServiceName
			if a.Service == "" {
				a.Service = svc.ExtendedServiceName
			}
			if a.Service == "HTTP" || a.Service == "HTTPS" {
				a.Service = strings.ToLower(a.Service)
				a.Scheme = a.Service
			} else if a.Service == "" {
				a.Service = ServiceName(a.Port)
			}
			a.Title = svc.HTTP.Response.HTMLTitle
			if a.Title == "" {
				a.Title = svc.HTTP.Response.HTML.Title
			}
			a.StatusCode = svc.HTTP.Response.StatusCode
			if srv := svc.HTTP.Response.Headers["Server"]; len(srv) > 0 {
				a.Server = srv[0]
			}
			assets = append(assets, a)
		}
	}
	return assets, nil
}