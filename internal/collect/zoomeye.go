package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"zichan/internal/model"
)

// ZoomEye API 端点（国际站 v2）。
const zoomeyeAPI = "https://api.zoomeye.hk/v2/search/host"

// ZoomEyeCollector 知道创宇 ZoomEye 网络空间测绘采集器。
// 需要在设置页配置 zoomeye_key。
type ZoomEyeCollector struct {
	Key string // ZoomEye APIKey
}

// Name 实现 Collector。
func (z *ZoomEyeCollector) Name() string { return SrcZoomEye }

// zoomeyeResp ZoomEye v2 响应结构。
type zoomeyeResp struct {
	Status    int    `json:"status"`
	Message   string `json:"message"`
	Available int    `json:"available"`
	Results   []struct {
		IP          string   `json:"ip"`
		Site        string   `json:"site"` // "host:port"
		DomainNames []string `json:"domainnames"`
		PortInfo    struct {
			Port    int    `json:"port"`
			Service string `json:"service"`
			App     string `json:"app"`
		} `json:"portinfo"`
	} `json:"results"`
}

// Collect 实现 Collector。
// 查询语法：hostname:"root"（域名）或 ip:"root"（IP），按可用配额取前 200 条。
func (z *ZoomEyeCollector) Collect(ctx context.Context, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	if z.Key == "" {
		opt.Logf("[zoomeye] 未配置 zoomeye_key，跳过（可在设置页配置）")
		return nil, nil
	}
	query := fmt.Sprintf(`hostname:"%s"`, tgt.Root)
	if tgt.IsIP {
		query = fmt.Sprintf(`ip:"%s"`, tgt.Root)
	}
	assets, err := z.search(ctx, query, 200)
	if err != nil {
		opt.Logf("[zoomeye] %s 查询失败: %v", tgt.Root, err)
		return nil, err
	}
	for _, a := range assets {
		a.ProjectID = proj.ID
		a.Root = tgt.Root
		a.Source = SrcZoomEye
		a.Host = SanitizeHost(a.Host)
		if a.Service == "" {
			a.Service = ServiceName(a.Port)
		}
		if a.Scheme == "" && (a.Service == "http" || a.Service == "https") {
			a.Scheme = a.Service
		}
	}
	opt.Logf("[zoomeye] %s 检索到 %d 条", tgt.Root, len(assets))
	return assets, nil
}

// search 调用 ZoomEye v2 host 检索 API。
func (z *ZoomEyeCollector) search(ctx context.Context, query string, size int) ([]*model.Asset, error) {
	client := &http.Client{Timeout: 30 * time.Second}
	var assets []*model.Asset
	for page := 1; page <= 2 && len(assets) < size; page++ { // 每页 100，最多 2 页
		if ctx.Err() != nil {
			break
		}
		u := fmt.Sprintf("%s?query=%s&page=%d", zoomeyeAPI, url.QueryEscape(query), page)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return assets, err
		}
		req.Header.Set("API-KEY", z.Key)
		resp, err := client.Do(req)
		if err != nil {
			return assets, err
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
		resp.Body.Close()
		if err != nil {
			return assets, err
		}
		var zr zoomeyeResp
		if err := json.Unmarshal(raw, &zr); err != nil {
			return assets, fmt.Errorf("解析 ZoomEye 响应失败: %w", err)
		}
		if zr.Status != 200 {
			return assets, fmt.Errorf("ZoomEye 错误: %s", orStr(zr.Message, "状态码 "+itoa2(zr.Status)))
		}
		for _, r := range zr.Results {
			host := ""
			if len(r.DomainNames) > 0 {
				host = r.DomainNames[0]
			}
			if host == "" {
				host, _, _ = splitHostPort(r.Site)
			}
			if host == "" {
				host = r.IP
			}
			port := r.PortInfo.Port
			if port == 0 {
				_, port, _ = splitHostPort(r.Site)
			}
			svc := strings.ToLower(r.PortInfo.Service)
			assets = append(assets, &model.Asset{
				Host:    host,
				IP:      r.IP,
				Port:    port,
				Service: svc,
			})
		}
		if len(zr.Results) < 100 {
			break
		}
	}
	return assets, nil
}

// orStr 空串默认值。
func orStr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// itoa2 int 转字符串（避免与 strconv 混用）。
func itoa2(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	buf := [20]byte{}
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
