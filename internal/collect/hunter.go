package collect

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"zichan/internal/model"
)

// Hunter API 端点。
const hunterAPI = "https://hunter.qianxin.com/openApi/search"

// HunterCollector 鹰图平台（奇安信）网络空间测绘采集器。
// 需要在设置页配置 hunter_key。
type HunterCollector struct {
	Key string // Hunter APIKey
}

// Name 实现 Collector。
func (h *HunterCollector) Name() string { return SrcHunter }

// hunterResp Hunter API 响应结构。
type hunterResp struct {
	Code int `json:"code"`
	Data struct {
		Total    int             `json:"total"`
		Arr      []hunterRecord  `json:"arr"`
		TimeTaps json.RawMessage `json:"time_taps"` // 免费配额信息，忽略
	} `json:"data"`
	Message string `json:"message"`
}

// hunterRecord 单条 Hunter 记录。
type hunterRecord struct {
	IP        string `json:"ip"`
	Domain    string `json:"domain"` // 域名（v6.16.0 fix: openApi arr[] carries "domain"; "realm" does not exist)
	Port      int    `json:"port"`
	URL       string `json:"url"`
	Protocol  string `json:"protocol"`
	HTTPTitle string `json:"web_title"` // 网站标题
	Component []any  `json:"component"` // 组件 [{"name":..,"version":..}]
	Status    int    `json:"status_code"`
	Number    string `json:"number"`
}

// Collect 实现 Collector。
// 查询语法：domain.suffix="root"（域名）或 ip="root"（IP），page_size 上限 100/页，取前 200。
func (h *HunterCollector) Collect(ctx context.Context, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	if h.Key == "" {
		opt.Logf("[hunter] 未配置 hunter_key，跳过（可在设置页配置）")
		return nil, nil
	}
	var query string
	if tgt.IsIP {
		query = fmt.Sprintf(`ip="%s"`, tgt.Root)
	} else {
		query = fmt.Sprintf(`domain.suffix="%s"`, tgt.Root)
	}
	assets, err := h.search(ctx, query, 2, 100)
	if err != nil {
		opt.Logf("[hunter] %s 查询失败: %v", tgt.Root, err)
		return nil, err
	}
	for _, a := range assets {
		a.ProjectID = proj.ID
		a.Root = tgt.Root
		a.Source = SrcHunter
		a.Host = SanitizeHost(a.Host)
		if a.Service == "" {
			a.Service = ServiceName(a.Port)
		}
		if a.Scheme == "" && (a.Service == "http" || a.Service == "https") {
			a.Scheme = a.Service
		}
	}
	opt.Logf("[hunter] %s 检索到 %d 条", tgt.Root, len(assets))
	return assets, nil
}

// search 分页调用 Hunter API。
func (h *HunterCollector) search(ctx context.Context, query string, pages, pageSize int) ([]*model.Asset, error) {
	client := &http.Client{Timeout: 30 * time.Second}
	var assets []*model.Asset
	for page := 1; page <= pages; page++ {
		if ctx.Err() != nil {
			break
		}
		u := fmt.Sprintf("%s?api-key=%s&search=%s&page=%d&page_size=%d&is_web=3",
			hunterAPI, url.QueryEscape(h.Key), url.QueryEscape(base64Str(query)), page, pageSize)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return assets, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return assets, err
		}
		// v6.16.0 fix: check status before decoding - proxy/CDN/WAF HTML error
	// pages decoded as JSON produced misleading parse errors.
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s API HTTP %d", "Hunter", resp.StatusCode)
	}
	var hr hunterResp
		decodeErr := json.NewDecoder(resp.Body).Decode(&hr)
		resp.Body.Close()
		if decodeErr != nil {
			return assets, fmt.Errorf("解析 Hunter 响应失败: %w", decodeErr)
		}
		if hr.Code != 200 {
			return assets, fmt.Errorf("Hunter 错误: %s", hr.Message)
		}
		for _, r := range hr.Data.Arr {
			host := r.Domain
			if host == "" {
				host = r.IP
			}
			a := &model.Asset{
				Host:       host,
				IP:         r.IP,
				Port:       r.Port,
				Title:      r.HTTPTitle,
				StatusCode: r.Status,
			}
			// 从 URL 提取 scheme
			if i := strings.Index(r.URL, "://"); i > 0 {
				a.Scheme = strings.ToLower(r.URL[:i])
			}
			a.Service = a.Scheme
			assets = append(assets, a)
		}
		if len(hr.Data.Arr) < pageSize {
			break // 最后一页
		}
	}
	return assets, nil
}

// base64Str 标准 base64 编码简写。
func base64Str(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

// IPQuery Hunter IP 反查（v6.12.0）：检索指定 IP 上的全部站点（含不相关域名），
// 与 FOFA ip= 反查同用途。产物由调用方补 ProjectID/Root/Source。
func (h *HunterCollector) IPQuery(ctx context.Context, ip string, size int) ([]*model.Asset, error) {
	if h.Key == "" {
		return nil, fmt.Errorf("未配置 hunter_key")
	}
	if ip == "" {
		return nil, nil
	}
	pages := (size + 99) / 100
	if pages < 1 {
		pages = 1
	}
	return h.search(ctx, fmt.Sprintf(`ip="%s"`, ip), pages, 100)
}
