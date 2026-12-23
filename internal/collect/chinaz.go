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

// 站长之家（chinaz）子域查询 API 端点（apidata 开放平台）。
const chinazAPI = "https://apidata.chinaz.com/CallAPI/Domain"

// ChinazCollector 站长之家子域查询采集器。
// 需要在设置页配置 chinaz_key（apidata.chinaz.com 申请）。
type ChinazCollector struct {
	Key string // API Key
}

// Name 实现 Collector。
func (c *ChinazCollector) Name() string { return SrcChinaz }

// chinazResp apidata 子域查询响应结构。
// Result 元素字段以 Name / ContentIp 为主（不同套餐可能附加更多字段，未用到的自动忽略）。
type chinazResp struct {
	State      int    `json:"StateCode"`
	// v6.16.0 fix: apidata success = StateCode 1; message field is "Reason"
	// (Status/ErrorMessage never existed - errors printed as empty strings).
	Reason     string `json:"Reason"`
	TotalCount int    `json:"TotalCount"`
	Result     []struct {
		Name     string `json:"Name"`
		ContentIp string `json:"ContentIp"`
	} `json:"Result"`
}

// Collect 实现 Collector。仅处理域名目标。
func (c *ChinazCollector) Collect(ctx context.Context, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	if tgt.IsIP || tgt.Root == "" {
		return nil, nil
	}
	if c.Key == "" {
		opt.Logf("[chinaz] 未配置 chinaz_key，跳过（可在设置页配置）")
		return nil, nil
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	u := chinazAPI + "?apikey=" + url.QueryEscape(c.Key) + "&domain=" + url.QueryEscape(tgt.Root)
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		opt.Logf("[chinaz] %s 查询失败: %v", tgt.Root, err)
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, err
	}
	var cr chinazResp
	if err := json.Unmarshal(raw, &cr); err != nil {
		// 站长之家不同套餐的响应字段命名存在差异，解析失败时打印前缀便于核对 key 与套餐。
		opt.Logf("[chinaz] 响应解析失败（请检查 key/套餐）: %s", truncStr(string(raw), 120))
		return nil, fmt.Errorf("解析 chinaz 响应失败: %w", err)
	}
	if cr.State != 1 {
		msg := cr.Reason
		opt.Logf("[chinaz] API 返回错误: %s", msg)
		return nil, nil
	}
	root := tgt.Root
	seen := map[string]bool{}
	var assets []*model.Asset
	for _, r := range cr.Result {
		name := SanitizeHost(r.Name)
		if name == "" || !rootSuffix(name, root) || seen[name] {
			continue
		}
		seen[name] = true
		a := domainAsset(proj.ID, root, name, SrcChinaz)
		a.IP = strings.TrimSpace(r.ContentIp)
		assets = append(assets, a)
	}
	opt.Logf("[chinaz] %s 收集到 %d 个子域", root, len(assets))
	return assets, nil
}