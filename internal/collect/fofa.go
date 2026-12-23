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

// FOFA API 端点。
const fofaAPI = "https://fofa.info/api/v1/search/all"

// FOFACollector FOFA 网络空间测绘采集器。
// 只需要在设置页配置 fofa_key（新版 API 仅用 key 认证，无需 email）。
type FOFACollector struct {
	Email string // 兼容字段：非空时按旧版 email+key 认证
	Key   string // FOFA APIKey
}

// Name 实现 Collector。
func (f *FOFACollector) Name() string { return SrcFOFA }

// fofaResp FOFA API 响应结构。
type fofaResp struct {
	Error   bool    `json:"error"`
	ErrMsg  string  `json:"errmsg"`
	Size    int     `json:"size"`
	Results [][]any `json:"results"` // fields 顺序与查询参数 fields 一致
}

// Collect 实现 Collector。
// 查询语法：domain="root"（域名目标）或 ip="root"（IP 目标），取前 500 条。
func (f *FOFACollector) Collect(ctx context.Context, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	if f.Key == "" {
		opt.Logf("[fofa] 未配置 FOFA key，跳过（可在设置页配置）")
		return nil, nil
	}
	var query string
	if tgt.IsIP {
		query = fmt.Sprintf(`ip="%s"`, tgt.Root)
	} else {
		query = fmt.Sprintf(`domain="%s"`, tgt.Root)
	}
	fields := "host,ip,port,protocol,title,server"
	assets, err := f.search(ctx, query, fields, 500)
	if err != nil {
		opt.Logf("[fofa] %s 查询失败: %v", tgt.Root, err)
		return nil, err
	}
	for _, a := range assets {
		a.ProjectID = proj.ID
		a.Root = tgt.Root
		a.Source = SrcFOFA
		// host 可能是 "domain:port"，拆分 host 与端口
		if h, port, ok := splitHostPort(a.Host); ok && a.Port == 0 {
			a.Host = h
			a.Port = port
		}
		// protocol 转 scheme/service
		if a.Service == "" {
			a.Service = ServiceName(a.Port)
		}
		if a.Scheme == "" && (a.Service == "http" || a.Service == "https") {
			a.Scheme = a.Service
		}
	}
	opt.Logf("[fofa] %s 检索到 %d 条", tgt.Root, len(assets))
	return assets, nil
}

// IconQuery FOFA icon_hash 反查：按 favicon hash 检索全网同图标资产（发现主站
// 资产之外的旁站/关联站）。fields 与 Collect 一致，产物由调用方补 ProjectID/Root/Source。
func (f *FOFACollector) IconQuery(ctx context.Context, hash string, size int) ([]*model.Asset, error) {
	if f.Key == "" {
		return nil, fmt.Errorf("未配置 FOFA key")
	}
	if hash == "" {
		return nil, nil
	}
	query := fmt.Sprintf(`icon_hash="%s"`, hash)
	return f.search(ctx, query, "host,ip,port,protocol,title,server", size)
}

// IPReverse FOFA ip= 旁站反查：检索该 IP 上的全部站点（含不相关域名）。
// 产物由调用方补 ProjectID/Root/Source。
func (f *FOFACollector) IPReverse(ctx context.Context, ip string, size int) ([]*model.Asset, error) {
	if f.Key == "" {
		return nil, fmt.Errorf("未配置 FOFA key")
	}
	if ip == "" {
		return nil, nil
	}
	query := fmt.Sprintf(`ip="%s"`, ip)
	return f.search(ctx, query, "host,ip,port,protocol,title,server", size)
}

// search 调用 FOFA API。
// 认证：配置了 Email 时按旧版 base64(email:key)，否则按新版 base64(key)。
// v6.7.1：分页拉全量——原先单页最多 size 条封顶，大目标资产被截断；
// 每页 500 条、最多 4 页（2000 条上限保护 API 配额），返回数不足一页即提前收敛。
func (f *FOFACollector) search(ctx context.Context, query, fields string, size int) ([]*model.Asset, error) {
	const pageSize = 500
	const maxPages = 4
	if size <= 0 || size > pageSize*maxPages {
		size = pageSize * maxPages
	}
	var all []*model.Asset
	for page := 1; page <= maxPages; page++ {
		rows, err := f.searchPage(ctx, query, fields, pageSize, page)
		if err != nil {
			if page == 1 {
				return nil, err
			}
			break // 后续页失败：保留已拉取的结果
		}
		all = append(all, rows...)
		if len(rows) < pageSize || len(all) >= size {
			break
		}
	}
	return all, nil
}

// searchPage 拉取单页结果。
func (f *FOFACollector) searchPage(ctx context.Context, query, fields string, size, page int) ([]*model.Asset, error) {
	qbase64 := base64.StdEncoding.EncodeToString([]byte(query))
	auth := f.Key
	if f.Email != "" {
		auth = f.Email + ":" + f.Key
	}
	ub64 := base64.StdEncoding.EncodeToString([]byte(auth))
	u := fmt.Sprintf("%s?key=%s&qbase64=%s&fields=%s&size=%d&page=%d",
		fofaAPI, url.QueryEscape(ub64), url.QueryEscape(qbase64), fields, size, page)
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
		return nil, fmt.Errorf("%s API HTTP %d", "FOFA", resp.StatusCode)
	}
	var fr fofaResp
	if err := json.NewDecoder(resp.Body).Decode(&fr); err != nil {
		return nil, fmt.Errorf("解析 FOFA 响应失败: %w", err)
	}
	if fr.Error {
		return nil, fmt.Errorf("FOFA 错误: %s", fr.ErrMsg)
	}
	var assets []*model.Asset
	for _, row := range fr.Results {
		a := &model.Asset{}
		get := func(i int) string {
			if i < len(row) {
				switch v := row[i].(type) {
				case string:
					return v
				case float64:
					return fmt.Sprintf("%d", int(v))
				}
			}
			return ""
		}
		a.Host = SanitizeHost(get(0))
		a.IP = get(1)
		a.Port = atoi(get(2))
		proto := strings.ToLower(get(3))
		a.Title = get(4)
		a.Server = get(5)
		switch proto {
		case "http", "https":
			a.Scheme = proto
			a.Service = proto
		case "tcp":
			a.Service = ServiceName(a.Port)
		default:
			a.Service = proto
		}
		assets = append(assets, a)
	}
	return assets, nil
}

// splitHostPort 拆分 "host:port"。v6.16.0 fix: bare IPv6 ("2001:db8::1") has
// multiple colons and no port segment - the old last-colon split mangled the
// host and invented a bogus port; multi-colon values are now treated as a bare
// host (port 0) unless they use the "[v6]:port" bracket form.
func splitHostPort(s string) (string, int, bool) {
	if strings.Count(s, ":") > 1 {
		if i := strings.LastIndex(s, "]:"); i > 0 {
			if port := atoi(s[i+2:]); port > 0 && port <= 65535 {
				return strings.Trim(s[:i+1], "[]"), port, true
			}
		}
		return strings.Trim(s, "[]"), 0, false
	}
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return s, 0, false
	}
	port := atoi(s[i+1:])
	if port <= 0 || port > 65535 {
		return s, 0, false
	}
	return s[:i], port, true
}

// atoi 安全转 int。
func atoi(s string) int {
	n := 0
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			return 0
		}
		n = n*10 + int(ch-'0')
	}
	return n
}
