package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"zichan/internal/model"
)

// Quake API 端点。
const quakeAPI = "https://quake.360.net/api/v3/search/quake_service"

// QuakeCollector 360 Quake 网络空间测绘采集器。
// 需要在设置页配置 quake_token。
type QuakeCollector struct {
	Token string // Quake API Token
}

// Name 实现 Collector。
func (q *QuakeCollector) Name() string { return SrcQuake }

// quakeResp Quake API 响应结构。
type quakeResp struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    []struct {
		IP        string `json:"ip"`
		Port      int    `json:"port"`
		Hostname  string `json:"hostname"`
		Transport string `json:"transport"`
		Service   struct {
			Name string `json:"name"`
			HTTP struct {
				Title      string `json:"title"`
				Server     string `json:"server"`
				StatusCode int    `json:"status_code"`
			} `json:"http"`
		} `json:"service"`
	} `json:"data"`
}

// Collect 实现 Collector。
// 查询语法：domain:"root"（域名）或 ip:"root"（IP），取前 200 条。
func (q *QuakeCollector) Collect(ctx context.Context, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	if q.Token == "" {
		opt.Logf("[quake] 未配置 quake_token，跳过（可在设置页配置）")
		return nil, nil
	}
	query := fmt.Sprintf(`domain:"%s"`, tgt.Root)
	if tgt.IsIP {
		query = fmt.Sprintf(`ip:"%s"`, tgt.Root)
	}
	assets, err := q.search(ctx, query, 200)
	if err != nil {
		opt.Logf("[quake] %s 查询失败: %v", tgt.Root, err)
		return nil, err
	}
	for _, a := range assets {
		a.ProjectID = proj.ID
		a.Root = tgt.Root
		a.Source = SrcQuake
		a.Host = SanitizeHost(a.Host)
		if a.Service == "" {
			a.Service = ServiceName(a.Port)
		}
	}
	opt.Logf("[quake] %s 检索到 %d 条", tgt.Root, len(assets))
	return assets, nil
}

// search 调用 Quake 服务检索 API。
func (q *QuakeCollector) search(ctx context.Context, query string, size int) ([]*model.Asset, error) {
	body, _ := json.Marshal(map[string]any{"query": query, "start": 0, "size": size})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, quakeAPI, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-QuakeToken", q.Token)
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	// v6.16.0 fix: status check before decoding (proxy/WAF HTML as JSON trap).
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Quake API HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return nil, err
	}
	var qr quakeResp
	if err := json.Unmarshal(raw, &qr); err != nil {
		return nil, fmt.Errorf("解析 Quake 响应失败: %w", err)
	}
	if qr.Code != 0 {
		return nil, fmt.Errorf("Quake 错误: %s", qr.Message)
	}
	var assets []*model.Asset
	for _, r := range qr.Data {
		host := r.Hostname
		if host == "" {
			host = r.IP
		}
		a := &model.Asset{
			Host:       host,
			IP:         r.IP,
			Port:       r.Port,
			Service:    r.Service.Name,
			Title:      r.Service.HTTP.Title,
			Server:     r.Service.HTTP.Server,
			StatusCode: r.Service.HTTP.StatusCode,
		}
		if a.Service == "http" || a.Service == "https" {
			a.Scheme = a.Service
		}
		if strings.EqualFold(r.Transport, "tcp") && a.Service == "" {
			a.Service = ServiceName(a.Port)
		}
		assets = append(assets, a)
	}
	return assets, nil
}
