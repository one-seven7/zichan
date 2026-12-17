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

// IntelX API 端点（2.intelx.io 为付费 API，免费版用 phonebook）。
const intelxAPI = "https://2.intelx.io"

// IntelXCollector Intelligence X 情报检索采集器。
// 需要在设置页配置 intelx_key；域名目标走 intelligent/search 的 domains bucket，
// IP 目标 term 即 IP（IntelX 自动识别 selector 类型）。
type IntelXCollector struct {
	Key string // API Key
}

// Name 实现 Collector。
func (c *IntelXCollector) Name() string { return SrcIntelX }

// intelxSearchResp /intelligent/search 响应。
type intelxSearchResp struct {
	Status int    `json:"status"`
	ID     string `json:"id"`
	Error  string `json:"error"`
}

// intelxResultItem /intelligent/search/result 单条记录。
type intelxResultItem struct {
	SelectorType int    `json:"selectortype"` // 1=email 2=domain 3=url 4=ip ...
	SelectorName string `json:"selectorvalue"`
	SystemID     string `json:"systemid"`
}

// Collect 实现 Collector。
func (c *IntelXCollector) Collect(ctx context.Context, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	if c.Key == "" {
		opt.Logf("[intelx] 未配置 intelx_key，跳过（可在设置页配置）")
		return nil, nil
	}
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	body, _ := json.Marshal(map[string]any{
		"term":       tgt.Root,
		"maxcount":   500,
		"buckets":    []string{"domains"},
		"timeout":    20,
		"media_type": 0,
		"lookup":     false,
	})
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, intelxAPI+"/intelligent/search", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-k", c.Key)
	req.Header.Set("User-Agent", "zichan/1.0")
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		opt.Logf("[intelx] %s 查询失败: %v", tgt.Root, err)
		return nil, err
	}
	var sr intelxSearchResp
	err = json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&sr)
	resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("解析 IntelX 响应失败: %w", err)
	}
	if resp.StatusCode != http.StatusOK || sr.Status != 0 {
		opt.Logf("[intelx] 查询被拒绝（HTTP %d status %d %s），请检查 key 与配额", resp.StatusCode, sr.Status, sr.Error)
		return nil, nil
	}
	// 轮询取结果：IntelligentX 的树检索为异步，前几次 result 调用常返回 status 1（未就绪）。
	root := tgt.Root
	seen := map[string]bool{}
	var assets []*model.Asset
	for attempt := 0; attempt < 6; attempt++ {
		// v6.6.1：轮询等待改为可被 ctx 取消（原 time.Sleep 不响应取消）。
		select {
		case <-ctx.Done():
			return assets, nil
		case <-time.After(3 * time.Second):
		}
		u := intelxAPI + "/intelligent/search/result?id=" + sr.ID + "&limit=500&statistics=0"
		rreq, rerr := http.NewRequestWithContext(cctx, http.MethodGet, u, nil)
		if rerr != nil {
			return nil, rerr
		}
		rreq.Header.Set("x-k", c.Key)
		rreq.Header.Set("User-Agent", "zichan/1.0")
		rresp, rerr := client.Do(rreq)
		if rerr != nil {
			break
		}
		raw, rerr := io.ReadAll(io.LimitReader(rresp.Body, 8*1024*1024))
		code := rresp.StatusCode
		rresp.Body.Close()
		if rerr != nil {
			break
		}
		if code == 429 {
			break
		}
		var rr struct {
			Status  int                `json:"status"`
			Records []intelxResultItem `json:"records"`
		}
		if json.Unmarshal(raw, &rr) != nil {
			break
		}
		if rr.Status == 2 { // 0=部分完成 1=未就绪 2=全部完成 3=出错
			for _, rec := range rr.Records {
				name := SanitizeHost(rec.SelectorName)
				if name == "" || !rootSuffix(name, root) || seen[name] {
					continue
				}
				seen[name] = true
				assets = append(assets, domainAsset(proj.ID, root, name, SrcIntelX))
			}
			break
		}
		if rr.Status == 3 {
			break
		}
	}
	if strings.Contains(root, ":") || isIPv4Str(root) {
		// IP 目标：IntelX 返回的 selector 可能是 IP/URL，直接产出一条 IP 资产由后续端口扫描补全。
		if len(assets) == 0 {
			a := newBaseAsset(proj.ID, root)
			a.Host = root
			a.IP = root
			a.Source = SrcIntelX
			assets = append(assets, a)
		}
	}
	opt.Logf("[intelx] %s 收集到 %d 条", root, len(assets))
	return assets, nil
}