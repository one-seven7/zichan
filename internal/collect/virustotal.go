package collect

// virustotal.go — VirusTotal 免费源（v6.10.0）：/v3/domains/{root}/subdomains
// 免费 500 次/天，比 SecurityTrails 慷慨。需在设置页配置 virustotal_key。

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"zichan/internal/model"
)

const vtAPI = "https://www.virustotal.com/api/v3"

// VirusTotalCollector VirusTotal 历史子域源。
type VirusTotalCollector struct {
	Key string
}

// Name 实现 Collector。
func (v *VirusTotalCollector) Name() string { return SrcVirusTotal }

// Collect 查询根域名的历史子域（最多 2 页 × 40 条），产出同根域候选。
func (v *VirusTotalCollector) Collect(ctx context.Context, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	if v.Key == "" {
		opt.Logf("[virustotal] 未配置 key，跳过（可在设置页配置 virustotal_key，免费 500 次/天）")
		return nil, nil
	}
	if tgt.IsIP {
		return nil, nil
	}
	client := &http.Client{Timeout: 30 * time.Second}
	var out []*model.Asset
	seen := map[string]bool{}
	cursor := ""
	for page := 0; page < 2; page++ {
		select {
		case <-ctx.Done():
			return out, nil
		default:
		}
		u := vtAPI + "/domains/" + urlEscapeCollect(tgt.Root) + "/subdomains?limit=40"
		if cursor != "" {
			u += "&cursor=" + cursor
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("x-apikey", v.Key)
		resp, err := client.Do(req)
		if err != nil {
			break
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			if page == 0 {
				return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncStr(string(body), 120))
			}
			break
		}
		var vr struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
			Meta struct {
				NextCursor string `json:"next_cursor"`
			} `json:"meta"`
		}
		if json.Unmarshal(body, &vr) != nil {
			break
		}
		for _, d := range vr.Data {
			h := SanitizeHost(d.ID)
			if h == "" || seen[h] || !rootSuffix(h, tgt.Root) || h == tgt.Root {
				continue
			}
			seen[h] = true
			out = append(out, domainAsset(proj.ID, tgt.Root, h, SrcVirusTotal))
		}
		if vr.Meta.NextCursor == "" {
			break
		}
		cursor = vr.Meta.NextCursor
	}
	opt.Logf("[virustotal] %s 检索到 %d 条历史子域", tgt.Root, len(out))
	return out, nil
}
