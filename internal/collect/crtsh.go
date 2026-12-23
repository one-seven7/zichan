package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"zichan/internal/model"
)

// CrtshCollector 通过 crt.sh 证书透明度日志收集子域名。
type CrtshCollector struct{}

// Name 实现 Collector。
func (c *CrtshCollector) Name() string { return SrcCrtsh }

// crtshRecord crt.sh JSON 输出结构（仅取需要的字段）。
type crtshRecord struct {
	NameValue string `json:"name_value"`
}

// crt.sh 查询结果进程内缓存：subfinder 内置兜底与 crtsh 源在同一轮扫描中
// 会查同一根域名，缓存避免重复请求（crt.sh 响应慢且对高频请求限流）。
var (
	crtshCacheMu sync.Mutex
	crtshCache   = map[string]crtshEntry{}
)

type crtshEntry struct {
	names    []string
	cachedAt time.Time
}

const crtshCacheTTL = 10 * time.Minute

// crtshLookup 查询根域名的证书子域名（带缓存），失败返回 nil 并记日志。
// logPrefix 用于日志标识调用方（"[crtsh]" / "[subfinder]"）。
func crtshLookup(ctx context.Context, root, logPrefix string, opt Options) []string {
	crtshCacheMu.Lock()
	if e, ok := crtshCache[root]; ok && time.Since(e.cachedAt) < crtshCacheTTL {
		crtshCacheMu.Unlock()
		return e.names
	}
	// v6.6.1：过期条目顺手淘汰（原先只判 TTL 永不删除，map 随扫过的根域无界增长，
	// 每条可能是数千域名的 slice，长期运行内存泄漏）。超量时全量清一次过期项。
	if len(crtshCache) > 128 {
		for k, e := range crtshCache {
			if time.Since(e.cachedAt) >= crtshCacheTTL {
				delete(crtshCache, k)
			}
		}
	}
	crtshCacheMu.Unlock()

	names := crtshQuery(ctx, root, logPrefix, opt)
	if names == nil {
		return nil // 失败（含超时/非200/解析失败）不缓存，下轮重试
	}
	crtshCacheMu.Lock()
	crtshCache[root] = crtshEntry{names: names, cachedAt: time.Now()}
	crtshCacheMu.Unlock()
	return names
}

// crtshQuery 实际请求 crt.sh：45s 超时（crt.sh 出名地慢），失败重试一次。
func crtshQuery(ctx context.Context, root, logPrefix string, opt Options) []string {
	url := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", url.QueryEscape(root))
	client := &http.Client{Timeout: 45 * time.Second}
	var body []byte
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(2 * time.Second):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil
		}
		req.Header.Set("User-Agent", "zichan/1.0")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("状态码 %d", resp.StatusCode)
			_ = resp.Body.Close()
			continue
		}
		body, err = io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		_ = resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		lastErr = nil
		break
	}
	if lastErr != nil {
		// crt.sh 偶发不可用，视为该源无结果而非扫描失败。
		opt.Logf("%s 请求失败(忽略该源): %v", logPrefix, lastErr)
		return nil
	}
	var records []crtshRecord
	if err := json.Unmarshal(body, &records); err != nil {
		opt.Logf("%s 解析失败(忽略该源): %v", logPrefix, err)
		return nil
	}
	seen := map[string]bool{}
	var names []string
	for _, r := range records {
		// name_value 可能包含换行分隔的多个域名（SAN）。
		for _, name := range strings.Split(r.NameValue, "\n") {
			name = SanitizeHost(name)
			// v6.6.1：改用 rootSuffix（点号边界正确）——HasSuffix 会把
			// notexample.com / evil-example.com 误判为 example.com 的子域。
			if name == "" || !rootSuffix(name, root) || name == root {
				continue
			}
			if seen[name] {
				continue
			}
			seen[name] = true
			names = append(names, name)
		}
	}
	opt.Logf("%s %s 发现 %d 个子域名", logPrefix, root, len(names))
	return names
}

// Collect 实现 Collector。
func (c *CrtshCollector) Collect(ctx context.Context, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	if tgt.IsIP {
		return nil, nil
	}
	names := crtshLookup(ctx, tgt.Root, "[crtsh]", opt)
	assets := make([]*model.Asset, 0, len(names))
	for _, name := range names {
		assets = append(assets, domainAsset(proj.ID, tgt.Root, name, SrcCrtsh))
	}
	return assets, nil
}
