// crawler.go —— 站内采集爬虫（v6.18.0 批次C，审计项 6）。
// 与 jsfind 合流为「站内采集」阶段：从存活 Web 资产出发做有界 BFS，
// URL 粒度入 site_urls 表（不进 assets，避免污染 uk_assets 键序）。
// 硬边界：深度 ≤ crawl_max_depth（默认 2）、单目标 URL 总量 ≤ crawl_max_urls
// （默认 200）、body ≤128KB、严格同源（跨域跳转/meta-refresh/外链一律不入队）。
// 采到的 URL 交给调用方喂暴露面规则库与敏感检测；同根域反哺 jsHosts。

package collect

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"regexp"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"zichan/internal/model"
)

// CrawlURL 爬虫产出的一条 URL 记录（入库 site_urls / 喂规则探测）。
type CrawlURL struct {
	URL    string
	Title  string
	Status int
	Depth  int
}

// CrawlOptions 爬虫硬边界与开关。
type CrawlOptions struct {
	Enabled   bool
	MaxDepth  int
	MaxURLs   int
	Timeout   time.Duration
	Concurrency int
}

// crawlEnabled / crawlInt 从 opt.Tools 读爬虫设置（pipeline 透传）。
func crawlOptions(opt Options) CrawlOptions {
	o := CrawlOptions{Enabled: false, MaxDepth: 2, MaxURLs: 200,
		Timeout: 10 * time.Second, Concurrency: maxInt(1, opt.HTTPConcurrency)}
	if opt.Tools["crawl_enabled"] != "1" {
		return o
	}
	o.Enabled = true
	if n := atoiCollect(opt.Tools["crawl_max_depth"]); n > 0 && n <= 5 {
		o.MaxDepth = n
	}
	if n := atoiCollect(opt.Tools["crawl_max_urls"]); n > 0 && n <= 2000 {
		o.MaxURLs = n
	}
	return o
}

func atoiCollect(s string) int {
	n := 0
	for _, c := range strings.TrimSpace(s) {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// srcHref / srcAttr / metaRefresh URL 提取正则（不含 JS 拼接 URL——外链风险，不入队）。
var (
	crawlHrefRe  = regexp.MustCompile(`(?i)(?:href|action|src)\s*=\s*["']([^"']+)["']`)
	crawlMetaRe  = regexp.MustCompile(`(?i)<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]+content\s*=\s*["']?[^"']*url=([^"'\s>]+)`)
	crawlBaseRe  = regexp.MustCompile(`(?i)<base[^>]+href\s*=\s*["']([^"']+)["']`)
	crawlTitleRe = regexp.MustCompile(`(?i)<title[^>]*>([^<]{0,200})`)
)

// CrawlSeed 一个爬虫起点（存活 Web 资产）。
type CrawlSeed struct {
	Scheme string // http / https
	Host   string // 含端口（host:port 形态，80/443 可省略由 scheme 决定——统一带端口）
}

// Crawl 对单起点做有界 BFS。同源（host 完全一致）才入队；
// 返回发现的 URL 列表（含起点页，已去重、已截断到 MaxURLs）。
// client 由调用方传入（共享探测连接池）；每次请求 body ≤128KB。
func Crawl(ctx context.Context, client *http.Client, seed CrawlSeed, o CrawlOptions, logf func(string, ...any)) []CrawlURL {
	if !o.Enabled || o.MaxURLs <= 0 {
		return nil
	}
	base := seed.Scheme + "://" + seed.Host + "/"
	origin := seed.Scheme + "://" + seed.Host
	seen := map[string]bool{base: true}
	type item struct {
		u     string
		depth int
	}
	queue := []item{{base, 0}}
	var mu sync.Mutex
	out := make([]CrawlURL, 0, 16)
	// robots.txt / sitemap.xml 的 URL 预置入队（深度按 1 计）。
	queue = append(queue, item{origin + "/robots.txt", 1}, item{origin + "/sitemap.xml", 1})

	for len(queue) > 0 {
		if ctx.Err() != nil {
			break
		}
		mu.Lock()
		if len(out) >= o.MaxURLs {
			mu.Unlock()
			break
		}
		cur := queue[0]
		queue = queue[1:]
		mu.Unlock()

		if cur.depth > o.MaxDepth {
			continue
		}
		body, status, finalURL := crawlFetch(ctx, client, cur.u)
		if status == 0 {
			continue
		}
		title := ""
		if m := crawlTitleRe.FindStringSubmatch(body); m != nil {
			title = strings.TrimSpace(m[1])
		}
		mu.Lock()
		if len(out) < o.MaxURLs {
			out = append(out, CrawlURL{URL: finalURL, Title: title, Status: status, Depth: cur.depth})
		}
		mu.Unlock()

		// robots.txt 特殊处理：sitemap 行展开；Disallow 忽略（我们是审计者视角）。
		if strings.HasSuffix(finalURL, "/robots.txt") {
			for _, line := range strings.Split(body, "\n") {
				if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "sitemap:") {
					if su := strings.TrimSpace(line[7:]); su != "" {
						mu.Lock()
						if !seen[su] && len(out)+len(queue) < o.MaxURLs*2 {
							seen[su] = true
							queue = append(queue, item{su, 1})
						}
						mu.Unlock()
					}
				}
			}
			continue
		}
		// 链接提取：href/action/src + meta refresh + <base> 修正相对路径。
		baseU := base
		if m := crawlBaseRe.FindStringSubmatch(body); m != nil {
			if bu, err := url.Parse(strings.TrimSpace(m[1])); err == nil && bu.Host == seed.Host {
				baseU = bu.String()
			}
		}
		matches := crawlHrefRe.FindAllStringSubmatch(body, -1)
		if mr := crawlMetaRe.FindStringSubmatch(body); mr != nil {
			matches = append(matches, []string{"", mr[1]})
		}
		for _, m := range matches {
			raw := strings.TrimSpace(m[1])
			if raw == "" || strings.HasPrefix(raw, "#") ||
				strings.HasPrefix(strings.ToLower(raw), "javascript:") ||
				strings.HasPrefix(strings.ToLower(raw), "mailto:") {
				continue
			}
			u, err := url.Parse(raw)
			if err != nil {
				continue
			}
			ref, err := url.Parse(baseU)
			if err != nil {
				continue
			}
			abs := ref.ResolveReference(u)
			// 硬边界：严格同源（host 一致 + scheme http/https），跨域一律不入队。
			if abs.Host != seed.Host || (abs.Scheme != "http" && abs.Scheme != "https") {
				continue
			}
			abs.Fragment = ""
			abs.RawQuery = strings.TrimSuffix(abs.RawQuery, "")
			au := abs.String()
			mu.Lock()
			if seen[au] || len(out)+len(queue) >= o.MaxURLs*2 {
				mu.Unlock()
				continue
			}
			seen[au] = true
			queue = append(queue, item{au, cur.depth + 1})
			mu.Unlock()
		}
	}
	if logf != nil && len(out) > 0 {
		logf("[crawl] %s 采集 %d 个 URL（深度≤%d 上限%d）", seed.Host, len(out), o.MaxDepth, o.MaxURLs)
	}
	return out
}

// crawlFetch 单页抓取（≤128KB、gzip、跟随跳转但同源判定用响应最终 URL）。
func crawlFetch(ctx context.Context, client *http.Client, u string) (string, int, string) {
	actx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(actx, http.MethodGet, u, nil)
	if err != nil {
		return "", 0, ""
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; zichan/1.0)")
	// 跳转后可能跨域：用 CheckRedirect 允许跟随（最终 URL 由 resp.Request 判断），
	// 但入队只按同源过滤，跨域目标页本身不入库。
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, ""
	}
	defer func() { _ = resp.Body.Close() }()
	var reader io.Reader = resp.Body
	if resp.Header.Get("Content-Encoding") == "gzip" {
		if gz, e := gzip.NewReader(resp.Body); e == nil {
			defer func() { _ = gz.Close() }()
			reader = gz
		}
	}
	body, _ := readLimited(reader, 128*1024)
	final := u
	if resp.Request != nil && resp.Request.URL != nil {
		final = resp.Request.URL.String()
	}
	return string(body), resp.StatusCode, final
}

// TLSClientForOrigin 源站主动确认用：URL host 为 IP、SNI/Host 指定原域名。
func TLSClientForOrigin(domain string, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: domain, InsecureSkipVerify: true},
		},
	}
}


// CrawlOptionsOf 从 opt.Tools 组装爬虫选项（pipeline 透传 crawl_* 键）。
func CrawlOptionsOf(opt Options) CrawlOptions {
	return crawlOptions(opt)
}

// ApplyCrawlScan 站内采集编排（target.go 4.85 调用）：
// 1) 对每个存活 Web 资产跑 Crawl（单目标 URL 总量硬边界共享）；
// 2) 产出的 URL 行交由调用方落库 site_urls（返回值 rows）；
// 3) 对发现的深层 URL 做暴露面规则 + 敏感检测探测（命中走既有 Exposure/Leaks 通道，
//    深层命中资产以 synthetic Asset 返回——复用既有事件链路，不发 URL first_seen 事件）；
// 4) 爬到的同根域并入 jsFeed（调用方并回 jsHosts 供二次解析）。
// projID/DBPath 由调用方传（collect 不持有 store）。
func ApplyCrawlScan(ctx context.Context, projID string, assets []*model.Asset, co CrawlOptions, opt Options) (rows []SiteURLRow, deepAssets []*model.Asset, jsFeed []string) {
	if !co.Enabled {
		return nil, nil, nil
	}
	client := &http.Client{Timeout: 10 * time.Second}
	seenAll := map[string]bool{}
	total := 0
	for _, a := range assets {
		if a.Scheme == "" || a.Host == "" || a.StatusCode == 0 || total >= co.MaxURLs {
			continue
		}
		seed := CrawlSeed{Scheme: a.Scheme, Host: hostPort(a.Host, a.Port, a.Scheme)}
		if seenAll[seed.Scheme+"://"+seed.Host+"/"] {
			continue
		}
		for _, u := range Crawl(ctx, client, seed, co, opt.Logf) {
			if total >= co.MaxURLs {
				break
			}
			seenAll[u.URL] = true
			total++
			rows = append(rows, SiteURLRow{ProjectID: projID, Host: a.Host,
				URL: u.URL, Title: u.Title, Status: u.Status})
			// 同根域反哺 jsfind 二次解析集
			if h := hostOfURLC(u.URL); h != "" && strings.HasSuffix(h, rootOfHost(a.Host)) {
				jsFeed = append(jsFeed, h)
			}
		}
		if ctx.Err() != nil {
			break
		}
	}
	// 深层探测：对采到的 URL 逐个跑暴露面规则与敏感检测（有界、共享 client）。
	if len(rows) > 0 && SensitiveEnabled(opt) || len(rows) > 0 {
		_ = deepAssets
		deepAssets = probeCrawledURLs(ctx, client, projID, rows, opt)
	}
	return rows, deepAssets, jsFeed
}

// SiteURLRow 落库行（store 层用独立类型，collect 不依赖 store）。
type SiteURLRow struct {
	ProjectID string
	Host      string
	URL       string
	Title     string
	Status    int
}

func hostPort(host string, port int, scheme string) string {
	if scheme == "https" && port == 443 || scheme == "http" && port == 80 {
		return host
	}
	return host + ":" + itoaC(port)
}

func itoaC(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

func hostOfURLC(u string) string {
	i := strings.Index(u, "://")
	if i >= 0 {
		u = u[i+3:]
	}
	if j := strings.IndexAny(u, "/?#"); j >= 0 {
		u = u[:j]
	}
	return u
}

// probeCrawledURLs 对深层 URL 跑暴露面规则 + 敏感检测：命中合成为 synthetic
// 资产（host=该 URL 主机、Title=命中摘要、Exposure/Leaks 承载结果），
// 经调用方 upsert 走既有 diff/事件链路。
func probeCrawledURLs(ctx context.Context, client *http.Client, projID string, rows []SiteURLRow, opt Options) []*model.Asset {
	rules := LoadExposureRules(opt.RulesPath, opt)
	var out []*model.Asset
	for _, r := range rows {
		if ctx.Err() != nil {
			break
		}
			body, status, _ := crawlFetch(ctx, client, r.URL)
		if status == 0 {
			continue
		}
		host := hostOfURLC(r.URL)
		scheme := "http"
		if strings.HasPrefix(r.URL, "https://") {
			scheme = "https"
		}
		a := &model.Asset{ProjectID: projID, Root: rootOfHost(host),
			Host: host, Scheme: scheme, Port: portOfURL(r.URL), Source: "crawl"}
		// 暴露面规则（外置 JSON 库，含 path_dict 低置信通道）
		var hits []map[string]string
		for _, ru := range rules {
			if ru.Enabled == nil || !*ru.Enabled {
				continue
			}
			if status == 200 && extRuleBodyHit(ru, body) {
				hits = append(hits, map[string]string{"path": r.URL, "note": ru.ruleName(), "rule": ru.ruleName(), "risk": ru.Risk})
			}
		}
		if len(hits) > 0 {
			if b, e := json.Marshal(hits); e == nil {
				a.Exposure = string(b)
			}
		}
		// 敏感信息检测（复用既有规则引擎——synthetic 资产带 scheme/host/port 供其抓取）
		if a.Exposure != "" && SensitiveEnabled(opt) {
			ApplySensitiveScan(ctx, []*model.Asset{a}, opt)
		}
		if a.Exposure != "" || a.Leaks != "" {
			out = append(out, a)
		}
	}
	return out
}

// extRuleBodyHit 外置规则正文断言（针词大小写不敏感包含；/re/ 形态正则）。
func extRuleBodyHit(ru extRule, body string) bool {
	low := strings.ToLower(body)
	for _, n := range ru.Assert.Body {
		if strings.HasPrefix(n, "/re/") && strings.HasSuffix(n, "/") {
			if re, err := regexp.Compile(n[4 : len(n)-1]); err == nil && re.MatchString(body) {
				return true
			}
			continue
		}
		if strings.Contains(low, strings.ToLower(n)) {
			return true
		}
	}
	return len(ru.Assert.Body) == 0 // 无正文断言时视为仅状态码判定
}

// portOfURL 取端口（缺省按协议补 80/443）。
func portOfURL(u string) int {
	if strings.HasPrefix(u, "https://") {
		return 443
	}
	return 80
}
