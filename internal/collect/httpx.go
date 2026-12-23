package collect

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"

	"zichan/internal/model"
)

// jsHostRe 域名形态 token（从响应体提取同根域候选用）。
var jsHostRe = regexp.MustCompile(`(?i)[a-z0-9][a-z0-9._-]{0,100}\.[a-z]{2,24}`)

// ExtractHostsFromHTML 从响应体提取同根域域名候选（script/链接/接口路径中的域名）。
// 过滤：必须以 .root 或等于 root 结尾、排除 IP 形态、每页上限 50。可传多个 root
//（同目标多根域时全部保留）。
func ExtractHostsFromHTML(body []byte, roots ...string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range jsHostRe.FindAllString(string(body), -1) {
		h := strings.ToLower(strings.TrimSuffix(m, "."))
		if seen[h] {
			continue
		}
		ok := false
		for _, root := range roots {
			if root != "" && (h == root || strings.HasSuffix(h, "."+root)) {
				ok = true
				break
		}
		}
		if !ok {
			continue
		}
		seen[h] = true
		out = append(out, h)
		if len(out) >= 50 {
			return out
		}
	}
	return out
}

// HTTPProbeCollector HTTP(S) 探测采集器：标题 / Server / 状态码 / 技术栈 /
// favicon hash / JS 域名候选。优先调用外部 httpx（-json 模式），未安装时内置探测。
type HTTPProbeCollector struct {
	jsHosts []string // 本轮探测从页面提取的同根域候选（scanTarget 用于二次解析）
}

// Name 实现 Collector。
func (h *HTTPProbeCollector) Name() string { return SrcHTTPProbe }

// httpxJSON httpx -json 输出结构（仅取所需字段）。
type httpxJSON struct {
	Host        string   `json:"host"`
	URL         string   `json:"url"`
	Title       string   `json:"title"`
	StatusCode  int      `json:"status_code"`
	WebServer   string   `json:"webserver"`
	CDN         bool     `json:"cdn"` // httpx 自带 CDN 判定（-cdn 或默认输出含 cdn 字段）
	Screenshot  string   `json:"screenshot"`     // -screenshot 模式输出的截图文件路径
	TechList    []string `json:"tech_list"`      // 技术栈（部分版本输出）
	FavIconMMH3 string   `json:"favicon_mmh3"`   // favicon hash（未使用，占位）
}

// Collect 实现 Collector。
func (h *HTTPProbeCollector) Collect(ctx context.Context, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	if len(tgt.Probes) == 0 {
		return nil, nil
	}
	if path := externalHTTPx(opt); path != "" {
		opt.Logf("[httpx] 调用外部 httpx，探测 %d 个端点", len(tgt.Probes))
		return h.runExternal(ctx, path, proj, tgt, opt)
	}
	return h.runBuiltIn(ctx, proj, tgt, opt)
}

var (
	httpxCheckOnce sync.Once
	httpxUsable    bool
)

// externalHTTPx 返回可用的外部 httpx 路径。
// 设置页显式指定路径/命令时直接信任配置（可能是兼容层包装脚本，跳过 -version 校验）；
// 否则走 PATH 检测。注意：Python 的 httpx CLI 与 projectdiscovery httpx 同名但参数
// 不兼容，PATH 命中的必须用 -version 输出校验身份，非 PD 版本回退到内置探测。
func externalHTTPx(opt Options) string {
	if path, _ := opt.ToolPath(SetToolHTTPx); path != "" {
		return path
	}
	path := LookPath("httpx")
	if path == "" {
		return ""
	}
	httpxCheckOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, path, "-version").CombinedOutput()
		if err == nil {
			s := strings.ToLower(string(out))
			if strings.Contains(s, "current version") || strings.Contains(s, "projectdiscovery") {
				httpxUsable = true
			}
		}
	})
	if httpxUsable {
		return path
	}
	return ""
}

// Probe 一个 HTTP 探测端点描述。
type Probe struct {
	Host   string // 主机名或 IP（Host 头 / SNI 用）
	IP     string // 实际连接 IP（可为空）
	Port   int
	Scheme string // http / https
}

// URL 返回探测 URL。
func (p Probe) URL() string {
	host := p.Host
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]" // IPv6
	}
	if (p.Scheme == "http" && p.Port == 80) || (p.Scheme == "https" && p.Port == 443) {
		return p.Scheme + "://" + host
	}
	return p.Scheme + "://" + host + ":" + strconv.Itoa(p.Port)
}

// runBuiltIn 内置 HTTP 探测（v6.7.0：单次请求同时产出 标题/Server/技术栈/
// favicon hash/JS 域名候选——响应体只读一次，favicon 另发一次短超时请求）。
func (h *HTTPProbeCollector) runBuiltIn(ctx context.Context, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	client := &http.Client{
		Timeout: opt.HTTPTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	var mu sync.Mutex
	var assets []*model.Asset
	jsHosts := map[string]bool{} // JS 提取的域名候选（目标级，供 resolve）
	fc := faviconClient(minDurCollect(opt.HTTPTimeout, 5*time.Second)) // 每轮复用同一 client（连接池）
	sem := make(chan struct{}, maxInt(1, opt.HTTPConcurrency))
	var wg sync.WaitGroup
	for _, p := range tgt.Probes {
		select {
		case <-ctx.Done():
			wg.Wait()
			return assets, nil
		default:
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(pr Probe) {
			defer wg.Done()
			defer func() { <-sem }()
			if a, cands := probeOne(ctx, client, fc, pr, proj.ID, tgt.Root, opt); a != nil || len(cands) > 0 {
				mu.Lock()
				if a != nil {
					assets = append(assets, a)
				}
				// v6.16.0 修复：jsHosts 此前由各 goroutine 直接写（无锁），
				// 并发下触发 runtime fatal "concurrent map writes"——现统一并入锁内。
				for _, h := range cands {
					jsHosts[h] = true
				}
				mu.Unlock()
			}
		}(p)
	}
	wg.Wait()
	h.jsHosts = setKeysCollect(jsHosts)
	if len(h.jsHosts) > 0 {
		opt.Logf("[httpx] %s 从页面 JS/链接提取到 %d 个同根域候选", tgt.Root, len(h.jsHosts))
	}
	opt.Logf("[httpx] %s 探测完成，存活 %d/%d", tgt.Root, len(assets), len(tgt.Probes))
	return assets, nil
}

// setKeysCollect map→slice。
func setKeysCollect(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// probeOne 探测单个端点，失败返回 nil。v6.7.0：响应体读一次（≤128KB），同一次
// 数据上派生 标题/技术栈/JS 域名候选；favicon 另发一次 /favicon.ico 短请求。
// v6.16.0：返回值改为 (asset, jsCandidates)——JS 候选由调用方在锁内并入共享 map，
// 修复多 goroutine 并发写同一 map 的 runtime fatal（concurrent map writes）。
func probeOne(ctx context.Context, client, fc *http.Client, pr Probe, projID, root string, opt Options) (*model.Asset, []string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pr.URL(), nil)
	if err != nil {
		return nil, nil
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; zichan/1.0)")
	req.Header.Set("Accept", "*/*")
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil
	}
	defer resp.Body.Close()
	var reader io.Reader = resp.Body
	if resp.Header.Get("Content-Encoding") == "gzip" {
		if gz, e := gzip.NewReader(resp.Body); e == nil {
			reader = gz
		}
	}
	// 响应体一次性读取（上限 128KB）：标题/技术栈/JS 提取共用一份数据。
	body, _ := readLimited(reader, 128*1024)
	title := readTitle(bytes.NewReader(body), int64(len(body)))
	a := newBaseAsset(projID, root)
	a.Host = pr.Host
	a.IP = pr.IP
	a.Port = pr.Port
	a.Service = pr.Scheme
	a.Scheme = pr.Scheme
	a.Title = title
	a.Server = resp.Header.Get("Server")
	a.StatusCode = resp.StatusCode
	a.CDN = IsCDNIP(pr.IP) || IsCDNRespHeader(resp.Header)
	a.Source = SrcHTTPProbe
	// v6.7.1：跳转链记录（first→final 的 URL 列表，http→https 归一目视化）。
	if chain := redirectChain(resp); len(chain) > 1 {
		a.Extra = AppendExtra(a.Extra, "redirects", chain)
	}
	// 技术栈指纹（内置规则表，命中特征才报）。
	a.Tech = DetectTech(resp.Header, body, title)
	// v6.10.0：响应体 hash（内容篡改监控）。
	a.BodyHash = SHA1Hex(body)
	// favicon hash（FOFA icon_hash 口径；失败静默跳过）。client 由 runBuiltIn 统一传入复用。
	if hash := FaviconHash(ctx, fc, pr.Scheme, displayHostCollect(pr), portSuffixCollect(pr.Port)); hash != "" {
		a.Extra = AppendExtra(a.Extra, "favicon", hash)
	}
	// JS/链接中的同根域候选（子域发现的新来源）——返回给调用方锁内合并。
	return a, ExtractHostsFromHTML(body, root)
}

// displayHostCollect 探测端点的展示主机。
func displayHostCollect(pr Probe) string {
	if pr.Host != "" {
		return pr.Host
	}
	return pr.IP
}

// portSuffixCollect favicon 请求的端口尾巴（80/443 省略，与主响应同源语义）。
func portSuffixCollect(port int) string {
	if port == 80 || port == 443 {
		return ""
	}
	return ":" + strconv.Itoa(port)
}

// minDurCollect 取较小非零时长。
func minDurCollect(a, b time.Duration) time.Duration {
	if a <= 0 {
		return b
	}
	if b <= 0 {
		return a
	}
	if a < b {
		return a
	}
	return b
}

// readLimited 读取至多 n 字节。
func readLimited(r io.Reader, n int64) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, n))
}

// redirectChain 从最终响应回溯跳转链（v6.7.1）：沿 resp.Request → .Response.Request
// 逐跳回溯，返回 first→final 顺序的 URL 列表（≤1 跳返回空）。
func redirectChain(resp *http.Response) []string {
	var rev []string
	for rr := resp.Request; rr != nil; {
		rev = append(rev, rr.URL.String())
		if rr.Response == nil {
			break
		}
		rr = rr.Response.Request
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev
}

// readTitle 流式读取前 n 字节提取 <title>。
// 页面可能是 UTF-8 / GBK / Big5 等编码：先在原字节上大小写不敏感地定位
// <title>…</title> 并提取原文，再依据 meta charset / 字节特征解码为 UTF-8
//（GBK 等站点标题乱码主要修这里），最后还原 HTML 实体并收紧空白。
func readTitle(r io.Reader, n int64) string {
	buf := make([]byte, n)
	total, err := io.ReadFull(r, buf)
	if err != nil && err != io.ErrUnexpectedEOF && total <= 0 {
		return ""
	}
	raw := buf[:total]
	// 注意：这里不能用 strings.ToLower——它会把非法 UTF-8 字节（GBK/Big5 内容）
	// 替换为 U+FFFD（1 字节变 3 字节），导致 lower 与 raw 偏移错位、</title> 定位漂移。
	lower := asciiLower(raw)
	start := strings.Index(string(lower), "<title")
	if start < 0 {
		return ""
	}
	gt := strings.Index(string(lower[start:]), ">")
	if gt < 0 {
		return ""
	}
	start += gt + 1
	end := strings.Index(string(lower[start:]), "</title>")
	if end < 0 {
		end = minInt(len(lower)-start, 200)
	}
	title := string(raw[start : start+end])
	// GBK / Big5 站点：解码为 UTF-8，避免「◆j◆◆」式乱码。
	if dec := decodeLegacyTitle(string(raw), title); dec != "" {
		title = dec
	}
	title = strings.TrimSpace(strings.Join(strings.Fields(html.UnescapeString(title)), " "))
	if runes := []rune(title); len(runes) > 200 {
		title = string(runes[:200])
	}
	return title
}

// asciiLower 纯 ASCII 小写化（保字节长度不变，供安全定位用）。
func asciiLower(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

// decodeLegacyTitle 将非 UTF-8 编码的标题解码为 UTF-8。
// header 为整页原始文本（用于识别 meta charset 声明），s 为待解码文本；
// 内容已是合法 UTF-8 时直接返回空串（避免二次解码反而弄坏正常中文）。
func decodeLegacyTitle(header, s string) string {
	if s == "" || utf8.ValidString(s) {
		return ""
	}
	// 页面声明 big5 时优先 Big5，其余情况（gb2312/gbk/gb18030 或未声明）
	// 优先 GB18030（GBK/GB2312 的超集，覆盖面最大）。
	var candidates []encoding.Encoding
	if strings.Contains(strings.ToLower(header), "big5") {
		candidates = []encoding.Encoding{traditionalchinese.Big5, simplifiedchinese.GB18030}
	} else {
		candidates = []encoding.Encoding{simplifiedchinese.GB18030, traditionalchinese.Big5}
	}
	for _, dec := range candidates {
		if out, err := dec.NewDecoder().String(s); err == nil && utf8.ValidString(out) {
			return out
		}
	}
	return ""
}
// runExternal 调用外部 httpx。
// opt.Tools[screenshot_enabled]=1 时附加 -screenshot -storage-dir：
// 截图目录由引擎注入 opt.ScreenshotDir；生成的 png 文件名写回对应资产的 Screenshot 字段。
func (h *HTTPProbeCollector) runExternal(ctx context.Context, path string, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	var urls []string
	urlMap := map[string]Probe{}
	for _, p := range tgt.Probes {
		u := p.URL()
		urls = append(urls, u)
		urlMap[u] = p
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	args := []string{"-json", "-silent", "-no-color", "-t", strconv.Itoa(maxInt(1, opt.HTTPConcurrency))}
	screenshotOn := opt.Tools[SetScreenshotEnable] == "1" && opt.ScreenshotDir != ""
	if screenshotOn {
		_ = os.MkdirAll(opt.ScreenshotDir, 0o755)
		args = append(args, "-screenshot", "-storage-dir", opt.ScreenshotDir)
	}
	cmd := exec.CommandContext(cctx, path, args...)
	// v6.6.1：WaitDelay 保证 ctx 超时后即使子进程树（headless Chrome 等）握住
	// stdout 管道，Wait/Scanner 也能在延迟窗口后收敛，扫描 goroutine 不再挂死。
	cmd.WaitDelay = 10 * time.Second
	cmd.Stdin = strings.NewReader(strings.Join(urls, "\n"))
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("启动 httpx 失败: %w", err)
	}
	var assets []*model.Asset
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 1024*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var hx httpxJSON
		if json.Unmarshal([]byte(line), &hx) != nil {
			continue
		}
		pr, ok := urlMap[hx.URL]
		if !ok {
			// v6.16.0 fix: longest-prefix match - random map iteration broke ties
			// arbitrarily and could attribute the row to the wrong probe
			// (http://host:80 vs http://host:8080 both prefix-match).
			best := ""
			for u := range urlMap {
				if strings.HasPrefix(hx.URL, u) && len(u) > len(best) {
					best = u
				}
			}
			if best != "" {
				pr, ok = urlMap[best], true
			}
		}
		if !ok {
			continue
		}
		a := newBaseAsset(proj.ID, tgt.Root)
		a.Host = pr.Host
		a.IP = pr.IP
		a.Port = pr.Port
		a.Scheme = pr.Scheme
		a.Service = pr.Scheme
		a.Title = hx.Title
		a.Server = hx.WebServer
		a.StatusCode = hx.StatusCode
		a.CDN = hx.CDN || IsCDNIP(pr.IP)
		a.Source = SrcHTTPProbe
		// 截图文件名回写（httpx 输出截图绝对路径，仅存基名，Web 层映射到 screenshots 目录）。
		if screenshotOn {
			a.Screenshot = screenshotFileName(hx.Screenshot)
		}
		assets = append(assets, a)
	}
	_ = cmd.Wait()
	opt.Logf("[httpx] 外部 httpx 完成，存活 %d", len(assets))
	return assets, nil
}

// maxInt 返回较大值。
func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// minInt 返回较小值。
func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
