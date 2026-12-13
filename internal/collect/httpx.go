package collect

import (
	"bufio"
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

// HTTPProbeCollector HTTP(S) 探测采集器：标题 / Server / 状态码。
// 优先调用外部 httpx（-json 模式），未安装时使用内置探测。
type HTTPProbeCollector struct{}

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

// runBuiltIn 内置 HTTP 探测。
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
			if a := probeOne(ctx, client, pr, proj.ID, tgt.Root); a != nil {
				mu.Lock()
				assets = append(assets, a)
				mu.Unlock()
			}
		}(p)
	}
	wg.Wait()
	opt.Logf("[httpx] %s 探测完成，存活 %d/%d", tgt.Root, len(assets), len(tgt.Probes))
	return assets, nil
}

// probeOne 探测单个端点，失败返回 nil。
func probeOne(ctx context.Context, client *http.Client, pr Probe, projID, root string) *model.Asset {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pr.URL(), nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; zichan/1.0)")
	req.Header.Set("Accept", "*/*")
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	var reader io.Reader = resp.Body
	if resp.Header.Get("Content-Encoding") == "gzip" {
		if gz, e := gzip.NewReader(resp.Body); e == nil {
			reader = gz
		}
	}
	title := readTitle(reader, 64*1024)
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
	return a
}

// PortfromURL 从 URL 提取端口（备用）。
func PortfromURL(raw string) int {
	if i := strings.LastIndex(raw, ":"); i >= 0 {
		if n := atoi(raw[i+1:]); n > 0 {
			return n
		}
	}
	return 0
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
			for u, cand := range urlMap { // httpx 可能规范化 URL，宽松匹配
				if strings.HasPrefix(hx.URL, u) {
					pr, ok = cand, true
					break
				}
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
