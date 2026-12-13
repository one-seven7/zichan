// Package collect - sensitive.go 敏感信息泄露检测。
// 对 HTTP 探测产物的响应体做正则规则匹配（私钥 / 云 AK/SK / 手机号 / 身份证 /
// JWT / phpinfo / 目录列表 / 邮箱清单等），命中结果写入 asset.leaks（JSON 数组）。
// 默认关闭（settings sensitive_enabled=1 开启）；规则按误报风险分级注释。
package collect

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"zichan/internal/model"
)

// sensitiveRule 一条敏感信息检测规则。
type sensitiveRule struct {
	name    string         // 规则名（事件与 UI 展示）
	re      *regexp.Regexp // 匹配正则
	maxHits int            // 单页最多命中数（防刷屏）
}

// sensitiveRules 内置规则表（保守起见只收录高置信度规则，宁缺勿滥）。
var sensitiveRules = []sensitiveRule{
	{name: "PEM 私钥", re: regexp.MustCompile(`-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`), maxHits: 3},
	{name: "AWS AccessKey", re: regexp.MustCompile(`AKIA[0-9A-Z]{16}`), maxHits: 5},
	{name: "阿里云 AccessKey", re: regexp.MustCompile(`LTAI[0-9A-Za-z]{12,28}`), maxHits: 5},
	{name: "腾讯云 SecretId", re: regexp.MustCompile(`AKID[0-9A-Za-z]{13,40}`), maxHits: 5},
	{name: "Google API Key", re: regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`), maxHits: 5},
	{name: "JWT Token", re: regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}`), maxHits: 3},
	{name: "手机号", re: regexp.MustCompile(`1[3-9]\d{9}`), maxHits: 5},
	{name: "身份证号", re: regexp.MustCompile(`[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]`), maxHits: 3},
	{name: "邮箱清单", re: regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`), maxHits: 10},
	{name: "内网 IP 泄露", re: regexp.MustCompile(`(?:192\.168|10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}`), maxHits: 5},
	{name: "phpinfo 页面", re: regexp.MustCompile(`PHP Version [0-9]+\.[0-9]+[\s\S]{0,400}?Configuration File`), maxHits: 1},
	{name: "目录列表", re: regexp.MustCompile(`(?i)Index of /[\s\S]{0,200}?Parent Directory`), maxHits: 1},
	{name: "数据库连接串", re: regexp.MustCompile(`(?i)(jdbc:[a-z0-9]+:[^\s"']{5,}|mongodb(\+srv)?://[^\s"']{5,}|postgres(ql)?://[^\s"']{5,}|mysql://[^\s"']{5,})`), maxHits: 3},
	{name: "调试堆栈", re: regexp.MustCompile(`(?i)(Traceback \(most recent call last\)|Fatal error: Uncaught|at [a-z0-9_$.]+\.[A-Za-z]+\([A-Za-z]+\.java:\d+\))`), maxHits: 1},
}

// leakFinding 单条泄露发现（落库 JSON 结构）。
type leakFinding struct {
	Rule    string `json:"rule"`    // 规则名
	Match   string `json:"match"`   // 命中内容（截断）
	Excerpt string `json:"excerpt"` // 上下文摘录（截断）
}

// scanSensitive 对单页文本跑全部规则，返回发现列表（JSON 序列化；无命中返回空串）。
func scanSensitive(body string) string {
	if len(body) == 0 {
		return ""
	}
	// Go 正则不支持 (?<!...) 负向后行断言：手工剔除前后数字邻居的误命中
	// 先按规则跑，再对手机号/身份证做边界复核。
	var findings []leakFinding
	seen := map[string]bool{}
	for _, r := range sensitiveRules {
		hits := 0
		for _, m := range r.re.FindAllStringIndex(body, 20) {
			if hits >= r.maxHits {
				break
			}
			match := body[m[0]:m[1]]
			// 手机号 / 身份证：前后紧邻数字视为误命中（正则的负向断言在 Go 不支持）。
			if r.name == "手机号" || r.name == "身份证号" {
				if m[0] > 0 && isDigit(body[m[0]-1]) {
					continue
				}
				if m[1] < len(body) && isDigit(body[m[1]]) {
					continue
				}
			}
			// 去重（同一规则同一命中只记一次）。
			key := r.name + "|" + match
			if seen[key] {
				continue
			}
			seen[key] = true
			exStart := m[0] - 40
			if exStart < 0 {
				exStart = 0
			}
			exEnd := m[1] + 40
			if exEnd > len(body) {
				exEnd = len(body)
			}
			excerpt := strings.TrimSpace(body[exStart:exEnd])
			excerpt = strings.ReplaceAll(excerpt, "\n", " ")
			if len(excerpt) > 120 {
				excerpt = excerpt[:120]
			}
			if len(match) > 80 {
				match = match[:80]
			}
			findings = append(findings, leakFinding{Rule: r.name, Match: match, Excerpt: excerpt})
			hits++
		}
	}
	if len(findings) == 0 {
		return ""
	}
	// 总上限 20 条防超大 JSON。
	if len(findings) > 20 {
		findings = findings[:20]
	}
	b, err := json.Marshal(findings)
	if err != nil {
		return ""
	}
	return string(b)
}

// isDigit 字符是否为数字。
func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// SensitiveEnabled 敏感信息检测是否开启（settings sensitive_enabled=1）。
func SensitiveEnabled(opt Options) bool {
	return opt.Tools[SetSensitiveEnable] == "1"
}

// ApplySensitiveScan 对 HTTP 探测资产逐个抓取响应体并做泄露规则匹配（并发 8）。
// 命中结果写入 a.Leaks（JSON）；失败静默跳过。
func ApplySensitiveScan(ctx context.Context, assets []*model.Asset, opt Options) {
	client := newSensitiveClient(opt.HTTPTimeout)
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	start := time.Now()
	found := 0
	for _, a := range assets {
		if a.Scheme == "" || a.Host == "" {
			continue
		}
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(a *model.Asset) {
			defer wg.Done()
			defer func() { <-sem }()
			body, err := fetchBodyForScan(ctx, client, a)
			if err != nil || body == "" {
				return
			}
			if leaks := scanSensitive(body); leaks != "" {
				a.Leaks = leaks
			}
		}(a)
	}
	wg.Wait()
	for _, a := range assets {
		if a.Leaks != "" {
			found++
		}
	}
	if found > 0 {
		opt.Logf("[sensitive] 敏感信息检测完成: %d/%d 条资产命中（耗时 %s）", found, len(assets), time.Since(start).Round(time.Second))
	}
}

// newSensitiveClient 构造泄露检测专用 HTTP 客户端（跳过证书校验，限制重定向）。
func newSensitiveClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

// fetchBodyForScan 抓取资产 URL 的响应体（上限 256KB，供泄露规则匹配）。
func fetchBodyForScan(ctx context.Context, client *http.Client, a *model.Asset) (string, error) {
	host := a.Host
	if host == "" {
		host = a.IP
	}
	if host == "" {
		return "", nil
	}
	u := a.Scheme + "://" + host
	if a.Port > 0 && !((a.Scheme == "http" && a.Port == 80) || (a.Scheme == "https" && a.Port == 443)) {
		u += ":" + strconv.Itoa(a.Port)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; zichan/1.0)")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return "", nil
	}
	var reader io.Reader = resp.Body
	if resp.Header.Get("Content-Encoding") == "gzip" {
		if gz, e := gzip.NewReader(resp.Body); e == nil {
			defer gz.Close()
			reader = gz
		}
	}
	buf := make([]byte, 256*1024)
	total, err := io.ReadFull(reader, buf)
	if err != nil && err != io.ErrUnexpectedEOF && total <= 0 {
		return "", nil
	}
	body := string(buf[:total])
	// 非 UTF-8 页面先解码（复用 readTitle 的编码识别逻辑）。
	if !utf8.ValidString(body) {
		if dec := decodeLegacyTitle(body, body); dec != "" {
			body = dec
		}
	}
	return body, nil
}