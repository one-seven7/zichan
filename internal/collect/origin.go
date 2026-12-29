// origin.go —— CDN 后真实源站检测（v6.18.0 批次C，审计项 2）。
// 多线索打分 + 一次主动确认（Host/SNI 指定原域名，比对 标题/favicon hash/body hash）。
// 候选 IP ≤5 个、每候选确认请求 ≤3 次、相位 ≤60s——量级远低于正常探测。
// 命中由调用方写资产 origin_ip/origin_confidence/origin_evidence（增量加列）。

package collect

import (
	"bufio"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"zichan/internal/model"
)

// OriginHit 单个主机（域名维度）的源站判定结果。
type OriginHit struct {
	Host       string   `json:"host"`
	OriginIP   string   `json:"origin_ip"`
	Confidence string   `json:"confidence"` // high(3/3) / medium(2/3) / low
	Evidence   []string `json:"evidence"`
}

// 默认 CDN 段（data/rules/cdn_cidr.txt 存在时以文件为准）。
var defaultCDNCIDRs = []string{
	"104.16.0.0/13", "172.64.0.0/13", "131.0.72.0/22", // Cloudflare
	"104.20.0.0/14", "162.159.0.0/16", "188.114.96.0/20",
	"23.32.0.0/11", "23.192.0.0/11", "96.6.0.0/15", // Akamai
	"151.101.0.0/16", "199.232.0.0/16", // Fastly
	"13.32.0.0/15", "13.224.0.0/14", "52.84.0.0/15", // CloudFront
	"185.199.108.0/22", // GitHub Pages
}

// loadCDNCIDRs 读 CDN 段名单（文件每行一个 CIDR，# 注释；缺失/解析失败回退内置）。
func loadCDNCIDRs(rulesPath string) []*net.IPNet {
	list := defaultCDNCIDRs
	if rulesPath != "" {
		if f, err := os.Open(filepath.Join(filepath.Dir(rulesPath), "cdn_cidr.txt")); err == nil {
			var lines []string
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if line != "" && !strings.HasPrefix(line, "#") {
					lines = append(lines, line)
				}
			}
			_ = f.Close()
			if len(lines) > 0 {
				list = lines
			}
		}
	}
	var out []*net.IPNet
	for _, c := range list {
		if _, n, err := net.ParseCIDR(c); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func isCDNRangeIP(ipStr string, cidrs []*net.IPNet) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	for _, n := range cidrs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// extraHistoryIPs 从资产 extra（JSON）取 dns.history_ips 列表（解析失败返回空）。
func extraHistoryIPs(extra string) []string {
	if extra == "" {
		return nil
	}
	var m map[string]any
	if json.Unmarshal([]byte(extra), &m) != nil {
		return nil
	}
	dns, ok := m["dns"].(map[string]any)
	if !ok {
		return nil
	}
	arr, ok := dns["history_ips"].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, v := range arr {
		if s, ok := v.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

// ApplyOriginScan 源站检测入口（target.go 4.8.5 调用）。
// assets 为本目标本轮全部资产（提供候选证据与确认基准）。
func ApplyOriginScan(ctx context.Context, assets []*model.Asset, rulesPath string, opt Options) []OriginHit {
	if opt.Tools["origin_detect_enabled"] != "1" {
		return nil
	}
	cidrs := loadCDNCIDRs(rulesPath)

	// 证据收集：host -> ip -> 证据条目列表（CDN 段 IP 剔除）。
	candidates := map[string]map[string][]string{}
	addEvidence := func(host, ip, ev string) {
		if ip == "" || host == "" || net.ParseIP(ip) == nil {
			return
		}
		if isCDNRangeIP(ip, cidrs) || IsCDNIP(ip) {
			return
		}
		if candidates[host] == nil {
			candidates[host] = map[string][]string{}
		}
		for _, e := range candidates[host][ip] {
			if e == ev {
				return
			}
		}
		candidates[host][ip] = append(candidates[host][ip], ev)
	}
	for _, a := range assets {
		if a.Host == "" {
			continue
		}
		// 线索 1：ST 历史解析 IP（剔 CDN 段）。
		for _, ip := range extraHistoryIPs(a.Extra) {
			addEvidence(a.Host, ip, "ST历史解析")
		}
		// 线索 2：旁路子域直连解析（mail./smtp./old./test. 常与源站同段）。
		lh := strings.ToLower(a.Host)
		if strings.HasPrefix(lh, "mail.") || strings.HasPrefix(lh, "smtp.") ||
			strings.HasPrefix(lh, "old.") || strings.HasPrefix(lh, "test.") {
			if a.IP != "" && !a.CDN {
				addEvidence(rootOfHost(a.Host), a.IP, "旁路子域("+a.Host+")")
			}
		}
		// 线索 3：测绘反查来源 IP（非 CDN 段、域名维度）。
		if a.IP != "" && !a.CDN && a.Host != a.Root &&
			(strings.Contains(a.Source, "fofa") || strings.Contains(a.Source, "hunter") ||
				strings.Contains(a.Source, "shodan")) {
			addEvidence(a.Host, a.IP, "测绘反查")
		}
	}
	if len(candidates) == 0 {
		return nil
	}

	// 确认基准 + 打分取最优候选（证据条数即权重）。
	tctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	var hits []OriginHit
	for host, ips := range candidates {
		var base *model.Asset
		for _, a := range assets {
			if a.Host == host && a.StatusCode > 0 && a.Title != "" {
				base = a
				break
			}
		}
		if base == nil {
			continue // 无确认基准：证据不足以判定，宁漏勿误报
		}
		bestIP, bestScore, bestEv := "", 0, []string(nil)
		for ip, evs := range ips {
			if len(evs) > bestScore {
				bestIP, bestScore, bestEv = ip, len(evs), evs
			}
		}
		if bestIP == "" {
			continue
		}
		// 主动确认：Host 头 = 原域名（https 走 SNI=域名），比对三项。
		scheme := "http"
		if base.Scheme == "https" {
			scheme = "https"
		}
		title, bodyHash, fav := originConfirm(tctx, scheme, bestIP, base.Port, host)
		match := 0
		if title != "" && title == base.Title {
			match++
		}
		if bodyHash != "" && bodyHash == base.BodyHash {
			match++
		}
		if fav != "" && strings.Contains(base.Extra, fav) {
			match++
		}
		conf := "low"
		if match >= 2 {
			conf = "medium"
		}
		if match == 3 {
			conf = "high"
		}
		hits = append(hits, OriginHit{Host: host, OriginIP: bestIP, Confidence: conf,
			Evidence: append(bestEv, fmt.Sprintf("主动确认 %d/3 项吻合", match))})
	}
	return hits
}

// originConfirm 主动确认请求（≤3 次重试，串行）：返回 标题/body sha1/favicon hash。
func originConfirm(ctx context.Context, scheme, ip string, port int, domain string) (string, string, string) {
	client := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: domain, InsecureSkipVerify: true},
		},
	}
	for i := 0; i < 3; i++ {
		if ctx.Err() != nil {
			return "", "", ""
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet,
			fmt.Sprintf("%s://%s:%d/", scheme, ip, port), nil)
		if err != nil {
			return "", "", ""
		}
		req.Host = domain
		req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; zichan/1.0)")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := readLimited(resp.Body, 128*1024)
		_ = resp.Body.Close()
		sum := sha1.Sum(body)
		title := ""
		if m := originTitleRe.FindSubmatch(body); m != nil {
			title = strings.TrimSpace(string(m[1]))
		}
		fav := ""
		if i == 0 { // 首次成功才取 favicon（省请求预算）
			fav = originFavicon(ctx, client, ip, port, domain)
		}
		return title, hex.EncodeToString(sum[:]), fav
	}
	return "", "", ""
}

var originTitleRe = regexp.MustCompile(`(?i)<title[^>]*>([^<]{0,200})`)

// originFavicon 确认请求附带的 favicon hash。
func originFavicon(ctx context.Context, client *http.Client, ip string, port int, domain string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("%s://%s:%d/favicon.ico", schemeOf(port), ip, port), nil)
	if err != nil {
		return ""
	}
	req.Host = domain
	resp, err := client.Do(req)
	if err != nil || resp.StatusCode != 200 {
		return ""
	}
	defer func() { _ = resp.Body.Close() }()
	buf, _ := readLimited(resp.Body, 64*1024)
	if len(buf) == 0 {
		return ""
	}
	sum := sha1.Sum(buf)
	return hex.EncodeToString(sum[:])
}

func schemeOf(port int) string {
	if port == 443 || port == 8443 || port == 9443 {
		return "https"
	}
	return "http"
}

// rootOfHost 主域近似（末两段；多级后缀场景由调用方保证，源站检测够用）。
func rootOfHost(host string) string {
	parts := strings.Split(host, ".")
	if len(parts) >= 2 {
		return strings.Join(parts[len(parts)-2:], ".")
	}
	return host
}
