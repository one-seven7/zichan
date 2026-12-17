package collect

// whois.go — 域名 WHOIS 采集（v6.7.1）：iana 43 端口协议查询 + 注册商服务器
// 转发，提取 注册商/到期时间。进程内缓存 7 天（域名 WHOIS 变化极慢，无需每轮查询）。

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// WhoisInfo 域名 WHOIS 关键信息。
type WhoisInfo struct {
	Registrar string `json:"registrar"`
	Expiry    string `json:"expiry"` // YYYY-MM-DD
	Status    string `json:"status"` // 域名状态（如 clientTransferProhibited）
}

// whoisCache 进程内缓存（7 天）。
var (
	whoisMu    sync.Mutex
	whoisCache = map[string]whoisEntry{}
)

type whoisEntry struct {
	info *WhoisInfo
	at   time.Time
}

const whoisTTL = 7 * 24 * time.Hour

// LookupWhois 查询域名 WHOIS（缓存命中直接返回）。
func LookupWhois(ctx context.Context, domain string) *WhoisInfo {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if domain == "" || IsIPv4(domain) || IsIPv6(domain) {
		return nil
	}
	whoisMu.Lock()
	if e, ok := whoisCache[domain]; ok && time.Since(e.at) < whoisTTL {
		whoisMu.Unlock()
		return e.info
	}
	whoisMu.Unlock()

	info := whoisQuery(ctx, domain)
	whoisMu.Lock()
	whoisCache[domain] = whoisEntry{info: info, at: time.Now()}
	if len(whoisCache) > 512 {
		for k, e := range whoisCache {
			if time.Since(e.at) >= whoisTTL {
				delete(whoisCache, k)
			}
		}
	}
	whoisMu.Unlock()
	return info
}

// whoisQuery iana 43 端口查询 + 注册商服务器转发。
func whoisQuery(ctx context.Context, domain string) *WhoisInfo {
	first, err := whoisAsk(ctx, "whois.iana.org", domain)
	if err != nil || first == nil {
		return nil
	}
	referral := ""
	for _, ln := range strings.Split(first.raw, "\n") {
		ln = strings.ToLower(ln)
		if strings.HasPrefix(ln, "refer:") || strings.HasPrefix(ln, "whois server:") ||
			strings.HasPrefix(ln, "registrar whois server:") {
			v := strings.TrimSpace(strings.SplitN(ln, ":", 2)[1])
			if v != "" && strings.Contains(v, ".") {
				referral = v
			}
		}
	}
	if referral == "" {
		return first.info
	}
	second, err := whoisAsk(ctx, referral, domain)
	if err != nil || second == nil {
		return first.info
	}
	if second.info.Registrar != "" || second.info.Expiry != "" {
		return second.info
	}
	return first.info
}

// whoisAsk 连接 whois 服务器查询单个域名。
func whoisAsk(ctx context.Context, server, domain string) (*whoisRaw, error) {
	d := net.Dialer{Timeout: 6 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", server+":43")
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	deadline := time.Now().Add(8 * time.Second)
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write([]byte(domain + "\r\n")); err != nil {
		return nil, err
	}
	var sb strings.Builder
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 4*1024), 256*1024)
	for sc.Scan() {
		sb.WriteString(sc.Text())
		sb.WriteString("\n")
	}
	raw := sb.String()
	if raw == "" {
		return nil, fmt.Errorf("empty whois response")
	}
	return &whoisRaw{raw: raw, info: parseWhois(raw)}, nil
}

// whoisRaw 原始响应 + 解析结果。
type whoisRaw struct {
	raw  string
	info *WhoisInfo
}

// parseWhois 从 whois 文本提取 注册商/到期时间/状态。
func parseWhois(raw string) *WhoisInfo {
	info := &WhoisInfo{}
	for _, ln := range strings.Split(raw, "\n") {
		ln = strings.TrimSpace(ln)
		low := strings.ToLower(ln)
		switch {
		case info.Registrar == "" &&
			(strings.HasPrefix(low, "registrar:") || strings.HasPrefix(low, "sponsoring registrar:")):
			info.Registrar = fieldAfter(ln)
		case info.Expiry == "" &&
			(strings.HasPrefix(low, "registry expiry date:") || strings.HasPrefix(low, "expiration date:") ||
				strings.HasPrefix(low, "paid-till:") || strings.HasPrefix(low, "expires:")):
			info.Expiry = extractDate(ln)
		case info.Status == "" && strings.HasPrefix(low, "domain status:"):
			info.Status = fieldAfter(ln)
		}
	}
	if info.Registrar == "" && info.Expiry == "" && info.Status == "" {
		return nil
	}
	return info
}

// fieldAfter 取冒号后的值。
func fieldAfter(ln string) string {
	i := strings.Index(ln, ":")
	if i < 0 {
		return ""
	}
	return strings.TrimSpace(ln[i+1:])
}

// extractDate 从行中提取 YYYY-MM-DD。
func extractDate(ln string) string {
	v := fieldAfter(ln)
	if len(v) >= 10 {
		return v[:10]
	}
	return v
}
