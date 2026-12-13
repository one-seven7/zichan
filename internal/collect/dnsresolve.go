// Package collect 内置 DNS 解析器：并发解析、泛解析过滤、CDN 识别。
package collect

import (
	"context"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// dnsResult 单主机解析结果。
type dnsResult struct {
	Host     string
	IPs      []string
	CNAME    string
	Resolved bool
}

// DNSResolver 并发 DNS 解析器，带泛解析检测。
type DNSResolver struct {
	Concurrency int
	Timeout     time.Duration
	wildcard    map[string]bool // 已知泛解析 IP 集合（按根域名缓存）
	wcMu        sync.Mutex
}

// NewDNSResolver 创建解析器。
func NewDNSResolver(concurrency int, timeout time.Duration) *DNSResolver {
	if concurrency <= 0 {
		concurrency = 20
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &DNSResolver{Concurrency: concurrency, Timeout: timeout, wildcard: map[string]bool{}}
}

// ResolveMany 并发解析多个主机名，返回解析成功的结果。
// 通过进度回调汇报进度。
func (r *DNSResolver) ResolveMany(ctx context.Context, hosts []string, progress func(done, total int)) []dnsResult {
	out := make([]dnsResult, 0, len(hosts))
	sem := make(chan struct{}, r.Concurrency)
	var mu sync.Mutex
	var wg sync.WaitGroup
	done := 0
	for _, h := range hosts {
		select {
		case <-ctx.Done():
			goto wait
		default:
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(host string) {
			defer wg.Done()
			defer func() { <-sem }()
			res := r.Resolve(ctx, host)
			mu.Lock()
			if res.Resolved {
				out = append(out, res)
			}
			done++
			if progress != nil && done%20 == 0 {
				progress(done, len(hosts))
			}
			mu.Unlock()
		}(h)
	}
wait:
	wg.Wait()
	return out
}

// Resolve 解析单个主机名（A 记录 + CNAME），过滤泛解析 IP。
func (r *DNSResolver) Resolve(ctx context.Context, host string) dnsResult {
	res := dnsResult{Host: host}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			// 无系统 DNS 可用时的兜底：仍走系统配置。
			var d net.Dialer
			return d.DialContext(ctx, network, address)
		},
	}
	cctx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()
	cnames, err := resolver.LookupCNAME(cctx, host)
	if err == nil {
		cnames = strings.TrimSuffix(cnames, ".")
		if cnames != "" && cnames != host {
			res.CNAME = cnames
		}
	}
	// A/AAAA 解析。注意 LookupIPAddr 第二个参数是主机名（不是网络类型），
	// 会同时返回该主机的 IPv4 与 IPv6 地址。
	addrs, err := resolver.LookupIPAddr(cctx, host)
	if err != nil || len(addrs) == 0 {
		// 兜底：全类型查找（兼容 AAAA-only 等环境）
		if ips, err2 := resolver.LookupIP(cctx, "ip", host); err2 == nil {
			for _, ip := range ips {
				addrs = append(addrs, net.IPAddr{IP: ip})
			}
		}
	}
	if len(addrs) == 0 {
		return res
	}
	seen := map[string]bool{}
	for _, a := range addrs {
		ip := a.IP.String()
		if seen[ip] || r.isWildcardIP(host, ip) {
			continue
		}
		seen[ip] = true
		res.IPs = append(res.IPs, ip)
	}
	res.Resolved = len(res.IPs) > 0
	return res
}

// isWildcardIP 判断 IP 是否属于该主机根域名的泛解析集合。
func (r *DNSResolver) isWildcardIP(host, ip string) bool {
	root := rootDomain(host)
	if root == "" {
		return false
	}
	r.wcMu.Lock()
	defer r.wcMu.Unlock()
	return r.wildcard[root+":" + ip]
}

// DetectWildcard 探测根域名的泛解析：用随机子域名解析，
// 将得到的 IP 记入泛解析集合。返回泛解析 IP 列表。
func (r *DNSResolver) DetectWildcard(ctx context.Context, root string) []string {
	if root == "" || IsIPv4(root) {
		return nil
	}
	ips := map[string]bool{}
	for i := 0; i < 3; i++ {
		random := randomLabel() + "." + root
		res := r.Resolve(ctx, random)
		for _, ip := range res.IPs {
			ips[ip] = true
		}
	}
	if len(ips) == 0 {
		return nil
	}
	r.wcMu.Lock()
	for ip := range ips {
		r.wildcard[root+":"+ip] = true
	}
	r.wcMu.Unlock()
	list := make([]string, 0, len(ips))
	for ip := range ips {
		list = append(list, ip)
	}
	sort.Strings(list)
	return list
}

// rootDomain 提取主域名（处理常见二级后缀，如 com.cn / co.uk / gov.cn 等）。
func rootDomain(host string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || IsIPv4(host) {
		return host
	}
	parts := strings.Split(host, ".")
	if len(parts) <= 2 {
		return host
	}
	secondLevel := map[string]bool{
		"com.cn": true, "net.cn": true, "org.cn": true, "gov.cn": true,
		"edu.cn": true, "ac.cn": true, "mil.cn": true,
		"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true,
		"co.jp": true, "ne.jp": true, "or.jp": true,
		"com.hk": true, "com.tw": true, "com.au": true, "co.kr": true,
		"com.sg": true, "com.br": true, "com.mx": true,
	}
	n := len(parts)
	last2 := parts[n-2] + "." + parts[n-1]
	if secondLevel[last2] {
		if n >= 3 {
			return strings.Join(parts[n-3:], ".")
		}
	}
	return strings.Join(parts[n-2:], ".")
}

// randomLabel 生成随机子域名标签（泛解析探测用）。
func randomLabel() string {
	const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 12)
	now := time.Now().UnixNano()
	for i := range b {
		now = now*6364136223846793005 + 1442695040888963407
		b[i] = chars[int(uint64(now)>>33)%len(chars)]
	}
	return "wc" + string(b)
}
