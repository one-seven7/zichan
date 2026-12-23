// Package collect 内置 DNS 解析器：并发解析、泛解析过滤、CDN 识别。
package collect

import (
	"context"
	"errors"
	"net"
	"runtime"
	"sort"
	"strings"
	"fmt"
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
		// 信号量等待必须响应 ctx：否则上游慢源拖出的数万候选主机
		// 会让扫描在取消后仍长时间滞留（P41 容器实测）。
		select {
		case <-ctx.Done():
			goto wait
		case sem <- struct{}{}:
		}
		wg.Add(1)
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
//
// Linux/容器环境优先走自实现的轻量 UDP 查询（dnsquery.go）：
// 标准库 net.Resolver 的并发查询存在 lane 死锁窗口（dnsWaitGroup 计数
// 0→1 交替瞬间查询 goroutine 逃逸、等待方永远阻塞在 `<-lane`，无超时
// 且 ctx 无效——容器内数万候选主机并发解析时必现，P41），必须绕开；
// 自研查询失败（TC 截断/网络异常）时逐级回退系统解析器。
// Windows 无此 bug，直接用系统解析器（顺便吃到系统缓存与 hosts 文件）。
func (r *DNSResolver) Resolve(ctx context.Context, host string) dnsResult {
	res := dnsResult{Host: host}
	cctx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()

	var cnames []string
	var ips []string
	definitive := false
	if runtime.GOOS != "windows" {
		ips, cnames, definitive = r.resolveSelfUDP(cctx, host)
	}
	if len(ips) == 0 && !definitive {
		// 回退：系统解析器（Windows 主路径 / Linux 自研查询失败兜底；
		// 自研已拿到确定性 NXDOMAIN 时跳过，避免死域名双倍查询）。
		resolver := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				// 无系统 DNS 可用时的兜底：仍走系统配置。
				var d net.Dialer
				return d.DialContext(ctx, network, address)
			},
		}
		if cname, err := resolver.LookupCNAME(cctx, host); err == nil {
			cname = strings.TrimSuffix(cname, ".")
			if cname != "" && cname != host {
				cnames = append(cnames, cname)
			}
		}
		// A/AAAA 解析。LookupIPAddr 同时返回 IPv4 与 IPv6 地址。
		addrs, err := resolver.LookupIPAddr(cctx, host)
		if err != nil || len(addrs) == 0 {
			// 兜底：全类型查找（兼容 AAAA-only 等环境）
			if list, err2 := resolver.LookupIP(cctx, "ip", host); err2 == nil {
				for _, ip := range list {
					addrs = append(addrs, net.IPAddr{IP: ip})
				}
			}
		}
		for _, a := range addrs {
			ips = append(ips, a.IP.String())
		}
	}
	if len(cnames) > 0 && cnames[0] != host {
		res.CNAME = cnames[0]
	}
	seen := map[string]bool{}
	for _, ip := range ips {
		if ip == "" || seen[ip] || r.isWildcardIP(host, ip) {
			continue
		}
		seen[ip] = true
		res.IPs = append(res.IPs, ip)
	}
	res.Resolved = len(res.IPs) > 0
	return res
}

// resolveSelfUDP 用自实现 UDP 查询解析 host：本地 resolv.conf 服务器依次尝试。
// 返回 IP 列表、CNAME 链（链上每个名字都查询 A）与 definitive 标记——
// definitive=true 表示拿到了确定性答案（链上任一名字有 A 记录，或权威
// NXDOMAIN/SERVFAIL），调用方无需再回退系统解析器（数万死域名场景下
// 避免双倍查询）。
func (r *DNSResolver) resolveSelfUDP(ctx context.Context, host string) (ips []string, chain []string, definitive bool) {
	servers := localDNSServers()
	cur := host
	visited := map[string]bool{host: true} // 已访问名字：防服务器回环 CNAME 造成的重复查询
	for hop := 0; hop < 4 && cur != ""; hop++ { // CNAME 链最多跟 4 跳
		if err := ctx.Err(); err != nil {
			return ips, chain, definitive
		}
		var ans dnsAnswer
		ok := false
		for _, ns := range servers {
			// v6.16.0 fix: per-attempt deadline derives from ctx now (previously the
			// ctx parameter was ignored - a cancelled scan kept issuing fixed-3s
			// UDP attempts for up to ~72s per host).
			actx, acancel := context.WithTimeout(ctx, 3*time.Second)
			a, err := dnsQueryOnce(actx, ns, cur, dnsTypeA)
			acancel()
			if err == nil {
				ans = a
				ok = true
				break
			}
			if errors.Is(err, dnsErrNoAnswer) {
				// 服务器给出了确定性答案（如 NXDOMAIN）：换服务器无意义。
				definitive = true
			}
		}
		if !ok {
			return ips, chain, definitive
		}
		ips = append(ips, ans.IPs...)
		definitive = definitive || len(ans.IPs) > 0
		// v6.7.1：A 无记录时补查 AAAA（IPv6-only 域名；A 有记录不额外查，
		// 避免大规模扫描下每跳双倍查询延迟）。
		if len(ans.IPs) == 0 {
			for _, ns := range servers {
				a6ctx, a6cancel := context.WithTimeout(ctx, 3*time.Second)
				a6, err := dnsQueryOnce(a6ctx, ns, cur, dnsTypeAAAA)
				a6cancel()
				if err == nil {
					ips = append(ips, a6.IPs...)
					definitive = definitive || len(a6.IPs) > 0
					if len(a6.IPs) > 0 {
						break
					}
				}
			}
		}
		if ans.CNAME == "" || ans.CNAME == cur || visited[ans.CNAME] {
			return ips, chain, definitive
		}
		visited[ans.CNAME] = true
		chain = append(chain, ans.CNAME)
		cur = ans.CNAME
	}
	return ips, chain, definitive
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

// LookupDNSRecords 查询域名的 MX/NS/TXT 记录（标准库实现，跨平台走系统解析器）。
// v6.7.1 根域资产增强：MX 揭示邮件服务商、NS 揭示 DNS 托管、TXT 揭示 SPF/DKIM。
// 每类限时 5s，失败返回空列表（尽力而为）。
func LookupDNSRecords(ctx context.Context, host string) (mx, ns, txt []string) {
	host = strings.TrimSpace(host)
	if host == "" || IsIPv4(host) || IsIPv6(host) {
		return
	}
	c1, c1c := context.WithTimeout(ctx, 5*time.Second)
	defer c1c()
	if v, err := net.DefaultResolver.LookupMX(c1, host); err == nil {
		for _, m := range v {
			h := strings.TrimSuffix(m.Host, ".")
			if h != "" {
				mx = append(mx, fmt.Sprintf("%d %s", m.Pref, h))
	}
		}
	}
	c2, c2c := context.WithTimeout(ctx, 5*time.Second)
	defer c2c()
	if v, err := net.DefaultResolver.LookupNS(c2, host); err == nil {
		for _, n := range v {
			h := strings.TrimSuffix(n.Host, ".")
			if h != "" {
				ns = append(ns, h)
	}
		}
	}
	c3, c3c := context.WithTimeout(ctx, 5*time.Second)
	defer c3c()
	if v, err := net.DefaultResolver.LookupTXT(c3, host); err == nil {
		txt = append(txt, v...)
	}
	return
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
