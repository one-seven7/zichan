package engine

import (
	"net"
	"strconv"
	"strings"

	"zichan/internal/collect"
	"zichan/internal/model"
)

// ParseTargets 解析用户输入的原始目标串（支持逗号/换行/空格/分号分隔）。
// v6.7.0：支持 CIDR 网段目标（如 1.2.3.0/24）——展开为单 IP 目标（跳过网络地址
// 与广播地址），与普通目标一起受 maxTargets 上限约束。
// 每个目标被清洗为域名或 IP；超出 maxTargets 时截断。
func ParseTargets(raw string, maxTargets int) []*collect.Target {
	if maxTargets <= 0 {
		maxTargets = 50
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == ' ' || r == '\t' || r == ';' || r == '|'
	})
	seen := map[string]bool{}
	var out []*collect.Target
	// v6.7.1：目标含 CIDR 时自动放宽单项目目标上限至 ≥300——/24 有 254 个可用 IP，
	// 默认 maxTargets=50 会把 CIDR 截掉大半（解析阶段无法外部干预）。
	for _, f := range fields {
		h := collect.SanitizeHost(f)
		if h != "" && strings.Contains(h, "/") {
			if _, ok := expandCIDR(h); ok {
				if maxTargets < 300 {
					maxTargets = 300
				}
				break
			}
		}
	}
	for _, f := range fields {
		h := collect.SanitizeHost(f)
		if h == "" || seen[h] {
			continue
		}
		// CIDR 网段：展开为单 IP 目标。v6.9.0：Root 统一用网段串（如 1.2.3.0/24）
		// ——此前每个 IP 独立 Root，/24 导出 Excel 会生成 254 个 sheet。
		// Host=IP（资产域名列展示 IP）、IsIP=true。
		if ips, ok := expandCIDR(h); ok {
			for _, ip := range ips {
				if seen[ip] {
					continue
				}
				seen[ip] = true
				out = append(out, &collect.Target{Raw: ip, Root: h, Host: ip, IsIP: true})
				if len(out) >= maxTargets {
					return out
				}
			}
			continue
		}
		// IPv6 目标（v6.7.1：裸地址或 [方括号] 形态）——归一化后按 IP 目标处理。
		if v6 := collect.NormalizeIPv6(h); v6 != "" {
			if seen[v6] {
				continue
			}
			seen[v6] = true
			out = append(out, &collect.Target{Raw: f, Root: v6, Host: v6, IsIP: true})
			if len(out) >= maxTargets {
				break
			}
			continue
		}
		seen[h] = true
		t := &collect.Target{Raw: f, Root: h, Host: h, IsIP: collect.IsIPv4(h)}
		out = append(out, t)
		if len(out) >= maxTargets {
			break
		}
	}
	// v6.10.0 同根域归并：子域目标与其注册域同时录入时吸收子域——扫根域会经
	// 子域发现天然覆盖它们，避免重复探测（a.com + www.a.com + sub.a.com → 只扫 a.com）。
	return dedupeSubTargets(out)
}

// dedupeSubTargets 吸收被其他目标包含的子域目标（精确后缀匹配，IP 目标不受影响）。
func dedupeSubTargets(targets []*collect.Target) []*collect.Target {
	keep := make([]*collect.Target, 0, len(targets))
	for _, t := range targets {
		if t.IsIP {
			keep = append(keep, t)
			continue
		}
		subsumed := false
		for _, o := range targets {
			if o == t || o.IsIP || t.Root == o.Root {
				continue
			}
			if strings.HasSuffix(t.Root, "."+o.Root) {
				subsumed = true
				logLine("", "目标归并: "+t.Root+" 已被 "+o.Root+" 覆盖，跳过重复扫描")
				break
			}
		}
		if !subsumed {
			keep = append(keep, t)
		}
	}
	return keep
}

// expandCIDR 判断并展开 CIDR 网段（仅 IPv4，如 "1.2.3.0/24"）。
// 跳过网络地址与广播地址；非法格式返回 ok=false（按普通目标清洗处理）。
func expandCIDR(s string) ([]string, bool) {
	i := strings.IndexByte(s, '/')
	if i < 0 {
		return nil, false
	}
	ipStr, maskStr := s[:i], s[i+1:]
	if !collect.IsIPv4(ipStr) {
		return nil, false
	}
	bits, err := strconv.Atoi(maskStr)
	if err != nil || bits < 8 || bits > 32 {
		return nil, false
	}
	base := net.ParseIP(ipStr).To4()
	if base == nil {
		return nil, false
	}
	mask := net.CIDRMask(bits, 32)
	network := base.Mask(mask)
	// 展开上限：最多 /24（256 个地址）——更大网段应分批录入，防止误输入
	// 0.0.0.0/0 直接撑爆目标上限（受 ParseTargets 的 maxTargets 截断双保险）。
	if bits < 24 {
		return nil, false
	}
	var out []string
	// v6.16.0：/31（RFC 3021 点对点段）与 /32 此前静默扩零（循环区间为空）——
	// /32 返回单主机本身，/31 返回两个地址（无网络/广播之分）。
	if bits == 32 {
		return []string{base.String()}, true
	}
	if bits == 31 {
		ip1 := make(net.IP, 4)
		copy(ip1, network)
		ip2 := make(net.IP, 4)
		copy(ip2, network)
		ip2[3] = network[3] | 1
		return []string{ip1.String(), ip2.String()}, true
	}
	for b := 1; b < (1 << (32 - bits)) - 1; b++ {
		ip := make(net.IP, 4)
		copy(ip, network)
		ip[3] = network[3] | byte(b)
		out = append(out, ip.String())
	}
	return out, true
}

// NormalizeTargets 清洗目标列表：去空白、去协议前缀、去端口尾巴、去重。
func NormalizeTargets(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		for _, part := range strings.FieldsFunc(s, func(r rune) bool {
			return r == ',' || r == '\n' || r == ' ' || r == '\t' || r == ';' || r == '|'
		}) {
			h := collect.SanitizeHost(part)
			if h == "" || seen[h] {
				continue
			}
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}

// webPorts 值得做 HTTP 探测的端口（启发式）。
// v6.4.2 扩充：与 collect.TopPorts 扩充对齐（8888 宝塔/Jenkins、8899、8181、
// K8s/中间件高位 Web 口等），保证端口扫描发现的开放端口尽可能生成探测端点。
var webPorts = map[int]bool{
	80: true, 81: true, 443: true, 4443: true, 2082: true, 2083: true,
	3000: true, 5000: true, 5001: true, 7001: true, 8000: true, 8001: true,
	8008: true, 8009: true, 8010: true, 8020: true, 8080: true, 8081: true,
	8089: true, 8090: true, 8091: true, 8443: true, 8444: true, 8848: true,
	9000: true, 9001: true, 9090: true, 9091: true, 9443: true, 9999: true,
	10000: true, 18080: true, 28017: true, 50000: true, 50070: true, 65001: true,
	// v6.4.2 扩充
	3001: true, 4200: true, 6080: true, 7443: true, 8028: true, 8032: true,
	8042: true, 8060: true, 8069: true, 8082: true, 8083: true, 8084: true,
	8085: true, 8086: true, 8087: true, 8088: true, 8123: true, 8181: true,
	8222: true, 8280: true, 8383: true, 8480: true, 8484: true, 8545: true,
	8880: true, 8888: true, 8889: true, 8899: true, 8983: true, 9002: true,
	9080: true, 9081: true, 9527: true, 10001: true, 10004: true, 10080: true,
	10092: true, 10443: true, 10444: true, 15672: true, 18001: true,
	18081: true, 18082: true, 19888: true, 28080: true, 38080: true,
	48080: true,
}

// schemeForPort 按端口猜测协议。
func schemeForPort(port int) string {
	switch port {
	case 443, 8443, 8444, 9443, 2083, 4443:
		return "https"
	default:
		return "http"
	}
}

// buildProbes 构造 HTTP 探测端点列表：
// - 域名资产：用其解析 IP 直连（保留 Host 头），默认探测 80/443，开放的其他 web 端口也探测。
// - IP 资产：探测开放端口 + 默认 80/443。
func buildProbes(tgt *collect.Target, resolved []*model.Asset, portsByIP map[string][]int) []collect.Probe {
	seen := map[string]bool{}
	var probes []collect.Probe
	add := func(host, ip string, port int) {
		if !webPorts[port] {
			return
		}
		scheme := schemeForPort(port)
		pr := collect.Probe{Host: host, IP: ip, Port: port, Scheme: scheme}
		k := pr.URL()
		if !seen[k] {
			seen[k] = true
			probes = append(probes, pr)
		}
	}
	for _, r := range resolved {
		if r.Host == "" {
			continue
		}
		ports := portsByIP[r.IP]
		if len(ports) == 0 {
			ports = []int{80, 443}
		} else {
			ports = append(ports, 80, 443)
		}
		for _, port := range ports {
			add(r.Host, r.IP, port)
		}
	}
	for ip, ports := range portsByIP {
		if ipCoveredByDomain(ip, resolved) {
			continue // 已有域名绑定该 IP，走域名组合探测
		}
		plist := append(append([]int{}, ports...), 80, 443)
		for _, port := range plist {
			add(ip, ip, port)
		}
	}
	// 域名目标但解析/端口扫描均无果时，仍按域名探测 80/443（走系统 DNS）
	if len(probes) == 0 && tgt != nil && !tgt.IsIP {
		for _, port := range []int{80, 443} {
			pr := collect.Probe{Host: tgt.Root, Port: port, Scheme: schemeForPort(port)}
			if !seen[pr.URL()] {
				seen[pr.URL()] = true
				probes = append(probes, pr)
			}
		}
	}
	return probes
}
