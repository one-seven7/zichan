package engine

import (
	"strings"

	"zichan/internal/collect"
	"zichan/internal/model"
)

// ParseTargets 解析用户输入的原始目标串（支持逗号/换行/空格/分号分隔）。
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
	for _, f := range fields {
		h := collect.SanitizeHost(f)
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		t := &collect.Target{Raw: f, Root: h, Host: h, IsIP: collect.IsIPv4(h)}
		out = append(out, t)
		if len(out) >= maxTargets {
			break
		}
	}
	return out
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
var webPorts = map[int]bool{
	80: true, 81: true, 443: true, 4443: true, 2082: true, 2083: true,
	3000: true, 5000: true, 5001: true, 7001: true, 8000: true, 8001: true,
	8008: true, 8009: true, 8010: true, 8020: true, 8080: true, 8081: true,
	8089: true, 8090: true, 8091: true, 8443: true, 8444: true, 8848: true,
	9000: true, 9001: true, 9090: true, 9091: true, 9443: true, 9999: true,
	10000: true, 18080: true, 28017: true, 50000: true, 50070: true, 65001: true,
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
