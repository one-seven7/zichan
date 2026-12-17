package collect

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"time"

	"zichan/internal/model"
)

// ResolveCollector DNS 解析采集器：把子域名解析为 IP，过滤泛解析、标记 CDN。
// 该采集器以同 Target 内其它采集器产出的域名为输入，由引擎负责汇合。
type ResolveCollector struct {
	Resolver *DNSResolver
}

// Name 实现 Collector。
func (r *ResolveCollector) Name() string { return SrcResolve }

// Collect 实现 Collector。输入 tgt.Hosts（候选域名），输出解析后的域名资产（每 IP 一条）。
func (r *ResolveCollector) Collect(ctx context.Context, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	if len(tgt.Hosts) == 0 {
		return nil, nil
	}
	resolver := r.Resolver
	if resolver == nil {
		resolver = NewDNSResolver(opt.DNSConcurrency, 5*time.Second)
	}
	// 先做泛解析探测（仅域名目标）
	if !tgt.IsIP {
		if wc := resolver.DetectWildcard(ctx, tgt.Root); len(wc) > 0 {
			opt.Logf("[resolve] %s 检测到泛解析 IP %v，将自动过滤", tgt.Root, wc)
		}
	}
	var hosts []string
	if tgt.IsIP {
		hosts = []string{tgt.Root}
	} else {
		hosts = tgt.Hosts
	}
	results := resolver.ResolveMany(ctx, hosts, nil)
	var assets []*model.Asset
	for _, res := range results {
		lb := IsLoadBalanced(res.IPs) // 同主机多 IP → 负载均衡
		for _, ip := range res.IPs {
			a := newBaseAsset(proj.ID, tgt.Root)
			a.Host = res.Host
			a.IP = ip
			a.CDN = IsCDNIP(ip) || lb || IsCDNCNAME(res.CNAME)
			a.Source = SrcResolve
			if res.CNAME != "" {
				// v6.6.1：用 json.Marshal 构造（原手工拼接无转义，恶意/异常权威 DNS
				// 返回带引号/反斜杠标签的 CNAME 时 extra 会变成非法 JSON）。
				if b, err := json.Marshal(map[string]string{"cname": res.CNAME}); err == nil {
					a.Extra = string(b)
				}
			}
			assets = append(assets, a)
		}
	}
	opt.Logf("[resolve] %s 解析成功 %d/%d 个主机", tgt.Root, len(results), len(hosts))
	return assets, nil
}

// wellKnownCDNPrefixes 经典 CDN IP 前缀（保留粗粒度启发式）。
var wellKnownCDNPrefixes = []string{
	"104.16.", "104.17.", "104.18.", "104.19.", "104.20.", "104.21.",
	"104.22.", "104.23.", "104.24.", "104.25.", "104.26.", "104.27.",
	"104.28.", "104.29.", "108.162.", "141.101.", "162.158.", "188.114.",
	"190.93.", "197.234.", "198.41.", "199.83.", "202.102.", "203.98.",
	"220.181.", "23.220.", "23.32.", "23.34.", "23.36.", "23.38.",
	"8.8.4.", "119.167.", "154.85.",
}

// cdnCIDRs 常见 CDN / 云 WAF / 云防护厂商的公开网段（CIDR）。
// 覆盖 Cloudflare / Fastly / Akamai / CloudFront / Incapsula(SupportEdge) /
// 网宿 / 火山引擎 / 腾讯云 CDN / 阿里云 CDN / 百度云加速 等常见厂商代表段。
var cdnCIDRs = mustParseCDNCIDRs([]string{
	// Cloudflare（含 104.16.0.0/13 与老段）
	"104.16.0.0/13", "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
	"103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20",
	"188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15",
	"131.0.72.0/22", "172.64.0.0/13",
	// Fastly
	"23.235.32.0/20", "43.249.72.0/22", "146.75.0.0/16", "151.101.0.0/16",
	"157.52.64.0/18", "167.82.0.0/17", "172.111.64.0/18", "185.31.16.0/22",
	"199.27.72.0/21", "199.232.0.0/16",
	// Akamai
	"23.0.0.0/12", "23.32.0.0/11", "23.64.0.0/10", "96.6.0.0/15",
	"184.24.0.0/13", "184.84.0.0/14", "2.16.0.0/13", "69.192.0.0/15",
	"95.100.0.0/15", "104.64.0.0/10",
	// Amazon CloudFront
	"13.32.0.0/15", "13.35.0.0/16", "13.224.0.0/12", "18.64.0.0/13",
	"52.46.0.0/18", "52.82.128.0/19", "52.222.0.0/17", "54.230.0.0/16",
	"54.239.0.0/16", "64.252.64.0/18", "71.152.0.0/17", "99.86.0.0/16",
	"130.176.0.0/16", "205.251.200.0/19", "216.137.32.0/19", "143.204.0.0/16",
	// Imperva / Incapsula
	"45.60.0.0/16", "103.41.12.0/22",
	"162.216.150.0/24", "192.230.64.0/18", "198.143.56.0/21",
	// 网宿 Wangsu / CDN.ws
	"119.167.0.0/16", "122.228.0.0/16", "180.96.0.0/16", "61.156.0.0/16",
	"14.0.40.0/21", "113.8.0.0/14",
	// 腾讯云 CDN / EdgeOne
	"43.142.0.0/15", "101.32.0.0/14", "129.226.0.0/16", "150.109.0.0/16",
	// 阿里云 CDN
	"47.246.0.0/16", "120.79.0.0/16", "163.181.0.0/16", "198.11.0.0/16",
	// 百度云加速
	"180.97.0.0/16", "180.153.0.0/16", "218.2.0.0/16",
	// 火山引擎 CDN
	"180.101.0.0/16", "223.111.0.0/16",
	// Google / Cloudflare 拨测等兜底
	"8.8.4.0/24", "34.117.0.0/16", "34.149.0.0/16", "34.160.0.0/16",
})

// mustParseCDNCIDRs 解析 CIDR 列表，非法条目忽略（防御式，不 panic）。
func mustParseCDNCIDRs(list []string) []*net.IPNet {
	var out []*net.IPNet
	for _, cidr := range list {
		// 容错：剥离可能混入的说明后缀。
		if i := strings.IndexAny(cidr, " "); i >= 0 {
			cidr = cidr[:i]
		}
		_, ipnet, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		out = append(out, ipnet)
	}
	return out
}

// cdnCNAMEKeywords CNAME 指向这些关键字时判定为 CDN / 对象存储 / 云防护。
var cdnCNAMEKeywords = []string{
	"cdn", "cloudflare", "cloudcdn", "cloudfront", "akamai", "akamaiedge",
	"edgekey", "edgesuite", "fastly", "incapsula", "imperva", "wscdn",
	"wangsu", "wscloudcdn", "chinanetcenter", "ourwebpic", "lxdns",
	"txcdn", "tencent-cloud", "edgeone", "kunlun", "alicdn", "alikunlun",
	"w.kunlun", "cdnhwc1", "cdnhwc2", "huaweicdn", "volccdn", "bytedance",
	"qiniu", "qbox", "upaiyun", "baidubce", "jomaxcdn", "cumulo", "dcdn",
}

// IsCDNIP 判断 IP 是否属于已知 CDN 网段（CIDR 精确匹配 + 旧前缀启发式）。
func IsCDNIP(ip string) bool {
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	for _, n := range cdnCIDRs {
		if n.Contains(p) {
			return true
		}
	}
	for _, pre := range wellKnownCDNPrefixes {
		if len(ip) >= len(pre) && ip[:len(pre)] == pre {
			return true
		}
	}
	return false
}

// IsCDNCNAME 判断 CNAME 链是否指向已知 CDN / 云防护域名。
func IsCDNCNAME(cname string) bool {
	if cname == "" {
		return false
	}
	c := strings.ToLower(strings.TrimSuffix(cname, "."))
	for _, kw := range cdnCNAMEKeywords {
		if strings.Contains(c, kw) {
			return true
		}
	}
	return false
}

// IsLoadBalancedIPs 多 IP 判定：同一主机解析出 >= lbIPThreshold 个 IP 视为负载均衡。
const lbIPThreshold = 3

// IsLoadBalanced 主机解析出多 IP（>= 3，排除单机房双链路误报）即视为负载均衡。
func IsLoadBalanced(ips []string) bool {
	return len(ips) >= lbIPThreshold
}

// cdnHeaderHits HTTP 响应头 / Server 关键字 → CDN 判定。
var cdnHeaderHits = []string{
	"cf-ray", "cf-cache-status", "x-amz-cf-id", "x-amz-cf-pop",
	"x-fastly-request-id", "x-served-by", "x-cache-lb", "x-akamai",
	"x-akamai-request", "x-imforwards", "x-iinfo", "x-cdn", "x-via",
	"x-swift-cachetime", "x-edge-ip", "x-hw-id", "eo-log-uuid",
	"tencent-cdn", "x-nws-log-uuid", "x-bce-error-info", "server:eagleeye",
}

// IsCDNRespHeader 根据 HTTP 响应头判定响应经过 CDN / 云防护。
func IsCDNRespHeader(h http.Header) bool {
	for _, hit := range cdnHeaderHits {
		if strings.Contains(hit, ":") {
			// "server:xxx" 形式：匹配 Server 头值。
			if parts := strings.SplitN(hit, ":", 2); parts[0] == "server" {
				if strings.Contains(strings.ToLower(h.Get("Server")), parts[1]) {
					return true
				}
			}
			continue
		}
		if h.Get(hit) != "" {
			return true
		}
	}
	return false
}
