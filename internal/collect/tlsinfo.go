package collect

// tlsinfo.go — TLS 证书采集（v6.7.0）：对 TLS 端口做一次握手，提取颁发者 /
// 有效期 / SAN 域名。SAN 域名可反哺子域发现（同根域的候选），有效期供前端
// 临期告警展示。纯标准库 crypto/tls，无新依赖。

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"zichan/internal/model"
)

// TLSPortSet 值得做 TLS 证书采集的端口（https 类；其余端口多为明文服务）。
var TLSPortSet = map[int]bool{
	443: true, 4443: true, 2053: true, 2083: true, 2087: true, 2096: true,
	8443: true, 8444: true, 8843: true, 9443: true, 10443: true,
	7443: true, 44300: true,
}

// IsTLSPort 判断端口是否值得做 TLS 证书采集。
func IsTLSPort(port int) bool { return TLSPortSet[port] }

// TLSCert 一次 TLS 握手采集到的证书信息。
type TLSCert struct {
	Issuer   string   // 颁发者（优先 O，缺省 CN）
	NotAfter time.Time // 有效期截止
	SANs     []string  // SAN 域名列表（可能为空）
	SelfSigned bool    // 自签名（Issuer==Subject）
}

// GrabTLSCert 对 host:port 做一次 TLS 握手采集证书信息。
// host 为 SNI（域名形态传域名，IP 直传 IP）；InsecureSkipVerify 与资产测绘口径一致。
func GrabTLSCert(ctx context.Context, host, ip string, port int, timeout time.Duration) (*TLSCert, error) {
	sni := host
	if sni == "" {
		sni = ip
	}
	addr := net.JoinHostPort(sni, strconv.Itoa(port))
	// IP 直连（域名解析失败时回退 IP；SNI 仍用 host 保持证书匹配语义）
	d := &net.Dialer{Timeout: timeout}
	tlsDialer := &tls.Dialer{
		NetDialer: d,
		Config: &tls.Config{
			InsecureSkipVerify: true, // 资产测绘场景：接受自签名/过期证书，采集即目的
			ServerName:         sni,
		},
	}
	conn, err := tlsDialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	tc, ok := conn.(*tls.Conn)
	if !ok {
		return nil, context.Canceled
	}
	// 握手超时兜底
	_ = tc.SetDeadline(time.Now().Add(timeout))
	cs := tc.ConnectionState()
	certs := cs.PeerCertificates
	if len(certs) == 0 {
		return nil, context.Canceled
	}
	leaf := certs[0]
	c := &TLSCert{NotAfter: leaf.NotAfter, SelfSigned: leaf.Issuer.String() == leaf.Subject.String()}
	if len(leaf.Issuer.Organization) > 0 && leaf.Issuer.Organization[0] != "" {
		c.Issuer = leaf.Issuer.Organization[0]
	} else if leaf.Issuer.CommonName != "" {
		c.Issuer = leaf.Issuer.CommonName
	} else {
		c.Issuer = "unknown"
	}
	for _, dns := range leaf.DNSNames {
		dns = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(dns), "."))
		if dns != "" {
			c.SANs = append(c.SANs, dns)
		}
	}
	return c, nil
}

// AppendExtra 向资产 extra（JSON 对象）合并一个键值（保留既有键，如 cname/favicon）。
// 解析失败或空 extra 时新建对象。
func AppendExtra(extra, key string, val any) string {
	m := map[string]any{}
	if extra != "" {
		_ = json.Unmarshal([]byte(extra), &m)
	}
	m[key] = val
	b, err := json.Marshal(m)
	if err != nil {
		return extra
	}
	return string(b)
}

// ApplyTLSScan 对资产列表做 TLS 证书采集（v6.7.0）：仅 TLS 端口（或 https scheme）
// 的资产执行，并发受 opt.HTTPConcurrency 限制。命中时填充 TLSIssuer/TLSNotAfter，
// SAN 域名并入 extra（键 san）。失败静默跳过（证书采集是尽力而为的增强）。
// v6.7.1：加 90s 总体预算——测绘源可能带回大量实际不可达的 https 资产，
// 逐个 8s 拨号会在扫描尾部拖出不可接受的耗时。
func ApplyTLSScan(ctx context.Context, assets []*model.Asset, opt Options) {
	var targets []*model.Asset
	for _, a := range assets {
		if a.Port > 0 && (IsTLSPort(a.Port) || a.Scheme == "https") {
			targets = append(targets, a)
		}
	}
	if len(targets) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	timeout := opt.HTTPTimeout
	if timeout <= 0 || timeout > 8*time.Second {
		timeout = 8 * time.Second
	}
	sem := make(chan struct{}, maxInt(1, opt.HTTPConcurrency))
	var wg sync.WaitGroup
	for _, a := range targets {
		a := a
		wg.Add(1)
		sem <- struct{}{}
		go func(a *model.Asset) {
			defer wg.Done()
			defer func() { <-sem }()
			host := a.Host
			if host == "" {
				host = a.IP
			}
			c, err := GrabTLSCert(ctx, host, a.IP, a.Port, timeout)
			if err != nil || c == nil {
				return
			}
			a.TLSIssuer = c.Issuer
			na := c.NotAfter
			a.TLSNotAfter = &na
			if len(c.SANs) > 0 {
				a.Extra = AppendExtra(a.Extra, "san", c.SANs)
			}
			if c.SelfSigned {
				a.Extra = AppendExtra(a.Extra, "self_signed", true)
			}
		}(a)
	}
	wg.Wait()
}

// ExtractSANHosts 从资产列表的 extra.san 收集同根域的 SAN 域名候选
//（v6.9.0 闭环：证书里出现的同根域反哺子域发现——已采集未利用的现成来源）。
// exclude 为已见 host 集合（本轮候选/已知资产），命中排除；返回候选 ≤100。
func ExtractSANHosts(assets []*model.Asset, root string, exclude map[string]bool) []string {
	if root == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, a := range assets {
		sans := extraStringList(a.Extra, "san")
		for _, h := range sans {
			h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
			if h == "" || seen[h] || exclude[h] {
				continue
			}
			if !rootSuffix(h, root) || h == root {
				continue
			}
			seen[h] = true
			out = append(out, h)
			if len(out) >= 100 {
				return out
			}
		}
	}
	return out
}

// extraStringList 从资产 extra（JSON 对象）读取字符串数组键。
func extraStringList(extra, key string) []string {
	if extra == "" {
		return nil
	}
	var m map[string]any
	if json.Unmarshal([]byte(extra), &m) != nil {
		return nil
	}
	v, ok := m[key].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(v))
	for _, x := range v {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// x509 保持引用（Issuer/Subject 字符串比较使用）
var _ = x509.UnknownAuthorityError{}
