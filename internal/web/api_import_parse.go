// api_import_parse.go — 手工导入的解析辅助（自 api_import.go v6.13.3 拆分）：
// 粘贴文本拆词 / 资产形态解析 / 归属根域推断 / 泛解析 IP 池过滤。
package web

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"zichan/internal/collect"
	"zichan/internal/model"
)

// ipv6Re 粗略 IPv6 判定（含 :: 缩写 / 十六进制段），避免 host:port 拆分时把 IPv6 当域名。
var ipv6Re = regexp.MustCompile(`^[0-9a-fA-F:]+:[0-9a-fA-F:]*(:[0-9a-fA-F]*)*$`)

// domainTokenRe 域名 token 白名单；ipTokenRe 额外放行冒号（IPv6 地址）。
var (
	domainTokenRe = regexp.MustCompile(`^[a-z0-9._-]+$`)
	ipTokenRe     = regexp.MustCompile(`^[a-z0-9._:-]+$`)
)

// importPayload 批量导入请求体。
type importPayload struct {
	Raw string `json:"raw"` // 用户粘贴的文本：域名 / IP / URL 任意混排，换行 / 逗号 / 分号 / 空白分隔均可
}

// splitImportTokens 把粘贴文本拆成单条 token：换行 / 逗号 / 分号 / 制表符 / 空格都视为分隔符。
func splitImportTokens(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ';' || r == '\t' || r == ' '
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// parseImportEntry 解析单条导入内容为资产（不做 DNS / 端口探测）。
// 支持：域名（含子域）、IPv4 / IPv6、scheme://host:port[/path]、host:port。
// root 由调用方填（importRootFor），此处仅做形态解析。
func parseImportEntry(token string) (model.Asset, bool) {
	s := strings.TrimSpace(token)
	if s == "" {
		return model.Asset{}, false
	}
	// 剥离 scheme（保留 scheme 信息用于资产展示）。
	scheme := ""
	for _, p := range []string{"https://", "http://"} {
		if strings.HasPrefix(strings.ToLower(s), p) {
			scheme = p[:len(p)-3]
			s = s[len(p):]
			break
		}
	}
	// 去掉路径 / 查询部分（URL 形态）。
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	// 拆 host 与端口（[IPv6] 方括号形态先去括号；带冒号且非 IPv6 才视为 host:port）。
	hostPort := s
	port := 0
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		hostPort = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	} else if i := strings.LastIndex(s, ":"); i >= 0 && !ipv6Re.MatchString(s) {
		if n, err := strconv.Atoi(s[i+1:]); err == nil && n > 0 && n < 65536 {
			hostPort = s[:i]
			port = n
		}
	}
	hostPort = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostPort)), ".")
	if hostPort == "" {
		return model.Asset{}, false
	}
	// IP 资产：IP 列填充，host 留空（纯 IP 行，前端聚合视图以 IP 归组）。
	isIP := net.ParseIP(hostPort) != nil
	ip := ""
	if isIP {
		ip = hostPort
	}
	// token 白名单：域名段仅允许 [a-z0-9._-]（IP 额外允许冒号，IPv6）；
	// 其余字符（< > / 空格等）视为无效输入直接跳过，避免垃圾 token 入库。
	re := domainTokenRe
	if isIP {
		re = ipTokenRe
	}
	if !re.MatchString(hostPort) {
		return model.Asset{}, false
	}
	// 裸词守卫：非 IP 且不含点的内容（如误粘贴的单词 / 编号）无法构成域名，跳过。
	if !isIP && !strings.Contains(hostPort, ".") {
		return model.Asset{}, false
	}
	// scheme / service 推断与扫描管线一致：显式 scheme 优先，否则按常见端口猜。
	aScheme := scheme
	if aScheme == "" && port != 0 {
		switch port {
		case 443, 8443, 8444, 9443, 2083, 4443:
			aScheme = "https"
		case 80, 8080, 8000, 8888, 9090:
			aScheme = "http"
		}
	}
	service := ""
	if port != 0 {
		// v6.16.0 fix: must match what scan products produce (collect.ServiceName) -
		// scheme-based naming ("http" for 8888, "tcp" for 22) never matched the
		// scanner's next-round rows, so diff's service-retirement rule turned every
		// imported port row into a permanent ghost "removed".
		service = collect.ServiceName(port)
	}
	return model.Asset{
		Root:    "",
		Host:    hostPort,
		IP:      ip,
		Port:    port,
		Service: service,
		Scheme:  aScheme,
	}, true
}

// importRootFor 取导入 host 的归属根域：优先匹配项目目标（targets_raw 中命中该 host 的目标），
// 无匹配时按注册域规则截取（处理 com.cn / co.uk 等常见二级后缀），IP 直接原样。
func importRootFor(host, targetsRaw string) string {
	if host == "" || net.ParseIP(host) != nil {
		return host
	}
	lh := strings.ToLower(host)
	for _, t := range strings.FieldsFunc(targetsRaw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ';' || r == ' ' || r == '\t'
	}) {
		t = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(t)), ".")
		if t == "" || net.ParseIP(t) != nil {
			continue // IP 目标无法承载域名归属
		}
		if lh == t || strings.HasSuffix(lh, "."+t) {
			return t
		}
	}
	return importRegisteredDomain(lh)
}

// importRegisteredDomain 按常见二级后缀表截取注册域（口径与 collect.rootDomain 一致的独立实现，
// 避免 web 包反向依赖 collect）。例：a.b.example.com → example.com；x.gov.cn → x.gov.cn。
func importRegisteredDomain(host string) string {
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
	if secondLevel[parts[n-2]+"."+parts[n-1]] && n >= 3 {
		return strings.Join(parts[n-3:], ".")
	}
	return parts[n-2] + "." + parts[n-1]
}

// importNonce 生成 8 位随机 hex，用于泛解析探测的随机子域名前缀。
func importNonce() string {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// wildcardPool 探测根域的泛解析 IP 池（解析 <随机前缀>.<root>，每个根域只探测一次并缓存；
// 探测失败缓存空池，避免同一轮重复请求）。网络异常时返回空池 = 不过滤（宁多勿漏）。
func wildcardPool(root string, resolver *net.Resolver, cache map[string][]string, reqCtx context.Context) []string {
	if pool, ok := cache[root]; ok {
		return pool
	}
	// v6.16.0 fix: derive the per-probe deadline from the REQUEST context instead
	// of context.Background() - previously N distinct roots x 3s serial probes
	// bypassed the documented 10s budget entirely and kept burning DNS time after
	// the client disconnected.
	if err := reqCtx.Err(); err != nil {
		cache[root] = nil
		return nil
	}
	ctx, cancel := context.WithTimeout(reqCtx, 3*time.Second)
	defer cancel()
	var pool []string
	addrs, err := resolver.LookupIPAddr(ctx, "xd-"+importNonce()+"."+root)
	if err == nil {
		for _, a := range addrs {
			pool = append(pool, a.IP.String())
		}
	}
	cache[root] = pool
	return pool
}

// hostIPsAllWildcard 判断 host 解析出的 IP 是否全部落在其根域的泛解析池中。
func hostIPsAllWildcard(host, root string, ips []string, resolver *net.Resolver, cache map[string][]string, reqCtx context.Context) bool {
	if root == "" || root == host || len(ips) == 0 {
		return false
	}
	pool := wildcardPool(root, resolver, cache, reqCtx)
	if len(pool) == 0 {
		return false
	}
	poolSet := map[string]bool{}
	for _, p := range pool {
		poolSet[p] = true
	}
	for _, ip := range ips {
		if !poolSet[ip] {
			return false
		}
	}
	return true
}
