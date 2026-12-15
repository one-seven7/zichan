package web

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/xuri/excelize/v2"

	"zichan/internal/export"
	"zichan/internal/model"
	"zichan/internal/store"
)

// handleListAssets GET /api/projects/{id}/assets
// agg=1 时返回按域名聚合视图：同一域名一行，IP/端口/服务合并为数组。
// tag=xx 过滤含指定标签的资产；响应附 tags 列表（前端筛选下拉用）。
func (s *Server) handleListAssets(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	root := q.Get("root")
	host := q.Get("q")
	tag := q.Get("tag")
	onlyActive := q.Get("active") != "0"
	limit := atoi(q.Get("limit"), 200)
	offset := atoi(q.Get("offset"), 0)
	if q.Get("agg") == "1" {
		rows, total, err := s.Store.ListHostAssets(pathID(r), root, host, tag, onlyActive, limit, offset)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if rows == nil {
			rows = []*store.HostAsset{}
		}
		tags, _ := s.Store.ListAssetTags(pathID(r))
		if tags == nil {
			tags = []string{}
		}
		writeJSON(w, 200, map[string]any{"total": total, "items": rows, "tags": tags})
		return
	}
	assets, total, err := s.Store.ListAssets(pathID(r), root, host, tag, onlyActive, limit, offset)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if assets == nil {
		assets = []*model.Asset{}
	}
	tags, _ := s.Store.ListAssetTags(pathID(r))
	if tags == nil {
		tags = []string{}
	}
	writeJSON(w, 200, map[string]any{"total": total, "items": assets, "tags": tags})
}

// handleListEvents GET /api/projects/{id}/events 或 GET /api/events
// 默认返回按域名聚合视图（一行一个域名，多 IP / 多端口合并，同资产聚合视图）；
// agg=0 时返回逐条明细。
func (s *Server) handleListEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	projectID := q.Get("project_id")
	if id := pathID(r); id != "" {
		projectID = id
	}
	limit := atoi(q.Get("limit"), 100)
	offset := atoi(q.Get("offset"), 0)
	eventType := q.Get("type")
	if q.Get("agg") != "0" {
		groups, total, err := s.Store.ListEventGroups(projectID, eventType, limit, offset)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		// group_count：事件总条数（聚合视图 total 是域名组数，前端两者都展示）。
		groupCount, err := s.Store.CountEvents(projectID)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"total": total, "group_count": groupCount, "items": groups})
		return
	}
	events, total, err := s.Store.ListEvents(projectID, eventType, limit, offset)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if events == nil {
		events = []*model.AssetEvent{}
	}
	writeJSON(w, 200, map[string]any{"total": total, "items": events})
}

// handleExport GET /api/projects/{id}/export —— Excel 下载。
// type=domains 时导出「仅域名」视图（一行一个域名，多 IP / 多端口合并）；
// 默认导出完整明细。
func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	p, err := s.Store.GetProject(pathID(r))
	if writeStoreErr(w, err) {
		return
	}
	domainsOnly := r.URL.Query().Get("type") == "domains"
	var f *excelize.File
	if domainsOnly {
		f, err = export.FromProjectDomains(s.Store, p)
	} else {
		f, err = export.FromProject(s.Store, p)
	}
	if err != nil {
		writeErr(w, 500, "生成 Excel 失败: "+err.Error())
		return
	}
	name := export.FileName(p, domainsOnly)
	w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
	w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(name))
	if err := f.Write(w); err != nil {
		writeErr(w, 500, "写出 Excel 失败: "+err.Error())
	}
}

// settingsPayload 设置更新请求（key 均可省略，省略即清空对应项）。
type settingsPayload struct {
	FOFAEmail     string `json:"fofa_email"`     // 已废弃：仅兼容旧客户端写入，保存时删除该键
	FOFAKey       string `json:"fofa_key"`
	HunterKey     string `json:"hunter_key"`
	QuakeToken    string `json:"quake_token"`
	ZoomEyeKey    string `json:"zoomeye_key"`
	CensysID      string `json:"censys_id"`
	CensysSecret  string `json:"censys_secret"`
	ShodanKey     string `json:"shodan_key"`
	CertspotterTk string `json:"certspotter_token"`
	ChinazKey     string `json:"chinaz_key"`
	IntelXKey     string `json:"intelx_key"`
	URLScanKey    string `json:"urlscan_key"`
	ToolSubfinder string `json:"tool_subfinder"`
	ToolNaabu     string `json:"tool_naabu"`
	ToolHTTPx     string `json:"tool_httpx"`
	ToolOneForAll string `json:"tool_oneforall"`
	ToolNmap      string `json:"tool_nmap"`
	// 功能开关与系统设置（checkbox 语义：勾选=1，取消=空即清除）。
	ScreenshotEnabled  string `json:"screenshot_enabled"`
	SensitiveEnabled   string `json:"sensitive_enabled"`
	EventRetentionDays string `json:"event_retention_days"`
	PortRange          string `json:"port_range"` // 端口扫描范围（如 "80,443,1000-2000"，空 = 内置默认端口表）
}

// settingFields 配置键 -> payload 字段（knownSettings 之外的 tool_* 键允许自由文本）。
var settingFields = []struct {
	key    string
	widget string // text=普通输入 password=密码框
	get    func(p *settingsPayload) string
}{
	{"fofa_key", "password", func(p *settingsPayload) string { return p.FOFAKey }},
	{"hunter_key", "password", func(p *settingsPayload) string { return p.HunterKey }},
	{"quake_token", "password", func(p *settingsPayload) string { return p.QuakeToken }},
	{"zoomeye_key", "password", func(p *settingsPayload) string { return p.ZoomEyeKey }},
	{"censys_id", "text", func(p *settingsPayload) string { return p.CensysID }},
	{"censys_secret", "password", func(p *settingsPayload) string { return p.CensysSecret }},
	{"shodan_key", "password", func(p *settingsPayload) string { return p.ShodanKey }},
	{"certspotter_token", "password", func(p *settingsPayload) string { return p.CertspotterTk }},
	{"chinaz_key", "password", func(p *settingsPayload) string { return p.ChinazKey }},
	{"intelx_key", "password", func(p *settingsPayload) string { return p.IntelXKey }},
	{"urlscan_key", "password", func(p *settingsPayload) string { return p.URLScanKey }},
	{"tool_subfinder", "text", func(p *settingsPayload) string { return p.ToolSubfinder }},
	{"tool_naabu", "text", func(p *settingsPayload) string { return p.ToolNaabu }},
	{"tool_httpx", "text", func(p *settingsPayload) string { return p.ToolHTTPx }},
	{"tool_oneforall", "text", func(p *settingsPayload) string { return p.ToolOneForAll }},
	{"tool_nmap", "text", func(p *settingsPayload) string { return p.ToolNmap }},
	{"screenshot_enabled", "text", func(p *settingsPayload) string { return p.ScreenshotEnabled }},
	{"sensitive_enabled", "text", func(p *settingsPayload) string { return p.SensitiveEnabled }},
	{"event_retention_days", "text", func(p *settingsPayload) string { return p.EventRetentionDays }},
	{"port_range", "text", func(p *settingsPayload) string { return p.PortRange }},
}

// knownSettings 全部支持的平台凭据 / 工具路径名（settings 表键名）。
// fofa_email 已废弃，不再对外暴露；PUT 请求携带时会被删除。
var knownSettings = func() []string {
	out := make([]string, 0, len(settingFields))
	for _, f := range settingFields {
		out = append(out, f.key)
	}
	return out
}()

// handleGetSettings GET /api/settings
func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	out := map[string]string{}
	for _, k := range knownSettings {
		v, _ := s.Store.GetSetting(k)
		out[k] = v
	}
	writeJSON(w, 200, out)
}

// handlePutSettings PUT /api/settings
func (s *Server) handlePutSettings(w http.ResponseWriter, r *http.Request) {
	var p settingsPayload
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		writeErr(w, 400, "请求体不是合法 JSON: "+err.Error())
		return
	}
	// FOFA 已改为仅 key 认证：清理遗留 email 键，避免旧配置继续参与鉴权。
	_ = s.Store.DeleteSetting("fofa_email")
	for _, f := range settingFields {
		v := strings.TrimSpace(f.get(&p))
		if v == "" {
			// 空值 = 清除该项配置（保留库中其他未知键不动）。
			if err := s.Store.DeleteSetting(f.key); err != nil {
				writeErr(w, 500, err.Error())
				return
			}
			continue
		}
		if err := s.Store.SetSetting(f.key, v); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------- 批量导入手工资产 ----------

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
		switch aScheme {
		case "https", "http":
			service = aScheme
		default:
			service = "tcp"
		}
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
func wildcardPool(root string, resolver *net.Resolver, cache map[string][]string) []string {
	if pool, ok := cache[root]; ok {
		return pool
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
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
func hostIPsAllWildcard(host, root string, ips []string, resolver *net.Resolver, cache map[string][]string) bool {
	if root == "" || root == host || len(ips) == 0 {
		return false
	}
	pool := wildcardPool(root, resolver, cache)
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

// handleImportAssets POST /api/projects/{id}/assets/import
// body: {"raw": "a.example.com\nb.example.com,1.2.3.4\nhttps://c.example.com:8443/"}
// 域名条目尝试 DNS 解析补 IP（整体限时 2 秒，失败不阻塞、按纯域名入库）；
// 解析 IP 全部落于根域泛解析池的条目按泛解析产物丢弃。
func (s *Server) handleImportAssets(w http.ResponseWriter, r *http.Request) {
	p, err := s.Store.GetProject(pathID(r))
	if writeStoreErr(w, err) {
		return
	}
	var body importPayload
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "请求体不是合法 JSON: "+err.Error())
		return
	}
	tokens := splitImportTokens(body.Raw)
	if len(tokens) == 0 {
		writeErr(w, 400, "没有可导入的内容")
		return
	}
	if len(tokens) > 5000 {
		writeErr(w, 400, "单次导入上限 5000 条，请分批导入")
		return
	}
	resolver := net.DefaultResolver
	// 逐条解析形态；域名补 DNS（整体限时，超时后剩余域名按纯域名入库）。
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	assets := make([]model.Asset, 0, len(tokens))
	ipsByHost := map[string][]string{}
	skipped, parsed := 0, 0
	for _, tok := range tokens {
		a, ok := parseImportEntry(tok)
		if !ok {
			skipped++
			continue
		}
		parsed++
		if a.Host == "" {
			a.Root = a.IP // 纯 IP / IP:端口：root 即 IP 本身
		} else {
			a.Root = importRootFor(a.Host, p.TargetsRaw)
		}
		if a.Host != "" && a.IP == "" && ctx.Err() == nil {
			if addrs, err := resolver.LookupIPAddr(ctx, a.Host); err == nil {
				seen := map[string]bool{}
				for _, ad := range addrs {
					ip := ad.IP.String()
					if !seen[ip] {
						seen[ip] = true
						ipsByHost[a.Host] = append(ipsByHost[a.Host], ip)
					}
				}
			}
		}
		assets = append(assets, a)
	}
	if parsed == 0 {
		writeErr(w, 400, "全部内容都无法识别为域名 / IP / URL")
		return
	}
	// 泛解析过滤：解析 IP 全部落于 <随机>.<root> 泛解析池 → 视为泛解析产物丢弃。
	wcCache := map[string][]string{}
	kept := make([]model.Asset, 0, len(assets))
	wildcard := 0
	seenEntry := map[string]bool{}
	for i := range assets {
		a := &assets[i]
		if a.Host != "" && hostIPsAllWildcard(a.Host, a.Root, ipsByHost[a.Host], resolver, wcCache) {
			wildcard++
			continue
		}
		// 同批去重：仅保留第一份，重复条目不计入 skipped（用户视角是同一条资产）。
		ek := a.Host + "|" + a.IP + "|" + strconv.Itoa(a.Port) + "|" + a.Service
		if seenEntry[ek] {
			continue
		}
		seenEntry[ek] = true
		kept = append(kept, *a)
	}
	// 入库：域名条目按「一行一 IP」展开（与扫描资产粒度一致）；无解析结果的域名保持纯域名行。
	var entries []model.Asset
	for _, a := range kept {
		if ips := ipsByHost[a.Host]; a.Host != "" && len(ips) > 0 {
			for _, ip := range ips {
				e := a
				e.IP = ip
				entries = append(entries, e)
			}
		} else {
			entries = append(entries, a)
		}
	}
	added, err := s.Store.ImportDomains(p.ID, entries)
	if err != nil {
		writeErr(w, 500, "导入失败: "+err.Error())
		return
	}
	// 记一条导入事件，事件流可见（run_id=0 表示非扫描产生）。
	_ = s.Store.InsertEvent(&model.AssetEvent{
		ProjectID: p.ID, Type: "first_seen",
		Detail: fmt.Sprintf("手工导入 %d 条资产（解析 %d / 新增 %d / 跳过 %d / 泛解析过滤 %d）",
			len(entries), parsed, added, skipped, wildcard),
	})
	writeJSON(w, 200, map[string]any{
		"parsed": parsed, "imported": len(entries), "added": added,
		"duplicate": len(entries) - added, "skipped": skipped, "wildcard": wildcard,
	})
}
