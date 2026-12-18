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

	"zichan/internal/collect"
	"zichan/internal/export"
	"zichan/internal/model"
	"zichan/internal/notify"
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
	// v6.10.0 同图标聚类：?icon=<hash> 过滤持有该 favicon 的资产。
	if icon := q.Get("icon"); icon != "" {
		assets, total, err := s.Store.ListAssetsByIcon(pathID(r), icon, limit)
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
		return
	}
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

// handleEventsExport GET /api/events/export —— 事件流导出（v6.12.0）。
// 支持与 /api/events 相同的 project_id / type 过滤；format=json 或 xlsx（默认）。
func (s *Server) handleEventsExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	projectID := q.Get("project_id")
	evType := q.Get("type")
	limit := atoi(q.Get("limit"), 50000)
	if limit > 200000 {
		limit = 200000
	}
	events, _, err := s.Store.ListEvents(projectID, evType, limit, 0)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	names := map[string]string{}
	if projects, err := s.Store.ListProjects(); err == nil {
		for _, p := range projects {
			names[p.ID] = p.Name
		}
	}
	if q.Get("format") == "json" {
		data, err := export.EventsJSON(events, names)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape("事件导出_"+time.Now().Format("20060102_150405")+".json"))
		_, _ = w.Write(data)
		return
	}
	f, err := export.EventsExcel(events, names)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
	w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape("事件导出_"+time.Now().Format("20060102_150405")+".xlsx"))
	_ = f.Write(w)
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
	// v6.9.0：?format=json —— 项目资产 JSON 导出（给 nuclei/爬虫等外部工具消费）。
	if r.URL.Query().Get("format") == "json" {
		data, err := export.FromProjectJSON(s.Store, p)
		if err != nil {
			writeErr(w, 500, "生成 JSON 失败: "+err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(export.JSONFileName(p)))
		_, _ = w.Write(data)
		return
	}
	// v6.13.0：?format=word —— 按模板《公共网络资产整理》导出 Word 整备报告（v6.13.2 起封面不含人员 / 单位信息）。
	if r.URL.Query().Get("format") == "word" {
		data, err := export.FromProjectWord(s.Store, p)
		if err != nil {
			writeErr(w, 500, "生成 Word 报告失败: "+err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
		w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(export.DocFileName(p)))
		_, _ = w.Write(data)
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
	ExposureEnabled    string `json:"exposure_enabled"`    // v6.7.0 高危暴露面探测开关
	RecursiveSubdomain string `json:"recursive_subdomain"`   // v6.7.1 一层递归子域发现开关
	ScanTargetConc     string `json:"scan_target_concurrency"` // v6.9.0 单次扫描内并行目标数（默认 3）
	SecurityTrailsKey  string `json:"securitytrails_key"`  // v6.9.0 SecurityTrails key
	GitHubToken        string `json:"github_token"`        // v6.9.0 GitHub 代码搜索 token
	VirusTotalKey      string `json:"virustotal_key"`     // v6.10.0 VirusTotal key
	APIToken           string `json:"api_token"`          // v6.12.0 程序化调用 Token（空=禁用）
	WebhookURL         string `json:"webhook_url"`         // v6.7.0 事件 Webhook 通知地址
	WebhookSecret      string `json:"webhook_secret"`      // v6.7.0 Webhook 签名头
	WebhookIgnore      string `json:"webhook_ignore"`      // v6.10.0 Webhook 噪音过滤关键词（逗号分隔）
	MaxConcurrentScans string `json:"max_concurrent_scans"` // v6.7.0 全局并发扫描上限（0 = 不限制）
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
	{"exposure_enabled", "text", func(p *settingsPayload) string { return p.ExposureEnabled }},
	{"recursive_subdomain", "text", func(p *settingsPayload) string { return p.RecursiveSubdomain }},
	{"scan_target_concurrency", "text", func(p *settingsPayload) string { return p.ScanTargetConc }},
	{"securitytrails_key", "text", func(p *settingsPayload) string { return p.SecurityTrailsKey }},
	{"github_token", "text", func(p *settingsPayload) string { return p.GitHubToken }},
	{"virustotal_key", "text", func(p *settingsPayload) string { return p.VirusTotalKey }},
	{"api_token", "text", func(p *settingsPayload) string { return p.APIToken }},
	{"webhook_url", "text", func(p *settingsPayload) string { return p.WebhookURL }},
	{"webhook_secret", "text", func(p *settingsPayload) string { return p.WebhookSecret }},
	{"webhook_ignore", "text", func(p *settingsPayload) string { return p.WebhookIgnore }},
	{"max_concurrent_scans", "text", func(p *settingsPayload) string { return p.MaxConcurrentScans }},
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

// ---------- v6.5 导入链路辅助：字典词条提取 / 存活探测 ----------

// probeTarget 待存活验证的导入条目（host:port 已剥离端口尾巴）。
type probeTarget struct {
	host string // 域名或 IP 本身
	isIP bool
	root string // 归属根（IP = 自身；域名 = 按目标串推断）
}

// splitProbeTargets 把待验证条目拆成探测目标列表（域名 / 裸 IP，去重）。
func splitProbeTargets(entries []model.Asset) []probeTarget {
	seen := map[string]bool{}
	var out []probeTarget
	for _, a := range entries {
		raw := a.Host
		if raw == "" {
			raw = a.IP
		}
		raw = collect.SanitizeHost(raw)
		if raw == "" {
			continue
		}
		host, _, isIP, _ := collect.SplitHostPort(raw)
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		t := probeTarget{host: host, isIP: isIP}
		if isIP {
			t.root = host
		} else {
			t.root = importRootFor(host, "")
		}
		out = append(out, t)
	}
	return out
}

// importDictWords 从导入资产（与项目已扫出资产去重后的新条目）提取子域前缀词条（v6.5 需求②）：
// 对每个主机名逐级剥离，产出所有前缀层级，适配三 / 四 / 五级等任意层级域名。
// 例：a.b.example.com（根 example.com）→ [a.b.example.com, a.b.example, a.b, a]；
// 无法确定根时保留最后两段作为根、其余层级全量产出。
func importDictWords(entries []model.Asset) []string {
	seen := map[string]bool{}
	var out []string
	for _, a := range entries {
		h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a.Host)), ".")
		if h == "" || !strings.Contains(h, ".") || net.ParseIP(h) != nil {
			continue
		}
		labels := strings.Split(h, ".")
		// 根段数判定：目标串（Root 为其清洗产物）里能命中的最长后缀；找不到按 2 段兜底。
		rootLabels := 2
		for n := 2; n <= len(labels); n++ {
			cand := strings.Join(labels[len(labels)-n:], ".")
			if strings.Contains(a.Root, cand) {
				rootLabels = n
				break
			}
		}
		for cut := len(labels) - rootLabels; cut >= 1; cut-- {
			prefix := strings.Join(labels[:cut], ".")
			if !seen[prefix] {
				seen[prefix] = true
				out = append(out, prefix)
			}
		}
	}
	return out
}

// mergeDictWords 合并既有词条与新词条（保序去重，新词条追加尾部，上限 5000 防膨胀）。
func mergeDictWords(prev, added []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(prev)+len(added))
	for _, w := range prev {
		if w != "" && !seen[w] {
			seen[w] = true
			out = append(out, w)
		}
	}
	for _, w := range added {
		if w != "" && !seen[w] {
			seen[w] = true
			out = append(out, w)
		}
	}
	if len(out) > 5000 {
		out = out[:5000]
	}
	return out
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
	// v6.5：该预算同时覆盖后续存活验证，从 2s 放宽到 10s（探测阶段另有 60s 独立上限）。
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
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
	// v6.5 需求①：与当前项目已扫出资产去重 ——
	// 域名条目（无端口尾巴）按 host 级去重（扫描入库为「一行一 IP」展开形态，
	// host 已存在即视为重复）；带端口 / IP 条目按精确键（host|port|ip|service）去重。
	// 去重后的新条目才进入入库 / 字典 / 存活验证链路。
	var domainHosts []string
	for i := range kept {
		if a := &kept[i]; a.Host != "" && a.Port == 0 {
			domainHosts = append(domainHosts, a.Host)
		}
	}
	totalKept := len(kept)
	existingHosts, err := s.Store.ExistsHosts(p.ID, domainHosts)
	if err != nil {
		writeErr(w, 500, "读取项目已有资产失败: "+err.Error())
		return
	}
	existing, err := s.Store.GetAssetsByKeys(p.ID, keysOf(kept))
	if err != nil {
		writeErr(w, 500, "读取项目已有资产失败: "+err.Error())
		return
	}
	var fresh []model.Asset
	for _, a := range kept {
		if a.Host != "" && a.Port == 0 {
			if existingHosts[a.Host] {
				continue // 域名已扫出过：重复
			}
		} else if _, dup := existing[a.Host+"|"+strconv.Itoa(a.Port)+"|"+a.IP+"|"+a.Service]; dup {
			continue // 精确键已存在：重复
		}
		fresh = append(fresh, a)
	}
	kept = fresh
	existingDedup := totalKept - len(kept) // 与项目已有资产去重掉的条数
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
	// v6.5 需求②：把去重后新条目的子域前缀合并进项目导入字典（先系统字典后导入字典，重扫时叠加扫描）。
	if newWords := importDictWords(kept); len(newWords) > 0 {
		prev, _ := s.Store.GetImportDict(p.ID)
		if merged := mergeDictWords(prev, newWords); len(merged) > len(prev) {
			if err := s.Store.SetImportDict(p.ID, merged); err != nil {
				fmt.Printf("[导入字典] 写入失败（不影响导入）: %v\n", err)
			}
		}
	}

	// v6.6.1：存活验证移入后台 goroutine——原实现同步阻塞最长 ~70s（DNS 预算 10s +
	// 探测预算 60s 跑满才响应），客户端超时断开后 r.Context() 取消会截断探测且统计
	// 响应丢失，用户拿不到结果容易重复导入。现在立即返回导入统计，探测完成后经
	// WS 总线通知结果。
	notify.Publish(notify.KindLog, p.Name, fmt.Sprintf("手工导入 %d 条，后台存活验证中…", len(kept)))
	go func() {
		// 后台探测不挂 r.Context()：客户端断开不取消，结果仍完整入库并通知。
		pctx, pcancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer pcancel()
		targets := splitProbeTargets(kept)
		hosts := make([]string, 0, len(targets))
		for _, t := range targets {
			if !t.isIP {
				hosts = append(hosts, t.host)
			}
		}
		alive := collect.ProbeHostsAlive(pctx, hosts, 20, 5*time.Second, 2000)
		var probeAssets []model.Asset
		var probeDead int
		for _, t := range targets {
			if pctx.Err() != nil {
				break // 探测超时：剩余条目按原样入库，不再验证
			}
			if t.isIP {
				list, _ := importExpandIP(pctx, p.ID, t.root, []string{t.host})
				probeAssets = append(probeAssets, list...)
				continue
			}
			ips := alive[t.host]
			if len(ips) == 0 {
				probeDead++
				continue // DNS 解析失败 = 不存活，仅保留原始导入条目
			}
			emit := func(host, ip string, port int) {
				a := model.Asset{ProjectID: p.ID, Root: t.root, Host: host, IP: ip, Port: port, Service: collect.ServiceName(port), Source: collect.SrcImport}
				if collect.IsWebPort(port) {
					if assets := collect.ProbeHTTPEndpoint(pctx, host, ip, port, 5*time.Second); len(assets) > 0 {
						a.Scheme, a.Title, a.Server, a.StatusCode = assets[0].Scheme, assets[0].Title, assets[0].Server, assets[0].StatusCode
					}
				}
				probeAssets = append(probeAssets, a)
			}
			// v6.6.1：importPortTail 修复为按 Port 列匹配（原实现找 host 的 ":port"
			// 尾巴永远 miss，是死代码——导入行的端口在 Port 列、host 恒为裸 host/IP）。
			portTail, hasPort := importPortTail(kept, t.host)
			for _, ip := range ips {
				if hasPort {
					emit(t.host, ip, portTail) // 导入条目带明确端口：仅验证该端口
					continue
				}
				for _, port := range collect.ProbeTCPPorts(pctx, ip) {
					emit(t.host, ip, port)
				}
			}
		}
		// 探测产物入库（失败不影响导入主流程）。
		_, _ = s.Store.ImportDomains(p.ID, toPtrAssets(probeAssets))
		msg := fmt.Sprintf("导入资产存活验证完成: 新增 %d / 不存活 %d", len(probeAssets), probeDead)
		_ = s.Store.InsertEvent(&model.AssetEvent{
			ProjectID: p.ID, Type: "first_seen",
			Detail: fmt.Sprintf("手工导入 %d 条资产（解析 %d / 新增 %d / 跳过 %d / 泛解析过滤 %d / 探测新增 %d / 不存活 %d）",
				len(entries)+len(probeAssets), parsed, added, skipped, wildcard, len(probeAssets), probeDead),
		})
		notify.Publish(notify.KindLog, p.Name, msg)
	}()
	writeJSON(w, 200, map[string]any{
		"parsed": parsed, "imported": len(entries), "added": added,
		"duplicate": len(entries) - added, "skipped": skipped, "wildcard": wildcard,
		"dedup": existingDedup,
		"probe": "background",
	})
}

// keysOf 取导入条目的资产键列表（与 store.GetAssetsByKeys 的键序一致）。
func keysOf(entries []model.Asset) []model.AssetKey {
	keys := make([]model.AssetKey, 0, len(entries))
	for i := range entries {
		keys = append(keys, entries[i].Key())
	}
	return keys
}

// importPortTail 从导入条目里找指定 host 的显式端口。
// v6.6.1 修复：原实现找 SplitHostPort(a.Host) 的 ":port" 尾巴永远 miss（导入行的
// 端口在 Port 列、host 恒为裸 host/IP），整段是死代码——「导入带端口只验证该端口」
// 从未生效。现按 Port 列匹配。
func importPortTail(entries []model.Asset, host string) (port int, hasPort bool) {
	for i := range entries {
		a := &entries[i]
		if a.Host == host && a.Port > 0 {
			return a.Port, true
		}
	}
	return 0, false
}

// importExpandIP IP 型条目：端口快扫 + HTTP 指纹，产出资产列表。
// raw 带 :port 时直接验证该端口，否则做 TCP 快扫（TopPorts）；整体产物 Source=import。
func importExpandIP(ctx context.Context, projID, root string, raws []string) ([]model.Asset, int) {
	var out []model.Asset
	dead := 0
	for _, raw := range raws {
		ip, p, _, n := collect.SplitHostPort(raw)
		ports := []int{}
		if p != "" {
			ports = []int{n}
		} else {
			ports = collect.ProbeTCPPorts(ctx, ip)
		}
		if len(ports) == 0 {
			dead++
			continue
		}
		for _, port := range ports {
			a := model.Asset{ProjectID: projID, Root: root, Host: ip, IP: ip, Port: port, Service: collect.ServiceName(port), Source: collect.SrcImport}
			if collect.IsWebPort(port) {
				if assets := collect.ProbeHTTPEndpoint(ctx, ip, ip, port, 5*time.Second); len(assets) > 0 {
					a.Scheme, a.Title, a.Server, a.StatusCode = assets[0].Scheme, assets[0].Title, assets[0].Server, assets[0].StatusCode
				}
			}
			out = append(out, a)
		}
	}
	return out, dead
}

// toPtrAssets 值切片转指针切片（store.SetImportDict / ImportDomains 入参形态）。
func toPtrAssets(in []model.Asset) []model.Asset {
	out := make([]model.Asset, 0, len(in))
	for i := range in {
		out = append(out, in[i])
	}
	return out
}

// ---------- v6.5 项目字典管理 ----------

// dictPayload 字典保存请求体（text 与 words 二选一，words 优先）。
type dictPayload struct {
	Text  string   `json:"text"`  // 整段文本（换行分隔，每行一个词条）
	Words []string `json:"words"` // 词条数组
}

// splitDictWords 解析字典文本为词条（换行/逗号分隔，忽略空行与 # 注释行，去重保序）。
func splitDictWords(text string) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' }) {
		w := strings.TrimSpace(f)
		if w == "" || strings.HasPrefix(w, "#") || seen[w] {
			continue
		}
		seen[w] = true
		out = append(out, w)
	}
	return out
}

// handleGetImportDict GET /api/projects/{id}/dict
func (s *Server) handleGetImportDict(w http.ResponseWriter, r *http.Request) {
	words, err := s.Store.GetImportDict(pathID(r))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if words == nil {
		words = []string{}
	}
	writeJSON(w, 200, map[string]any{"words": words})
}

// handlePutImportDict PUT /api/projects/{id}/dict
func (s *Server) handlePutImportDict(w http.ResponseWriter, r *http.Request) {
	proj, err := s.Store.GetProject(pathID(r))
	if writeStoreErr(w, err) {
		return
	}
	var body dictPayload
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "请求体不是合法 JSON: "+err.Error())
		return
	}
	words := body.Words
	if len(words) == 0 && body.Text != "" {
		words = splitDictWords(body.Text)
	}
	if err := s.Store.SetImportDict(proj.ID, words); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "words": len(words)})
}
