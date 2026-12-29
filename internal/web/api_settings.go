// api_settings.go — 平台凭据 / 功能开关 / 系统设置 API（自 api_extra.go v6.13.3 拆分）。
package web

import (
	"encoding/json"
	"net/http"
	"strings"
)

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
	ExposureEnabled    string `json:"exposure_enabled"`        // v6.7.0 高危暴露面探测开关
	RecursiveSubdomain string `json:"recursive_subdomain"`     // v6.7.1 一层递归子域发现开关
	ScanTargetConc     string `json:"scan_target_concurrency"` // v6.9.0 单次扫描内并行目标数（默认 3）
	SecurityTrailsKey  string `json:"securitytrails_key"`      // v6.9.0 SecurityTrails key
	GitHubToken        string `json:"github_token"`            // v6.9.0 GitHub 代码搜索 token
	VirusTotalKey      string `json:"virustotal_key"`          // v6.10.0 VirusTotal key
	APIToken           string `json:"api_token"`               // v6.12.0 程序化调用 Token（空=禁用）
	WebhookURL         string `json:"webhook_url"`             // v6.7.0 事件 Webhook 通知地址
	WebhookSecret      string `json:"webhook_secret"`          // v6.7.0 Webhook 签名头
	WebhookIgnore      string `json:"webhook_ignore"`          // v6.10.0 Webhook 噪音过滤关键词（逗号分隔）
	AlertFlapDedupMin  string `json:"alert_flap_dedup_min"`    // v6.17.0 事件抖动抑制窗口（分钟，0=关）
	AlertQuietHours    string `json:"alert_quiet_hours"`       // v6.17.0 静默时段（"23:00-08:00"，空=关）
	PathDict           string `json:"path_dict"`              // v6.17.0 路径字典（逗号/换行分隔，/admin 或 /admin::关键词）
	ReportLogo         string `json:"report_logo"`             // v6.17.0 Word 封面 Logo（PNG data URL，≤512KB）
	DDGEnabled         string `json:"ddg_enabled"`             // v6.17.0 DuckDuckGo 子域源开关（1=启用）
	EntityDiscovery    string `json:"entity_discovery_enabled"` // v6.18.0 主体发现开关（1=启用，候选主域人工确认后入扫描）
	CrawlEnabled       string `json:"crawl_enabled"`           // v6.18.0 站内爬虫开关（1=启用）
	CrawlMaxDepth      string `json:"crawl_max_depth"`         // v6.18.0 爬虫最大深度（默认 2，上限 5）
	CrawlMaxURLs       string `json:"crawl_max_urls"`          // v6.18.0 单目标 URL 上限（默认 200，上限 2000）
	OriginDetectEnabled string `json:"origin_detect_enabled"`  // v6.18.0 CDN 源站检测开关（1=启用）
	PortScanMode       string `json:"port_scan_mode"`          // v6.18.0 端口扫描模式（auto/connect/naabu，默认 auto）
	UdpPorts           string `json:"udp_ports"`               // v6.18.0 UDP 探测端口清单（逗号分隔，空=内置探针全表）
	UdpSsdpProbe       string `json:"udp_ssdp_probe"`          // v6.18.0 SSDP 探测开关（1=启用 1900，默认关——探测包可能被当放大媒介）
	MaxConcurrentScans string `json:"max_concurrent_scans"`    // v6.7.0 全局并发扫描上限（0 = 不限制）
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
	{"alert_flap_dedup_min", "text", func(p *settingsPayload) string { return p.AlertFlapDedupMin }},
	{"alert_quiet_hours", "text", func(p *settingsPayload) string { return p.AlertQuietHours }},
	{"path_dict", "text", func(p *settingsPayload) string { return p.PathDict }},
	{"report_logo", "text", func(p *settingsPayload) string { return p.ReportLogo }},
	{"ddg_enabled", "text", func(p *settingsPayload) string { return p.DDGEnabled }},
	{"entity_discovery_enabled", "text", func(p *settingsPayload) string { return p.EntityDiscovery }},
	{"crawl_enabled", "text", func(p *settingsPayload) string { return p.CrawlEnabled }},
	{"crawl_max_depth", "text", func(p *settingsPayload) string { return p.CrawlMaxDepth }},
	{"crawl_max_urls", "text", func(p *settingsPayload) string { return p.CrawlMaxURLs }},
	{"origin_detect_enabled", "text", func(p *settingsPayload) string { return p.OriginDetectEnabled }},
	{"port_scan_mode", "text", func(p *settingsPayload) string { return p.PortScanMode }},
	{"udp_ports", "text", func(p *settingsPayload) string { return p.UdpPorts }},
	{"udp_ssdp_probe", "text", func(p *settingsPayload) string { return p.UdpSsdpProbe }},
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
	// v6.16.0: one GetAllSettings query instead of 34 sequential GetSetting calls.
	all, err := s.Store.GetAllSettings()
	out := map[string]string{}
	if err == nil {
		for _, k := range knownSettings {
			out[k] = all[k]
		}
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
