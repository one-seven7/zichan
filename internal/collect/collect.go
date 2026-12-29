// Package collect 实现各类资产采集器：子域名枚举、DNS 解析、端口扫描、
// HTTP 指纹识别、网络空间测绘平台（FOFA）等。
// 每个采集器实现 Collector 接口，由 engine 统一编排。
package collect

import (
	"context"
	"net"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"zichan/internal/model"
)

// Target 表示一个清洗后的扫描目标。
type Target struct {
	Raw    string   // 用户原始输入
	Root   string   // 归属根（主域名或 IP），用于 Excel 分页与资产归属
	IsIP   bool     // 是否为 IP 目标
	Host   string   // 域名部分（IP 目标与 Root 相同）
	Hosts  []string // 候选主机名（子域名发现产物，供 resolve 使用）
	IPs    []string // 候选 IP（解析产物，供端口扫描使用）
	Probes []Probe  // HTTP 探测端点（供 httpx 使用）
}

// Collector 采集器接口。ctx 取消时应当尽快返回。
type Collector interface {
	// Name 采集器标识（写入 asset.source）。
	Name() string
	// Collect 执行采集，返回发现的资产（无需做去重，engine 统一去重）。
	Collect(ctx context.Context, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error)
}

// Options 一次扫描的共享选项。
type Options struct {
	HTTPTimeout     time.Duration
	HTTPConcurrency int
	PortTimeout     time.Duration
	PortConcurrency int
	DNSConcurrency  int
	TopPorts        []int             // 端口扫描目标端口列表
	Dictionary      []string          // 子域名爆破字典
	KnownPrefixes   []string          // v6.9.0 项目历史子域首段标签（dnsbrute 组合变异用）
	Tools           map[string]string // 外部工具路径/命令设置（tool_* 键，命令可含 {{target}} 占位符）
	ScreenshotDir   string            // 截图保存目录（screenshot_enabled=1 时由引擎注入，空 = 截图关闭）
	RulesPath       string            // v6.18.0: 暴露面规库文件路径（data/rules/exposure.json，空 = 仅内置规则）
	Verbose         bool
	Progress        func(msg string) // 进度回调（可为 nil）
}

// Logf 进度输出。
func (o Options) Logf(format string, args ...any) {
	if o.Progress != nil {
		o.Progress(fmt.Sprintf(format, args...))
	}
}

// ToolPath 解析指定外部工具的路径/命令设置（见 ResolveToolPath）。
// 未配置或解析失败返回空串，调用方自行回退 PATH 检测。
func (o Options) ToolPath(name string) (string, []string) {
	if len(o.Tools) == 0 {
		return "", nil
	}
	return ResolveToolPath(o.Tools[name])
}

// registry 采集器注册表。
var (
	regMu   sync.RWMutex
	registr = map[string]Collector{}
)

// Register 注册采集器。
func Register(c Collector) {
	regMu.Lock()
	defer regMu.Unlock()
	registr[c.Name()] = c
}

// Get 按名获取采集器。
func Get(name string) (Collector, bool) {
	regMu.RLock()
	defer regMu.RUnlock()
	c, ok := registr[name]
	return c, ok
}

// Names 返回全部已注册采集器名称。
func Names() []string {
	regMu.RLock()
	defer regMu.RUnlock()
	out := make([]string, 0, len(registr))
	for k := range registr {
		out = append(out, k)
	}
	return out
}

// 内置采集源名称常量。
const (
	SrcSubfinder    = "subfinder"
	SrcCrtsh        = "crtsh"
	SrcDNSBrute     = "dnsbrute"
	SrcResolve      = "resolve"
	SrcPortScan     = "portscan"
	SrcHTTPProbe    = "httpx"
	SrcNaabu        = "naabu"
	SrcFOFA         = "fofa"
	SrcHunter       = "hunter"
	SrcQuake        = "quake"
	SrcZoomEye      = "zoomeye"
	SrcOneForAll    = "oneforall"
	SrcCensys       = "censys"
	SrcCertspotter  = "certspotter"
	SrcChinaz       = "chinaz"
	SrcIntelX       = "intelx"
	SrcShodan       = "shodan"
	SrcURLScan      = "urlscan"
	SrcNmap         = "nmap"
	SrcImport       = "import" // v6.5 导入资产来源（手工导入 + 存活验证产物）
	SrcJSFind       = "jsfind" // v6.7.0 页面 JS/链接提取的同根域资产来源
	SrcCertSAN      = "certsan" // v6.9.0 TLS 证书 SAN 反哺的同根域资产来源
	SrcSecurityTrails = "securitytrails" // v6.9.0 SecurityTrails 被动 DNS 历史源
	SrcGitHub       = "github" // v6.9.0 GitHub 代码搜索源（子域/内网泄露）
	SrcVirusTotal   = "virustotal" // v6.10.0 VirusTotal 历史子域源（免费 500/天）
)

// AllSources 全部可选采集源（前端展示顺序）。
var AllSources = []string{
	SrcSubfinder, SrcCrtsh, SrcCertspotter, SrcChinaz, SrcIntelX, SrcURLScan,
	SrcSecurityTrails, SrcGitHub, SrcVirusTotal, SrcDDG,
	SrcDNSBrute, SrcResolve, SrcPortScan, SrcNaabu, SrcNmap,
	SrcHTTPProbe, SrcFOFA, SrcHunter, SrcQuake, SrcZoomEye, SrcCensys, SrcShodan,
	SrcOneForAll,
}

// SourceDescriptions 采集源说明（前端展示）。
var SourceDescriptions = map[string]string{
	SrcSubfinder:   "subfinder 被动子域名枚举（未安装时自动降级为内置 DoH 枚举，可在设置页指定工具路径）",
	SrcSecurityTrails: "SecurityTrails 被动 DNS 历史（需在设置页配置 securitytrails_key，检索历史子域）",
	SrcGitHub:      "GitHub 代码搜索（需在设置页配置 github_token，检索公开代码中的子域/内网泄露）",
	SrcVirusTotal:  "VirusTotal 历史子域（需在设置页配置 virustotal_key，免费 500 次/天）",
	SrcDDG:        "DuckDuckGo 搜索引擎子域（设置页 ddg_enabled=1 开启，匿名可用，最佳努力型源）",
	SrcCrtsh:       "crt.sh 证书透明度日志子域名收集",
	SrcCertspotter: "Certspotter 证书透明度子域收集（匿名可用，可配 token 提升配额）",
	SrcChinaz:      "站长之家子域查询（需在设置页配置 chinaz_key）",
	SrcIntelX:      "Intelligence X 情报检索（需在设置页配置 intelx_key）",
	SrcURLScan:     "urlscan.io 记录检索（匿名可用，可配 key 提交扫描）",
	SrcDNSBrute:    "内置字典 DNS 子域名爆破（先扫系统字典再扫自定义：数据目录 dict_subdomains_custom.txt + 各项目字典，导入资产的子域前缀自动进项目字典）",
	SrcResolve:     "DNS 解析 + 泛解析过滤 + CDN 识别",
	SrcPortScan:    "内置 TCP 端口扫描",
	SrcNaabu:       "naabu 端口扫描（未安装时自动降级为内置扫描，可在设置页指定工具路径）",
	SrcNmap:        "nmap 服务指纹识别（-sV 版本探测；未安装时降级内置 banner 抓取，可在设置页指定 tool_nmap）",
	SrcHTTPProbe:   "HTTP(S) 探测：标题 / Server / 状态码（未安装 httpx 时用内置探测，可在设置页指定工具路径）",
	SrcFOFA:        "FOFA 网络空间测绘检索（需在设置页配置 key）",
	SrcHunter:      "鹰图平台（奇安信）测绘检索（需在设置页配置 hunter_key）",
	SrcQuake:       "360 Quake 测绘检索（需在设置页配置 quake_token）",
	SrcZoomEye:     "ZoomEye（知道创宇）测绘检索（需在设置页配置 zoomeye_key）",
	SrcCensys:      "Censys 主机检索（需在设置页配置 censys_id 与 censys_secret）",
	SrcShodan:      "Shodan 测绘检索（需在设置页配置 shodan_key，免费账户无此 API 权限）",
	SrcOneForAll:   "OneForAll 子域收集（外部 Python 工具，可在设置页指定路径/命令）",
}

// LookPath 检测外部工具是否可用，返回绝对路径或空串。
func LookPath(tool string) string {
	p, err := exec.LookPath(tool)
	if err != nil {
		return ""
	}
	return p
}

// 工具路径/命令设置键（设置页「外部工具」区，键名为空值时回退 PATH 检测）。
const (
	SetToolSubfinder = "tool_subfinder"
	SetToolNaabu     = "tool_naabu"
	SetToolHTTPx     = "tool_httpx"
	SetToolOneForAll = "tool_oneforall"
	SetToolNmap      = "tool_nmap"
)

// ResolveToolPath 解析外部工具路径设置：
// - 空值：回退 exec.LookPath（PATH 检测）；
// - 绝对/相对路径：文件存在即用（Windows 下自动补 .exe）；
// - 完整命令（含空格且首个片段是 python/python3/py 等）：支持
//   "python C:\\tools\\oneforall.py {{target}}" 写法，{{target}} 运行时替换为目标。
// 返回 program 与 argsTemplate（nil 表示无附加参数）。
func ResolveToolPath(setting string) (string, []string) {
	// v6.16.0: quote-aware parsing - paths with spaces (C:\Program Files\...)
	// previously broke: quotes were stripped first, then Fields shredded the
	// path into wrong argv. splitQuoted honors quotes; {{target}} still works.
	if segs := splitQuoted(strings.TrimSpace(setting)); len(segs) > 0 {
		prog := segs[0]
		if p := LookPath(prog); p != "" {
			return p, segs[1:]
		}
		if fileExists(prog) {
			return prog, segs[1:]
		}
		// v6.16.1 fix: restore the .exe-append fallback that existed before the
		// quote-aware rework - a setting like C:\tools\naabu resolves to naabu.exe
		// on disk; without it extension-less settings silently fell back to PATH
		// detection and the tool became unavailable (doc comment above promises this).
		if fileExists(prog + ".exe") {
			return prog + ".exe", segs[1:]
		}
		return "", nil
	}
	return "", nil
}


// fileExists 路径存在且为普通文件。
func fileExists(p string) bool {
	if p == "" {
		return false
	}
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir()
}

// newBaseAsset 构造基础资产对象。
func newBaseAsset(projID, root string) *model.Asset {
	return &model.Asset{ProjectID: projID, Root: root, LastSeenAt: time.Now()}
}

// SanitizeHost 去除协议前缀 / 端口 / www 前缀，返回纯主机名。
func SanitizeHost(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, ":"); i >= 0 && strings.Count(s, ":") == 1 {
		// host:port（排除 IPv6）
		if !strings.Contains(s, "]") {
			s = s[:i]
		}
	}
	s = strings.TrimSuffix(s, ".")
	return s
}

// IsIPv4 粗略判断是否为 IPv4。
func IsIPv4(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 3 {
			return false
		}
		for _, ch := range p {
			if ch < '0' || ch > '9' {
				return false
			}
		}
		// 简单数值范围检查
		n := 0
		for _, ch := range p {
			n = n*10 + int(ch-'0')
		}
		if n > 255 {
			return false
		}
	}
	return true
}

// isIPv4Str IsIPv4 的包内简写。
func isIPv4Str(s string) bool { return IsIPv4(s) }

// IsIPv6 判断是否为合法 IPv6 地址（裸地址或 [方括号] 形态，v6.7.1）。
func IsIPv6(s string) bool {
	t := strings.Trim(s, "[]")
	if !strings.Contains(t, ":") {
		return false
	}
	return net.ParseIP(t) != nil
}

// NormalizeIPv6 归一化 IPv6 输入：剥方括号、转标准小写展开形态。
// 非法输入返回空串。
func NormalizeIPv6(s string) string {
	t := strings.Trim(strings.TrimSpace(s), "[]")
	ip := net.ParseIP(t)
	if ip == nil || !strings.Contains(t, ":") {
		return ""
	}
	return ip.String()
}

// splitQuoted splits a tool-path setting into segments honoring double quotes:
// spaces inside quotes stay within a segment; quote-free input keeps Fields
// semantics. v6.16.0: paths with spaces (C:\Program Files\python.exe) previously
// broke because quotes were stripped first, then Fields shredded the path.
func splitQuoted(s string) []string {
	if !strings.Contains(s, "\"") {
		return strings.Fields(s)
	}
	var out []string
	var cur strings.Builder
	inQ := false
	for _, r := range s {
		switch {
		case r == '"':
			if inQ && cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
			inQ = !inQ
		case (r == ' ' || r == '\t') && !inQ:
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}
