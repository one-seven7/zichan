// Package model 定义 zichan 的核心数据模型。
package model

import "time"

// Project 表示一个资产收集项目。
// 用户创建项目时输入若干主域名 / IP，工具针对这些目标做收集与持续监控。
type Project struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`         // 项目名，唯一
	Remark      string    `json:"remark"`       // 备注
	TargetsRaw  string    `json:"targets_raw"`  // 用户原始输入（逗号/换行分隔的主域名或 IP）
	SourcesJSON string    `json:"sources_json"` // 启用的采集源（JSON 数组字符串）
	IntervalMin int       `json:"interval_min"` // 定时重扫间隔（分钟，0 表示不自动重扫）
	CronSpec    string    `json:"cron_spec"`    // v6.17.0 cron 计划任务（5 段式，非空时优先于 interval）
	Status      string    `json:"status"`       // idle / running / error
	LastScanAt  *time.Time `json:"last_scan_at"` // 最近一次扫描完成时间
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Asset 表示一条资产记录（子域名 / IP / 端口的组合）。
// 同一项目内 (Host, IP, Port, Service) 唯一。
type Asset struct {
	ID          int64      `json:"id"`
	ProjectID   string     `json:"project_id"`
	Root        string     `json:"root"`         // 归属的主域名 / IP 目标（用于 Excel 分页）
	Host        string     `json:"host"`         // 域名或 IP；纯端口型资产为 ""
	IP          string     `json:"ip"`           // 解析出的 IP；未知为 ""
	Port        int        `json:"port"`         // 0 表示无端口（纯域名资产）
	Service     string     `json:"service"`      // 端口服务名（http/https/ssh/...）
	Scheme      string     `json:"scheme"`       // http / https / 空
	Title       string     `json:"title"`        // HTTP 标题
	Server      string     `json:"server"`       // Server 响应头
	StatusCode  int        `json:"status_code"`  // HTTP 状态码
	CDN         bool       `json:"cdn"`          // 疑似 CDN / 负载均衡
	Source      string     `json:"source"`       // 首次发现来源（subfinder/crtsh/dnsbrute/portscan/fofa/httpx...）
	Extra       string     `json:"extra"`        // 附加信息 JSON（FOFA banner 等）
	FirstSeenAt time.Time  `json:"first_seen_at"`
	LastSeenAt  time.Time  `json:"last_seen_at"`
	RemovedAt   *time.Time `json:"removed_at,omitempty"` // 非空表示本轮扫描未再发现（已移除）
	// LastChangeType 最近一次扫描相对上轮的变动类型：
	// first_seen(新增) / back(恢复上线) / changed(变更) / removed(下线) / ""(无变动)。
	// 用于前端与导出标色：变动标红、新增/恢复标绿。
	LastChangeType string `json:"last_change_type"`
	Fingerprint    string `json:"fingerprint"`  // 服务指纹（nmap -sV 识别的 product/version 等）
	Screenshot     string `json:"screenshot"`   // 截图相对路径（data/screenshots/ 下文件名，空 = 无）
	Leaks          string `json:"leaks"`        // 敏感信息泄露发现 JSON（[{rule,match,excerpt}]，空 = 无）
	Tags           string `json:"tags"`           // 用户自定义标签（逗号分隔，人工维护，扫描不覆盖）
	Note           string `json:"note"`           // 用户自定义备注（人工维护，扫描不覆盖）
	// v6.7.0 资产增强采集字段（空 = 未采集/不适用）：
	Tech       string     `json:"tech"`        // 技术栈指纹（逗号分隔：框架/CMS/语言/中间件）
	TLSIssuer  string     `json:"tls_issuer"`  // TLS 证书颁发者（CN/O）
	TLSNotAfter *time.Time `json:"tls_not_after,omitempty"` // TLS 证书有效期截止
	Exposure   string     `json:"exposure"`    // 高危暴露面命中（JSON 数组：[{path,title}]）
	BodyHash   string     `json:"body_hash"`   // v6.10.0 HTTP 响应体 hash（内容篡改监控）
	// v6.18.0 CDN 源站检测（多线索打分 + Host/SNI 主动确认，空 = 未检出）：
	OriginIP         string `json:"origin_ip"`
	OriginConfidence string `json:"origin_confidence"` // high / medium / low
	OriginEvidence   string `json:"origin_evidence"`   // JSON 数组（证据条目）
}

// AssetKey 用于资产去重的业务键。
type AssetKey struct {
	Host    string
	IP      string
	Port    int
	Service string
}

// Key 返回该资产的去重键。
func (a *Asset) Key() AssetKey {
	return AssetKey{Host: a.Host, IP: a.IP, Port: a.Port, Service: a.Service}
}

// ScanRun 表示一次扫描任务执行记录。
type ScanRun struct {
	ID         int64      `json:"id"`
	ProjectID  string     `json:"project_id"`
	Status     string     `json:"status"` // running / done / error
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at"`
	Total      int        `json:"total"`  // 本轮资产数
	Added      int        `json:"added"`  // 较上轮新增
	Removed    int        `json:"removed"` // 较上轮移除
	Changed    int        `json:"changed"` // 较上轮变更
	Message    string     `json:"message"` // 错误或摘要信息
	Progress   int        `json:"progress"` // 扫描进度百分比 0~100（running 时有意义）
	Stage      string     `json:"stage"`    // 当前扫描阶段描述（如「子域名收集 (2/3)」）
}

// AssetEvent 表示一条资产变动事件。
type AssetEvent struct {
	ID        int64     `json:"id"`
	ProjectID string    `json:"project_id"`
	RunID     int64     `json:"run_id"`
	Type      string    `json:"type"` // first_seen / removed / changed / back
	AssetKey  string    `json:"asset_key"`
	Host      string    `json:"host"` // 事件关联资产的域名（便于前端分列展示）
	IP        string    `json:"ip"`   // 事件关联资产的 IP
	Port      int       `json:"port"` // 事件关联资产的端口（0 = 无）
	Detail    string    `json:"detail"` // 变更描述
	CreatedAt time.Time `json:"created_at"`
}

// Setting 是一个键值配置（FOFA key、全局开关等）。
type Setting struct {
	Key       string    `json:"key"`
	Value     string    `json:"value"`
	UpdatedAt time.Time `json:"updated_at"`
}

// WorkStat 用于仪表盘的工作量统计。
type WorkStat struct {
	Date      string `json:"date"` // YYYY-MM-DD
	Scans     int    `json:"scans"`
	Assets    int    `json:"assets"`
	Events    int    `json:"events"`
	ToolCalls int    `json:"tool_calls"`
}
