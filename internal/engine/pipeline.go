// Package engine 实现扫描流水线编排、资产变动对比与定时监控调度器。
package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"zichan/internal/collect"
	"zichan/internal/model"
	"zichan/internal/notify"
	"zichan/internal/store"
)

// Pipeline 扫描流水线。
type Pipeline struct {
	Store   *store.Store
	Cfg     *EngineConfig
	DBPath  string // 数据库文件路径（截图目录 = 同目录下 screenshots/）
	DataDir string // 数据目录（数据库所在目录；子域名字典自定义词条 = 该目录下 dict_subdomains_custom.txt）

	// Cancels 进行中扫描的取消句柄注册表（v6.6.1 新增）。web 手动触发与
	// scheduler 定时触发的扫描共用，stop 端点据此取消扫描。
	Cancels *CancelRegistry

	// Gate 全局并发扫描闸门（v6.7.0）：限制同时进行的扫描数（max_concurrent_scans）。
	Gate *scanGate
}

// // // EngineConfig 引擎运行参数（来自应用配置）。
type EngineConfig struct {
	HTTPTimeout     time.Duration
	HTTPConcurrency int
	PortTimeout     time.Duration
	PortConcurrency int
	DNSConcurrency  int
	MaxTargets      int
}

// ScanSummary 一次扫描的结果摘要。
type ScanSummary struct {
	RunID    int64         `json:"run_id"`
	Total    int           `json:"total"`
	Added    int           `json:"added"`
	Removed  int           `json:"removed"`
	Changed  int           `json:"changed"`
	Duration time.Duration `json:"-"`
	Message  string        `json:"message"`
}

// CancelHandle 一次扫描的取消句柄（指针身份用于安全清理，避免旧扫描删掉新扫描的句柄）。
type CancelHandle struct {
	Cancel context.CancelFunc
}

// CancelRegistry 进行中扫描取消句柄注册表（项目 ID → 句柄），web 手动触发与
// scheduler 定时触发的扫描共用：stop 端点据此取消（修复定时扫描无法停止），
// 扫描结束后按句柄身份删除（修复旧 goroutine 删新句柄的竞态）。
type CancelRegistry struct {
	mu sync.Mutex
	m  map[string]*CancelHandle
}

// NewCancelRegistry 构造注册表。
func NewCancelRegistry() *CancelRegistry { return &CancelRegistry{m: map[string]*CancelHandle{}} }

// Store 注册/覆盖项目当前扫描的取消句柄，返回句柄供结束后按身份删除。
func (r *CancelRegistry) Store(id string, cancel context.CancelFunc) *CancelHandle {
	h := &CancelHandle{Cancel: cancel}
	r.mu.Lock()
	r.m[id] = h
	r.mu.Unlock()
	return h
}

// Load 取项目当前在册句柄。
func (r *CancelRegistry) Load(id string) (*CancelHandle, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	h, ok := r.m[id]
	return h, ok
}

// Delete 仅当在册句柄仍是 h 时删除（防止旧扫描 goroutine 清掉新扫描的句柄）。
func (r *CancelRegistry) Delete(id string, h *CancelHandle) {
	r.mu.Lock()
	if r.m[id] == h {
		delete(r.m, id)
	}
	r.mu.Unlock()
}

// defaultSources 未勾选任何源时的默认采集源集合。
var defaultSources = []string{
	collect.SrcSubfinder, collect.SrcCrtsh, collect.SrcDNSBrute,
	collect.SrcResolve, collect.SrcPortScan, collect.SrcHTTPProbe,
}

// progressTracker 扫描进度跟踪：按目标数 × 阶段权重折算 0~100 百分比并落库。
// 阶段权重：子域名 30%、解析 15%、端口 20%、HTTP 15%、测绘 10%、入库 10%。
// 每完成一个目标的某阶段推进 (该阶段权重/目标数)。
type progressTracker struct {
	st    *store.Store
	runID int64
	total int
	cur   int
	mu    sync.Mutex
	done  float64 // 已累积的阶段权重
	unit  map[string]float64
}

func newProgressTracker(st *store.Store, runID int64, total int) *progressTracker {
	if total <= 0 {
		total = 1
	}
	t := &progressTracker{st: st, runID: runID, total: total, unit: map[string]float64{}}
	for _, w := range []struct {
		name string
		wei  float64
	}{{"sub", 30}, {"resolve", 15}, {"port", 20}, {"http", 15}, {"cyber", 10}, {"persist", 10}} {
		t.unit[w.name] = w.wei / float64(total)
	}
	return t
}

// advance 推进某阶段的进度（每目标调用一次），stage 描述写入 run 记录。
func (t *progressTracker) advance(stage string, phase string) {
	t.mu.Lock()
	t.done += t.unit[phase]
	pct := int(t.done)
	if pct > 99 {
		pct = 99 // 收尾由 FinishRun 置 100
	}
	t.cur = pct
	t.mu.Unlock()
	_ = t.st.UpdateRunProgress(t.runID, pct, stage)
}

// setStage 仅更新阶段描述不动百分比（如「收集完成，入库中」）。
func (t *progressTracker) setStage(stage string, pct int) {
	t.mu.Lock()
	t.cur = pct
	t.mu.Unlock()
	_ = t.st.UpdateRunProgress(t.runID, pct, stage)
}

// scanLimit 读全局并发扫描上限设置（max_concurrent_scans，≤0 = 不限制）。
func (p *Pipeline) scanLimit() int {
	v, _ := p.Store.GetSetting("max_concurrent_scans")
	n, _ := strconv.Atoi(strings.TrimSpace(v))
	if n < 0 {
		return 0
	}
	return n
}

// filterQuotaSources 免费配额源保护（v6.12.0）：virustotal（500/天）/ securitytrails
// （50/月）每个项目 24h 只实际查询一次——settings 记录查询时间戳，24h 内跳过。
// 跳过轮次里该源不产出候选，但库内历史子域资产不受影响（不标 removed）。
func (p *Pipeline) filterQuotaSources(proj *model.Project, enabled []string) []string {
	const quotaTTL = 24 * time.Hour
	out := make([]string, 0, len(enabled))
	now := fmtTimeInt(time.Now().Unix())
	for _, src := range enabled {
		if src == collect.SrcVirusTotal || src == collect.SrcSecurityTrails {
			// v6.16.0 fix: only consume the 24h quota slot when an API key is
			// configured - previously the timestamp was written even with no key,
			// so enabling the source then adding a key left it skipped for 24h.
			if k, _ := p.Store.GetSetting(src + "_key"); k == "" {
				continue
			}
			key := "qt_cache_" + src + "_" + proj.ID
			if v, _ := p.Store.GetSetting(key); v != "" {
				if ts, err := strconv.ParseInt(v, 10, 64); err == nil && time.Since(time.Unix(ts, 0)) < quotaTTL {
					logLine(proj.Name, "[quota] "+src+" 24h 内已查询过，本轮跳过（免费配额保护）")
					continue
				}
			}
			_ = p.Store.SetSetting(key, now)
		}
		out = append(out, src)
	}
	return out
}

// fmtTimeInt unix 秒转字符串。
func fmtTimeInt(n int64) string { return strconv.FormatInt(n, 10) }

// targetConcurrency 读单次扫描内的并行目标数（scan_target_concurrency，默认 3，
// ≤1 = 串行——v6.9.0 多目标/CIDR 场景整轮耗时≈除以该值，硬上限 10）。
func (p *Pipeline) targetConcurrency() int {
	v, _ := p.Store.GetSetting("scan_target_concurrency")
	n, _ := strconv.Atoi(strings.TrimSpace(v))
	if n <= 0 {
		return 3
	}
	if n > 10 {
		return 10
	}
	return n
}

// normalizeService 归一化服务名，保证同一资产在不同来源下生成一致的入库键：
// - 大小写统一小写（Censys 返回 "HTTPS" 等大写形式）；
// - "http/https" 用端口推断（80→http，443→https，其余端口 https 优先 http）；
// - 空服务名按端口推断；
// - 端口为 0（纯域名资产）时统一为空串。
func normalizeService(service string, port int) string {
	s := strings.ToLower(strings.TrimSpace(service))
	switch s {
	case "http", "https", "http/https", "https/http":
		return collect.ServiceName(port)
	case "":
		if port > 0 {
			return collect.ServiceName(port)
		}
		return ""
	case "tcp":
		return collect.ServiceName(port)
	}
	return s
}

// Scan 执行一次完整扫描：
// 目标解析 → 子域名收集 → DNS 解析(泛解析过滤) → 端口扫描 → HTTP 探测 → FOFA → 入库 → 变动 diff。
func (p *Pipeline) Scan(ctx context.Context, proj *model.Project) (summary *ScanSummary, err error) {
	started := time.Now()
	targets := ParseTargets(proj.TargetsRaw, p.Cfg.MaxTargets)
	if len(targets) == 0 {
		return nil, fmt.Errorf("项目无有效目标")
	}
	// v6.7.0：全局并发扫描闸门（max_concurrent_scans 设置，0/空=不限制）。
	// 在 CAS 之前排队：web 触发的扫描在后台 goroutine 里等待、scheduler 定时扫描
	// 同样排队；排队期间 ctx 取消（stop）直接失败收尾，不占用扫描权。
	if limit := p.scanLimit(); limit > 0 {
		p.Gate.setMax(limit)
		if !p.Gate.acquire(ctx) {
			return nil, fmt.Errorf("扫描已取消（排队等待并发额度时）")
		}
		defer p.Gate.release()
	}
	// CAS 抢占扫描权，防止同项目并发扫描。
	ok, err := p.Store.UpdateProjectStatusCAS(proj.ID, "idle", "running")
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("该项目已有扫描正在进行")
	}
	runID, err := p.Store.CreateRun(proj.ID)
	if err != nil {
		_, _ = p.Store.UpdateProjectStatusCAS(proj.ID, "running", "idle")
		return nil, err
	}
	summary = &ScanSummary{RunID: runID}
	fail := func(err error) (*ScanSummary, error) {
		_ = p.Store.FinishRun(runID, "error", err.Error(), 0, 0, 0, 0)
		// v6.6.1 修复：失败后项目状态置回 idle（run 记录仍是 error）——原先置 error
		// 后全库无复位路径（CAS 只认 idle→running、ResetStuckScans 只复位 running），
		// 一次扫描失败（含手动停止）会让项目永久无法再扫描。
		_ = p.Store.MarkProjectScanFinished(proj.ID, "idle")
		return nil, err
	}
	// panic 兜底：任一采集器/解析逻辑 panic 不能让项目永久卡在 running
	//（running 状态下 CAS 抢占永远失败，无法再次触发扫描）。
	// 恢复后按失败路径收尾：运行记录置 error、项目状态释放。
	defer func() {
		if r := recover(); r != nil {
			summary, err = fail(fmt.Errorf("扫描过程发生内部错误(panic): %v", r))
		}
	}()

	opt := collect.Options{
		HTTPTimeout:     p.Cfg.HTTPTimeout,
		HTTPConcurrency: p.Cfg.HTTPConcurrency,
		PortTimeout:     p.Cfg.PortTimeout,
		PortConcurrency: p.Cfg.PortConcurrency,
		DNSConcurrency:  p.Cfg.DNSConcurrency,
		Progress:        func(msg string) { logLine(proj.Name, msg) },
	}
	var enabled []string
	if proj.SourcesJSON != "" {
		_ = json.Unmarshal([]byte(proj.SourcesJSON), &enabled)
	}
	if len(enabled) == 0 {
		enabled = defaultSources
	}
	// 从设置表读取测绘平台凭据与外部工具路径/命令。
	settings, err := p.Store.GetAllSettings()
	if err != nil {
		return fail(err)
	}
	setting := func(name string) string { return settings[name] }
	// v6.4.2 覆盖面增强：设置页可自定义端口扫描范围（如 1-65535 全端口）；
	// 子域名字典支持 data/dict_subdomains_custom.txt 自定义词条（随库目录加载）。
	// v6.6.1：不再写共享的 p.Cfg.PortSpec（Pipeline 单例被并发扫描共享，原实现有数据
	// 竞争且清空设置后旧值粘滞），改为 Scan 内局部解析：自定义范围优先，空回退内置表。
	opt.TopPorts = collect.TopPorts
	if spec := strings.TrimSpace(setting("port_range")); spec != "" {
		if ports := collect.ParsePortSpec(spec); len(ports) > 0 {
			opt.TopPorts = ports
		}
	}
	// 域名字典：内置 + 数据目录自定义文件 + 导入字典（先内置后自定义，采集结果由引擎统一去重）。
	var dictExtras [][]string
	if p.DataDir != "" {
		if ids, err := p.Store.GetImportDict(proj.ID); err == nil && len(ids) > 0 {
			dictExtras = append(dictExtras, ids)
		}
	}
	opt.Dictionary = collect.DictLines(p.DataDir, dictExtras...)
	// v6.9.0 子域变异：项目历史子域的首段标签注入 Options，dnsbrute 做组合变异。
	opt.KnownPrefixes = p.Store.ListProjectHostLabels(proj.ID)
	keys := map[string]string{
		"fofa_email":        setting("fofa_email"), // 兼容遗留配置（非空时走旧版 email:key 认证）
		"fofa_key":          setting("fofa_key"),
		"hunter_key":        setting("hunter_key"),
		"quake_token":       setting("quake_token"),
		"zoomeye_key":       setting("zoomeye_key"),
		"censys_id":         setting("censys_id"),
		"censys_secret":     setting("censys_secret"),
		"shodan_key":        setting("shodan_key"),
		"certspotter_token": setting("certspotter_token"),
		"chinaz_key":        setting("chinaz_key"),
		"intelx_key":        setting("intelx_key"),
		"urlscan_key":       setting("urlscan_key"),
		"securitytrails_key": setting("securitytrails_key"),
		"virustotal_key":     setting("virustotal_key"),
		"github_token":      setting("github_token"),
	}
	// 外部工具路径/命令（tool_*），子域名源与测绘源分别按需读取。
	opt.Tools = map[string]string{}
	for _, k := range []string{
		collect.SetToolSubfinder, collect.SetToolNaabu, collect.SetToolHTTPx, collect.SetToolOneForAll,
		collect.SetToolNmap,
		"certspotter_token", "chinaz_key", "intelx_key", "urlscan_key",
		"securitytrails_key", "github_token", "virustotal_key",
		collect.SetScreenshotEnable, collect.SetSensitiveEnable,
		"exposure_enabled", "recursive_subdomain",
		// v6.17.3 fix: ddg_enabled (source.go gate) and path_dict (exposure.go
		// loadPathDict) both read opt.Tools but were never passed through - the
		// two settings were accepted by the whitelist and rendered in the UI,
		// yet had zero effect on scans.
		"ddg_enabled", "path_dict",
		// v6.18.0: 端口扫描模式（auto/connect/naabu）——RunPortSources 门控用。
		"port_scan_mode",
		// v6.18.0: UDP 扩展——端口清单（udpprobe buildUDPPlan 过滤）与 SSDP 门控。
		"udp_ports", "udp_ssdp_probe",
		// v6.18.0 批次C: 站内爬虫（crawler.go StageCrawl 门控与硬边界）与源站检测门控。
		"crawl_enabled", "crawl_max_depth", "crawl_max_urls",
		"origin_detect_enabled",
	} {
		if v := setting(k); v != "" {
			opt.Tools[k] = v
		}
	}
	// 截图目录（数据目录下 screenshots/）：开关开启时注入，httpx -screenshot 输出到此。
	if collect.ScreenshotEnabled(opt) && p.DBPath != "" {
		opt.ScreenshotDir = collect.EnsureScreenshotDir(filepath.Join(filepath.Dir(p.DBPath), "screenshots"))
	}
	// v6.18.0: 暴露面规库文件路径注入（data/rules/exposure.json）。
	if p.DataDir != "" {
		opt.RulesPath = filepath.Join(p.DataDir, "rules", "exposure.json")
	}
	// v6.18.0: 端口扫描模式归一（nmap 旧值兼容视同 auto）。
	portMode := strings.ToLower(strings.TrimSpace(setting("port_scan_mode")))
	if portMode != "connect" && portMode != "naabu" {
		portMode = "auto"
	}
	toolCalls := 0
	resolver := collect.NewDNSResolver(p.Cfg.DNSConcurrency, 5*time.Second)
	prog := newProgressTracker(p.Store, runID, len(targets))
	prog.setStage("开始扫描", 1)

	// v6.12.0 免费配额源保护：virustotal（500/天）/ securitytrails（50/月）每个
	// 项目 24h 只实际查询一次——重复定时重扫不再烧配额（本轮跳过该源，历史子域
	// 已在库里，diff 不会误判下线：产物仍在 merged 集合之外但库内资产不标 removed）。
	// 注意：跳过源导致候选缺失，diff 的 removed 判定不受影响（removed 只看端口
	// 级资产存活，历史域名资产仍由本轮其他来源覆盖或保留 removed_at 原状）。
	enabled = p.filterQuotaSources(proj, enabled)
	logLine(proj.Name, fmt.Sprintf("开始扫描: 目标 %d 个, 启用源 %v", len(targets), enabled))
	notify.Publish(notify.KindScan, proj.Name, "开始扫描: 目标 "+itoa(len(targets))+" 个")
	// 跨目标汇合：key = host|ip|port|service（带服务归一化，多源命中合并去重）
	merged := map[string]*model.Asset{}
	merge := func(assets []*model.Asset) {
		for _, as := range assets {
			as.ProjectID = proj.ID
			if as.Root == "" {
				as.Root = guessRoot(as, targets)
			}
			as.Service = normalizeService(as.Service, as.Port)
			k := as.Host + "|" + as.IP + "|" + itoa(as.Port) + "|" + as.Service
			merged[k] = mergeAsset(merged[k], as)
		}
	}
	// 兜底（P44）：发现类源只产出候选域名，未勾 resolve 时自动补跑解析。
	hasDiscovery, hasResolve := false, false
	for _, s := range enabled {
		switch s {
		case collect.SrcSubfinder, collect.SrcCrtsh, collect.SrcDNSBrute, collect.SrcOneForAll,
			collect.SrcCertspotter, collect.SrcChinaz, collect.SrcIntelX, collect.SrcURLScan,
			collect.SrcSecurityTrails, collect.SrcGitHub, collect.SrcVirusTotal:
			hasDiscovery = true
		case collect.SrcResolve:
			hasResolve = true
		}
	}
	scanSources := enabled
	if hasDiscovery && !hasResolve {
		scanSources = append(append([]string{}, enabled...), collect.SrcResolve)
		logLine(proj.Name, "提示: 已勾选子域名发现源但未勾选 resolve，域名无法解析成资产，本轮自动补充 DNS 解析（可在项目设置中显式勾选）")
	}

	// v6.9.0 并行目标扫描（scan_target_concurrency，默认 3，≤1 = 串行）：
	// 多目标/CIDR 项目此前逐个串行扫（300 目标 = 小时级），并发后按上限同时扫 N 个
	// 目标，整轮耗时≈除以并发数。merged/merge 与 toolCalls 加锁；progressTracker
	// 自带锁可直接共享；DNSResolver 状态有锁、并发安全。
	targetConc := p.targetConcurrency()
	var mergeMu sync.Mutex
	var wgT sync.WaitGroup
	semT := make(chan struct{}, maxInt(1, targetConc))
	toolCallsPtr := &toolCalls
	for _, tgt := range targets {
		if ctx.Err() != nil {
			break // 取消：停止派发新目标，wgT.Wait 等在飞目标收敛
		}
		semT <- struct{}{}
		wgT.Add(1)
		go func(tgt *collect.Target) {
			defer wgT.Done()
			defer func() { <-semT }()
			// 采集器内部 panic 不能拖垮整轮扫描（对齐单源 recover 语义）。
			defer func() {
				if r := recover(); r != nil {
					logLine(proj.Name, fmt.Sprintf("[target %s] 采集 panic: %v", tgt.Root, r))
				}
			}()
			out := p.scanTarget(ctx, proj, tgt, scanSources, opt, resolver, keys, prog)
			mergeMu.Lock()
			merge(out)
			*toolCallsPtr += len(enabled)
			mergeMu.Unlock()
		}(tgt)
	}
	wgT.Wait()
	if ctx.Err() != nil {
		return fail(ctx.Err())
	}
	// v6.5 需求②末段：对本项目的导入资产（source 含 import）做存活验证 + 端口扫描，
	// 产物并入本轮集合参与 diff（消除「导入资产每轮被误判下线」）。
	if imported := p.ProbeImportAssets(ctx, proj, opt); len(imported) > 0 {
		merge(imported)
	}
	// v6.16.0 fix: re-check cancellation AFTER import probing - ProbeImportAssets
	// breaks its chunk loop on ctx.Err() and returns partial products; without this
	// gate a stopped/timed-out scan diffed a partial set and marked unprocessed
	// import rows offline, then FinishRun recorded the aborted round as done.
	if ctx.Err() != nil {
		return fail(ctx.Err())
	}
	all := make([]*model.Asset, 0, len(merged))
	for _, v := range merged {
		all = append(all, v)
	}
	logLine(proj.Name, fmt.Sprintf("收集完成，共 %d 条资产，入库并对比变动", len(all)))
	prog.setStage(fmt.Sprintf("入库对比变动（%d 条资产）", len(all)), 90)
	result, err := p.persistAndDiff(proj, runID, all, portMode)
	if err != nil {
		notify.Publish(notify.KindScan, proj.Name, "扫描失败: "+err.Error())
		return fail(err)
	}
	_ = p.Store.BumpScans(1)
	_ = p.Store.BumpAssets(result.Total)
	// v6.7.1：事件数改用本轮实际落库数（含 sensitive/exposure），统计口径完整。
	_ = p.Store.BumpEvents(result.Events)
	_ = p.Store.BumpToolCalls(toolCalls)
	_ = p.Store.MarkProjectScanFinished(proj.ID, "idle")
	summary.Total, summary.Added, summary.Removed, summary.Changed = result.Total, result.Added, result.Removed, result.Changed
	summary.Duration = time.Since(started)
	summary.Message = fmt.Sprintf("扫描完成: 总资产 %d, 新增 %d, 移除 %d, 变更 %d, 耗时 %s",
		result.Total, result.Added, result.Removed, result.Changed, summary.Duration.Round(time.Second))
	logLine(proj.Name, summary.Message)
	notify.Publish(notify.KindScan, proj.Name, summary.Message)
	return summary, nil
}
