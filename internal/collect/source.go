package collect

import (
	"context"
	"strings"
	"sync"

	"zichan/internal/model"
)

// SourceRunner 一次采集运行的上下文包装：
// 同一个 Target 先后跑"子域名发现"与"解析/端口/HTTP/测绘"两组采集器。
type SourceRunner struct {
	FOFAKey string // FOFA API Key（v4 起仅 key 认证）
}

// RunSubdomainSources 对目标运行子域名发现类采集器
// （subfinder/crtsh/certspotter/chinaz/intelx/urlscan/dnsbrute/oneforall），
// 返回候选主机名列表（含去重）。oneforall 为外部工具，通过注册表按名取用。
// 并行执行（并发上限 6）：各源相互独立、互不依赖，串行时多源超时叠加拖慢整轮扫描。
// 单源失败只记日志不影响其他源；ctx 取消时尽快收敛返回。
func RunSubdomainSources(ctx context.Context, proj *model.Project, tgt *Target, enabled []string, opt Options) []string {
	seen := map[string]bool{}
	if !tgt.IsIP && tgt.Root != "" {
		seen[tgt.Root] = true // 根域名本身也是资产
	}
	// 单目标候选主机上限：crt.sh 等被动源对知名域可能返回数万条历史
	// 记录（含大量已死域名），后续解析/探测成本线性放大且无收益
	// （P41 容器实测 example.com 拖出 4 万候选）。超限后新源直接跳过。
	const hostCap = 20000
	capHit := false
	var mu sync.Mutex
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for _, name := range enabled {
		var c Collector
		switch name {
		case SrcSubfinder:
			c = &SubfinderCollector{}
		case SrcCrtsh:
			c = &CrtshCollector{}
		case SrcCertspotter:
			c = &CertspotterCollector{Token: opt.Tools["certspotter_token"]}
		case SrcChinaz:
			c = &ChinazCollector{Key: opt.Tools["chinaz_key"]}
		case SrcIntelX:
			c = &IntelXCollector{Key: opt.Tools["intelx_key"]}
		case SrcURLScan:
			c = &URLScanCollector{Key: opt.Tools["urlscan_key"]}
		case SrcDNSBrute:
			c = &DNSBruteCollector{}
		case SrcDDG:
			// v6.17.0 DuckDuckGo 搜索引擎子域源（设置页开关，匿名可用）。
			if opt.Tools["ddg_enabled"] == "1" {
				c = &DDGCollector{}
			}
		case SrcSecurityTrails:
			c = &SecurityTrailsCollector{Key: opt.Tools["securitytrails_key"]}
		case SrcGitHub:
			c = &GitHubCollector{Token: opt.Tools["github_token"]}
		case SrcOneForAll:
			if cc, ok := Get(SrcOneForAll); ok {
				c = cc
			}
		default:
			continue
		}
		if c == nil {
			continue
		}
		mu.Lock()
		full := len(seen) >= hostCap
		if full {
			capHit = true
		}
		mu.Unlock()
		if full {
			break // 已达上限，不再启动更多源
		}
		select {
		case <-ctx.Done():
			wg.Wait()
			return finalizeHosts(seen)
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(name string, c Collector) {
			defer wg.Done()
			defer func() { <-sem }()
			// 采集器内部 panic 不能拖垮整轮扫描（外部工具异常退出等），按单源失败处理。
			defer func() {
				if r := recover(); r != nil {
					opt.Logf("[%s] 采集 panic: %v", name, r)
				}
			}()
			assets, err := c.Collect(ctx, proj, tgt, opt)
			if err != nil {
				opt.Logf("[%s] 采集失败: %v", name, err)
				return
			}
			mu.Lock()
			for _, a := range assets {
				if a.Host != "" {
					seen[a.Host] = true
				}
			}
			mu.Unlock()
		}(name, c)
	}
	wg.Wait()
	if capHit {
		opt.Logf("[subdomain] %s 候选主机达到上限 %d，后续源已跳过（防解析/探测成本爆炸）", tgt.Root, hostCap)
	}
	return finalizeHosts(seen)
}

// finalizeHosts 从 seen 集合生成主机名列表。
func finalizeHosts(seen map[string]bool) []string {
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	return out
}

// RunResolveSources 运行解析类采集器，返回域名→IP 资产。
func RunResolveSources(ctx context.Context, proj *model.Project, tgt *Target, enabled []string, opt Options, resolver *DNSResolver) []*model.Asset {
	for _, name := range enabled {
		if name == SrcResolve {
			rc := &ResolveCollector{Resolver: resolver}
			assets, err := rc.Collect(ctx, proj, tgt, opt)
			if err != nil {
				opt.Logf("[resolve] 失败: %v", err)
			}
			return assets
		}
	}
	return nil
}

// RunPortSources 运行端口扫描类采集器（naabu 优先，portscan 兜底）。
// 返回 map[ip][]port。
func RunPortSources(ctx context.Context, proj *model.Project, tgt *Target, enabled []string, opt Options) map[string][]int {
	useNaabu := false
	hasBuiltin := false
	for _, name := range enabled {
		if name == SrcNaabu {
			useNaabu = true
		}
		if name == SrcPortScan {
			hasBuiltin = true
		}
	}
	if !useNaabu && !hasBuiltin {
		return nil
	}
	// v6.18.0: port_scan_mode 门控——connect 强制内置；naabu 强制外部（不可用回退内置）；
	// auto 维持原行为（勾选 naabu 源且可用则 naabu，否则内置）。
	mode := strings.ToLower(strings.TrimSpace(opt.Tools["port_scan_mode"]))
	if mode == "connect" {
		useNaabu = false
	} else if mode == "naabu" {
		useNaabu = true
	}
	var assets []*model.Asset
	if useNaabu {
		na, nerr := (&NaabuCollector{}).Collect(ctx, proj, tgt, opt)
		if nerr != nil && hasBuiltin {
			// naabu 不可用（未安装/被禁）：回退内置 connect，漏扫可解释。
			opt.Logf("[naabu] 不可用（%v），回退内置 connect", nerr)
			na, nerr = (&PortScanCollector{}).Collect(ctx, proj, tgt, opt)
		}
		if nerr != nil {
			opt.Logf("[naabu] 端口扫描失败: %v", nerr)
			return nil
		}
		assets = na
	} else if hasBuiltin {
		var err error
		assets, err = (&PortScanCollector{}).Collect(ctx, proj, tgt, opt)
		if err != nil {
			opt.Logf("[%s] 端口扫描失败: %v", (&PortScanCollector{}).Name(), err)
			return nil
		}
	} else {
		return nil
	}
	m := map[string][]int{}
	for _, a := range assets {
		if a.Port > 0 && a.IP != "" {
			m[a.IP] = append(m[a.IP], a.Port)
		}
	}
	return m
}

// RunHTTPSource 运行 HTTP 探测，返回 (资产, JS 提取的同根域候选列表)。
func RunHTTPSource(ctx context.Context, proj *model.Project, tgt *Target, enabled []string, opt Options, probes []Probe) ([]*model.Asset, []string) {
	has := false
	for _, name := range enabled {
		if name == SrcHTTPProbe {
			has = true
			break
		}
	}
	if !has || len(probes) == 0 {
		return nil, nil
	}
	t := *tgt
	t.Probes = probes
	h := &HTTPProbeCollector{}
	assets, err := h.Collect(ctx, proj, &t, opt)
	if err != nil {
		opt.Logf("[httpx] 探测失败: %v", err)
		return assets, nil
	}
	return assets, h.jsHosts
}

// RunCyberspaceSources 运行网络空间测绘类采集器
// （fofa/hunter/quake/zoomeye/censys/shodan），
// keys 为各平台凭据映射（缺失时对应采集器自行提示跳过）。
func RunCyberspaceSources(ctx context.Context, proj *model.Project, tgt *Target, enabled []string, opt Options, keys map[string]string) ([]*model.Asset, error) {
	// v6.16.0: parallelize the six cyberspace sources (previously serial - each
	// carries a 30s timeout, up to ~3min serially per target; same pattern as
	// RunSubdomainSources). Per-source recover so one panic no longer fails
	// the whole scan run.
	var mu sync.Mutex
	sem := make(chan struct{}, 3)
	var wg sync.WaitGroup
	var out []*model.Asset
	for _, name := range enabled {
		var c Collector
		switch name {
		case SrcFOFA:
			c = &FOFACollector{Email: keys["fofa_email"], Key: keys["fofa_key"]}
		case SrcHunter:
			c = &HunterCollector{Key: keys["hunter_key"]}
		case SrcQuake:
			c = &QuakeCollector{Token: keys["quake_token"]}
		case SrcZoomEye:
			c = &ZoomEyeCollector{Key: keys["zoomeye_key"]}
		case SrcCensys:
			c = &CensysCollector{ID: keys["censys_id"], Secret: keys["censys_secret"]}
		case SrcShodan:
			c = &ShodanCollector{Key: keys["shodan_key"]}
		default:
			continue
		}
		name := name
		if ctx.Err() != nil {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(c Collector, name string) {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if rec := recover(); rec != nil {
					opt.Logf("[%s] panic: %v", name, rec)
				}
			}()
			assets, err := c.Collect(ctx, proj, tgt, opt)
			if err != nil {
				opt.Logf("[%s] 采集失败: %v", name, err)
			}
			if len(assets) > 0 {
				mu.Lock()
				out = append(out, assets...)
				mu.Unlock()
			}
		}(c, name)
	}
	wg.Wait()
	return out, nil
}
// （RunSubdomainSources 内部按需新建采集器实例，注册表仅作按名取用兜底，
// 凭据均走显式传参，无需锁外写共享实例——v6.6.1 删除 HookSources 的原
// 数据竞争：Get() 取 RLock 后在锁外写共享采集器实例字段，并发扫描构成竞争。）
