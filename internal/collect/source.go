package collect

import (
	"context"
	"sync"
	"time"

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
	collector := Collector(&PortScanCollector{})
	if useNaabu {
		collector = &NaabuCollector{}
	}
	assets, err := collector.Collect(ctx, proj, tgt, opt)
	if err != nil {
		opt.Logf("[%s] 端口扫描失败: %v", collector.Name(), err)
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

// RunHTTPSource 运行 HTTP 探测。
func RunHTTPSource(ctx context.Context, proj *model.Project, tgt *Target, enabled []string, opt Options, probes []Probe) []*model.Asset {
	has := false
	for _, name := range enabled {
		if name == SrcHTTPProbe {
			has = true
			break
		}
	}
	if !has || len(probes) == 0 {
		return nil
	}
	t := *tgt
	t.Probes = probes
	h := &HTTPProbeCollector{}
	assets, err := h.Collect(ctx, proj, &t, opt)
	if err != nil {
		opt.Logf("[httpx] 探测失败: %v", err)
		return nil
	}
	return assets
}

// RunFOFASource 运行 FOFA 采集（保留兼容入口）。
func RunFOFASource(ctx context.Context, proj *model.Project, tgt *Target, enabled []string, opt Options, email, key string) []*model.Asset {
	assets, err := RunCyberspaceSources(ctx, proj, tgt, enabled, opt, map[string]string{"fofa_email": email, "fofa_key": key})
	if err != nil {
		return nil
	}
	return assets
}

// RunCyberspaceSources 运行网络空间测绘类采集器
// （fofa/hunter/quake/zoomeye/censys/shodan），
// keys 为各平台凭据映射（缺失时对应采集器自行提示跳过）。
func RunCyberspaceSources(ctx context.Context, proj *model.Project, tgt *Target, enabled []string, opt Options, keys map[string]string) ([]*model.Asset, error) {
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
		if ctx.Err() != nil {
			break
		}
		assets, err := c.Collect(ctx, proj, tgt, opt)
		if err != nil {
			opt.Logf("[%s] 采集失败: %v", name, err)
			continue
		}
		out = append(out, assets...)
	}
	return out, nil
}

// HookSources 将设置表中的测绘平台 key 同步到注册表中的全局采集器实例，
// 供未来经注册表直接取用的路径读取凭据（当前测绘源走 RunCyberspaceSources 显式传参）。
func HookSources(get func(name string) string) {
	if get == nil {
		return
	}
	if c, ok := Get(SrcHunter); ok {
		if hc, ok2 := c.(*HunterCollector); ok2 {
			hc.Key = get("hunter_key")
		}
	}
	if c, ok := Get(SrcQuake); ok {
		if qc, ok2 := c.(*QuakeCollector); ok2 {
			qc.Token = get("quake_token")
		}
	}
	if c, ok := Get(SrcZoomEye); ok {
		if zc, ok2 := c.(*ZoomEyeCollector); ok2 {
			zc.Key = get("zoomeye_key")
		}
	}
	if c, ok := Get(SrcCensys); ok {
		if cc, ok2 := c.(*CensysCollector); ok2 {
			cc.ID = get("censys_id")
			cc.Secret = get("censys_secret")
		}
	}
	if c, ok := Get(SrcShodan); ok {
		if sc, ok2 := c.(*ShodanCollector); ok2 {
			sc.Key = get("shodan_key")
		}
	}
}

// timeoutSeconds 便于在秒与 Duration 间换算。
func timeoutSeconds(sec int) time.Duration {
	if sec <= 0 {
		return 8 * time.Second
	}
	return time.Duration(sec) * time.Second
}
