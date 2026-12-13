package engine

import (
	"context"

	"zichan/internal/collect"
	"zichan/internal/model"
)

// scanTarget 对单个目标执行完整采集流水线，返回该目标的资产列表。
// keys 为测绘平台凭据映射；prog 为进度回调（scanTarget 内每阶段完成后推进）。
// 指纹 / 截图 / 敏感信息三个增强源按设置开关或外部工具可用性自动叠加：
// - nmap：sources 启用或 PATH/tool_nmap 命中时，对开放端口做服务指纹识别；
// - 敏感信息检测：sensitive_enabled=1 时对 HTTP 探测产物做泄露规则匹配。
func (p *Pipeline) scanTarget(ctx context.Context, proj *model.Project, tgt *collect.Target,
	enabled []string, opt collect.Options, resolver *collect.DNSResolver, keys map[string]string, prog *progressTracker) []*model.Asset {

	// 1. 子域名发现（subfinder / crtsh / dnsbrute 并行）
	hosts := collect.RunSubdomainSources(ctx, proj, tgt, enabled, opt)
	if !tgt.IsIP {
		hosts = append(hosts, tgt.Root) // 根域名本身也是候选
	}
	tgt.Hosts = dedupStrings(hosts)
	prog.advance("子域名收集 "+tgt.Root, "sub")

	// 2. DNS 解析（泛解析过滤 + CDN 识别）
	rt := &collect.Target{Raw: tgt.Raw, Root: tgt.Root, IsIP: tgt.IsIP, Host: tgt.Host, Hosts: tgt.Hosts}
	resolved := collect.RunResolveSources(ctx, proj, rt, enabled, opt, resolver)
	ipSet := map[string]bool{}
	for _, r := range resolved {
		if r.IP != "" {
			ipSet[r.IP] = true
		}
	}
	if tgt.IsIP {
		ipSet[tgt.Root] = true
	}
	tgt.IPs = setKeys(ipSet)
	prog.advance("DNS 解析 "+tgt.Root, "resolve")

	// 3. 端口扫描（内置 / naabu）
	pt := &collect.Target{Raw: tgt.Raw, Root: tgt.Root, IsIP: tgt.IsIP, Host: tgt.Host, IPs: tgt.IPs}
	portsByIP := collect.RunPortSources(ctx, proj, pt, enabled, opt)
	prog.advance("端口扫描 "+tgt.Root, "port")

	// 3.5 nmap 服务指纹（可选源；外部工具不可用时静默跳过，不影响主流程）
	nmapAssets, err := collect.RunNmapSource(ctx, proj, pt, enabled, opt)
	if err != nil {
		opt.Logf("[nmap] 指纹识别失败: %v", err)
		nmapAssets = nil
	}
	prog.advance("服务指纹 "+tgt.Root, "port")

	// 4. HTTP 探测（域名:端口 与 IP:端口 组合）；sensitive_enabled=1 时叠加敏感信息检测
	probes := buildProbes(tgt, resolved, portsByIP)
	httpAssets := collect.RunHTTPSource(ctx, proj, rt, enabled, opt, probes)
	if len(httpAssets) > 0 && collect.SensitiveEnabled(opt) {
		collect.ApplySensitiveScan(ctx, httpAssets, opt)
	}
	prog.advance("HTTP 探测 "+tgt.Root, "http")

	// 5. 网络空间测绘（FOFA / 鹰图 / Quake / ZoomEye）
	cyberAssets, _ := collect.RunCyberspaceSources(ctx, proj, tgt, enabled, opt, keys)
	prog.advance("测绘检索 "+tgt.Root, "cyber")

	// 汇合结果：解析资产 + 端口资产 + nmap 指纹 + HTTP 资产 + 测绘资产
	out := make([]*model.Asset, 0, len(resolved)+len(httpAssets)+len(cyberAssets)+len(nmapAssets))
	out = append(out, resolved...)
	for ip, ports := range portsByIP {
		for _, port := range ports {
			out = append(out, &model.Asset{
				Root:    tgt.Root,
				Host:    hostForIP(ip, resolved, tgt),
				IP:      ip,
				Port:    port,
				Service: collect.ServiceName(port),
				Source:  collect.SrcPortScan,
			})
		}
	}
	out = append(out, nmapAssets...)
	out = append(out, httpAssets...)
	out = append(out, cyberAssets...)
	return out
}

// dedupStrings 去重。
func dedupStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// setKeys 取集合键列表。
func setKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// hostForIP 查找 IP 对应的反查域名；找不到时 IP 目标返回自身，否则返回空。
func hostForIP(ip string, resolved []*model.Asset, tgt *collect.Target) string {
	for _, r := range resolved {
		if r.IP == ip && r.Host != "" {
			return r.Host
		}
	}
	if tgt != nil && tgt.IsIP && ip == tgt.Root {
		return tgt.Root
	}
	return ""
}

// ipCoveredByDomain 判断 IP 是否已被某个域名绑定（该组合由域名探测覆盖）。
func ipCoveredByDomain(ip string, resolved []*model.Asset) bool {
	for _, r := range resolved {
		if r.IP == ip && r.Host != "" {
			return true
		}
	}
	return false
}
