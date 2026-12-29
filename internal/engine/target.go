package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"zichan/internal/collect"
	"zichan/internal/model"
	"zichan/internal/store"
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
	// v6.7.1 一层递归发现（recursive_subdomain=1 开启）：对首轮子域再过 crt.sh，
	// 挖出 dev.oa.example.com 这类深层子域。
	if opt.Tools["recursive_subdomain"] == "1" {
		deep := collect.RunRecursiveSubdomains(ctx, proj, tgt.Root, hosts, opt, recursiveDepth(opt))
		hosts = append(hosts, deep...)
	}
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
		// v6.16.0 修复：必须用 tgt.Host（真实 IP）——CIDR 展开目标 Root 是网段串
		// （如 "1.2.3.0/24"），此前把网段串当 IP 加入，解析/拨号全部必败且 IsIP
		// 兜底失效，CIDR 目标本地扫描恒为零产出；普通 IP 目标 Host==Root 不受影响。
		ipSet[tgt.Host] = true
	}
	tgt.IPs = setKeys(ipSet)
	prog.advance("DNS 解析 "+tgt.Root, "resolve")

	// 2.5 根域 DNS 记录 + WHOIS 采集（v6.7.1）→ 根域资产 extra。
	// 根域名行可能不在 resolved 中（解析失败），缺失时补一条仅含记录信息的域名资产。
	if !tgt.IsIP {
		mx, ns, txt := collect.LookupDNSRecords(ctx, tgt.Root)
		wi := collect.LookupWhois(ctx, tgt.Root)
		// v6.10.0：SecurityTrails 历史解析 IP（key 已配时顺带查询，发现换过站的资产）。
		var historyIPs []string
		if k := opt.Tools["securitytrails_key"]; k != "" {
			historyIPs = (&collect.SecurityTrailsCollector{Key: k}).HistoryIPs(ctx, tgt.Root)
		}
		if len(mx)+len(ns)+len(txt) > 0 || wi != nil || len(historyIPs) > 0 {
			rec := map[string]any{}
			if len(mx) > 0 {
				rec["mx"] = mx
			}
			if len(ns) > 3 {
				ns = ns[:3]
			}
			if len(ns) > 0 {
				rec["ns"] = ns
			}
			if len(txt) > 5 {
				txt = txt[:5]
			}
			if len(txt) > 0 {
				rec["txt"] = txt
			}
			if wi != nil {
				rec["whois"] = wi
			}
			if len(historyIPs) > 0 {
				rec["history_ips"] = historyIPs
			}
			attached := false
			for _, a := range resolved {
				if a.Host == tgt.Root && a.Port == 0 {
					a.Extra = collect.AppendExtra(a.Extra, "dns", rec)
					attached = true
					break
				}
			}
			if !attached {
				// 根域行缺失：补一条仅含 DNS 记录信息的域名资产（沿用 resolve 来源）。
				ra := &model.Asset{Root: tgt.Root, Host: tgt.Root, Port: 0, Source: collect.SrcResolve}
				ra.Extra = collect.AppendExtra("", "dns", rec)
				resolved = append(resolved, ra)
			}
		}
	}

	// 3. 端口扫描（内置 / naabu）
	pt := &collect.Target{Raw: tgt.Raw, Root: tgt.Root, IsIP: tgt.IsIP, Host: tgt.Host, IPs: tgt.IPs}
	portsByIP := collect.RunPortSources(ctx, proj, pt, enabled, opt)
	prog.advance("端口扫描 "+tgt.Root, "port")

	// 3.2 UDP 服务探测（v6.18.0：端口清单可配 udp_ports，open 才入库，
	// service 前缀 udp/ 与 TCP 同端口区分键序；unknown 仅统计不入库）。
	// 资产直收 udpAssets（不走 portsByIP——此前并入后经 ServiceName 映射
	// 丢失 udp/ 前缀，UDP 53 与 TCP 53 互相覆盖）。
	var udpAssets []*model.Asset
	for _, a := range collect.RunUDPProbes(ctx, tgt.IPs, opt) {
		udpAssets = append(udpAssets, a)
	}

	// 3.5 nmap 服务指纹（可选源；外部工具不可用时静默跳过，不影响主流程）
	nmapAssets, err := collect.RunNmapSource(ctx, proj, pt, enabled, opt)
	if err != nil {
		opt.Logf("[nmap] 指纹识别失败: %v", err)
		nmapAssets = nil
	}
	prog.advance("服务指纹 "+tgt.Root, "port")

	// 4. HTTP 探测（域名:端口 与 IP:端口 组合）；sensitive_enabled=1 时叠加敏感信息检测
	probes := buildProbes(tgt, resolved, portsByIP)
	httpAssets, jsHosts := collect.RunHTTPSource(ctx, proj, rt, enabled, opt, probes)
	if len(httpAssets) > 0 && collect.SensitiveEnabled(opt) {
		collect.ApplySensitiveScan(ctx, httpAssets, opt)
	}
	// v6.7.0 暴露面探测（exposure_enabled=1 开启）：与敏感信息检测同模式的后置处理。
	if len(httpAssets) > 0 && collect.ExposureEnabled(opt) {
		collect.ApplyExposureScan(ctx, httpAssets, opt)
	}
	prog.advance("HTTP 探测 "+tgt.Root, "http")

	// 4.5 JS 域名候选二次解析 + 探测闭环（v6.9.0）：HTTP 探测页面里提取的同根域
	// 候选解析成功后，再做 端口快扫 + Web 口 HTTP 指纹（此前只入库不探测，
	// 资产"有名无实"）。产物攒在 post，汇合阶段并入。
	var post []*model.Asset
	if len(jsHosts) > 0 && !tgt.IsIP {
		candidates := jsHosts
		if len(candidates) > 100 {
			candidates = candidates[:100]
		}
		n := 0
		for _, res := range resolver.ResolveMany(ctx, candidates, nil) {
			if len(res.IPs) == 0 {
				continue
			}
			ips := res.IPs
			if len(ips) > 3 {
				ips = ips[:3]
			}
			for _, ip := range ips {
				post = append(post, &model.Asset{
					Root: tgt.Root, Host: res.Host, IP: ip,
					Service: "", Source: collect.SrcJSFind,
				})
				n++
				// 探测闭环：TopPorts 快扫 + Web 口指纹（每候选限 3 IP，防爆炸）。
				for _, port := range collect.ScanPorts(ctx, ip, opt.TopPorts, opt.PortTimeout, opt.PortConcurrency, nil) {
					post = append(post, importPortAsset(ctx, proj.ID, tgt.Root, res.Host, ip, port, opt.HTTPTimeout)...)
				}
			}
		}
		if n > 0 {
			logLine(proj.Name, fmt.Sprintf("[jsfind] %s 从页面 JS/链接解析出 %d 条新资产（含探测）", tgt.Root, n))
		}
	}

	// 4.6 FOFA icon_hash 反查（v6.7.0）：对 HTTP 探测产物的 favicon hash 反查
	// 全网同图标资产（发现主站之外的旁站）。仅 fofa 启用且有 key 时执行，每目标最多 3 个 hash。
	if len(httpAssets) > 0 && fofaOn(enabled) && keys["fofa_key"] != "" && !tgt.IsIP {
		var hashes []string
		seenHash := map[string]bool{}
		for _, a := range httpAssets {
			if h := extraString(a.Extra, "favicon"); h != "" && !seenHash[h] {
				seenHash[h] = true
				hashes = append(hashes, h)
				if len(hashes) >= 3 {
					break
				}
			}
		}
		for _, h := range hashes {
			fc := &collect.FOFACollector{Email: keys["fofa_email"], Key: keys["fofa_key"]}
			iconAssets, err := fc.IconQuery(ctx, h, 200)
			if err != nil {
				logLine(proj.Name, "[fofa-icon] 反查失败: "+err.Error())
				continue
			}
			for _, a := range iconAssets {
				a.ProjectID = proj.ID
				a.Root = tgt.Root
				a.Source = collect.SrcFOFA
				a.Extra = collect.AppendExtra(a.Extra, "icon_hash", h)
			}
			post = append(post, iconAssets...)
		}
	}

	// 4.7 多测绘源 IP 反查（v6.12.0：fofa/hunter/shodan——对端口扫描确认存活的
	// IP 反查全部旁站域名，一个 IP 背后往往挂着大量不相关站点，扩资产面最直接。
	// 每源每目标最多反查 5 个 IP；quake/censys 语法差异大暂不接入）。
	type revSrc struct {
		name string
		fn   func(context.Context, string, int) ([]*model.Asset, error)
	}
	var revs []revSrc
	if fofaOn(enabled) && keys["fofa_key"] != "" {
		fc := &collect.FOFACollector{Email: keys["fofa_email"], Key: keys["fofa_key"]}
		revs = append(revs, revSrc{"fofa", fc.IPReverse})
	}
	if hunterOn(enabled) && keys["hunter_key"] != "" {
		hc := &collect.HunterCollector{Key: keys["hunter_key"]}
		revs = append(revs, revSrc{"hunter", hc.IPQuery})
	}
	if shodanOn(enabled) && keys["shodan_key"] != "" {
		sc := &collect.ShodanCollector{Key: keys["shodan_key"]}
		revs = append(revs, revSrc{"shodan", sc.IPQuery})
	}
	if len(revs) > 0 && len(tgt.IPs) > 0 {
		revIPs := tgt.IPs
		if len(revIPs) > 5 {
			revIPs = revIPs[:5]
		}
		for _, rs := range revs {
			for _, ip := range revIPs {
				select {
				case <-ctx.Done():
					return nil
				default:
				}
				ipAssets, err := rs.fn(ctx, ip, 500)
				if err != nil {
					logLine(proj.Name, "["+rs.name+"-ip] "+ip+" 旁站反查失败: "+err.Error())
					continue
				}
				n := 0
				for _, a := range ipAssets {
					a.ProjectID = proj.ID
					a.Root = tgt.Root
					a.Extra = collect.AppendExtra(a.Extra, "reverse_ip", ip)
					if a.Host == "" || a.Host == ip {
						continue // 纯 IP 行与端口扫描产物重复
					}
					a.Source = collect.SrcFOFA
					if rs.name == "hunter" {
						a.Source = collect.SrcHunter
					} else if rs.name == "shodan" {
						a.Source = collect.SrcShodan
					}
					// v6.9.0 探测闭环：Web 口资产补 HTTP 指纹（每 IP 最多前 20 条，防爆炸）。
					if a.Port > 0 && collect.IsWebPort(a.Port) && n < 20 {
						if list := collect.ProbeHTTPEndpoint(ctx, a.Host, a.IP, a.Port, opt.HTTPTimeout); len(list) > 0 {
							a.Scheme, a.Title, a.Server, a.StatusCode = list[0].Scheme, list[0].Title, list[0].Server, list[0].StatusCode
						}
					}
					post = append(post, a)
					n++
				}
				if n > 0 {
					logLine(proj.Name, fmt.Sprintf("[%s-ip] %s 旁站反查到 %d 条域名资产", rs.name, ip, n))
				}
			}
		}
	}

	// 5. 网络空间测绘（FOFA / 鹰图 / Quake / ZoomEye）
	cyberAssets, _ := collect.RunCyberspaceSources(ctx, proj, tgt, enabled, opt, keys)
	prog.advance("测绘检索 "+tgt.Root, "cyber")

	// v6.18.0: HTTP 探测已存活的 host:port 无条件并入端口集合——connect 模式下
	// 被防火墙 drop 的端口可能误判关闭，但 HTTP 实测存活即端口存在（补盲区）。
	for _, a := range httpAssets {
		if a.Port > 0 && a.IP != "" && !containsInt(portsByIP[a.IP], a.Port) {
			portsByIP[a.IP] = append(portsByIP[a.IP], a.Port)
		}
	}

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
	out = append(out, post...)
	// v6.18.0: UDP open 资产直入汇合（service=udp/xxx 已在采集侧标注），
	// 补齐 Root/Host/ProjectID 后与其他资产同链路去重入库。
	for _, a := range udpAssets {
		a.ProjectID = proj.ID
		a.Root = tgt.Root
		if a.Host == "" {
			a.Host = hostForIP(a.IP, resolved, tgt)
		}
	}
	out = append(out, udpAssets...)
	// 4.8 子域名接管检测（v6.17.0）：CNAME 指向已知可接管服务且返回悬空页特征
	// → 命中写入资产 Exposure（复用高危暴露面通道：事件/台账/前端标记全链路已有）。
	// 候选取本目标资产的去重 Host（≤120 个），10 并发，相位总预算 90s，ctx 可中断。
	if !tgt.IsIP {
		collect.ApplyTakeoverScan(ctx, out, opt)
	}

	// 4.9 IP 归属标注（v6.17.0）：Team Cymru 免费 ASN 服务，结果入 extra.asn
	//（报告/详情页可展示运营商与自治域归属）。失败静默，不影响主流程。
	if !tgt.IsIP {
		collect.ApplyASNScan(ctx, out, opt)
	}

	// 4.85 站内爬虫（v6.18.0 批次C，审计项 6）：crawl_enabled 开启时对存活 Web
	// 资产做有界 BFS（严格同源、深度/数量硬边界），URL 入 site_urls 独立表；
	// 采到的 URL 喂暴露面规则库与敏感检测（命中走既有通道），同根域反哺 jsHosts。
	if crawlOpt := collect.CrawlOptionsOf(opt); crawlOpt.Enabled && !tgt.IsIP {
		rows, crawlAssets, jsFeed := collect.ApplyCrawlScan(ctx, proj.ID, out, crawlOpt, opt)
		if len(rows) > 0 {
			if err := p.Store.UpsertSiteURLs(proj.ID, toSiteURLIn(rows)); err != nil {
				logLine(proj.Name, "[crawl] site_urls 写入失败: "+err.Error())
			}
		}
		if len(crawlAssets) > 0 {
			out = append(out, crawlAssets...)
		}
		for _, h := range jsFeed {
			jsHosts = append(jsHosts, h)
		}
		jsHosts = dedupStrings(jsHosts)
	}

	// 4.875 CDN 源站检测（v6.18.0 批次C，审计项 2）：origin_detect_enabled 开启且
	// 存在 CDN 资产时做多线索打分 + Host/SNI 主动确认，命中写 origin_* 列。
	if opt.Tools["origin_detect_enabled"] == "1" && !tgt.IsIP {
		for _, hit := range collect.ApplyOriginScan(ctx, out, opt.RulesPath, opt) {
			for _, a := range out {
				if a.Host == hit.Host && a.OriginIP == "" {
					a.OriginIP = hit.OriginIP
					a.OriginConfidence = hit.Confidence
					ev, _ := json.Marshal(hit.Evidence)
					a.OriginEvidence = string(ev)
					break
				}
			}
		}
	}

	// v6.7.0：TLS 证书采集（尽力而为的增强——对 TLS 端口/https 资产做一次握手，
	// 填充 颁发者/有效期/SAN；失败静默跳过）。v6.9.0：SAN 同根域反哺子域发现——
	// 证书里出现的候选域名当场解析，命中即产出资产（source=certsan）。
	collect.ApplyTLSScan(ctx, out, opt)
	if !tgt.IsIP {
		exclude := map[string]bool{}
		for _, h := range tgt.Hosts {
			exclude[h] = true
		}
		for _, a := range out {
			if a.Host != "" {
				exclude[a.Host] = true
			}
		}
		if sanHosts := collect.ExtractSANHosts(out, tgt.Root, exclude); len(sanHosts) > 0 {
			n := 0
			for _, res := range resolver.ResolveMany(ctx, sanHosts, nil) {
				if len(res.IPs) == 0 {
					continue
				}
				for _, ip := range res.IPs {
					out = append(out, &model.Asset{
						Root: tgt.Root, Host: res.Host, IP: ip,
						Service: "", Source: collect.SrcCertSAN,
					})
					n++
				}
			}
			if n > 0 {
				logLine(proj.Name, fmt.Sprintf("[certsan] %s 从证书 SAN 解析出 %d 条新资产", tgt.Root, n))
			}
		}
	}
	return out
}

// recursiveDepth 解析递归子域深度设置（recursive_subdomain：1/2 = 深度，空/0 = 关闭）。
func recursiveDepth(opt collect.Options) int {
	switch strings.TrimSpace(opt.Tools["recursive_subdomain"]) {
	case "1":
		return 1
	case "2":
		return 2
	}
	return 0
}

// fofaOn 判断是否启用了 fofa 源。
func fofaOn(enabled []string) bool {
	for _, s := range enabled {
		if s == collect.SrcFOFA {
			return true
		}
	}
	return false
}

// hunterOn / shodanOn 判断是否启用对应测绘源。
func hunterOn(enabled []string) bool {
	for _, s := range enabled {
		if s == collect.SrcHunter {
			return true
		}
	}
	return false
}

func shodanOn(enabled []string) bool {
	for _, s := range enabled {
		if s == collect.SrcShodan {
			return true
		}
	}
	return false
}

// extraString 从资产 extra（JSON 对象）读取字符串键。
func extraString(extra, key string) string {
	if extra == "" {
		return ""
	}
	var m map[string]any
	if json.Unmarshal([]byte(extra), &m) != nil {
		return ""
	}
	v, _ := m[key].(string)
	return v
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

// toSiteURLIn 爬虫行 → store 落库行（collect 与 store 类型解耦）。
func toSiteURLIn(rows []collect.SiteURLRow) []store.SiteURLIn {
	out := make([]store.SiteURLIn, 0, len(rows))
	for _, r := range rows {
		out = append(out, store.SiteURLIn{URL: r.URL, Title: r.Title, Status: r.Status})
	}
	return out
}
